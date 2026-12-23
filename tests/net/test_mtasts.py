import functools
import socket
import ssl
import threading
import time

import pytest

import cbom.net.mtasts as mtasts
from cbom.net.mtasts import MtaStsPolicy, PolicyFetchError, parse_mta_sts_policy
from helpers.certs import make_leaf_pem
from helpers.https import serve_https
from helpers.sysresolver import SystemResolver

POLICY = ("version: STSv1\r\nmode: enforce\r\nmx: mail.protonmail.ch\r\n"
          "mx: mailsec.protonmail.ch\r\nmax_age: 604800\r\n")
HOST = "mta-sts.example.com"
fetch_mta_sts_policy = functools.partial(mtasts.fetch_mta_sts_policy, allow_private=True)  # served on 127.0.0.1
_create_default_context = ssl.create_default_context  # the fixture patches it


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    return make_leaf_pem(tmp_path_factory.mktemp("pki"), cn=HOST)


@pytest.fixture
def policy_host(monkeypatch, pki):
    """Serve `answer` (bytes, or a function of the socket) as the approved policy host."""
    def start(answer, table=None):
        send = answer if callable(answer) else lambda sock: sock.sendall(answer)
        server = serve_https(*pki, send)
        context = _create_default_context(cafile=pki[0])
        monkeypatch.setattr(mtasts.ssl, "create_default_context", lambda: context)
        resolver = SystemResolver(monkeypatch, {HOST + ".": ["127.0.0.1"]} if table is None else table)
        return _Patched(server, monkeypatch, resolver)
    return start


class _Patched:
    def __init__(self, server, monkeypatch, resolver):
        self._server, self._monkeypatch, self._resolver = server, monkeypatch, resolver

    def __enter__(self):
        state = self._server.__enter__()
        state.resolver = self._resolver
        self._monkeypatch.setattr(mtasts, "_PORT", state.port)
        return state

    def __exit__(self, *exc):
        return self._server.__exit__(*exc)


def response(body: bytes, status="200 OK", extra="", length: int | None = -1) -> bytes:
    """Raw HTTP answer; `length` None leaves the body delimited by the connection close."""
    framing = "" if length is None else f"Content-Length: {len(body) if length == -1 else length}\r\n"
    return f"HTTP/1.1 {status}\r\n{framing}{extra}\r\n".encode() + body


def test_parse_policy():
    assert parse_mta_sts_policy(POLICY) == MtaStsPolicy(
        mode="enforce", mx=("mail.protonmail.ch", "mailsec.protonmail.ch"), max_age=604800)


def test_first_value_of_a_duplicate_field_wins_except_mx():            # RFC 8461 section 3.2
    assert parse_mta_sts_policy(POLICY + "version: STSv2\nmode: none\nmax_age: 1\nmx: c.example.com\n") == MtaStsPolicy(
        mode="enforce", mx=("mail.protonmail.ch", "mailsec.protonmail.ch", "c.example.com"), max_age=604800)
    for field in ("mode: bogus\n", "max_age: x\n", "version: STSv2\n"):  # also when the first one is invalid
        with pytest.raises(ValueError):
            parse_mta_sts_policy(field + POLICY)


@pytest.mark.parametrize("text", ["version: STSv2\nmode: enforce\n", "version: STSv1\nmx: a.example.com\n"])
def test_invalid_policy_is_rejected(text):
    with pytest.raises(ValueError):
        parse_mta_sts_policy(text)


def test_fetch_goes_to_the_absolute_name_and_keeps_the_original_one(policy_host):
    with policy_host(response(POLICY.encode())) as srv:
        assert fetch_mta_sts_policy("example.com", 5.0).text == POLICY
    assert srv.resolver.names == [HOST + "."]
    assert srv.server_names == [HOST]
    lines = srv.requests[0].decode().split("\r\n")
    assert lines[0] == "GET /.well-known/mta-sts.txt HTTP/1.1"
    assert f"Host: {HOST}:{srv.port}" in lines  # http.client drops the port when it is 443


def test_host_header_has_no_port_on_443():
    assert mtasts._PORT == 443 == mtasts._PinnedHTTPSConnection.default_port


def test_search_domain_never_redirects_the_fetch(policy_host):
    with policy_host(response(POLICY.encode()), table={HOST: ["127.0.0.1"], HOST + ".corp.test.": ["127.0.0.1"]}) as srv:
        with pytest.raises(PolicyFetchError, match="^DNS resolution failed: mta-sts.example.com: "):
            fetch_mta_sts_policy("example.com", 5.0)
    assert srv.resolver.names == [HOST + "."] and srv.connections == 0


def test_policy_host_on_a_private_address_is_not_contacted(policy_host):
    with policy_host(response(POLICY.encode())) as srv:
        with pytest.raises(PolicyFetchError, match="^non-public address refused: mta-sts.example.com: 127.0.0.1$"):
            mtasts.fetch_mta_sts_policy("example.com", 5.0)
    assert srv.connections == 0


def test_certificate_is_verified_against_the_original_name(policy_host):
    with policy_host(response(POLICY.encode()), table={"mta-sts.other.example.": ["127.0.0.1"]}) as srv:
        with pytest.raises(PolicyFetchError, match="certificate verify failed"):
            fetch_mta_sts_policy("other.example", 5.0)
    assert srv.requests == []


def test_untrusted_certificate_is_refused(policy_host, monkeypatch):
    default = ssl.create_default_context
    with policy_host(response(POLICY.encode())) as srv:
        monkeypatch.setattr(mtasts.ssl, "create_default_context", default)
        with pytest.raises(PolicyFetchError, match="certificate verify failed"):
            fetch_mta_sts_policy("example.com", 5.0)
    assert srv.requests == []


def test_next_address_is_tried_when_the_first_refuses(policy_host):
    with policy_host(response(POLICY.encode()), table={HOST + ".": ["127.0.0.2", "127.0.0.1"]}) as srv:
        assert fetch_mta_sts_policy("example.com", 5.0).text == POLICY  # served on 127.0.0.1 only
    assert srv.connections == 1


def test_connection_refused_is_a_fetch_error(monkeypatch):
    SystemResolver(monkeypatch, {HOST + ".": ["127.0.0.1"]})
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        monkeypatch.setattr(mtasts, "_PORT", sock.getsockname()[1])
        with pytest.raises(PolicyFetchError, match="refused"):
            fetch_mta_sts_policy("example.com", 5.0)


@pytest.mark.parametrize("answer,message", [
    (response(b"", "404 Not Found"), "HTTP 404"),
    (response(b"x", "203 Non-Authoritative"), "HTTP 203"),
    (b"", "RemoteDisconnected"),
    (b"garbage\r\n\r\n", "BadStatusLine"),
    (response(b"\xff\xfe"), "not valid UTF-8"),
    (response(b"a" * (mtasts.MAX_POLICY_BYTES + 1)), "larger than 64 KiB"),
    (response(POLICY.encode(), length=len(POLICY) + 20), "truncated policy: 20 bytes missing"),
    (response(b"5\r\nver", length=None, extra="Transfer-Encoding: chunked\r\n"), "IncompleteRead")])
def test_bad_answers_raise_policy_fetch_error(policy_host, answer, message):
    with policy_host(answer):
        with pytest.raises(PolicyFetchError, match=message):
            fetch_mta_sts_policy("example.com", 5.0)


def test_body_at_the_limit_is_accepted(policy_host):
    with policy_host(response(b"a" * mtasts.MAX_POLICY_BYTES)):
        assert len(fetch_mta_sts_policy("example.com", 5.0).text) == mtasts.MAX_POLICY_BYTES


def test_chunked_body_is_read_whole(policy_host):
    chunks = b"".join(b"1\r\n" + bytes([c]) + b"\r\n" for c in POLICY.encode()) + b"0\r\n\r\n"
    with policy_host(response(chunks, length=None, extra="Transfer-Encoding: chunked\r\n")):
        assert fetch_mta_sts_policy("example.com", 5.0).text == POLICY


def test_redirects_are_refused(policy_host):                           # Review Focus 4
    with policy_host(response(b"", "301 Moved", "Location: https://evil.example/\r\n")) as srv:
        with pytest.raises(PolicyFetchError, match="HTTP 301"):
            fetch_mta_sts_policy("example.com", 5.0)
    assert srv.resolver.names == [HOST + "."] and len(srv.requests) == 1


def test_environment_proxies_are_ignored(policy_host, monkeypatch):
    for name in ("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://proxy.invalid:3128")
    with policy_host(response(POLICY.encode())) as srv:
        assert fetch_mta_sts_policy("example.com", 5.0).text == POLICY
    assert srv.resolver.names == [HOST + "."]


@pytest.mark.parametrize("domain", ["a..com", "evil.com/x#", "a" * 70 + ".com", ""])
def test_invalid_domain_is_rejected_without_any_lookup(monkeypatch, domain):
    system = SystemResolver(monkeypatch, {})
    with pytest.raises(PolicyFetchError, match="invalid domain"):
        fetch_mta_sts_policy(domain, 5.0)
    assert system.names == []


def drip(data: bytes, delay: float):
    def send(sock):
        for byte in data:
            sock.sendall(bytes([byte]))
            time.sleep(delay)
    return send


def test_slow_body_hits_the_deadline(policy_host):
    with policy_host(drip(response(b"a" * 400), 0.01)):
        started = time.monotonic()
        with pytest.raises(PolicyFetchError, match="policy fetch exceeded 0.6 s"):
            fetch_mta_sts_policy("example.com", 0.2)
        assert time.monotonic() - started < 2


def timed_failure(timeout_s, message):
    started = time.monotonic()
    with pytest.raises(PolicyFetchError, match=message):
        fetch_mta_sts_policy("example.com", timeout_s)
    assert time.monotonic() - started < 2


@pytest.mark.parametrize("headers", [
    b"HTTP/1.1 200 OK\r\nX-Slow: " + b"a" * 400,
    b"HTTP/1.1 100 Continue\r\n\r\n" * 20,
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;" + b"a" * 400])
def test_slow_headers_hit_the_deadline(policy_host, headers):
    with policy_host(drip(headers, 0.01)):
        timed_failure(0.2, "policy fetch exceeded 0.6 s")


def test_silence_after_the_request_is_a_timeout(policy_host):
    with policy_host(lambda sock: sock.recv(1)):
        timed_failure(0.2, "timed out")


@pytest.mark.parametrize("slow", [False, True])
def test_stalled_or_dripping_handshake_is_bounded(monkeypatch, slow):
    SystemResolver(monkeypatch, {HOST + ".": ["127.0.0.1"]})
    stop = threading.Event()
    with socket.create_server(("127.0.0.1", 0)) as listener:
        def serve():
            conn, _ = listener.accept()
            with conn:
                # Start of a 16 KiB handshake record, one byte at a time.
                data = b"\x16\x03\x03\x40\x00" + b"\x02" * 1000 if slow else b""
                for byte in data:
                    if stop.wait(0.01):
                        return
                    try:
                        conn.sendall(bytes([byte]))
                    except OSError:
                        return
                stop.wait(5)
        server = threading.Thread(target=serve)
        server.start()
        monkeypatch.setattr(mtasts, "_PORT", listener.getsockname()[1])
        try:
            timed_failure(0.2, "timed out|exceeded")
        finally:
            stop.set()
            server.join()


def test_all_addresses_together_share_the_deadline(monkeypatch):
    SystemResolver(monkeypatch, {HOST + ".": [f"192.0.2.{i}" for i in range(1, 40)]})

    def unanswered(address, timeout):
        time.sleep(timeout)
        raise TimeoutError("timed out")
    monkeypatch.setattr(mtasts.socket, "create_connection", unanswered)
    timed_failure(0.1, "policy fetch exceeded 0.3 s")


def test_fetch_starts_no_thread(policy_host, monkeypatch):
    with policy_host(response(POLICY.encode())):
        started = []
        start = threading.Thread.start
        monkeypatch.setattr(threading.Thread, "start", lambda self: (started.append(self.name), start(self)))
        fetch_mta_sts_policy("example.com", 5.0)
    assert [n for n in started if "process_request_thread" not in n] == []  # the test server's own


@pytest.mark.parametrize("max_age", ["", "max_age:\n", "max_age: -1\n", "max_age: 1_000\n", "max_age: 12345678901\n"])
def test_policy_without_a_valid_max_age_is_rejected(max_age):          # mandatory, RFC 8461 section 3.2
    with pytest.raises(ValueError, match="missing or invalid max_age"):
        parse_mta_sts_policy("version: STSv1\nmode: enforce\nmx: a.example.com\n" + max_age)


@pytest.mark.parametrize("answer,framed", [
    (response(POLICY.encode()), True),
    (response(b"%x\r\n%s\r\n0\r\n\r\n" % (len(POLICY), POLICY.encode()), length=None,
              extra="Transfer-Encoding: chunked\r\n"), True),
    (response(POLICY.encode(), length=None), False)])
def test_only_a_length_or_chunks_prove_the_policy_complete(policy_host, answer, framed):
    with policy_host(answer):
        fetched = fetch_mta_sts_policy("example.com", 5.0)
    assert fetched.text == POLICY and fetched.framed is framed


def test_unframed_body_cut_before_max_age_is_no_policy(policy_host):
    whole, cut = POLICY.encode(), POLICY.encode()[:POLICY.index("mx: mailsec")]
    with policy_host(response(whole, length=None)):
        assert parse_mta_sts_policy(fetch_mta_sts_policy("example.com", 5.0).text).max_age == 604800
    with policy_host(response(cut, length=None)):
        with pytest.raises(ValueError, match="missing or invalid max_age"):
            parse_mta_sts_policy(fetch_mta_sts_policy("example.com", 5.0).text)
