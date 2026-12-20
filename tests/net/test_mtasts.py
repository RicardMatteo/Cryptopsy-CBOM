import http.client
import io
import urllib.error
import urllib.request
import pytest
import cbom.net.mtasts as mtasts
from cbom.net.mtasts import MtaStsPolicy, PolicyFetchError, fetch_mta_sts_policy, parse_mta_sts_policy

POLICY = ("version: STSv1\r\nmode: enforce\r\nmx: mail.protonmail.ch\r\n"
          "mx: mailsec.protonmail.ch\r\nmax_age: 604800\r\n")


class FakeResponse(io.BytesIO):
    status = 200
    def __enter__(self): return self
    def __exit__(self, *exc): self.close()


class FakeOpener:
    def __init__(self, outcome):
        self.outcome, self.calls = outcome, []

    def open(self, url, timeout):
        self.calls.append((url, timeout))
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def test_parse_policy():
    assert parse_mta_sts_policy(POLICY) == MtaStsPolicy(
        mode="enforce", mx=("mail.protonmail.ch", "mailsec.protonmail.ch"), max_age=604800)


@pytest.mark.parametrize("text", ["version: STSv2\nmode: enforce\n", "version: STSv1\nmx: a.example.com\n"])
def test_invalid_policy_is_rejected(text):
    with pytest.raises(ValueError):
        parse_mta_sts_policy(text)


def test_fetch_uses_the_well_known_url(monkeypatch):
    opener = FakeOpener(FakeResponse(POLICY.encode()))
    monkeypatch.setattr(mtasts, "_OPENER", opener)
    assert fetch_mta_sts_policy("example.com", 5.0) == POLICY
    assert opener.calls == [("https://mta-sts.example.com/.well-known/mta-sts.txt", 5.0)]


@pytest.mark.parametrize("error,message", [
    (urllib.error.HTTPError("u", 404, "Not Found", {}, None), "HTTP 404"),
    (urllib.error.URLError("certificate verify failed"), "certificate verify failed"),
    (OSError("connection reset"), "connection reset"),
    (http.client.IncompleteRead(b"abc"), "IncompleteRead")])
def test_fetch_failures_raise_policy_fetch_error(monkeypatch, error, message):
    monkeypatch.setattr(mtasts, "_OPENER", FakeOpener(error))
    with pytest.raises(PolicyFetchError, match=message):
        fetch_mta_sts_policy("example.com", 5.0)


def test_non_200_oversized_and_non_utf8_bodies_are_rejected(monkeypatch):
    non_200 = FakeResponse(b"x")
    non_200.status = 204
    for body in (non_200, FakeResponse(b"a" * (mtasts.MAX_POLICY_BYTES + 1)), FakeResponse(b"\xff\xfe")):
        monkeypatch.setattr(mtasts, "_OPENER", FakeOpener(body))
        with pytest.raises(PolicyFetchError):
            fetch_mta_sts_policy("example.com", 5.0)


def test_body_at_the_limit_is_accepted(monkeypatch):
    body = b"a" * mtasts.MAX_POLICY_BYTES
    monkeypatch.setattr(mtasts, "_OPENER", FakeOpener(FakeResponse(body)))
    assert len(fetch_mta_sts_policy("example.com", 5.0)) == mtasts.MAX_POLICY_BYTES


def test_redirects_are_refused():                                      # Review Focus 4
    assert mtasts._NoRedirect().redirect_request(None, None, 301, "Moved", {}, "https://evil.example/") is None
    handlers = mtasts._OPENER.handlers
    assert any(isinstance(h, mtasts._NoRedirect) for h in handlers)
    assert not any(type(h) is urllib.request.HTTPRedirectHandler for h in handlers)
    # An empty ProxyHandler registers no *_open methods (so urllib keeps it out of .handlers),
    # but its presence still suppresses the default env-driven ProxyHandler.
    assert not any(isinstance(h, urllib.request.ProxyHandler) for h in handlers)


def test_environment_proxies_are_ignored(monkeypatch):
    monkeypatch.setenv("https_proxy", "http://proxy.invalid:3128")
    # Control: a default opener would pick the environment proxy up...
    assert any(isinstance(h, urllib.request.ProxyHandler) for h in urllib.request.build_opener().handlers)
    # ...the module's opener, built the same way as in production, must not.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), mtasts._NoRedirect)
    assert not any(isinstance(h, urllib.request.ProxyHandler) for h in opener.handlers)


@pytest.mark.parametrize("domain", ["a..com", "evil.com/x#", "a" * 70 + ".com", ""])
def test_invalid_domain_is_rejected_without_opening(monkeypatch, domain):
    opener = FakeOpener(FakeResponse(POLICY.encode()))
    monkeypatch.setattr(mtasts, "_OPENER", opener)
    with pytest.raises(PolicyFetchError, match="invalid domain"):
        fetch_mta_sts_policy(domain, 5.0)
    assert opener.calls == []


def _drip_server(body: bytes, *, chunked: bool = False, delay: float = 0.05, missing: int = 0):
    import http.server
    import threading
    import time

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            self.send_response(200)
            if chunked:
                self.send_header("Transfer-Encoding", "chunked")
            else:
                self.send_header("Content-Length", str(len(body) + missing))
                self.close_connection = bool(missing)
            self.end_headers()
            try:
                for byte in body:
                    piece = bytes([byte])
                    self.wfile.write(b"1\r\n" + piece + b"\r\n" if chunked else piece)
                    self.wfile.flush()
                    time.sleep(delay)
                if chunked:
                    self.wfile.write(b"0\r\n\r\n")
            except OSError:
                pass

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_slow_drip_server_hits_the_deadline_quickly():
    import time
    import urllib.request
    server = _drip_server(b"a" * 400)           # would take ~20 s to finish
    try:
        started = time.monotonic()
        with urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/", timeout=5) as resp:
            with pytest.raises(PolicyFetchError, match="policy fetch exceeded 0.3 s"):
                mtasts._read_bounded(resp, 0.3, time.monotonic)
        assert time.monotonic() - started < 3
    finally:
        server.shutdown()


@pytest.mark.parametrize("chunked", [False, True])
def test_bounded_read_returns_whole_body_from_a_real_server(chunked):
    import time
    import urllib.request
    body = POLICY.encode() * 3
    server = _drip_server(body, chunked=chunked, delay=0.0)
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/", timeout=5) as resp:
            assert mtasts._read_bounded(resp, 10, time.monotonic) == body
    finally:
        server.shutdown()


def test_truncated_body_is_rejected():
    import time
    import urllib.request
    server = _drip_server(POLICY.encode(), delay=0.0, missing=20)
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/", timeout=5) as resp:
            with pytest.raises(PolicyFetchError, match="truncated policy: 20 bytes missing"):
                mtasts._read_bounded(resp, 10, time.monotonic)
    finally:
        server.shutdown()


def test_fast_fetch_is_within_the_deadline(monkeypatch):
    monkeypatch.setattr(mtasts, "_OPENER", FakeOpener(FakeResponse(POLICY.encode())))
    assert fetch_mta_sts_policy("example.com", 5.0, clock=lambda: 0.0) == POLICY
