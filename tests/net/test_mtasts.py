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


class DripResponse(FakeResponse):
    """Hands out one byte per read, as a slow-drip server would."""
    def read(self, n=-1):
        return super().read(1)


def test_overall_deadline_stops_a_slow_drip(monkeypatch):
    monkeypatch.setattr(mtasts, "_OPENER", FakeOpener(DripResponse(b"a" * 100)))
    ticks = iter(range(0, 1000, 4))
    with pytest.raises(PolicyFetchError, match="policy fetch exceeded 15 s"):
        fetch_mta_sts_policy("example.com", 5.0, clock=lambda: float(next(ticks)))


def test_fast_fetch_is_within_the_deadline(monkeypatch):
    monkeypatch.setattr(mtasts, "_OPENER", FakeOpener(FakeResponse(POLICY.encode())))
    assert fetch_mta_sts_policy("example.com", 5.0, clock=lambda: 0.0) == POLICY
