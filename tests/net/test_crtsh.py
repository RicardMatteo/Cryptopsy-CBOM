import http.client
import socket
import threading
from pathlib import Path

import pytest

from cbom.net.crtsh import CtResult, HttpResponse, fetch_ct_names, parse_ct_json, urllib_get
from helpers.certs import make_leaf_pem
from helpers.https import serve_https
from helpers.sysresolver import SystemResolver

DATA = (Path(__file__).parent.parent / "data" / "crtsh_example.com.json").read_bytes()
EXPECTED = frozenset({"example.com", "www.example.com", "api.example.com", "*.example.com"})

def scripted(*responses):
    calls = []
    def http_get(url, timeout_s):
        calls.append(url)
        return responses[len(calls) - 1]
    return http_get, calls

def test_parse_normalises_and_filters():
    assert parse_ct_json(DATA, "example.com") == EXPECTED

def test_fetch_queries_subdomains():
    http_get, calls = scripted(HttpResponse(200, DATA))
    assert fetch_ct_names("example.com", http_get=http_get, sleep=lambda s: None) == CtResult(EXPECTED, None)
    assert calls == ["https://crt.sh/?q=%25.example.com&output=json"]

def test_rate_limited_then_ok():
    slept, (http_get, _) = [], scripted(HttpResponse(429), HttpResponse(200, DATA))
    assert fetch_ct_names("example.com", http_get=http_get, sleep=slept.append).names == EXPECTED
    assert slept == [10.0]

def test_not_found_under_load_is_retried():
    slept, (http_get, calls) = [], scripted(HttpResponse(404), HttpResponse(404), HttpResponse(200, DATA))
    assert fetch_ct_names("example.com", http_get=http_get, sleep=slept.append).names == EXPECTED
    assert slept == [10.0, 20.0] and len(calls) == 3

def test_unavailable_after_retries():
    slept, (http_get, calls) = [], scripted(HttpResponse(429), HttpResponse(502), HttpResponse(429))
    assert fetch_ct_names("example.com", http_get=http_get, sleep=slept.append) == CtResult(
        frozenset(), "crt.sh unavailable: HTTP 429")
    assert slept == [10.0, 20.0] and len(calls) == 3

def test_network_timeout():
    http_get, _ = scripted(*[HttpResponse(0, error="timed out")] * 3)
    assert fetch_ct_names("example.com", http_get=http_get, sleep=lambda s: None).error == "crt.sh unavailable: timed out"

def test_empty_and_invalid_answers():
    empty, _ = scripted(HttpResponse(200, b"[]"))
    assert fetch_ct_names("example.com", http_get=empty) == CtResult(frozenset(), None)
    html, _ = scripted(HttpResponse(200, b"<html>busy</html>"))
    assert fetch_ct_names("example.com", http_get=html).error == "crt.sh returned invalid JSON"

def test_non_retryable_status_fails_immediately():
    slept, (http_get, calls) = [], scripted(HttpResponse(400))
    assert fetch_ct_names("example.com", http_get=http_get, sleep=slept.append).error == "crt.sh unavailable: HTTP 400"
    assert slept == [] and len(calls) == 1

def test_truncated_body_is_a_retryable_network_failure(monkeypatch):
    def truncated(opener, request, timeout):
        raise http.client.IncompleteRead(b"[{", 100)
    monkeypatch.setattr("urllib.request.OpenerDirector.open", truncated)
    response = urllib_get("https://crt.sh/?q=x", 1.0)
    assert response.status == 0 and response.error


@pytest.fixture
def no_proxy_env(monkeypatch):
    for name in ("https_proxy", "http_proxy", "all_proxy", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)


@pytest.mark.parametrize("bypassed_proxy", [False, True])
def test_without_a_proxy_only_the_absolute_name_is_looked_up(no_proxy_env, monkeypatch, tmp_path, bypassed_proxy):
    if bypassed_proxy:
        monkeypatch.setenv("https_proxy", "http://proxy:3128")
        monkeypatch.setenv("no_proxy", "crt.sh")
    cert, key = make_leaf_pem(tmp_path, cn="crt.sh")
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    system = SystemResolver(monkeypatch, {"crt.sh.": ["127.0.0.2", "127.0.0.1"]})  # served on the second only
    with serve_https(cert, key, lambda sock: sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]")) as srv:
        assert urllib_get(f"https://crt.sh:{srv.port}/?q=x", 5.0) == HttpResponse(200, b"[]")
    assert system.names == ["crt.sh."]
    assert srv.server_names == ["crt.sh"] and f"Host: crt.sh:{srv.port}\r\n".encode() in srv.requests[0]


def test_search_domain_never_answers_for_crtsh(no_proxy_env, monkeypatch):
    system = SystemResolver(monkeypatch, {"crt.sh": ["127.0.0.1"]})
    response = urllib_get("https://crt.sh/?q=x", 1.0)
    assert response.status == 0 and "crt.sh: Name or service not known" in response.error
    assert system.names == ["crt.sh."]


def test_configured_proxy_is_used_and_resolves_crtsh_itself(no_proxy_env, monkeypatch):
    system = SystemResolver(monkeypatch, {"proxy": ["127.0.0.1"]})  # often a short intranet name
    received = []
    with socket.create_server(("127.0.0.1", 0)) as listener:
        def refuse():
            conn, _ = listener.accept()
            with conn:
                received.append(conn.recv(4096))
                conn.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
        thread = threading.Thread(target=refuse, daemon=True)
        thread.start()
        monkeypatch.setenv("https_proxy", f"http://proxy:{listener.getsockname()[1]}")
        response = urllib_get("https://crt.sh/?q=x", 5.0)
        thread.join(5)
    assert received[0].startswith(b"CONNECT crt.sh:443 HTTP/1.")
    assert response.status == 0 and "403" in response.error
    assert system.names == ["proxy"]
