import http.client
from pathlib import Path
from cbom.net.crtsh import CtResult, HttpResponse, fetch_ct_names, parse_ct_json, urllib_get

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
    def truncated(request, timeout):
        raise http.client.IncompleteRead(b"[{", 100)
    monkeypatch.setattr("urllib.request.urlopen", truncated)
    response = urllib_get("https://crt.sh/?q=x", 1.0)
    assert response.status == 0 and response.error
