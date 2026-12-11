from cbom.core.scope import Target, parse_targets_file
from cbom.discover import discover, render_targets_file
from cbom.net.crtsh import CtResult
from helpers.factories import KINDS, T0
from helpers.fakes import FakeResolver, ok

RESOLVER = FakeResolver({
    ("example.com", "A"): ok("192.0.2.10"), ("www.example.com", "A"): ok("192.0.2.10"),
    ("api.example.com", "AAAA"): ok("2001:db8::1"),
    ("example.com", "MX"): ok("mx1.example.com", "aspmx.l.google.com"),
    ("_imap._tcp.example.com", "SRV"): ok("imap.example.com:143")})
CT = lambda domain: CtResult(frozenset({"www.example.com", "api.example.com", "old.example.com", "*.example.com"}), None)
PROPOSED = {("dns", "example.com", None), ("tls", "example.com", 443), ("tls", "www.example.com", 443),
            ("tls", "api.example.com", 443), ("smtp", "mx1.example.com", 25), ("imap", "imap.example.com", 143)}

def by_host(result, host, kind):
    return next(c for c in result.candidates if c.host == host and c.kind == kind)

def test_proposes_resolving_in_scope_targets():
    result = discover(["Example.com."], resolver=RESOLVER, ct_lookup=CT)
    assert result.scope == ("example.com",)
    assert {(c.kind, c.host, c.port) for c in result.candidates if c.proposed} == PROPOSED

def test_third_party_mx_is_listed_but_not_proposed():                # Review Focus 2
    c = by_host(discover(["example.com"], resolver=RESOLVER, ct_lookup=CT), "aspmx.l.google.com", "smtp")
    assert not c.proposed and "outside scope" in c.reason and c.origin == "MX example.com"

def test_wildcard_and_unresolved_names_are_not_proposed():
    result = discover(["example.com"], resolver=RESOLVER, ct_lookup=CT)
    assert "wildcard" in by_host(result, "*.example.com", "tls").reason
    assert "does not resolve" in by_host(result, "old.example.com", "tls").reason

def test_ct_failure_still_yields_candidates():                       # Review Focus 3
    down = lambda domain: CtResult(frozenset(), "crt.sh unavailable: HTTP 429")
    result = discover(["example.com"], resolver=RESOLVER, ct_lookup=down)
    assert result.warnings == ("example.com: crt.sh unavailable: HTTP 429",)
    assert ("tls", "example.com", 443) in {(c.kind, c.host, c.port) for c in result.candidates if c.proposed}

def test_without_subdomains_crt_sh_is_not_queried():
    def forbidden(domain): raise AssertionError("crt.sh queried")
    result = discover(["example.com"], resolver=RESOLVER, ct_lookup=forbidden, include_subdomains=False)
    assert "www.example.com" not in {c.host for c in result.candidates}

def test_rendered_file_round_trips_through_the_scan_parser():
    down = lambda domain: CtResult(frozenset({"www.example.com"}), "crt.sh unavailable: HTTP 429")
    result = discover(["example.com"], resolver=RESOLVER, ct_lookup=down)
    text = render_targets_file(result, generated_at=T0)
    parsed = parse_targets_file(text, kinds=KINDS)
    assert set(parsed.targets) == {Target(c.kind, c.host, c.port) for c in result.candidates if c.proposed}
    assert "# smtp aspmx.l.google.com:25" in text
    assert "# warning: example.com: crt.sh unavailable: HTTP 429" in text

def test_ct_names_are_used_even_when_an_error_is_reported():
    partial = lambda domain: CtResult(frozenset({"www.example.com"}), "crt.sh returned invalid JSON")
    result = discover(["example.com"], resolver=RESOLVER, ct_lookup=partial)
    assert by_host(result, "www.example.com", "tls").proposed
    assert result.warnings == ("example.com: crt.sh returned invalid JSON",)

def test_null_mx_and_invalid_srv_records_are_skipped():
    resolver = FakeResolver({("example.com", "MX"): ok("."), ("_imap._tcp.example.com", "SRV"): ok(".:0", "bad_host.example.com:143")})
    result = discover(["example.com"], resolver=resolver, ct_lookup=CT, include_subdomains=False)
    assert not [c for c in result.candidates if c.kind in ("smtp", "imap") and c.proposed]
    assert all(c.host for c in result.candidates)
    parse_targets_file(render_targets_file(result, T0), kinds=KINDS)


import json as _json
import pytest as _pytest
from cbom.net.crtsh import parse_ct_json

_SEPARATORS = {"cr": "\r", "vt": "\x0b", "nel": "\x85", "ls": " "}


@_pytest.mark.parametrize("sep", _SEPARATORS.values(), ids=_SEPARATORS.keys())
def test_ct_line_separator_injection_cannot_add_scope_or_targets(sep):
    evil = f"a{sep}scope evil.org{sep}tls evil.org:443{sep}#.example.com"
    body = _json.dumps([{"name_value": evil}, {"name_value": "www.example.com"}]).encode()
    names = parse_ct_json(body, "example.com")
    assert names == frozenset({"www.example.com"})
    # Defence in depth: even if such a name reached discover, rendering must neutralise it.
    ct = lambda domain: CtResult(frozenset({evil, "www.example.com"}), None)
    result = discover(["example.com"], resolver=RESOLVER, ct_lookup=ct)
    text = render_targets_file(result, T0)
    parsed = parse_targets_file(text, kinds=KINDS)
    assert parsed.scope == ("example.com",)
    assert all(t.host.endswith("example.com") for t in parsed.targets)
    assert len(text.splitlines()) == len(text.split("\n")) - 1  # no stray separators


def test_mta_sts_policy_host_is_proposed_when_it_resolves():
    resolver = FakeResolver({("example.com", "A"): ok("192.0.2.10"), ("mta-sts.example.com", "A"): ok("192.0.2.20")})
    result = discover(["example.com"], resolver=resolver, ct_lookup=CT, include_subdomains=False)
    c = by_host(result, "mta-sts.example.com", "tls")
    assert c.proposed and c.port == 443 and c.origin == "MTA-STS example.com"
    assert Target("tls", "mta-sts.example.com", 443) in parse_targets_file(
        render_targets_file(result, T0), kinds=KINDS).targets


def test_unresolved_mta_sts_host_is_not_listed():
    result = discover(["example.com"], resolver=RESOLVER, ct_lookup=CT)
    assert "mta-sts.example.com" not in {c.host for c in result.candidates}
