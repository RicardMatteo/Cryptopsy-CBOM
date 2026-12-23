from cbom.core.scope import Target, parse_targets_file
from cbom.discover import discover, render_targets_file
from cbom.net.crtsh import CtResult
from helpers.factories import KINDS, T0
from helpers.fakes import FakeResolver, ok

RESOLVER = FakeResolver({
    ("example.com", "A"): ok("8.8.4.10"), ("www.example.com", "A"): ok("8.8.4.10"),
    ("api.example.com", "AAAA"): ok("2001:4860::1"),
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
    resolver = FakeResolver({("example.com", "A"): ok("8.8.4.10"), ("mta-sts.example.com", "A"): ok("8.8.4.20")})
    result = discover(["example.com"], resolver=resolver, ct_lookup=CT, include_subdomains=False)
    c = by_host(result, "mta-sts.example.com", "tls")
    assert c.proposed and c.port == 443 and c.origin == "MTA-STS example.com"
    assert Target("tls", "mta-sts.example.com", 443) in parse_targets_file(
        render_targets_file(result, T0), kinds=KINDS).targets


def test_unresolved_mta_sts_host_is_not_listed():
    result = discover(["example.com"], resolver=RESOLVER, ct_lookup=CT)
    assert "mta-sts.example.com" not in {c.host for c in result.candidates}


def _alias(address, canonical):
    from cbom.net.dns import DnsAnswer, DnsStatus
    return DnsAnswer(DnsStatus.OK, (address,), canonical_name=canonical)


def test_alias_of_a_third_party_is_left_for_the_reviewer():
    resolver = FakeResolver({
        ("example.com", "A"): ok("8.8.4.10"), ("www.example.com", "A"): _alias("8.8.4.11", "example.cdn.example.net"),
        ("mta-sts.example.com", "AAAA"): _alias("2001:4860::1", "policy.host.example.org"),
        ("api.example.com", "A"): _alias("8.8.4.12", "lb.example.com")})
    ct = lambda domain: CtResult(frozenset({"www.example.com", "api.example.com"}), None)
    result = discover(["example.com"], resolver=resolver, ct_lookup=ct)
    www, sts, api = (by_host(result, f"{h}.example.com", "tls") for h in ("www", "mta-sts", "api"))
    assert not www.proposed and www.reason == "alias of third-party host example.cdn.example.net"
    assert not sts.proposed and sts.reason == "alias of third-party host policy.host.example.org"
    assert api.proposed  # an alias inside the scope
    assert [w for w in result.warnings if w.startswith("2 names lead to third-party hosts")]
    text = render_targets_file(result, T0)
    assert "# tls www.example.com:443  # alias of third-party host example.cdn.example.net (crt.sh)" in text
    assert {t.host for t in parse_targets_file(text, kinds=KINDS).targets} == {"example.com", "api.example.com"}


def test_name_on_a_non_public_address_is_not_proposed():
    resolver = FakeResolver({("example.com", "A"): ok("8.8.4.10"), ("vpn.example.com", "A"): ok("10.0.0.5"),
                             ("both.example.com", "A"): ok("10.0.0.6", "8.8.4.11")})
    ct = lambda domain: CtResult(frozenset({"vpn.example.com", "both.example.com"}), None)
    result = discover(["example.com"], resolver=resolver, ct_lookup=ct)
    vpn = by_host(result, "vpn.example.com", "tls")
    assert not vpn.proposed and "10.0.0.5" in vpn.reason and "--allow-private" in vpn.reason
    assert by_host(result, "both.example.com", "tls").proposed


# --- wildcard DNS detection ---

WILD_LABEL = lambda: "cbom-probe-test"
WILD_TABLE = {
    ("example.com", "A"): ok("8.8.4.10"),
    ("cbom-probe-test.example.com", "A"): ok("8.8.4.99"),
    ("www.example.com", "A"): ok("8.8.4.99"),
    ("api.example.com", "A"): ok("8.8.4.50"),
    ("old.example.com", "A"): ok("8.8.4.99"),
    ("mta-sts.example.com", "A"): ok("8.8.4.99"),
}
WILD_CT = lambda domain: CtResult(frozenset({"www.example.com", "api.example.com"}), None)


def wild(table=None, ct=WILD_CT, **kw):
    return discover(["example.com"], resolver=FakeResolver(table or WILD_TABLE), ct_lookup=ct,
                    probe_label=WILD_LABEL, **kw)


def test_wildcard_same_address_marked_but_still_proposed():
    result = wild()
    www = by_host(result, "www.example.com", "tls")
    assert www.proposed and www.origin == "crt.sh, same address as wildcard"
    assert any("example.com: wildcard DNS, any name resolves; crt.sh names may be dead" in w
               for w in result.warnings)


def test_wildcard_different_address_not_marked():
    api = by_host(wild(), "api.example.com", "tls")
    assert api.proposed and api.origin == "crt.sh"


def test_wildcard_never_marks_apex_mx_or_srv():
    table = dict(WILD_TABLE) | {("example.com", "MX"): ok("www.example.com"),
                                ("_imap._tcp.example.com", "SRV"): ok("www.example.com:143")}
    result = wild(table)
    assert by_host(result, "example.com", "dns").origin == "declared"
    assert by_host(result, "example.com", "tls").origin == "declared"
    assert by_host(result, "www.example.com", "smtp").origin == "MX example.com"
    assert by_host(result, "www.example.com", "imap").origin == "SRV example.com"


def test_wildcard_marks_mta_sts_and_probes_without_subdomains():
    def forbidden(domain):
        raise AssertionError("crt.sh must not be queried")
    result = wild(ct=forbidden, include_subdomains=False)
    assert by_host(result, "mta-sts.example.com", "tls").origin == "MTA-STS example.com, same address as wildcard"
    assert result.warnings


def test_no_wildcard_output_unchanged():
    resolver = FakeResolver(dict(RESOLVER._table))
    with_probe = discover(["example.com"], resolver=resolver, ct_lookup=CT, probe_label=WILD_LABEL)
    assert with_probe == discover(["example.com"], resolver=RESOLVER, ct_lookup=CT)
    assert ("cbom-probe-test.example.com", "A") in resolver.queries


def test_wildcard_probe_error_warns():
    from cbom.net.dns import DnsAnswer, DnsStatus
    table = dict(RESOLVER._table) | {
        ("cbom-probe-test.example.com", "A"): DnsAnswer(DnsStatus.ERROR, error="timeout"),
        ("cbom-probe-test.example.com", "AAAA"): DnsAnswer(DnsStatus.ERROR, error="timeout")}
    result = discover(["example.com"], resolver=FakeResolver(table), ct_lookup=CT, probe_label=WILD_LABEL)
    assert "example.com: wildcard check failed (timeout)" in result.warnings


def test_wildcard_rendering_round_trips():
    text = render_targets_file(wild(), T0)
    assert "# crt.sh, same address as wildcard" in text
    assert "# warning: example.com: wildcard DNS" in text
    assert Target("tls", "www.example.com", 443) in parse_targets_file(text, kinds=KINDS).targets


# --- nested domains and partial DNS errors ---

def _err(msg="timeout"):
    from cbom.net.dns import DnsAnswer, DnsStatus
    return DnsAnswer(DnsStatus.ERROR, error=msg)


def _nested(table, ct_names):
    ct = lambda domain: CtResult(frozenset(ct_names) if domain == "example.com" else frozenset(), None)
    return discover(["example.com", "sub.example.com"], resolver=FakeResolver(table), ct_lookup=ct,
                    probe_label=WILD_LABEL)


def test_nested_domain_without_wildcard_is_not_marked_by_parent_wildcard():
    table = {("cbom-probe-test.example.com", "A"): ok("8.8.4.99"),
             ("app.sub.example.com", "A"): ok("8.8.4.99"), ("www.example.com", "A"): ok("8.8.4.99")}
    result = _nested(table, {"app.sub.example.com", "www.example.com"})
    assert by_host(result, "app.sub.example.com", "tls").origin == "crt.sh"
    assert by_host(result, "www.example.com", "tls").origin == "crt.sh, same address as wildcard"


def test_nested_domain_wildcard_only_on_sub():
    table = {("cbom-probe-test.sub.example.com", "A"): ok("8.8.4.77"),
             ("app.sub.example.com", "A"): ok("8.8.4.77"), ("www.example.com", "A"): ok("8.8.4.77")}
    result = _nested(table, {"app.sub.example.com", "www.example.com"})
    assert by_host(result, "app.sub.example.com", "tls").origin == "crt.sh, same address as wildcard"
    assert by_host(result, "www.example.com", "tls").origin == "crt.sh"


def test_probe_partial_error_warns_and_does_not_mark():
    for ok_type, err_type in (("A", "AAAA"), ("AAAA", "A")):
        table = dict(WILD_TABLE)
        del table[("cbom-probe-test.example.com", "A")]
        table[("cbom-probe-test.example.com", ok_type)] = ok("8.8.4.99")
        table[("cbom-probe-test.example.com", err_type)] = _err()
        result = wild(table)
        assert by_host(result, "www.example.com", "tls").origin == "crt.sh"
        assert "example.com: wildcard DNS, any name resolves; crt.sh names may be dead" in result.warnings
        assert "example.com: wildcard check incomplete (timeout)" in result.warnings


def test_candidate_partial_error_not_marked():
    table = dict(WILD_TABLE) | {("www.example.com", "AAAA"): _err()}
    assert by_host(wild(table), "www.example.com", "tls").origin == "crt.sh"


def test_mx_with_a_colon_is_an_invalid_host_not_a_port():
    resolver = FakeResolver({("example.com", "MX"): ok("mx1.example.com:2525", "a:b.example.com", "mx2.example.com"),
                             ("_imap._tcp.example.com", "SRV"): ok("imap.example.com:1143")})
    result = discover(["example.com"], resolver=resolver, ct_lookup=CT, include_subdomains=False)
    smtp = {c.host: (c.port, c.proposed, c.reason) for c in result.candidates if c.kind == "smtp"}
    assert smtp == {"mx1.example.com:2525": (25, False, "invalid host name"),
                    "a:b.example.com": (25, False, "invalid host name"), "mx2.example.com": (25, True, None)}
    text = render_targets_file(result, T0)
    assert "# smtp mx1.example.com:2525:25  # invalid host name (MX example.com)" in text
    targets = parse_targets_file(text, kinds=KINDS).targets
    assert Target("imap", "imap.example.com", 1143) in targets
    assert [t for t in targets if t.kind == "smtp"] == [Target("smtp", "mx2.example.com", 25)]
