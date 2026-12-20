import pytest
from cbom.collectors.mtasts import MtaStsCollector
from cbom.core.model import AssetKind, Method
from cbom.core.scope import OutOfScopeError, Target
from cbom.net.dns import DnsAnswer, DnsStatus
from cbom.net.mtasts import FetchedPolicy, PolicyFetchError
from helpers.factories import make_ctx
from helpers.fakes import FakeResolver, ok

DOMAIN = Target("dns", "example.com")
POLICY_HOST = Target("tls", "mta-sts.example.com", 443)
POLICY = "version: STSv1\nmode: testing\nmx: mx.example.com\nmax_age: 86400\n"
RECORDS = {("_mta-sts.example.com", "TXT"): ok("v=STSv1; id=20261210"),
           ("_smtp._tls.example.com", "TXT"): ok("v=TLSRPTv1; rua=mailto:tls@example.com")}


def collect(table, approved=(DOMAIN, POLICY_HOST), fetch=lambda domain: POLICY, framed=True):
    calls = []
    def fake_fetch(domain, timeout_s):
        calls.append((domain, timeout_s))
        return FetchedPolicy(fetch(domain), framed)
    obs = MtaStsCollector(FakeResolver(table), fake_fetch).collect(DOMAIN, make_ctx(approved))
    return {o.key: o for o in obs}, calls


def test_policy_fetched_when_policy_host_is_approved():
    obs, calls = collect(RECORDS)
    assert calls == [("example.com", 5)]
    sts = obs["mta-sts:example.com"]
    assert sts.kind is AssetKind.MAIL_POLICY and sts.source == "mail.mtasts" and sts.method is Method.DETECTED
    assert sts.attributes == {"policy": "mta-sts", "domain": "example.com", "present": True,
                              "records": ["v=STSv1; id=20261210"],
                              "sts_policy": {"mode": "testing", "mx": ["mx.example.com"], "max_age": 86400},
                              "sts_policy_reason": None}
    assert obs["tls-rpt:example.com"].attributes == {
        "policy": "tls-rpt", "domain": "example.com", "present": True,
        "records": ["v=TLSRPTv1; rua=mailto:tls@example.com"]}


def test_policy_never_fetched_without_approval():                      # Review Focus 4
    obs, calls = collect(RECORDS, approved=(DOMAIN,))
    assert calls == []
    attrs = obs["mta-sts:example.com"].attributes
    assert attrs["sts_policy"] is None
    assert attrs["sts_policy_reason"] == "tls mta-sts.example.com:443 is not an approved target"


def test_wildcard_apex_txt_is_not_mta_sts_nor_tls_rpt():               # Review Focus 1
    apex = ok("v=spf1 include:_spf.protonmail.ch -all", "protonmail-verification=abc")
    obs, calls = collect({("_mta-sts.example.com", "TXT"): apex, ("_smtp._tls.example.com", "TXT"): apex})
    assert calls == []
    assert obs["mta-sts:example.com"].attributes == {"policy": "mta-sts", "domain": "example.com",
                                                     "present": False, "records": []}
    assert obs["tls-rpt:example.com"].attributes["present"] is False


def test_fetch_failure_leaves_mode_undetermined():                     # Review Focus 4
    def fail(domain):
        raise PolicyFetchError("HTTP 404")
    obs, _ = collect(RECORDS, fetch=fail)
    sts = obs["mta-sts:example.com"]
    assert sts.determined and sts.attributes["sts_policy"] is None
    assert sts.attributes["sts_policy_reason"] == "policy fetch failed: HTTP 404"
    assert sts.partial_gaps == ("mtasts:mode: policy fetch failed: HTTP 404",)
    assert obs["tls-rpt:example.com"].partial_gaps == ()


def test_invalid_policy_leaves_mode_undetermined():
    obs, _ = collect(RECORDS, fetch=lambda domain: "version: STSv1\n")
    attrs = obs["mta-sts:example.com"].attributes
    assert attrs["sts_policy"] is None and attrs["sts_policy_reason"].startswith("invalid policy: ")


def test_policy_without_max_age_leaves_mode_undetermined():            # possibly a truncated answer
    obs, _ = collect(RECORDS, fetch=lambda domain: "version: STSv1\nmode: enforce\nmx: mx.example.com\n")
    sts = obs["mta-sts:example.com"]
    assert sts.attributes["sts_policy"] is None
    assert sts.partial_gaps == ("mtasts:mode: invalid policy: missing or invalid max_age",)


def test_unframed_policy_is_kept_but_may_be_truncated():
    obs, _ = collect(RECORDS, framed=False)
    sts = obs["mta-sts:example.com"]
    assert sts.attributes["sts_policy"]["mode"] == "testing"
    assert sts.partial_gaps == ("mtasts:policy: policy may be truncated",)
    obs, _ = collect(RECORDS, fetch=lambda domain: "version: STSv1\nmode: enforce\n", framed=False)
    assert obs["mta-sts:example.com"].partial_gaps == (
        "mtasts:mode: invalid policy: missing or invalid max_age", "mtasts:policy: policy may be truncated")


def test_dns_error_is_undetermined():
    obs, calls = collect({("_mta-sts.example.com", "TXT"): DnsAnswer(DnsStatus.ERROR, error="timed out")})
    assert calls == []
    assert obs["mta-sts:example.com"].determined is False
    assert obs["mta-sts:example.com"].attributes["reason"] == "DNS error: timed out"
    assert obs["tls-rpt:example.com"].determined


def test_guard_is_checked_before_any_query():
    resolver = FakeResolver({})
    with pytest.raises(OutOfScopeError):
        MtaStsCollector(resolver, lambda d, t: POLICY).collect(DOMAIN, make_ctx([]))
    assert resolver.queries == []


def test_declared_domain_is_normalized_before_fetch():
    declared = Target("dns", "Example.COM.")
    calls = []
    def fake_fetch(domain, timeout_s):
        calls.append(domain)
        return FetchedPolicy(POLICY, True)
    obs = {o.key: o for o in MtaStsCollector(FakeResolver(RECORDS), fake_fetch)
           .collect(declared, make_ctx([declared, POLICY_HOST]))}
    assert calls == ["example.com"]
    assert obs["mta-sts:example.com"].attributes["sts_policy"]["mode"] == "testing"


def test_multiple_records_are_undetermined_and_policy_not_fetched():   # RFC 8461 section 3.1
    obs, calls = collect({("_mta-sts.example.com", "TXT"): ok("v=STSv1; id=1", "v=STSv1; id=2"),
                          ("_smtp._tls.example.com", "TXT"): ok("v=TLSRPTv1; rua=mailto:a@example.com",
                                                                "v=TLSRPTv1; rua=mailto:b@example.com")})
    assert calls == []
    for key, label in (("mta-sts:example.com", "v=STSv1"), ("tls-rpt:example.com", "v=TLSRPTv1")):
        assert obs[key].kind is AssetKind.MAIL_POLICY and obs[key].determined is False
        assert obs[key].attributes["reason"] == f"multiple {label} records"
