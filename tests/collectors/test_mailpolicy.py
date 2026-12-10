import pytest
from cbom.collectors.mailpolicy import MailPolicyCollector
from cbom.core.model import AssetKind, Method
from cbom.core.scope import OutOfScopeError, Target
from cbom.net.dns import DnsAnswer, DnsStatus
from helpers.factories import make_ctx
from helpers.fakes import FakeResolver, ok

DOMAIN = Target("dns", "example.com")

def collect(resolver):
    return {o.key: o for o in MailPolicyCollector(resolver).collect(DOMAIN, make_ctx([DOMAIN]))}

def test_spf_and_dmarc_detected():
    obs = collect(FakeResolver({
        ("example.com", "TXT"): ok("google-site-verification=x", "v=spf1 include:_spf.example.net -all"),
        ("_dmarc.example.com", "TXT"): ok("v=DMARC1; p=quarantine; rua=mailto:d@example.com")}))
    spf, dmarc = obs["spf:example.com"], obs["dmarc:example.com"]
    assert spf.attributes == {"policy": "spf", "domain": "example.com", "present": True,
                              "records": ["v=spf1 include:_spf.example.net -all"]}
    assert spf.kind is AssetKind.MAIL_POLICY and spf.method is Method.DETECTED
    assert spf.target == "dns://example.com" and spf.source == "dns.mailpolicy"
    assert dmarc.attributes["dmarc_policy"] == "quarantine"

def test_missing_records_are_determined_absences():
    obs = collect(FakeResolver({("example.com", "TXT"): ok("unrelated")}))
    assert {k: (o.determined, o.attributes["present"]) for k, o in obs.items()} == {
        "spf:example.com": (True, False), "dmarc:example.com": (True, False)}

def test_dns_failure_is_undetermined():
    obs = collect(FakeResolver({("example.com", "TXT"): DnsAnswer(DnsStatus.ERROR, error="timed out")}))
    assert obs["spf:example.com"].determined is False
    assert "timed out" in obs["spf:example.com"].attributes["reason"]

def test_guard_is_checked_before_any_query():
    resolver = FakeResolver({})
    with pytest.raises(OutOfScopeError):
        MailPolicyCollector(resolver).collect(DOMAIN, make_ctx([]))
    assert resolver.queries == []
