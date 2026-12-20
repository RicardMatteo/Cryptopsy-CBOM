import pytest
from cbom.collectors.dane import DaneCollector
from cbom.core.model import AssetKind, Method
from cbom.core.scope import OutOfScopeError, Target
from cbom.net.dns import DnsAnswer, DnsStatus
from helpers.dnsdata import DS, KSK, SOA, TLSA_HASH
from helpers.factories import make_ctx
from helpers.fakes import FakeResolver, ok

MX = Target("smtp", "mx.example.com", 25)


def collect(table, target=MX):
    resolver = FakeResolver(table)
    return resolver, DaneCollector(resolver, ("example.com",)).collect(target, make_ctx([target]))


def test_tlsa_records_with_signed_zone():
    _, (obs,) = collect({("_25._tcp.mx.example.com", "TLSA"): ok(f"3 1 1 {TLSA_HASH}", f"2 0 1 {'ab' * 32}"),
                         ("example.com", "SOA"): ok(SOA), ("example.com", "DNSKEY"): ok(KSK), ("example.com", "DS"): ok(DS)})
    assert obs.kind is AssetKind.DANE and obs.key == "dane:_25._tcp.mx.example.com"
    assert obs.target == "smtp://mx.example.com:25" and obs.source == "dns.dane"
    assert obs.method is Method.DETECTED and obs.determined
    assert obs.attributes == {"name": "_25._tcp.mx.example.com", "present": True, "records": [
        {"usage": 3, "selector": 1, "matching_type": 1, "data": TLSA_HASH},
        {"usage": 2, "selector": 0, "matching_type": 1, "data": "ab" * 32}],
        "zone": "example.com", "dnssec": "signed"}


def test_no_tlsa_is_a_determined_absence_without_zone_walk():
    resolver, (obs,) = collect({})
    assert obs.determined and obs.attributes == {"name": "_25._tcp.mx.example.com", "present": False,
                                                 "records": [], "zone": None, "dnssec": None}
    assert resolver.queries == [("_25._tcp.mx.example.com", "TLSA")]


def test_tlsa_dns_error_is_undetermined():
    _, (obs,) = collect({("_25._tcp.mx.example.com", "TLSA"): DnsAnswer(DnsStatus.ERROR, error="SERVFAIL")})
    assert obs.kind is AssetKind.DANE and obs.determined is False
    assert obs.attributes["reason"] == "DNS error: SERVFAIL"


def test_https_target_uses_its_port():
    target = Target("tls", "www.example.com", 443)
    resolver, (obs,) = collect({}, target=target)
    assert resolver.queries == [("_443._tcp.www.example.com", "TLSA")]
    assert obs.key == "dane:_443._tcp.www.example.com" and obs.target == "tls://www.example.com:443"


def test_guard_is_checked_before_any_query():
    resolver = FakeResolver({})
    with pytest.raises(OutOfScopeError):
        DaneCollector(resolver, ("example.com",)).collect(MX, make_ctx([]))
    assert resolver.queries == []


TLSA_Q = ("_25._tcp.mx.example.com", "TLSA")


def test_cname_in_scope_uses_the_canonical_names_zone():
    sub_soa = "ns.sub.example.com. admin.example.com. 1 7200 3600 1209600 300"
    resolver, (obs,) = collect({
        TLSA_Q: DnsAnswer(DnsStatus.OK, (f"3 1 1 {TLSA_HASH}",), canonical_name="mx.sub.example.com"),
        ("mx.sub.example.com", "SOA"): DnsAnswer(DnsStatus.NODATA),
        ("sub.example.com", "SOA"): ok(sub_soa)})
    assert obs.attributes["zone"] == "sub.example.com" and obs.attributes["dnssec"] == "unsigned"
    assert ("mx.example.com", "SOA") not in resolver.queries


def test_cname_out_of_scope_is_undetermined_without_querying():
    resolver, (obs,) = collect({
        TLSA_Q: DnsAnswer(DnsStatus.OK, (f"3 1 1 {TLSA_HASH}",), canonical_name="tlsa.provider.net")})
    assert obs.attributes["zone"] is None and obs.attributes["dnssec"] == "undetermined"
    assert obs.partial_gaps == ("dane:dnssec: the records are in an unapproved zone (tlsa.provider.net)",)
    assert resolver.queries == [TLSA_Q]


def test_failed_zone_walk_is_a_partial_gap():
    _, (obs,) = collect({TLSA_Q: ok(f"3 1 1 {TLSA_HASH}"),
                         ("mx.example.com", "SOA"): DnsAnswer(DnsStatus.ERROR, error="timed out")})
    assert obs.determined and obs.attributes["dnssec"] == "undetermined"
    assert obs.partial_gaps == ("dane:dnssec: DNSSEC state of the zone could not be read",)
