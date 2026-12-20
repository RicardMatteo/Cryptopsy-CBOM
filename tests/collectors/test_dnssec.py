import base64
import hashlib
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cbom.collectors.dnssec import DnssecCollector, dnskey_size, key_tag, zone_dnssec_state
from cbom.core.model import AssetKind, Method
from cbom.core.scope import OutOfScopeError, Target
from cbom.net.dns import DnsAnswer, DnsStatus
from helpers.dnsdata import DS, KEY_B64, KSK, SOA, ZSK
from helpers.exportdoc import export_doc
from helpers.factories import make_ctx
from helpers.fakes import FakeResolver, ok

DOMAIN = Target("dns", "example.com")
SIGNED = {("example.com", "SOA"): ok(SOA), ("example.com", "DNSKEY"): ok(KSK), ("example.com", "DS"): ok(DS)}


KEY_HASH = hashlib.sha256(base64.b64decode(KEY_B64)).hexdigest()[:16]
KSK_KEY, ZSK_KEY = (f"dnskey:example.com:13:{tag}:{KEY_HASH}" for tag in (2371, 2370))


def collect(table):
    return {o.key: o for o in DnssecCollector(FakeResolver(table)).collect(DOMAIN, make_ctx([DOMAIN]))}


def test_key_tag_follows_rfc4034_appendix_b():
    key = base64.b64decode(KEY_B64)
    assert key_tag(257, 3, 13, key) == 2371 and key_tag(256, 3, 13, key) == 2370


def test_key_sizes():
    modulus = rsa.generate_private_key(65537, 2048).public_key().public_numbers().n
    rfc3110 = bytes([3]) + (65537).to_bytes(3, "big") + modulus.to_bytes(256, "big")
    assert dnskey_size(8, rfc3110) == 2048
    assert dnskey_size(13, base64.b64decode(KEY_B64)) == 256
    assert dnskey_size(15, bytes(32)) == 256
    assert dnskey_size(253, b"\x01") is None


def test_signed_zone_yields_zone_and_keys():
    obs = collect({("example.com", "DNSKEY"): ok(KSK, ZSK), ("example.com", "DS"): ok(DS)})
    assert set(obs) == {"dnssec:example.com", KSK_KEY, ZSK_KEY}
    assert obs["dnssec:example.com"].attributes == {"domain": "example.com", "present": True, "ds_records": [DS]}
    assert obs[KSK_KEY].attributes == {
        "domain": "example.com", "flags": 257, "algorithm": 13, "algorithm_name": "ECDSAP256SHA256",
        "key_tag": 2371, "role": "KSK", "size": 256}
    assert obs[ZSK_KEY].attributes["role"] == "ZSK"
    assert all(o.method is Method.DETECTED and o.source == "dns.dnssec" and o.target == "dns://example.com"
               and o.determined for o in obs.values())


def test_unsigned_zone_is_a_determined_absence():                       # Review Focus 3
    obs = collect({("example.com", "SOA"): ok(SOA)})
    assert list(obs) == ["dnssec:example.com"]
    assert obs["dnssec:example.com"].determined
    assert obs["dnssec:example.com"].attributes == {"domain": "example.com", "present": False, "ds_records": []}


def test_dnskey_dns_error_is_undetermined():                            # Review Focus 3
    (zone,) = collect({("example.com", "DNSKEY"): DnsAnswer(DnsStatus.ERROR, error="timed out")}).values()
    assert zone.kind is AssetKind.DNSSEC_ZONE and zone.key == "dnssec:example.com"
    assert zone.determined is False and zone.attributes["reason"] == "DNS error: timed out"


def test_ds_error_keeps_keys():                                         # Review Focus 3
    obs = collect({("example.com", "DNSKEY"): ok(KSK),
                   ("example.com", "DS"): DnsAnswer(DnsStatus.ERROR, error="SERVFAIL")})
    assert obs["dnssec:example.com"].attributes["ds_records"] is None
    assert obs["dnssec:example.com"].partial_gaps[0].startswith("dnssec:ds_status: DNS error: ")
    assert KSK_KEY in obs


def test_guard_is_checked_before_any_query():
    resolver = FakeResolver({})
    with pytest.raises(OutOfScopeError):
        DnssecCollector(resolver).collect(DOMAIN, make_ctx([]))
    assert resolver.queries == []


def test_zone_state_walks_up_to_the_zone_apex():
    resolver = FakeResolver({**SIGNED, ("mx.example.com", "SOA"): DnsAnswer(DnsStatus.NODATA)})
    assert zone_dnssec_state(resolver, "mx.example.com", ("example.com",)) == ("example.com", "signed")
    unsigned = FakeResolver({("example.com", "SOA"): ok(SOA)})
    assert zone_dnssec_state(unsigned, "mx.example.com", ("example.com",)) == ("example.com", "unsigned")


def test_zone_state_never_queries_outside_scope():                     # Review Focus 5
    resolver = FakeResolver(SIGNED)
    assert zone_dnssec_state(resolver, "shop.example.com", ("shop.example.com",)) == (None, "undetermined")
    assert resolver.queries == [("shop.example.com", "SOA")]


def test_cname_is_not_a_zone_apex():                                   # Review Focus 5
    provider_soa = "ns.cdn.example.net. admin.cdn.example.net. 1 7200 3600 1209600 300"
    resolver = FakeResolver({**SIGNED, ("www.example.com", "SOA"): DnsAnswer(
        DnsStatus.OK, (provider_soa,), canonical_name="edge.cdn.example.net")})
    assert zone_dnssec_state(resolver, "www.example.com", ("example.com",)) == ("example.com", "signed")


def test_dns_error_during_walk_is_undetermined():
    resolver = FakeResolver({("mx.example.com", "SOA"): DnsAnswer(DnsStatus.ERROR, error="timed out")})
    assert zone_dnssec_state(resolver, "mx.example.com", ("example.com",)) == (None, "undetermined")


def test_unsigned_apex_without_soa_answer_is_still_absent():
    obs = collect({})
    assert obs["dnssec:example.com"].determined and obs["dnssec:example.com"].attributes["present"] is False


def test_non_apex_declared_name_is_undetermined():                      # controller ruling Q2
    target = Target("dns", "app.example.com")
    resolver = FakeResolver({("app.example.com", "SOA"): DnsAnswer(DnsStatus.NODATA)})
    (zone,) = DnssecCollector(resolver).collect(target, make_ctx([target]))
    assert zone.key == "dnssec:app.example.com" and zone.determined is False
    assert zone.attributes == {"reason": "not a zone apex"}


def test_cname_declared_name_does_not_report_provider_keys():
    resolver = FakeResolver({("example.com", "DNSKEY"): DnsAnswer(
        DnsStatus.OK, (KSK,), canonical_name="shops.provider.net")})
    (zone,) = DnssecCollector(resolver).collect(DOMAIN, make_ctx([DOMAIN]))
    assert zone.kind is AssetKind.DNSSEC_ZONE and zone.determined is False
    assert zone.attributes == {"reason": "not a zone apex (CNAME to shops.provider.net)"}


def test_zone_with_dnskey_but_no_ds_is_an_island():
    table = {("example.com", "SOA"): ok(SOA), ("example.com", "DNSKEY"): ok(KSK)}
    assert zone_dnssec_state(FakeResolver(table), "example.com", ("example.com",)) == ("example.com", "island")
    nodata = {**table, ("example.com", "DS"): DnsAnswer(DnsStatus.NODATA)}
    assert zone_dnssec_state(FakeResolver(nodata), "example.com", ("example.com",)) == ("example.com", "island")


def test_ds_error_makes_zone_state_undetermined():
    table = {("example.com", "SOA"): ok(SOA), ("example.com", "DNSKEY"): ok(KSK),
             ("example.com", "DS"): DnsAnswer(DnsStatus.ERROR, error="SERVFAIL")}
    assert zone_dnssec_state(FakeResolver(table), "example.com", ("example.com",)) == ("example.com", "undetermined")


def test_two_keys_with_the_same_tag_stay_two_keys():
    key = base64.b64decode(KEY_B64)
    swapped = key[2:4] + key[:2] + key[4:]  # the tag is a sum of 16-bit words: their order does not change it
    assert swapped != key and key_tag(257, 3, 13, swapped) == key_tag(257, 3, 13, key)
    obs = DnssecCollector(FakeResolver({
        ("example.com", "DNSKEY"): ok(KSK, f"257 3 13 {base64.b64encode(swapped).decode()}"),
        ("example.com", "DS"): ok(DS)})).collect(DOMAIN, make_ctx([DOMAIN]))
    keys = [o for o in obs if o.kind is AssetKind.DNSSEC_KEY]
    assert len({o.key for o in keys}) == 2 and {o.attributes["key_tag"] for o in keys} == {2371}
    doc = export_doc(obs)
    assert {o.key for o in keys} <= {c["bom-ref"] for c in doc["components"]}
