from cbom.core.model import AssetKind, undetermined
from cbom.export.cyclonedx import build_bom, to_json
from cbom.export.validate import validate_cbom
from helpers.dnsdata import DS, TLSA_HASH
from helpers.exportdoc import RUN, component, export_doc, props
from helpers.factories import T0, make_observation


def zone(present=True, ds_records=(DS,)):
    return make_observation(kind=AssetKind.DNSSEC_ZONE, key="dnssec:example.com", target="dns://example.com",
                            source="dns.dnssec",
                            attributes={"domain": "example.com", "present": present,
                                        "ds_records": None if ds_records is None else list(ds_records)})


def dnskey(flags=257, tag=2371, algorithm=13, name="ECDSAP256SHA256", size=256):
    return make_observation(kind=AssetKind.DNSSEC_KEY, key=f"dnskey:example.com:{algorithm}:{tag}",
                            target="dns://example.com", source="dns.dnssec",
                            attributes={"domain": "example.com", "flags": flags, "algorithm": algorithm,
                                        "algorithm_name": name, "key_tag": tag,
                                        "role": "KSK" if flags & 1 else "ZSK", "size": size})


def test_signed_zone_with_ds():
    c = component(export_doc([zone()]), "dnssec:example.com")
    assert c["name"] == "DNSSEC example.com"
    assert c["cryptoProperties"] == {"assetType": "protocol", "protocolProperties": {"type": "other"}}
    p = props(c)
    assert p["cbom:dnssec:present"] == ["true"] and p["cbom:dnssec:ds_status"] == ["present"]
    assert p["cbom:dnssec:ds"] == [DS]


def test_unsigned_zone_is_a_determined_absence():                       # Review Focus 3
    p = props(component(export_doc([zone(present=False, ds_records=())]), "dnssec:example.com"))
    assert p["cbom:status"] == ["determined"] and p["cbom:dnssec:present"] == ["false"]
    assert p["cbom:dnssec:ds_status"] == ["absent"] and "cbom:dnssec:ds" not in p


def test_dnskeys_share_one_algorithm_component():
    observations = [dnskey(), dnskey(flags=256, tag=2370)]
    validate_cbom(to_json(build_bom(observations, RUN)))
    doc = export_doc(observations)
    ksk = component(doc, "dnskey:example.com:13:2371")
    assert ksk["name"] == "DNSKEY example.com KSK 2371"
    assert ksk["cryptoProperties"] == {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {
        "type": "public-key", "size": 256, "algorithmRef": "dnssec-alg:13"}}
    assert props(ksk)["cbom:dnssec:role"] == ["KSK"] and props(ksk)["cbom:dnssec:key_tag"] == ["2371"]
    assert props(ksk)["cbom:dnssec:flags"] == ["257"]
    assert props(component(doc, "dnskey:example.com:13:2370"))["cbom:dnssec:role"] == ["ZSK"]
    assert [c["bom-ref"] for c in doc["components"]].count("dnssec-alg:13") == 1
    algo = component(doc, "dnssec-alg:13")
    assert algo["name"] == "ECDSAP256SHA256"
    assert algo["cryptoProperties"] == {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}}
    assert props(algo)["cbom:dnssec:algorithm"] == ["13"]


def test_dnskey_of_unknown_algorithm_has_no_size():
    c = component(export_doc([dnskey(algorithm=253, name="ALG253", size=None, tag=1234)]),
                  "dnskey:example.com:253:1234")
    assert c["cryptoProperties"]["relatedCryptoMaterialProperties"] == {
        "type": "public-key", "algorithmRef": "dnssec-alg:253"}


def test_dns_errors_are_explicit_gaps():                                # Review Focus 3
    gap = undetermined(AssetKind.DNSSEC_ZONE, "dnssec:example.com", "dns://example.com", "dns.dnssec",
                       "DNS error: timed out", T0)
    p = props(component(export_doc([gap]), "dnssec:example.com"))
    assert p["cbom:status"] == ["undetermined"] and p["cbom:undetermined_reason"] == ["DNS error: timed out"]
    p = props(component(export_doc([zone(ds_records=None)]), "dnssec:example.com"))
    assert p["cbom:dnssec:ds_status"] == ["undetermined"]


def test_non_apex_zone_gap_is_explicit_and_schema_valid():
    gap = undetermined(AssetKind.DNSSEC_ZONE, "dnssec:www.example.com", "dns://www.example.com",
                       "dns.dnssec", "not a zone apex", T0)
    validate_cbom(to_json(build_bom([gap], RUN)))
    c = component(export_doc([gap]), "dnssec:www.example.com")
    p = props(c)
    assert p["cbom:status"] == ["undetermined"] and p["cbom:undetermined_reason"] == ["not a zone apex"]
    assert "cbom:dnssec:present" not in p       # never rendered as an unsigned zone


def dkim(selector="protonmail", **attrs):
    base = {"domain": "example.com", "selector": selector, "record": "v=DKIM1; k=rsa; p=MIIB",
            "cname": "protonmail.domainkey.d1.domains.proton.ch", "revoked": False,
            "algorithm": "RSA", "size": 2048}
    return make_observation(kind=AssetKind.DKIM_KEY, key=f"dkim:example.com:{selector}",
                            target="dns://example.com", source="dns.dkim", attributes={**base, **attrs})


def test_dkim_key_found_through_cname():
    c = component(export_doc([dkim()]), "dkim:example.com:protonmail")
    assert c["name"] == "DKIM protonmail._domainkey.example.com"
    assert c["cryptoProperties"] == {"assetType": "related-crypto-material",
                                     "relatedCryptoMaterialProperties": {"type": "public-key", "size": 2048}}
    p = props(c)
    assert p["cbom:dkim:selector"] == ["protonmail"] and p["cbom:dkim:revoked"] == ["false"]
    assert p["cbom:key:algorithm"] == ["RSA"]
    assert p["cbom:dkim:cname"] == ["protonmail.domainkey.d1.domains.proton.ch"]


def test_revoked_dkim_key_has_no_size():
    obs = dkim(selector="s1", revoked=True, size=None, cname=None, record="v=DKIM1; p=")
    c = component(export_doc([obs]), "dkim:example.com:s1")
    assert c["cryptoProperties"]["relatedCryptoMaterialProperties"] == {"type": "public-key"}
    assert props(c)["cbom:dkim:revoked"] == ["true"] and "cbom:dkim:cname" not in props(c)


def test_unknown_selectors_are_an_explicit_gap():
    reason = "no DKIM key at known selectors (probed: default, dkim, mail, k1, s1, s2)"
    obs = undetermined(AssetKind.DKIM_KEY, "dkim:example.com:unknown-selectors", "dns://example.com",
                       "dns.dkim", reason, T0)
    validate_cbom(to_json(build_bom([obs], RUN)))
    c = component(export_doc([obs]), obs.key)
    assert c["cryptoProperties"] == {"assetType": "related-crypto-material"}
    assert props(c)["cbom:status"] == ["undetermined"] and props(c)["cbom:undetermined_reason"] == [reason]


def dane(**attrs):
    base = {"name": "_25._tcp.mx.example.com", "present": True,
            "records": [{"usage": 3, "selector": 1, "matching_type": 1, "data": TLSA_HASH}],
            "zone": "example.com", "dnssec": "signed"}
    return make_observation(kind=AssetKind.DANE, key="dane:_25._tcp.mx.example.com",
                            target="smtp://mx.example.com:25", source="dns.dane", attributes={**base, **attrs})


def test_dane_records_and_zone_dnssec_state():
    c = component(export_doc([dane()]), "dane:_25._tcp.mx.example.com")
    assert c["name"] == "DANE _25._tcp.mx.example.com"
    assert c["cryptoProperties"] == {"assetType": "protocol", "protocolProperties": {"type": "other"}}
    p = props(c)
    assert p["cbom:dane:present"] == ["true"] and p["cbom:dane:tlsa"] == [f"DANE-EE SPKI SHA2-256 {TLSA_HASH}"]
    assert p["cbom:dane:dnssec"] == ["signed"] and p["cbom:dane:zone"] == ["example.com"]


def test_dane_absent():
    obs = dane(present=False, records=[], zone=None, dnssec=None)
    p = props(component(export_doc([obs]), "dane:_25._tcp.mx.example.com"))
    assert p["cbom:dane:present"] == ["false"] and p["cbom:status"] == ["determined"]
    assert "cbom:dane:tlsa" not in p and "cbom:dane:dnssec" not in p


def mta_sts(**attrs):
    base = {"policy": "mta-sts", "domain": "example.com", "present": True, "records": ["v=STSv1; id=20261210"],
            "sts_policy": {"mode": "enforce", "mx": ["mail.protonmail.ch", "mailsec.protonmail.ch"],
                           "max_age": 604800},
            "sts_policy_reason": None}
    return make_observation(kind=AssetKind.MAIL_POLICY, key="mta-sts:example.com", target="dns://example.com",
                            source="mail.mtasts", attributes={**base, **attrs})


def test_mta_sts_policy_properties():
    c = component(export_doc([mta_sts()]), "mta-sts:example.com")
    assert c["name"] == "MTA-STS example.com"
    p = props(c)
    assert p["cbom:mail:present"] == ["true"] and p["cbom:mail:record"] == ["v=STSv1; id=20261210"]
    assert p["cbom:mtasts:mode"] == ["enforce"] and p["cbom:mtasts:max_age"] == ["604800"]
    assert sorted(p["cbom:mtasts:mx"]) == ["mail.protonmail.ch", "mailsec.protonmail.ch"]


def test_mta_sts_mode_is_explicitly_undetermined_without_policy():
    reason = "tls mta-sts.example.com:443 is not an approved target"
    p = props(component(export_doc([mta_sts(sts_policy=None, sts_policy_reason=reason)]), "mta-sts:example.com"))
    assert p["cbom:mtasts:mode"] == ["undetermined"] and p["cbom:mtasts:mode_reason"] == [reason]
    assert p["cbom:status"] == ["determined"]


def test_partial_gap_is_exported_on_the_component_that_has_it():
    obs = make_observation(
        kind=AssetKind.DNSSEC_ZONE, key="dnssec:example.com", target="dns://example.com", source="dns.dnssec",
        attributes={"domain": "example.com", "present": True, "ds_records": None,
                    "gaps": ["dnssec:ds_status: DNS error: timed out"]})
    p = props(component(export_doc([obs]), "dnssec:example.com"))
    assert p["cbom:status"] == ["determined"]
    assert p["cbom:partial_gap"] == ["dnssec:ds_status: DNS error: timed out"]


def test_contradicting_dkim_records_are_exported():
    obs = make_observation(kind=AssetKind.DKIM_KEY, key="dkim:example.com:mail", determined=False, attributes={
        "reason": "multiple DKIM records", "domain": "example.com", "selector": "mail", "records": ["b", "a"]})
    p = props(component(export_doc([obs]), "dkim:example.com:mail"))
    assert p["cbom:undetermined_reason"] == ["multiple DKIM records"] and p["cbom:dkim:record"] == ["a", "b"]


def test_merged_component_keeps_the_partial_gaps_of_every_observation():
    def zone(hour, *gaps):
        return make_observation(
            kind=AssetKind.DNSSEC_ZONE, key="dnssec:example.com", target="dns://example.com", source="dns.dnssec",
            observed_at=T0.replace(hour=hour),
            attributes={"domain": "example.com", "present": True, "ds_records": [], "gaps": list(gaps)})
    group = [zone(9, "x: first", "x: both"), zone(10, "x: both", "x: second"), zone(11)]  # the last one is primary
    for order in (group, group[::-1]):
        p = props(component(export_doc(order), "dnssec:example.com"))
        assert p["cbom:partial_gap"] == ["x: both", "x: first", "x: second"]


def test_observation_without_gaps_attribute_has_no_partial_gap_property():  # older databases
    obs = make_observation(
        kind=AssetKind.DNSSEC_ZONE, key="dnssec:example.com", target="dns://example.com", source="dns.dnssec",
        attributes={"domain": "example.com", "present": True, "ds_records": None})
    p = props(component(export_doc([obs]), "dnssec:example.com"))
    assert p["cbom:dnssec:ds_status"] == ["undetermined"] and "cbom:partial_gap" not in p
