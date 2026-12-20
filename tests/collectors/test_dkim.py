import base64
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cbom.collectors.dkim import GENERIC_SELECTORS, DkimCollector, selectors_for
from cbom.core.model import AssetKind, Confidence, Method
from cbom.core.scope import OutOfScopeError, Target
from cbom.net.dns import DnsAnswer, DnsStatus
from helpers.factories import make_ctx
from helpers.fakes import FakeResolver, ok

DOMAIN = Target("dns", "example.com")
RSA_P = base64.b64encode(rsa.generate_private_key(65537, 2048).public_key().public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
ED_P = base64.b64encode(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
PROTON_MX = {("example.com", "MX"): ok("mail.protonmail.ch", "mailsec.protonmail.ch")}
PROTON_CNAME = "protonmail.domainkey.d1.domains.proton.ch"


PROBE = "probe0000"


def collector(resolver):
    return DkimCollector(resolver, probe_label=lambda: PROBE)


def collect(table):
    return {o.key: o for o in collector(FakeResolver(table)).collect(DOMAIN, make_ctx([DOMAIN]))}


def test_selectors_follow_the_mx_provider():
    assert selectors_for(["mail.protonmail.ch", "mailsec.protonmail.ch"]) == [
        "protonmail", "protonmail2", "protonmail3", *GENERIC_SELECTORS]
    assert selectors_for(["aspmx.l.google.com", "example-com.mail.protection.outlook.com"]) == [
        "google", "selector1", "selector2", *GENERIC_SELECTORS]
    assert selectors_for([]) == list(GENERIC_SELECTORS)


def test_rsa_key_found_through_cname():
    record = f"v=DKIM1; k=rsa; p={RSA_P}"
    obs = collect({**PROTON_MX, ("protonmail._domainkey.example.com", "TXT"): DnsAnswer(
        DnsStatus.OK, (record,), canonical_name=PROTON_CNAME)})
    assert list(obs) == ["dkim:example.com:protonmail"]
    key = obs["dkim:example.com:protonmail"]
    assert key.kind is AssetKind.DKIM_KEY and key.method is Method.DETECTED and key.determined
    assert key.target == "dns://example.com" and key.source == "dns.dkim"
    assert key.confidence is Confidence.HIGH
    assert key.attributes == {"domain": "example.com", "selector": "protonmail", "record": record,
                              "cname": PROTON_CNAME, "revoked": False, "algorithm": "RSA", "size": 2048}


def test_ed25519_key():
    attrs = collect({("mail._domainkey.example.com", "TXT"): ok(f"v=DKIM1; k=ed25519; p={ED_P}")})[
        "dkim:example.com:mail"].attributes
    assert attrs["algorithm"] == "Ed25519" and attrs["size"] == 256 and attrs["cname"] is None


def test_empty_p_is_a_revoked_key():
    attrs = collect({("s1._domainkey.example.com", "TXT"): ok("v=DKIM1; p=")})["dkim:example.com:s1"].attributes
    assert attrs["revoked"] is True and attrs["size"] is None and attrs["algorithm"] == "RSA"


def test_wildcard_apex_txt_is_not_a_dkim_key():                        # Review Focus 1
    apex = ok("v=spf1 include:_spf.protonmail.ch -all", "google-site-verification=abc")
    (gap,) = collect({(f"{s}._domainkey.example.com", "TXT"): apex for s in GENERIC_SELECTORS}).values()
    assert gap.key == "dkim:example.com:unknown-selectors" and gap.determined is False


def test_no_selector_found_is_undetermined_with_probed_list():
    resolver = FakeResolver({**PROTON_MX, ("dkim._domainkey.example.com", "TXT"): DnsAnswer(
        DnsStatus.ERROR, error="timed out")})
    (gap,) = collector(resolver).collect(DOMAIN, make_ctx([DOMAIN]))
    assert gap.kind is AssetKind.DKIM_KEY
    assert gap.attributes["reason"] == (
        "no DKIM key at known selectors (probed: protonmail, protonmail2, protonmail3, "
        "default, dkim, mail, k1, s1, s2); DNS errors on: dkim")
    assert [q for q in resolver.queries if q[1] == "TXT"] == [
        (f"{s}._domainkey.example.com", "TXT") for s in [PROBE, *selectors_for(["mail.protonmail.ch"])]]


def test_unparseable_key_is_undetermined():
    key = collect({("default._domainkey.example.com", "TXT"): ok("v=DKIM1; k=rsa; p=not-base64!!")})[
        "dkim:example.com:default"]
    assert key.determined is False and key.attributes["reason"].startswith("unparseable DKIM public key")
    assert key.attributes["algorithm"] == "RSA" and key.attributes["size"] is None


def test_ec_spki_under_k_rsa_is_undetermined():
    ec_p = base64.b64encode(ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
    key = collect({("default._domainkey.example.com", "TXT"): ok(f"v=DKIM1; k=rsa; p={ec_p}")})[
        "dkim:example.com:default"]
    assert key.determined is False and key.attributes["reason"].startswith("unparseable DKIM public key")


def test_unsupported_key_type_is_undetermined():
    key = collect({("default._domainkey.example.com", "TXT"): ok(f"v=DKIM1; k=foo; p={RSA_P}")})[
        "dkim:example.com:default"]
    assert key.determined is False and key.attributes["algorithm"] == "foo"
    assert key.attributes["size"] is None and "foo" in key.attributes["reason"]


def test_guard_is_checked_before_any_query():
    resolver = FakeResolver({})
    with pytest.raises(OutOfScopeError):
        DkimCollector(resolver).collect(DOMAIN, make_ctx([]))
    assert resolver.queries == []


def test_ed25519_key_as_spki_is_accepted():
    spki = base64.b64encode(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
    attrs = collect({("mail._domainkey.example.com", "TXT"): ok(f"v=DKIM1; k=ed25519; p={spki}")})[
        "dkim:example.com:mail"].attributes
    assert attrs["algorithm"] == "Ed25519" and attrs["size"] == 256


def test_mx_lookup_error_falls_back_to_generic_selectors_and_is_reported():
    gap = collect({("example.com", "MX"): DnsAnswer(DnsStatus.ERROR, error="SERVFAIL")})
    (obs,) = gap.values()
    assert obs.determined is False and obs.key == "dkim:example.com:unknown-selectors"
    assert f"probed: {', '.join(GENERIC_SELECTORS)}" in obs.attributes["reason"]
    assert obs.attributes["reason"].endswith("; MX lookup failed: SERVFAIL")
    found = collect({("example.com", "MX"): DnsAnswer(DnsStatus.ERROR, error="SERVFAIL"),
                     ("mail._domainkey.example.com", "TXT"): ok(f"v=DKIM1; k=ed25519; p={ED_P}")})
    assert list(found) == ["dkim:example.com:mail", "dkim:example.com:unknown-selectors"]
    assert found["dkim:example.com:mail"].determined
    assert found["dkim:example.com:unknown-selectors"].attributes["reason"] == "MX lookup failed: SERVFAIL"


def test_selector_errors_are_reported_even_when_another_selector_is_found():
    found = collect({("mail._domainkey.example.com", "TXT"): ok(f"v=DKIM1; k=ed25519; p={ED_P}"),
                     ("k1._domainkey.example.com", "TXT"): DnsAnswer(DnsStatus.ERROR, error="timed out"),
                     ("s1._domainkey.example.com", "TXT"): DnsAnswer(DnsStatus.ERROR, error="timed out")})
    assert list(found) == ["dkim:example.com:mail", "dkim:example.com:unknown-selectors"]
    assert found["dkim:example.com:unknown-selectors"].attributes["reason"] == "DNS errors on: k1, s1"


def test_wildcard_dkim_record_does_not_confirm_selectors():
    record = f"v=DKIM1; k=rsa; p={RSA_P}"
    table = {(f"{s}._domainkey.example.com", "TXT"): ok(record) for s in [PROBE, *GENERIC_SELECTORS]}
    (gap,) = collect(table).values()
    assert gap.key == "dkim:example.com:unknown-selectors" and gap.determined is False
    assert gap.attributes["reason"] == "wildcard DKIM record: selectors cannot be confirmed"


def test_selector_with_its_own_record_survives_a_wildcard():
    wild = f"v=DKIM1; k=rsa; p={RSA_P}"
    own = f"v=DKIM1; k=ed25519; p={ED_P}"
    table = {(f"{s}._domainkey.example.com", "TXT"): ok(wild) for s in [PROBE, *GENERIC_SELECTORS]}
    table[("mail._domainkey.example.com", "TXT")] = ok(own)
    found = collect(table)
    assert found["dkim:example.com:mail"].attributes["algorithm"] == "Ed25519"
    assert not any(k.endswith(":default") for k in found)


def test_probe_error_keeps_the_keys_and_reports_the_unchecked_wildcard():
    record = f"v=DKIM1; k=rsa; p={RSA_P}"
    probe_error = {(f"{PROBE}._domainkey.example.com", "TXT"): DnsAnswer(DnsStatus.ERROR, error="timed out")}
    found = collect({**probe_error, ("default._domainkey.example.com", "TXT"): ok(record)})
    assert list(found) == ["dkim:example.com:default", "dkim:example.com:unknown-selectors"]
    gap = found["dkim:example.com:unknown-selectors"]
    key = found["dkim:example.com:default"]
    assert key.determined and not gap.determined
    assert key.partial_gaps == ("dkim:selector: wildcard check failed: timed out",)  # may be the wildcard's record
    assert key.confidence is Confidence.MEDIUM
    assert gap.attributes["reason"] == "wildcard check failed: timed out"
    (gap,) = collect(probe_error).values()
    assert gap.attributes["reason"].startswith("no DKIM key at known selectors (probed: ")
    assert gap.attributes["reason"].endswith("); wildcard check failed: timed out")


def test_default_probe_label_is_random():
    from cbom.collectors.dkim import _default_probe_label
    a, b = _default_probe_label(), _default_probe_label()
    assert a != b and a.startswith("cbom-probe-") and len(a) == len("cbom-probe-") + 16


def test_wildcard_gap_keeps_dns_error_and_mx_details():
    record = f"v=DKIM1; k=rsa; p={RSA_P}"
    table = {(f"{s}._domainkey.example.com", "TXT"): ok(record) for s in [PROBE, *GENERIC_SELECTORS]}
    table[("k1._domainkey.example.com", "TXT")] = DnsAnswer(DnsStatus.ERROR, error="timed out")
    table[("example.com", "MX")] = DnsAnswer(DnsStatus.ERROR, error="SERVFAIL")
    (gap,) = collect(table).values()
    assert gap.attributes["reason"] == ("wildcard DKIM record: selectors cannot be confirmed"
                                        "; DNS errors on: k1; MX lookup failed: SERVFAIL")


def test_several_different_records_at_one_selector_are_undetermined():  # RFC 6376 section 3.6.2.2
    first, second = f"v=DKIM1; k=rsa; p={RSA_P}", f"v=DKIM1; k=ed25519; p={ED_P}"
    (key,) = collect({("mail._domainkey.example.com", "TXT"): ok(first, "unrelated", second, first)}).values()
    assert key.key == "dkim:example.com:mail" and key.kind is AssetKind.DKIM_KEY and not key.determined
    assert key.attributes == {"reason": "multiple DKIM records", "domain": "example.com", "selector": "mail",
                              "records": [first, second], "cname": None}
    (key,) = collect({("mail._domainkey.example.com", "TXT"): ok(first, "unrelated", first)}).values()
    assert key.determined and key.attributes["record"] == first  # the same record twice is one record


def test_record_next_to_a_copy_of_the_wildcard_one_is_undetermined():
    wild = f"v=DKIM1; k=rsa; p={RSA_P}"
    own = f"v=DKIM1; k=ed25519; p={ED_P}"
    table = {(f"{s}._domainkey.example.com", "TXT"): ok(wild) for s in [PROBE, *GENERIC_SELECTORS]}
    table[("mail._domainkey.example.com", "TXT")] = ok(wild, own)  # a name that exists gets no wildcard: both are its own
    key = collect(table)["dkim:example.com:mail"]
    assert not key.determined and key.attributes["records"] == [wild, own]


def test_every_record_of_the_wildcard_is_skipped():
    first, second = f"v=DKIM1; k=rsa; p={RSA_P}", f"v=DKIM1; k=ed25519; p={ED_P}"
    table = {(f"{s}._domainkey.example.com", "TXT"): ok(second, first) for s in GENERIC_SELECTORS}
    table[(f"{PROBE}._domainkey.example.com", "TXT")] = ok(first, "unrelated", second)
    (gap,) = collect(table).values()
    assert gap.attributes["reason"] == "wildcard DKIM record: selectors cannot be confirmed"
