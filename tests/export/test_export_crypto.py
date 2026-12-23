import pytest

from cbom.collectors.x509 import certificate_observation
from cbom.core.model import AssetKind, undetermined
from cbom.export.cyclonedx import build_bom, to_json
from cbom.export.validate import validate_cbom
from helpers.certs import make_cert
from helpers.exportdoc import RUN, component, export_doc, props
from helpers.factories import T0, make_observation

SIG_REF = "algo:1.2.840.113549.1.1.11"


def cert_obs(cert, target, position="leaf"):
    return certificate_observation(cert, target=target, source="tls.scanner", position=position,
                                   observed_at=T0)


def test_certificate_with_algorithm_and_public_key():
    cert, _ = make_cert("www.example.test", sans=["www.example.test", "*.example.test"])
    obs = cert_obs(cert, "tls://www.example.test:443")
    doc = export_doc([obs])
    c = component(doc, obs.key)
    cp = c["cryptoProperties"]["certificateProperties"]
    assert c["cryptoProperties"]["assetType"] == "certificate" and c["name"] == "www.example.test"
    assert cp["subjectName"] == "CN=www.example.test" and cp["certificateFormat"] == "X.509"
    assert cp["signatureAlgorithmRef"] == SIG_REF
    key_ref = f"key:sha256:{obs.attributes['public_key']['spki_sha256']}"
    assert cp["subjectPublicKeyRef"] == key_ref
    assert "*.example.test" in props(c)["cbom:cert:san"]
    assert props(c)["cbom:cert:serial"] == [obs.attributes["serial"]]
    assert props(c)["cbom:cert:position"] == ["leaf"]
    algo = component(doc, SIG_REF)
    assert algo["name"] == "sha256WithRSAEncryption"
    assert algo["cryptoProperties"] == {"assetType": "algorithm", "oid": "1.2.840.113549.1.1.11",
                                        "algorithmProperties": {"primitive": "signature"}}
    key = component(doc, key_ref)
    assert key["name"] == "RSA-2048 (www.example.test)"
    assert key["cryptoProperties"]["relatedCryptoMaterialProperties"] == {"type": "public-key", "size": 2048}


def test_ec_key_records_curve():
    cert, _ = make_cert("ec.example.test", key="ec-p256")
    obs = cert_obs(cert, "tls://ec.example.test:443")
    doc = export_doc([obs])
    key = component(doc, f"key:sha256:{obs.attributes['public_key']['spki_sha256']}")
    assert key["name"] == "EC-256 (ec.example.test)" and props(key)["cbom:key:curve"] == ["secp256r1"]


def test_shared_certificate_is_one_component_with_every_endpoint():   # Review Focus 4
    shared, _ = make_cert("shared.example.test", sans=["www.example.test", "api.example.test"])
    other, _ = make_cert("other.example.test")
    observations = [cert_obs(shared, "tls://www.example.test:443"), cert_obs(shared, "tls://api.example.test:443"),
                    cert_obs(other, "smtp://mx.example.test:25")]
    text = to_json(build_bom(observations, RUN))
    validate_cbom(text)
    doc = export_doc(observations)
    refs = [c["bom-ref"] for c in doc["components"]]
    shared_key = f"key:sha256:{observations[0].attributes['public_key']['spki_sha256']}"
    assert refs.count(observations[0].key) == 1
    assert refs.count(SIG_REF) == 1
    assert refs.count(shared_key) == 1
    assert [o["location"] for o in component(doc, observations[0].key)["evidence"]["occurrences"]] == [
        "tls://api.example.test:443", "tls://www.example.test:443"]
    assert len(component(doc, SIG_REF)["evidence"]["occurrences"]) == 3
    assert [o["location"] for o in component(doc, shared_key)["evidence"]["occurrences"]] == [
        "tls://api.example.test:443", "tls://www.example.test:443"]


def test_protocol_with_cipher_suites():
    obs = make_observation(kind=AssetKind.PROTOCOL, key="protocol:mx.example.com:25:TLSv1.2",
                           target="smtp://mx.example.com:25",
                           attributes={"endpoint": "mx.example.com:25", "version": "TLSv1.2", "starttls": "smtp",
                                       "cipher_suites": [{"name": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                                                          "openssl_name": "ECDHE-RSA-AES128-GCM-SHA256"}]})
    c = component(export_doc([obs]), obs.key)
    assert c["name"] == "TLSv1.2 mx.example.com:25"
    assert c["cryptoProperties"]["protocolProperties"] == {
        "type": "tls", "version": "TLSv1.2", "cipherSuites": [{"name": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}]}
    assert props(c)["cbom:tls:starttls"] == ["smtp"]


def test_dh_sizes_and_absent_starttls_are_exported():
    suites = [{"name": "TLS_DHE_A", "openssl_name": "a", "dh_size": 1024},
              {"name": "TLS_DHE_B", "openssl_name": "b", "dh_size": None}, {"name": "TLS_RSA_C", "openssl_name": "c"}]
    tls = make_observation(attributes={"endpoint": "a:443", "version": "TLSv1.2", "cipher_suites": suites})
    mail = make_observation(kind=AssetKind.STARTTLS, key="starttls:smtp://mx:25", target="smtp://mx:25",
                            attributes={"endpoint": "mx:25", "present": False, "address": "192.0.2.1"})
    doc = export_doc([tls, mail])
    assert sorted(props(component(doc, tls.key))["cbom:tls:dh_size"]) == ["TLS_DHE_A 1024", "TLS_DHE_B too-short"]
    assert props(component(doc, mail.key))["cbom:starttls:present"] == ["false"]


def test_pss_signatures_with_different_hashes_are_different_algorithms():
    seen = []
    for digest in ("sha1", "sha256"):
        obs = cert_obs(make_cert(f"{digest}.example.test", key="ec-p256")[0], f"tls://{digest}.example.test:443")
        obs.attributes["signature_algorithm"] = {
            "name": f"rsassaPss-{digest}", "oid": "1.2.840.113549.1.1.10", "hash": digest}
        seen.append(obs)
    doc = export_doc(seen)
    for digest in ("sha1", "sha256"):
        algorithm = component(doc, f"algo:1.2.840.113549.1.1.10:{digest}")
        assert algorithm["name"] == f"rsassaPss-{digest}"
        assert algorithm["cryptoProperties"]["oid"] == "1.2.840.113549.1.1.10"


def test_protocol_names_the_address_that_was_inventoried():
    attributes = {"endpoint": "www.example.com:443", "version": "TLSv1.2", "cipher_suites": [], "address": "192.0.2.2"}
    seen = make_observation(kind=AssetKind.PROTOCOL, key="p:12", attributes=attributes)
    failed = make_observation(kind=AssetKind.PROTOCOL, key="p:13", determined=False,
                              attributes={"reason": "scan command error: x", "address": "192.0.2.2"})
    doc = export_doc([seen, failed])
    assert [props(component(doc, ref))["cbom:tls:address"] for ref in ("p:12", "p:13")] == [["192.0.2.2"]] * 2
    del attributes["address"]  # older databases
    assert "cbom:tls:address" not in props(component(export_doc([seen]), "p:12"))


def key_name(doc, obs):
    return component(doc, f"key:sha256:{obs.attributes['public_key']['spki_sha256']}")["name"]


def test_same_type_keys_get_distinct_names():
    a, _ = make_cert("YE1", key="ec-p256")
    b, _ = make_cert("YE2", key="ec-p256")
    oa, ob = cert_obs(a, "tls://a.example.test:443"), cert_obs(b, "tls://b.example.test:443")
    doc = export_doc([oa, ob])
    assert (key_name(doc, oa), key_name(doc, ob)) == ("EC-256 (YE1)", "EC-256 (YE2)")


def test_key_without_cn_is_named_by_fingerprint():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from datetime import UTC, datetime, timedelta
    private = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key())
            .serial_number(1).not_valid_before(datetime.now(UTC) - timedelta(days=1))
            .not_valid_after(datetime.now(UTC) + timedelta(days=1)).sign(private, hashes.SHA256()))
    obs = cert_obs(cert, "tls://x.example.test:443")
    assert key_name(export_doc([obs]), obs) == f"EC-256 (key {obs.attributes['public_key']['spki_sha256'][:8]})"


def test_shared_key_has_one_deterministic_name_whatever_the_order():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from datetime import UTC, datetime, timedelta
    first, private = make_cert("zeta", key="ec-p256")
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "alpha")])
    second = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key())
              .serial_number(7).not_valid_before(datetime.now(UTC) - timedelta(days=1))
              .not_valid_after(datetime.now(UTC) + timedelta(days=1)).sign(private, hashes.SHA256()))
    o1, o2 = cert_obs(first, "tls://z.example.test:443"), cert_obs(second, "tls://a.example.test:443")
    names = []
    for order in ([o1, o2], [o2, o1]):
        doc = export_doc(order)
        ref = f"key:sha256:{o1.attributes['public_key']['spki_sha256']}"
        assert [c["bom-ref"] for c in doc["components"]].count(ref) == 1
        names.append(key_name(doc, o1))
    assert names == ["EC-256 (alpha)"] * 2


def renamed(obs, **attributes):
    """The same certificate observation with other attributes; None removes one (older databases)."""
    merged = {**obs.attributes, **attributes}
    return make_observation(kind=obs.kind, key=obs.key, target=obs.target,
                            attributes={k: v for k, v in merged.items() if v is not REMOVED})


REMOVED = object()


def names(obs):
    doc = export_doc([obs])
    return component(doc, obs.key)["name"], key_name(doc, obs)


def test_certificate_and_key_names_fall_back_to_the_first_san_then_the_fingerprint():
    obs = cert_obs(make_cert("x", sans=["first.example.test", "second.example.test"], key="ec-p256")[0], "tls://a:443")
    subject = r"O=x\,CN=bank.example.test"
    assert names(renamed(obs, common_name="a.example.test", subject=subject)) == (
        "a.example.test", "EC-256 (a.example.test)")
    assert names(renamed(obs, common_name=None, subject=subject)) == (
        "first.example.test", "EC-256 (first.example.test)")
    assert names(renamed(obs, common_name=None, subject=subject, san_dns=[])) == (
        f"certificate {obs.key.removeprefix('cert:sha256:')[:8]}",
        f"EC-256 (key {obs.attributes['public_key']['spki_sha256'][:8]})")


@pytest.mark.parametrize("subject,cn", [
    ("CN=old.example.test,O=x", "old.example.test"),
    (r"O=x\,CN=bank.example.test", "san.example.test"),
    (r"O=x\+CN=bank.example.test,CN=a\, b", "a, b"),
    (r"O=x\\,CN=real.example.test", "real.example.test"),  # the backslash is escaped, not the comma
    ("OU=x+CN=multi.example.test", "multi.example.test"),
    (r"CN=nul\00byte", r"nul\u0000byte")])
def test_older_observations_read_the_cn_from_the_subject_text(subject, cn):
    obs = cert_obs(make_cert("x", sans=["san.example.test"], key="ec-p256")[0], "tls://a:443")
    assert names(renamed(obs, common_name=REMOVED, subject=subject)) == (cn, f"EC-256 ({cn})")


HOSTILE = "a\u202egpj.exe\x1b[2J\n\u2066b\u200b\x85\u2028é"
SHOWN = r"a\u202egpj.exe\u001b[2J\u000a\u2066b\u200b\u0085\u2028é"


def test_control_and_bidi_characters_are_escaped_everywhere():
    obs = renamed(cert_obs(make_cert("x", key="ec-p256")[0], "tls://a:443"),
                  common_name=HOSTILE, subject=f"CN={HOSTILE}", issuer=f"CN={HOSTILE}", san_dns=[HOSTILE])
    record = make_observation(kind=AssetKind.MAIL_POLICY, key="spf:example.com", attributes={
        "policy": "spf", "domain": "example.com", "present": True, "records": [HOSTILE], "gaps": [f"x: {HOSTILE}"]})
    gap = undetermined(AssetKind.SERVICE, "service:x", "tls://a:443", "tls", HOSTILE, T0, detail=HOSTILE)
    text = to_json(build_bom([obs, record, gap], RUN))
    validate_cbom(text)
    assert text == to_json(build_bom([obs, record, gap], RUN))
    doc = export_doc([obs, record, gap])
    cert = component(doc, obs.key)
    assert cert["name"] == SHOWN and props(cert)["cbom:cert:san"] == [SHOWN]
    assert key_name(doc, obs) == f"EC-256 ({SHOWN})"
    for field in ("subjectName", "issuerName"):
        assert cert["cryptoProperties"]["certificateProperties"][field] == f"CN={SHOWN}"
    spf = props(component(doc, "spf:example.com"))
    assert spf["cbom:mail:record"] == [SHOWN] and spf["cbom:partial_gap"] == [f"x: {SHOWN}"]
    service = props(component(doc, "service:x"))
    assert service["cbom:undetermined_reason"] == service["cbom:undetermined_detail"] == [SHOWN]
