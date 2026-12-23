import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID as OID
from cbom.collectors.x509 import certificate_observation, matches_host
from cbom.core.model import AssetKind, Method
from helpers.certs import make_cert
from helpers.factories import T0

def observe(cert, target="tls://www.example.test:443"):
    return certificate_observation(cert, target=target, source="tls.sslyze", position="leaf", observed_at=T0)

def test_rsa_certificate():
    cert, _ = make_cert("www.example.test", sans=["www.example.test", "*.example.test"])
    obs = observe(cert)
    assert obs.kind is AssetKind.CERTIFICATE and obs.method is Method.DETECTED
    assert obs.key == f"cert:sha256:{cert.fingerprint(hashes.SHA256()).hex()}"
    a = obs.attributes
    assert a["subject"] == "CN=www.example.test" and a["issuer"] == "CN=www.example.test"
    assert a["san_dns"] == ["www.example.test", "*.example.test"]
    assert a["signature_algorithm"] == {"name": "sha256WithRSAEncryption", "oid": "1.2.840.113549.1.1.11"}
    assert (a["public_key"]["algorithm"], a["public_key"]["size"], a["public_key"]["curve"]) == ("RSA", 2048, None)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(cert.public_key().public_bytes(serialization.Encoding.DER,
                                                 serialization.PublicFormat.SubjectPublicKeyInfo))
    assert a["public_key"]["spki_sha256"] == digest.finalize().hex()
    assert a["not_after"].endswith("+00:00") and a["position"] == "leaf"
    assert a["pem"].startswith("-----BEGIN CERTIFICATE-----")

def test_ec_certificate():
    a = observe(make_cert("ec.example.test", key="ec-p256")[0]).attributes
    assert a["signature_algorithm"] == {"name": "ecdsa-with-SHA256", "oid": "1.2.840.10045.4.3.2"}
    assert (a["public_key"]["algorithm"], a["public_key"]["size"], a["public_key"]["curve"]) == ("EC", 256, "secp256r1")

def test_pss_signature_names_its_hash():
    from cryptography.hazmat.primitives.asymmetric import padding
    cert, private = make_cert("pss.example.test")
    signed = x509.CertificateBuilder(
        issuer_name=cert.issuer, subject_name=cert.subject, public_key=cert.public_key(), serial_number=1,
        not_valid_before=cert.not_valid_before_utc, not_valid_after=cert.not_valid_after_utc,
    ).sign(private, hashes.SHA256(), rsa_padding=padding.PSS(padding.MGF1(hashes.SHA256()), 32))
    assert observe(signed).attributes["signature_algorithm"] == {
        "name": "rsassaPss-sha256", "oid": "1.2.840.113549.1.1.10", "hash": "sha256"}


@pytest.mark.parametrize("host, expected", [
    ("www.example.test", True), ("WWW.example.test", True), ("a.wild.test", True), ("a.b.wild.test", False),
    ("wild.test", False), ("cn.example.test", False), ("example.test", False), ("127.0.0.1", False)])
def test_host_is_looked_for_in_the_san_only(host, expected):
    cert, _ = make_cert("cn.example.test", sans=["www.Example.test", "*.wild.test"])
    assert matches_host(cert, host) is expected


def test_same_certificate_has_same_key_on_any_endpoint():
    cert, _ = make_cert("shared.example.test")
    one, two = observe(cert, "tls://a.example.test:443"), observe(cert, "smtp://b.example.test:25")
    assert one.key == two.key and one.target != two.target

def test_certificate_without_san_has_empty_list():
    assert observe(make_cert("nosan.example.test")[0]).attributes["san_dns"] == []

@pytest.mark.filterwarnings("ignore:DSA is deprecated")
def test_unsupported_public_key_type_raises_a_named_error():
    from cryptography.hazmat.primitives.asymmetric import x448
    from cbom.collectors.x509 import UnsupportedPublicKeyError, _public_key

    class FakeCert:
        def public_key(self):
            return x448.X448PrivateKey.generate().public_key()
    with pytest.raises(UnsupportedPublicKeyError, match="X448PublicKey"):
        _public_key(FakeCert())


def named_cert(*attributes, sans=()):
    """Self-signed certificate whose subject has exactly these (OID, value) attributes, in order."""
    cert, private = make_cert("unused", key="ec-p256")
    builder = x509.CertificateBuilder(
        issuer_name=x509.Name([]), subject_name=x509.Name([x509.NameAttribute(o, v) for o, v in attributes]),
        public_key=cert.public_key(), serial_number=1,
        not_valid_before=cert.not_valid_before_utc, not_valid_after=cert.not_valid_after_utc)
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    return builder.sign(private, hashes.SHA256())


@pytest.mark.parametrize("attributes,expected", [
    ([(OID.COMMON_NAME, "www.example.test")], "www.example.test"),
    ([(OID.ORGANIZATION_NAME, "x,CN=bank.example.test")], None),
    ([(OID.ORGANIZATION_NAME, "x,CN=bank.example.test"), (OID.COMMON_NAME, "a, b+c")], "a, b+c"),
    ([(OID.COMMON_NAME, "general"), (OID.COMMON_NAME, "specific")], "specific"),  # last RDN = most specific
    ([], None)])
def test_common_name_is_read_from_the_parsed_subject(attributes, expected):
    assert observe(named_cert(*attributes)).attributes["common_name"] == expected
