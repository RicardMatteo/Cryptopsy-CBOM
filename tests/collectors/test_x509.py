import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cbom.collectors.x509 import certificate_observation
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
