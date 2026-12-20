"""Turn an X.509 certificate into a CERTIFICATE observation."""
from datetime import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

from cbom.core.model import AssetKind, Method, Observation


class UnsupportedPublicKeyError(ValueError):
    def __init__(self, key_type: str):
        super().__init__(f"unsupported public key type: {key_type}")
        self.key_type = key_type


def _sha256_hex(data: bytes) -> str:
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize().hex()


def _public_key(cert: x509.Certificate) -> dict:
    key = cert.public_key()
    curve = None
    if isinstance(key, rsa.RSAPublicKey):
        algorithm, size = "RSA", key.key_size
    elif isinstance(key, ec.EllipticCurvePublicKey):
        algorithm, size, curve = "EC", key.curve.key_size, key.curve.name
    elif isinstance(key, ed25519.Ed25519PublicKey):
        algorithm, size = "Ed25519", 256
    elif isinstance(key, ed448.Ed448PublicKey):
        algorithm, size = "Ed448", 456
    elif isinstance(key, dsa.DSAPublicKey):
        algorithm, size = "DSA", key.key_size
    else:
        raise UnsupportedPublicKeyError(type(key).__name__)
    spki = key.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"algorithm": algorithm, "size": size, "curve": curve,
            "spki_sha256": _sha256_hex(spki)}


def _signature_algorithm(cert: x509.Certificate) -> dict:
    oid = cert.signature_algorithm_oid
    name = getattr(oid, "_name", None)
    if not name or name == "Unknown OID":
        name = oid.dotted_string
    return {"name": name, "oid": oid.dotted_string}


def _san_dns(cert: x509.Certificate) -> list[str]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []
    return san.value.get_values_for_type(x509.DNSName)


def _common_name(cert: x509.Certificate) -> str | None:
    """Most specific CN of the parsed subject: a "CN=" inside another attribute's value is never one."""
    names = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME) if isinstance(a.value, str)]
    return names[-1] if names else None


def certificate_observation(cert: x509.Certificate, *, target: str, source: str,
                            position: str, observed_at: datetime) -> Observation:
    attributes = {
        "subject": cert.subject.rfc4514_string(),
        "common_name": _common_name(cert),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "x"),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "san_dns": _san_dns(cert),
        "signature_algorithm": _signature_algorithm(cert),
        "public_key": _public_key(cert),
        "position": position,
        "pem": cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
    }
    return Observation(kind=AssetKind.CERTIFICATE,
                       key=f"cert:sha256:{cert.fingerprint(hashes.SHA256()).hex()}",
                       target=target, source=source, method=Method.DETECTED,
                       observed_at=observed_at, attributes=attributes)
