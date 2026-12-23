"""Turn an X.509 certificate into a CERTIFICATE observation."""
import ipaddress
from datetime import datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID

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
    if oid == SignatureAlgorithmOID.RSASSA_PSS:  # the only OID here that leaves the hash to its parameters
        try:
            digest = cert.signature_hash_algorithm.name
        except (UnsupportedAlgorithm, ValueError):
            pass  # hash unknown: the bare name claims nothing about it
        else:
            return {"name": f"{name}-{digest}", "oid": oid.dotted_string, "hash": digest}
    return {"name": name, "oid": oid.dotted_string}


def _san(cert: x509.Certificate, name_type: type[x509.GeneralName]) -> list:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []
    return san.value.get_values_for_type(name_type)


def san_dns(cert: x509.Certificate) -> list[str]:
    return _san(cert, x509.DNSName)


def matches_host(cert: x509.Certificate, host: str) -> bool:
    """Whether a client asking for `host` finds it in the certificate (RFC 9525 sections 6.3 and 6.4): only the
    SAN counts, never the CN, and a wildcard stands for exactly the leftmost label."""
    try:
        return ipaddress.ip_address(host) in _san(cert, x509.IPAddress)
    except ValueError:
        pass
    host = host.lower()
    parent = host.partition(".")[2]
    accepted = {host, f"*.{parent}"} if parent else {host}
    return any(name.lower() in accepted for name in san_dns(cert))


def is_self_signed(cert: x509.Certificate) -> bool:
    try:
        cert.verify_directly_issued_by(cert)
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
        return False
    return True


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
        "san_dns": san_dns(cert),
        "signature_algorithm": _signature_algorithm(cert),
        "public_key": _public_key(cert),
        "position": position,
        "pem": cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
    }
    return Observation(kind=AssetKind.CERTIFICATE,
                       key=f"cert:sha256:{cert.fingerprint(hashes.SHA256()).hex()}",
                       target=target, source=source, method=Method.DETECTED,
                       observed_at=observed_at, attributes=attributes)
