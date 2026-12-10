from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID


def make_cert(cn: str, sans: Sequence[str] = (), key: str = "rsa2048"):
    """Self-signed SHA-256 certificate, valid from now - 1 day to now + 90 days."""
    if key == "rsa2048":
        private = rsa.generate_private_key(65537, 2048)
    elif key == "ec-p256":
        private = ec.generate_private_key(ec.SECP256R1())
    else:
        raise ValueError(f"unknown key type: {key}")
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(UTC)
    builder = (x509.CertificateBuilder()
               .subject_name(name).issuer_name(name)
               .public_key(private.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=1))
               .not_valid_after(now + timedelta(days=90)))
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    return builder.sign(private, hashes.SHA256()), private


def write_pem(directory: Path, cert, key) -> tuple[Path, Path]:
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    return cert_path, key_path


def make_leaf_pem(directory: Path, cn: str = "localhost") -> tuple[Path, Path]:
    """Self-signed leaf for `cn` written as PEM files in `directory`; returns (cert, key) paths."""
    return write_pem(directory, *make_cert(cn, sans=[cn]))
