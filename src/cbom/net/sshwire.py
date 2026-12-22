"""SSH wire parsing and packet building, without any I/O.

Everything here works on bytes already read (or to be sent); the server's
bytes are untrusted, so every failure is an `SshWireError`, never another
exception type.
"""

from __future__ import annotations

import base64
import hashlib
import struct
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone

MAX_BANNER = 255
MAX_PRE_BANNER_LINES = 64
MAX_PACKET = 35000
MAX_NAME = 64
MAX_NAMES = 128

_SSH_MSG_KEXINIT = 20
_FOREVER = 0xFFFFFFFFFFFFFFFF

_LIST_FIELDS = (
    "kex",
    "host_key",
    "ciphers_c2s",
    "ciphers_s2c",
    "macs_c2s",
    "macs_s2c",
    "compression_c2s",
    "compression_s2c",
)

_CURVES = {
    "nistp256": "nistp256",
    "nistp384": "nistp384",
    "nistp521": "nistp521",
}


class SshWireError(ValueError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Banner:
    raw: str
    protocol_version: str
    software: str
    comments: str | None
    skipped_lines: int


@dataclass(frozen=True)
class KexInit:
    kex: tuple[str, ...]
    host_key: tuple[str, ...]
    ciphers_c2s: tuple[str, ...]
    ciphers_s2c: tuple[str, ...]
    macs_c2s: tuple[str, ...]
    macs_s2c: tuple[str, ...]
    compression_c2s: tuple[str, ...]
    compression_s2c: tuple[str, ...]
    first_kex_packet_follows: bool
    truncated: tuple[str, ...]


@dataclass(frozen=True)
class HostKey:
    type: str
    algorithm: str
    size: int | None
    curve: str | None
    fingerprint_sha256: str
    certificate: dict | None


def escape(raw: bytes) -> str:
    return "".join(chr(b) if 0x20 <= b < 0x7F else f"\\x{b:02x}" for b in raw)


def fingerprint(blob: bytes) -> str:
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


# --- identification string -------------------------------------------------


def split_identification(data: bytes) -> tuple[Banner, bytes] | None:
    skipped = 0
    pos = 0
    while True:
        end = data.find(b"\n", pos)
        if end < 0:
            # Incomplete line: too long already, or binary data, or just wait.
            pending = data[pos:]
            if len(pending) > MAX_BANNER + 1 or (
                pending and not pending.startswith(b"SSH-") and b"\x00" in pending
            ):
                raise SshWireError("no SSH identification string")
            if pending.startswith(b"SSH-") and len(pending) > MAX_BANNER + 1:
                raise SshWireError("no SSH identification string")
            return None
        line = data[pos:end]
        if line.endswith(b"\r"):
            line = line[:-1]
        if line.startswith(b"SSH-"):
            if len(line) > MAX_BANNER:
                raise SshWireError("no SSH identification string")
            return _banner(line, skipped), data[end + 1 :]
        if len(line) > MAX_BANNER or b"\x00" in line:
            raise SshWireError("no SSH identification string")
        skipped += 1
        if skipped > MAX_PRE_BANNER_LINES:
            raise SshWireError("no SSH identification string")
        pos = end + 1


def _banner(line: bytes, skipped: int) -> Banner:
    body = line[4:]
    version, dash, rest = body.partition(b"-")
    if not dash or not version or not rest:
        raise SshWireError("no SSH identification string")
    software, _, comments = rest.partition(b" ")
    return Banner(
        raw=escape(line),
        protocol_version=escape(version),
        software=escape(software),
        comments=escape(comments) if comments else None,
        skipped_lines=skipped,
    )


# --- binary packets --------------------------------------------------------


def split_packet(data: bytes) -> tuple[int, bytes, bytes] | None:
    if len(data) < 4:
        return None
    (length,) = struct.unpack(">I", data[:4])
    if length > MAX_PACKET or length < 12:
        raise SshWireError("invalid SSH packet length")
    if len(data) < 4 + length:
        return None
    padding = data[4]
    if padding < 4 or padding > length - 2:
        raise SshWireError("invalid SSH packet padding")
    payload = data[5 : 4 + length - padding]
    if not payload:
        raise SshWireError("empty SSH packet")
    return payload[0], payload, data[4 + length :]


def packet(payload: bytes) -> bytes:
    padding = 8 - ((len(payload) + 5) % 8)
    if padding < 4:
        padding += 8
    length = 1 + len(payload) + padding
    return struct.pack(">IB", length, padding) + payload + b"\x00" * padding


def _name_list(names: Sequence[str]) -> bytes:
    raw = ",".join(names).encode("ascii")
    return struct.pack(">I", len(raw)) + raw


def kexinit_payload(
    kex: Sequence[str],
    host_key: Sequence[str],
    ciphers: Sequence[str],
    macs: Sequence[str],
) -> bytes:
    out = bytes([_SSH_MSG_KEXINIT]) + b"\x00" * 16
    for names in (kex, host_key, ciphers, ciphers, macs, macs, ["none"], ["none"], [], []):
        out += _name_list(names)
    return out + b"\x00" + b"\x00\x00\x00\x00"


# --- reader ----------------------------------------------------------------


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise SshWireError("truncated SSH data")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def string(self) -> bytes:
        return self.take(self.u32())

    def mpint_bits(self) -> int:
        raw = self.string()
        return int.from_bytes(raw, "big").bit_length()

    def at_end(self) -> bool:
        return self.pos == len(self.data)


# --- KEXINIT ---------------------------------------------------------------


def _clean_names(raw: bytes) -> tuple[tuple[str, ...], bool]:
    if not raw:
        return (), False
    parts = raw.split(b",")
    cut = len(parts) > MAX_NAMES
    names = []
    for part in parts[:MAX_NAMES]:
        text = escape(part)
        if len(text) > MAX_NAME:
            text = text[:MAX_NAME] + "..."
        names.append(text)
    return tuple(names), cut


def parse_kexinit(payload: bytes) -> KexInit:
    r = _Reader(payload)
    if r.take(1) != bytes([_SSH_MSG_KEXINIT]):
        raise SshWireError("not an SSH_MSG_KEXINIT")
    r.take(16)
    lists: dict[str, tuple[str, ...]] = {}
    truncated: list[str] = []
    for field in _LIST_FIELDS:
        names, cut = _clean_names(r.string())
        lists[field] = names
        if cut:
            truncated.append(field)
    r.string()  # languages client to server
    r.string()  # languages server to client
    first = r.take(1)[0] != 0
    r.take(4)  # reserved
    return KexInit(
        first_kex_packet_follows=first,
        truncated=tuple(truncated),
        **lists,
    )


# --- host keys -------------------------------------------------------------

_PLAIN = {
    "ssh-rsa": "RSA",
    "ssh-dss": "DSA",
    "ssh-ed25519": "Ed25519",
    "ssh-ed448": "Ed448",
    "sk-ssh-ed25519@openssh.com": "Ed25519-SK",
}


def _key_fields(r: _Reader, type_: str) -> tuple[str, int | None, str | None]:
    """Read the type-specific fields of a key; returns algorithm, size, curve."""
    if type_ == "ssh-rsa":
        r.string()  # e
        return "RSA", r.mpint_bits(), None
    if type_ == "ssh-dss":
        bits = r.mpint_bits()  # p
        r.string()
        r.string()
        r.string()
        return "DSA", bits, None
    if type_ in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        r.string()
        if type_.startswith("sk-"):
            r.string()
        return _PLAIN[type_], None, None
    if type_ == "ssh-ed448":
        r.string()
        return "Ed448", None, None
    if type_.startswith("ecdsa-sha2-") or type_.startswith("sk-ecdsa-sha2-"):
        sk = type_.startswith("sk-")
        curve = r.string().decode("ascii", "replace")
        if curve not in _CURVES:
            raise SshWireError(f"unsupported curve {escape(curve.encode())[:MAX_NAME]}")
        point = r.string()
        if sk:
            r.string()
        expected = {"nistp256": 256, "nistp384": 384, "nistp521": 521}[curve]
        if not point or point[0] != 4 or len(point) != 1 + 2 * ((expected + 7) // 8):
            raise SshWireError("invalid ECDSA point")
        return ("ECDSA-SK" if sk else "ECDSA"), expected, curve
    raise SshWireError(f"unsupported key format {escape(type_.encode())[:MAX_NAME]}")


def _iso(value: int) -> str:
    if value == _FOREVER:
        return "forever"
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        raise SshWireError("invalid certificate validity") from None


def parse_host_key(blob: bytes) -> HostKey:
    r = _Reader(blob)
    type_ = r.string().decode("ascii", "replace")
    if type_.endswith("-cert-v01@openssh.com"):
        return _parse_certificate(blob, r, type_)
    algorithm, size, curve = _key_fields(r, type_)
    return HostKey(type_, algorithm, size, curve, fingerprint(blob), None)


def _parse_certificate(blob: bytes, r: _Reader, type_: str) -> HostKey:
    base = type_[: -len("-cert-v01@openssh.com")]
    base_type = {"ssh-rsa": "ssh-rsa", "ssh-dss": "ssh-dss"}.get(base, base)
    if base.startswith("sk-"):
        base_type = base + "@openssh.com"
    r.string()  # nonce
    key_start = r.pos
    algorithm, size, curve = _key_fields(r, base_type)
    key_fields = r.data[key_start : r.pos]
    # Fingerprint of the embedded key: re-encode as a plain public key blob.
    key_blob = struct.pack(">I", len(base_type)) + base_type.encode() + key_fields
    r.u64()  # serial
    r.u32()  # type
    r.string()  # key id
    packed = _Reader(r.string())
    principals = []
    while not packed.at_end():
        principals.append(escape(packed.string())[:MAX_NAME])
        if len(principals) >= MAX_NAMES:
            break
    valid_after = _iso(r.u64())
    valid_before = _iso(r.u64())
    r.string()  # critical options
    r.string()  # extensions
    r.string()  # reserved
    ca_blob = r.string()
    return HostKey(
        type_,
        algorithm,
        size,
        curve,
        # ssh-keygen -l on a certificate prints the embedded key's fingerprint
        # (checked against fingerprints.txt), so the top level follows it.
        fingerprint(key_blob),
        {
            "key": {
                "type": base_type,
                "algorithm": algorithm,
                "size": size,
                "curve": curve,
                "fingerprint_sha256": fingerprint(key_blob),
            },
            "ca_fingerprint_sha256": fingerprint(ca_blob),
            "principals": principals,
            "valid_after": valid_after,
            "valid_before": valid_before,
        },
    )
