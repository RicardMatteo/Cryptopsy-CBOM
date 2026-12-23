"""Minimal unauthenticated SSH client: identification, KEXINIT, one host key.

The only code that opens SSH sockets. A connection sends at most the
identification string `SSH-2.0-cbom`, one SSH_MSG_KEXINIT (20) and one
key-exchange init (30), reads the server's reply (31) and closes: never
NEWKEYS (21), a service request (5) or any message >= 50. The host key is
taken from the reply as sent; its signature is not checked, as nothing is
authenticated or trusted.

Server bytes are untrusted: everything goes through the `sshwire` caps,
every read has `timeout_s` and the whole connection a deadline of
`4 * timeout_s` (a server dripping one byte per read never holds us).
Only `ConnectFailed` and `SshWireError` escape.
"""

from __future__ import annotations

import secrets
import socket
import struct
import time
from collections.abc import Sequence
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519

from cbom.net.sshwire import (
    MAX_NAME,
    Banner,
    HostKey,
    KexInit,
    SshWireError,
    escape,
    kexinit_payload,
    packet,
    parse_host_key,
    parse_kexinit,
    split_identification,
    split_packet,
)

CLIENT_ID = b"SSH-2.0-cbom\r\n"
DEADLINE_FACTOR = 4

# Client preference order; fixed groups only, no group exchange.
SUPPORTED_KEX: tuple[str, ...] = (
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group1-sha1",
)

_MSG_DISCONNECT = 1
_MSG_IGNORE = 2
_MSG_UNIMPLEMENTED = 3
_MSG_DEBUG = 4
_MSG_KEXINIT = 20
_MSG_KEX_INIT = 30  # SSH_MSG_KEXDH_INIT and SSH_MSG_KEX_ECDH_INIT
_MSG_KEX_REPLY = 31
_SKIPPED = (_MSG_IGNORE, _MSG_UNIMPLEMENTED, _MSG_DEBUG)
_MAX_DESCRIPTION = 2 * MAX_NAME

# RFC 2409 §6.2 (Oakley group 2) and RFC 3526 §3 and §5 (groups 14 and 16).
_P1 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
    16,
)
_P14 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
_P16 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7"
    "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6"
    "287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9"
    "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF",
    16,
)
_DH_GROUPS = {
    "diffie-hellman-group1-sha1": _P1,
    "diffie-hellman-group14-sha1": _P14,
    "diffie-hellman-group14-sha256": _P14,
    "diffie-hellman-group16-sha512": _P16,
}
_CURVES = {
    "ecdh-sha2-nistp256": ec.SECP256R1,
    "ecdh-sha2-nistp384": ec.SECP384R1,
    "ecdh-sha2-nistp521": ec.SECP521R1,
}


class ConnectFailed(OSError):
    """The TCP connection was never established (the only retried failure)."""


@dataclass(frozen=True)
class Hello:
    banner: Banner
    kexinit: KexInit | None
    kexinit_error: str | None


# --- connection ------------------------------------------------------------


class _Connection:
    def __init__(self, address: str, port: int, timeout_s: float) -> None:
        self.timeout_s = timeout_s
        self.deadline = time.monotonic() + DEADLINE_FACTOR * timeout_s
        try:
            self.sock = socket.create_connection((address, port), timeout_s)
        except OSError as exc:
            raise ConnectFailed(str(exc) or type(exc).__name__) from exc
        self.buf = b""

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def send(self, data: bytes) -> None:
        try:
            self.sock.settimeout(self._remaining())
            self.sock.sendall(data)
        except TimeoutError:
            raise SshWireError("timed out") from None
        except OSError:
            raise SshWireError("server closed the connection") from None

    def _remaining(self) -> float:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise SshWireError("timed out")
        return min(self.timeout_s, remaining)

    def _more(self) -> None:
        try:
            self.sock.settimeout(self._remaining())
            chunk = self.sock.recv(65536)
        except TimeoutError:
            raise SshWireError("timed out") from None
        except OSError:
            raise SshWireError("server closed the connection") from None
        if not chunk:
            raise SshWireError("server closed the connection")
        self.buf += chunk

    def identification(self) -> Banner:
        while True:
            split = split_identification(self.buf)
            if split is not None:
                banner, self.buf = split
                return banner
            self._more()

    def message(self) -> tuple[int, bytes]:
        """Next message other than ignore, debug or unimplemented; disconnect raises."""
        while True:
            split = split_packet(self.buf)
            if split is None:
                self._more()
                continue
            mtype, payload, self.buf = split
            if mtype == _MSG_DISCONNECT:
                raise SshWireError(_disconnect_reason(payload))
            if mtype not in _SKIPPED:
                return mtype, payload

    def kexinit(self) -> KexInit:
        mtype, payload = self.message()
        if mtype != _MSG_KEXINIT:
            raise SshWireError(f"unexpected SSH message {mtype}")
        return parse_kexinit(payload)


def _disconnect_reason(payload: bytes) -> str:
    if len(payload) >= 9:
        (n,) = struct.unpack(">I", payload[5:9])
        description = payload[9 : 9 + min(n, _MAX_DESCRIPTION)]
        if description:
            return "server disconnected: " + escape(description)
    return "server disconnected"


# --- public functions -------------------------------------------------------


def hello(address: str, port: int, timeout_s: float) -> Hello:
    """Identification string and server KEXINIT; the client sends only its identification."""
    conn = _Connection(address, port, timeout_s)
    try:
        try:
            conn.send(CLIENT_ID)
            banner = conn.identification()
        except SshWireError as exc:
            if exc.reason == "timed out":
                raise SshWireError("timed out before SSH identification string") from None
            if exc.reason == "server closed the connection":
                raise SshWireError("no SSH identification string") from None
            raise
        try:
            return Hello(banner, conn.kexinit(), None)
        except SshWireError as exc:
            return Hello(banner, None, exc.reason)
    finally:
        conn.close()


def fetch_host_key(
    address: str, port: int, key_type: str, server_kex: Sequence[str], timeout_s: float
) -> tuple[HostKey, str]:
    """The server's host key of `key_type`, and the key exchange used to get it."""
    if _choose_kex(server_kex) is None:
        raise SshWireError("no common key exchange method")
    conn = _Connection(address, port, timeout_s)
    try:
        conn.send(CLIENT_ID)
        conn.identification()
        server = conn.kexinit()
        kex = _choose_kex(server.kex)
        if kex is None:
            raise SshWireError("no common key exchange method")
        ciphers = _firsts(server.ciphers_c2s, server.ciphers_s2c)
        macs = _firsts(server.macs_c2s, server.macs_s2c)
        conn.send(packet(kexinit_payload([kex], [key_type], ciphers, macs)))
        conn.send(packet(bytes([_MSG_KEX_INIT]) + _string(_ephemeral(kex))))
        while True:
            mtype, payload = conn.message()
            if mtype == _MSG_KEX_REPLY:
                return parse_host_key(_host_key_blob(payload)), kex
            if mtype != _MSG_KEXINIT:  # a repeated KEXINIT is harmless
                raise SshWireError(f"unexpected SSH message {mtype}")
    finally:
        conn.close()


# --- helpers ---------------------------------------------------------------


def _choose_kex(server_kex: Sequence[str]) -> str | None:
    offered = set(server_kex)
    return next((k for k in SUPPORTED_KEX if k in offered), None)


def _firsts(c2s: Sequence[str], s2c: Sequence[str]) -> list[str]:
    """The server's first entry each way: offering them leaves it no reason to drop us."""
    out: list[str] = []
    for names in (c2s, s2c):
        if names and names[0] not in out:
            out.append(names[0])
    return out


def _string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _mpint(value: int) -> bytes:
    return value.to_bytes(value.bit_length() // 8 + 1, "big")


def _ephemeral(kex: str) -> bytes:
    """The client's public value for message 30; the private half is thrown away."""
    if kex.startswith("curve25519-sha256"):
        return x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
    if kex in _CURVES:
        public = ec.generate_private_key(_CURVES[kex]()).public_key()
        return public.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    p = _DH_GROUPS[kex]
    while True:
        e = pow(2, secrets.randbits(512) | 1, p)
        if 1 < e < p - 1:
            return _mpint(e)


def _host_key_blob(payload: bytes) -> bytes:
    """K_S, the first string of SSH_MSG_KEXDH_REPLY / SSH_MSG_KEX_ECDH_REPLY."""
    if len(payload) < 5:
        raise SshWireError("truncated SSH data")
    (n,) = struct.unpack(">I", payload[1:5])
    if n == 0 or 5 + n > len(payload):
        raise SshWireError("truncated SSH data")
    return payload[5 : 5 + n]
