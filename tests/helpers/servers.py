"""Local TLS servers on 127.0.0.1 for collector tests (no external network)."""
import socket
import socketserver
import ssl
import threading
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

SILENT_TIMEOUT_S = 3


def _readline(sock: socket.socket) -> bytes:
    data = b""
    while not data.endswith(b"\n"):
        chunk = sock.recv(1)
        if not chunk:
            break
        data += chunk
    return data


def _smtp(sock: socket.socket) -> bool:
    sock.sendall(b"220 localhost ESMTP\r\n")
    _readline(sock)  # EHLO
    sock.sendall(b"250-localhost\r\n250 STARTTLS\r\n")
    _readline(sock)  # STARTTLS
    sock.sendall(b"220 Ready\r\n")
    return True


def _imap(sock: socket.socket) -> bool:
    sock.sendall(b"* OK IMAP4rev1 ready\r\n")
    _readline(sock)  # . STARTTLS
    sock.sendall(b". OK Begin TLS\r\n")
    return True


def _smtp_plain(sock: socket.socket) -> bool:
    sock.sendall(b"220 localhost ESMTP\r\n")
    _readline(sock)  # EHLO
    sock.sendall(b"250 localhost\r\n")
    return False


def _silent(sock: socket.socket) -> bool:
    sock.settimeout(SILENT_TIMEOUT_S)
    while sock.recv(1024):
        pass
    return False


def _mute_tls13(sock: socket.socket) -> bool:
    """Never answers a client that offers TLS 1.3 (supported_versions holds 0x0304); normal otherwise."""
    hello = sock.recv(16384, socket.MSG_PEEK)
    versions = hello.find(b"\x00\x2b\x00")  # extension 43
    return b"\x03\x04" not in hello[versions + 4:versions + 16] or versions < 0 or _silent(sock)


def _offers_only_pq_groups(hello: bytes) -> bool:
    at = 5 + 4 + 2 + 32  # record header, handshake header, version, random
    at += 1 + hello[at]  # session id
    at += 2 + int.from_bytes(hello[at:at + 2], "big")  # cipher suites
    at += 1 + hello[at] + 2  # compression methods, length of the extensions
    while at < len(hello):
        kind, size = (int.from_bytes(hello[i:i + 2], "big") for i in (at, at + 2))
        if kind == 10:  # supported_groups; ML-KEM is 0x02xx alone, 0x11xx in a hybrid
            return set(hello[at + 6:at + 4 + size:2]) <= {0x02, 0x11}
        at += 4 + size
    return False


def _mute_pq(sock: socket.socket) -> bool:
    """Never answers a client that offers nothing but post-quantum groups; normal otherwise."""
    return not _offers_only_pq_groups(sock.recv(16384, socket.MSG_PEEK)) or _silent(sock)


PREAMBLES: dict[str, Callable[[socket.socket], bool]] = {
    "tls": lambda sock: True, "tls13": lambda sock: True, "tls12+13": lambda sock: True,
    "tls13-mute": _mute_tls13, "pq-mute": _mute_pq, "pq-refused": lambda sock: True, "smtp": _smtp, "imap": _imap,
    "smtp-plain": _smtp_plain, "silent": _silent}


@dataclass
class LocalServer:
    port: int
    connections: int = 0
    server_names: list[str | None] = field(default_factory=list)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def serve(cert_pem: Path, key_pem: Path, mode: str = "tls", ecdsa: tuple[Path, Path] | None = None,
          dh_params: Path | None = None, address: str = "127.0.0.1"):
    """TLS server for an RSA certificate, and for an ECDSA one as well when `ecdsa` is given. With `dh_params`,
    it also accepts a DHE suite with these parameters, whatever their size."""
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3 if mode == "tls13" else ssl.TLSVersion.TLSv1_2
    tls.maximum_version = (ssl.TLSVersion.TLSv1_3 if mode in ("tls13", "tls12+13", "pq-mute", "pq-refused")
                           else ssl.TLSVersion.TLSv1_2)
    if mode == "pq-refused":
        tls.set_ecdh_curve("prime256v1")  # the only group
    tls.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256" + (":ECDHE-ECDSA-AES128-GCM-SHA256" if ecdsa else ""))
    if dh_params:
        tls.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0")
        tls.load_dh_params(dh_params)
    tls.load_cert_chain(cert_pem, key_pem)
    if ecdsa:
        tls.load_cert_chain(*ecdsa)
    preamble = PREAMBLES[mode]
    lock = threading.Lock()
    state = LocalServer(port=0)
    tls.sni_callback = lambda sock, name, ctx: state.server_names.append(name)

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with lock:
                state.connections += 1
            try:
                if preamble(self.request):
                    tls.wrap_socket(self.request, server_side=True).recv(1)
            except (OSError, ssl.SSLError):
                pass

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True

    with Server((address, 0), Handler) as server:
        state.port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield state
        finally:
            server.shutdown()
