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


PREAMBLES: dict[str, Callable[[socket.socket], bool]] = {
    "tls": lambda sock: True, "tls13": lambda sock: True, "tls12+13": lambda sock: True,
    "smtp": _smtp, "imap": _imap,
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
def serve(cert_pem: Path, key_pem: Path, mode: str = "tls", ecdsa: tuple[Path, Path] | None = None):
    """TLS server for an RSA certificate, and for an ECDSA one as well when `ecdsa` is given."""
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3 if mode == "tls13" else ssl.TLSVersion.TLSv1_2
    tls.maximum_version = ssl.TLSVersion.TLSv1_3 if mode in ("tls13", "tls12+13") else ssl.TLSVersion.TLSv1_2
    tls.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256" + (":ECDHE-ECDSA-AES128-GCM-SHA256" if ecdsa else ""))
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

    with Server(("127.0.0.1", 0), Handler) as server:
        state.port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield state
        finally:
            server.shutdown()
