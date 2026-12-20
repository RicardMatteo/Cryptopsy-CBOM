"""Local HTTPS server on 127.0.0.1 whose raw answer is written by the test."""
import socketserver
import ssl
import threading
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field


@dataclass
class HttpsServer:
    port: int = 0
    connections: int = 0
    server_names: list[str | None] = field(default_factory=list)
    requests: list[bytes] = field(default_factory=list)


@contextmanager
def serve_https(cert_pem, key_pem, answer: Callable[[ssl.SSLSocket], None]):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert_pem, key_pem)
    state = HttpsServer()
    tls.sni_callback = lambda sock, name, ctx: state.server_names.append(name)

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            state.connections += 1
            try:
                with tls.wrap_socket(self.request, server_side=True) as sock:
                    request = b""
                    while not request.endswith(b"\r\n\r\n"):
                        data = sock.recv(4096)
                        if not data:
                            return
                        request += data
                    state.requests.append(request)
                    answer(sock)
            except OSError:
                pass

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True

    with Server(("127.0.0.1", 0), Handler) as server:
        state.port = server.server_address[1]
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        try:
            yield state
        finally:
            server.shutdown()
