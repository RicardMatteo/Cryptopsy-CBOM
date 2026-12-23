"""In-process fake SSH server on 127.0.0.1 replaying recorded bytes (no external network)."""
import socket
import struct
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field

CLIENT_READ_TIMEOUT_S = 10


@dataclass(frozen=True)
class Script:
    """What the server does on one accepted connection.

    send: bytes written as soon as the connection is accepted (one by one,
    `drip_s` apart, when drip_s is set). close_after_client_bytes: close once
    the client has sent that many bytes (0: right after sending); None: wait
    for the client to close. refuse: reset the connection at once.
    """

    send: bytes
    close_after_client_bytes: int | None = None
    refuse: bool = False
    drip_s: float | None = None


@dataclass
class LocalSsh:
    port: int
    received: list[bytes] = field(default_factory=list)


def _serve_one(conn: socket.socket, script: Script, sink: bytearray, stop: threading.Event) -> None:
    with conn:
        if script.refuse:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            return
        conn.settimeout(CLIENT_READ_TIMEOUT_S)
        try:
            if script.drip_s is None:
                conn.sendall(script.send)
            else:
                for i in range(len(script.send)):
                    if stop.is_set():
                        return
                    conn.sendall(script.send[i : i + 1])
                    time.sleep(script.drip_s)
            limit = script.close_after_client_bytes
            while limit is None or len(sink) < limit:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                sink += chunk
            # Close cleanly: FIN first, then drain what the client still sends.
            conn.shutdown(socket.SHUT_WR)
            while chunk := conn.recv(65536):
                sink += chunk
        except OSError:
            return


@contextmanager
def serve_ssh(scripts: Sequence[Script]) -> Iterator[LocalSsh]:
    """One script per accepted connection, in order; the last one repeats."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(0.1)
    local = LocalSsh(port=listener.getsockname()[1])
    sinks: list[bytearray] = []
    workers: list[threading.Thread] = []
    stop = threading.Event()

    def accept_loop() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            script = scripts[min(len(sinks), len(scripts) - 1)]
            sink = bytearray()
            sinks.append(sink)
            worker = threading.Thread(target=_serve_one, args=(conn, script, sink, stop), daemon=True)
            workers.append(worker)
            worker.start()

    acceptor = threading.Thread(target=accept_loop, daemon=True)
    acceptor.start()
    try:
        yield local
    finally:
        stop.set()
        acceptor.join(5)
        listener.close()
        for worker in workers:
            worker.join(5)
        local.received[:] = [bytes(s) for s in sinks]
