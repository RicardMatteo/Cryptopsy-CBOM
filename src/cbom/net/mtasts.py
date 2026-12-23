"""MTA-STS policy (RFC 8461) retrieval and parsing."""
from __future__ import annotations

import http.client
import re
import socket
import ssl
import time
from dataclasses import dataclass

from cbom import __version__
from cbom.core.scope import is_valid_host
from cbom.net.resolve import NameResolutionError, resolve_absolute

_PORT = 443
_PATH = "/.well-known/mta-sts.txt"
MAX_POLICY_BYTES = 65536
DEADLINE_FACTOR = 3
_MODES = {"enforce", "testing", "none"}
_MAX_AGE = re.compile(r"[0-9]{1,10}")  # RFC 8461 section 3.2


@dataclass(frozen=True)
class MtaStsPolicy:
    mode: str
    mx: tuple[str, ...]
    max_age: int


@dataclass(frozen=True)
class FetchedPolicy:
    text: str
    framed: bool  # False: neither Content-Length nor chunks, so a cut answer looks like a whole one


class PolicyFetchError(Exception):
    pass


class _Deadline:
    """Time left for the whole exchange, handed out as the timeout of each socket operation."""

    def __init__(self, timeout_s: float):
        self._timeout_s, self._budget = timeout_s, timeout_s * DEADLINE_FACTOR
        self._end = time.monotonic() + self._budget

    def next_timeout(self) -> float:
        left = self._end - time.monotonic()
        if left <= 0:
            raise PolicyFetchError(f"policy fetch exceeded {self._budget:g} s")
        return min(self._timeout_s, left)


class _DeadlineSocket(ssl.SSLSocket):
    """Checks the deadline before every read and write, so a server sending byte by byte
    (status line, headers or body) cannot outlive it. No thread needed."""

    deadline: _Deadline | None = None

    def recv_into(self, *args, **kwargs):
        if self.deadline is not None:
            self.settimeout(self.deadline.next_timeout())
        return super().recv_into(*args, **kwargs)

    def send(self, *args, **kwargs):
        if self.deadline is not None:
            self.settimeout(self.deadline.next_timeout())
        return super().send(*args, **kwargs)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to addresses resolved beforehand; `host` stays the name for SNI, certificate and Host header.

    Unlike urllib, http.client knows neither environment proxies nor redirects (RFC 8461 forbids them).
    """

    def __init__(self, host: str, port: int, addresses: tuple[str, ...], deadline: _Deadline):
        context = ssl.create_default_context()
        context.sslsocket_class = _DeadlineSocket
        super().__init__(host, port, context=context)
        self._addresses, self._deadline = addresses, deadline

    def connect(self) -> None:
        sock = self._open()
        try:
            sock.settimeout(self._deadline.next_timeout())  # bounds the handshake as a whole
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise
        self.sock.deadline = self._deadline

    def _open(self) -> socket.socket:
        error: OSError | None = None
        for address in self._addresses:
            try:
                return socket.create_connection((address, self.port), self._deadline.next_timeout())
            except OSError as exc:
                error = exc
        raise error or OSError("no address")


def parse_mta_sts_policy(text: str) -> MtaStsPolicy:
    fields: dict[str, str] = {}
    mx: list[str] = []
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip().lower(), value.strip()
        if key == "mx":
            mx.append(value)
        else:
            fields.setdefault(key, value)  # RFC 8461 section 3.2: only the first of duplicate fields counts
    version, mode, max_age = (fields.get(key) for key in ("version", "mode", "max_age"))
    if version != "STSv1":
        raise ValueError(f"unsupported MTA-STS version: {version!r}")
    if mode not in _MODES:
        raise ValueError(f"invalid MTA-STS mode: {mode!r}")
    if max_age is None or not _MAX_AGE.fullmatch(max_age):  # mandatory; also the sign of an answer cut by a connection close
        raise ValueError("missing or invalid max_age")
    return MtaStsPolicy(mode=mode, mx=tuple(mx), max_age=int(max_age))


def _read_body(resp: http.client.HTTPResponse) -> bytes:
    """At most MAX_POLICY_BYTES + 1 bytes; a body shorter than its Content-Length is refused."""
    body = resp.read(MAX_POLICY_BYTES + 1)
    if resp.length and len(body) <= MAX_POLICY_BYTES:  # what Content-Length still announced
        raise PolicyFetchError(f"truncated policy: {resp.length} bytes missing")
    return body


def fetch_mta_sts_policy(domain: str, timeout_s: float, *, allow_private: bool = False) -> FetchedPolicy:
    """Policy text of an approved domain. `timeout_s` bounds each network operation and
    DEADLINE_FACTOR times that the whole exchange. The system resolver cannot be interrupted:
    it keeps its own time limit, and what it used is deducted from the deadline."""
    if not is_valid_host(domain):
        raise PolicyFetchError("invalid domain")
    host = f"mta-sts.{domain}"
    deadline = _Deadline(timeout_s)
    conn = None
    try:
        addresses = resolve_absolute(host, allow_private=allow_private)
        conn = _PinnedHTTPSConnection(host, _PORT, addresses, deadline)
        conn.request("GET", _PATH, headers={"User-Agent": f"cbom/{__version__}", "Connection": "close"})
        with conn.getresponse() as resp:
            if resp.status != 200:
                raise PolicyFetchError(f"HTTP {resp.status}")
            framed = resp.chunked or resp.length is not None  # before reading, which changes `length`
            body = _read_body(resp)
    except NameResolutionError as exc:
        raise PolicyFetchError(exc.cause) from exc
    except http.client.HTTPException as exc:
        raise PolicyFetchError(f"{type(exc).__name__}: {exc}") from exc
    except TimeoutError as exc:
        deadline.next_timeout()  # raises the deadline error if that is what ran out
        raise PolicyFetchError("timed out") from exc
    except (OSError, ValueError) as exc:
        raise PolicyFetchError(str(exc) or type(exc).__name__) from exc
    finally:
        if conn is not None:
            conn.close()
    if len(body) > MAX_POLICY_BYTES:
        raise PolicyFetchError("policy larger than 64 KiB")
    try:
        return FetchedPolicy(body.decode("utf-8"), framed)
    except UnicodeDecodeError as exc:
        raise PolicyFetchError("policy is not valid UTF-8") from exc
