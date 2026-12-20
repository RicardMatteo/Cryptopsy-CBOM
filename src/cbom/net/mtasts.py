"""MTA-STS policy (RFC 8461) retrieval and parsing."""
from __future__ import annotations

import http.client
import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass

from cbom import __version__
from cbom.core.scope import is_valid_host
from cbom.net.resolve import NameResolutionError, resolve_absolute

_PORT = 443
_PATH = "/.well-known/mta-sts.txt"
MAX_POLICY_BYTES = 65536
_CHUNK = 4096
DEADLINE_FACTOR = 3
_MODES = {"enforce", "testing", "none"}


@dataclass(frozen=True)
class MtaStsPolicy:
    mode: str
    mx: tuple[str, ...]
    max_age: int | None


class PolicyFetchError(Exception):
    pass


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to addresses resolved beforehand; `host` stays the name for SNI, certificate and Host header.

    Unlike urllib, http.client knows neither environment proxies nor redirects (RFC 8461 forbids them).
    """

    def __init__(self, host: str, port: int, addresses: tuple[str, ...], timeout_s: float):
        super().__init__(host, port, timeout=timeout_s, context=ssl.create_default_context())
        self._addresses = addresses

    def connect(self) -> None:
        sock = self._open()
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise

    def _open(self) -> socket.socket:
        for index, address in enumerate(self._addresses, 1):
            try:
                return socket.create_connection((address, self.port), self.timeout)
            except OSError:
                if index == len(self._addresses):
                    raise
        raise OSError("no address")


def parse_mta_sts_policy(text: str) -> MtaStsPolicy:
    mode: str | None = None
    version: str | None = None
    mx: list[str] = []
    max_age: int | None = None
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip().lower(), value.strip()
        if key == "version":
            version = value
        elif key == "mode":
            mode = value
        elif key == "mx":
            mx.append(value)
        elif key == "max_age":
            try:
                max_age = int(value)
            except ValueError:
                max_age = None
    if version != "STSv1":
        raise ValueError(f"unsupported MTA-STS version: {version!r}")
    if mode not in _MODES:
        raise ValueError(f"invalid MTA-STS mode: {mode!r}")
    return MtaStsPolicy(mode=mode, mx=tuple(mx), max_age=max_age)


def _read_bounded(resp, budget: float, clock: Callable[[], float], started: float | None = None) -> bytes:
    """Read the body (at most MAX_POLICY_BYTES + 1) within `budget` seconds of `started`.

    `read1` returns after one underlying read, so the deadline is checked between every
    packet. Limit: the deadline is not enforced while response headers are still arriving
    (the timeout there is per socket operation).
    """
    started = clock() if started is None else started
    body = b""
    while len(body) <= MAX_POLICY_BYTES:
        chunk = resp.read1(min(_CHUNK, MAX_POLICY_BYTES + 1 - len(body)))
        if not chunk:
            missing = getattr(resp, "length", None)     # what Content-Length still announced
            if missing:
                raise PolicyFetchError(f"truncated policy: {missing} bytes missing")
            break
        body += chunk
        if clock() - started > budget:
            raise PolicyFetchError(f"policy fetch exceeded {budget:g} s")
    return body


def fetch_mta_sts_policy(domain: str, timeout_s: float,
                         clock: Callable[[], float] = time.monotonic) -> str:
    if not is_valid_host(domain):
        raise PolicyFetchError("invalid domain")
    host = f"mta-sts.{domain}"
    budget = timeout_s * DEADLINE_FACTOR
    started = clock()
    conn = None
    try:
        conn = _PinnedHTTPSConnection(host, _PORT, resolve_absolute(host), timeout_s)
        conn.request("GET", _PATH, headers={"User-Agent": f"cbom/{__version__}", "Connection": "close"})
        with conn.getresponse() as resp:
            if resp.status != 200:
                raise PolicyFetchError(f"HTTP {resp.status}")
            body = _read_bounded(resp, budget, clock, started)
    except NameResolutionError as exc:
        raise PolicyFetchError(f"DNS resolution failed: {exc}") from exc
    except http.client.HTTPException as exc:
        raise PolicyFetchError(f"{type(exc).__name__}: {exc}") from exc
    except (OSError, ValueError) as exc:
        raise PolicyFetchError(str(exc) or type(exc).__name__) from exc
    finally:
        if conn is not None:
            conn.close()
    if len(body) > MAX_POLICY_BYTES:
        raise PolicyFetchError("policy larger than 64 KiB")
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyFetchError("policy is not valid UTF-8") from exc
