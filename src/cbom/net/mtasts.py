"""MTA-STS policy (RFC 8461) retrieval and parsing."""
from __future__ import annotations

import http.client
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

from cbom.core.scope import is_valid_host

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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """RFC 8461: redirects must not be followed; urllib then raises HTTPError 3xx."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# ProxyHandler({}) ignores environment proxies: the request goes only to the approved host.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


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
    (urllib's timeout there is per socket operation).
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
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    budget = timeout_s * DEADLINE_FACTOR
    started = clock()
    try:
        with _OPENER.open(url, timeout=timeout_s) as resp:
            if resp.status != 200:
                raise PolicyFetchError(f"HTTP {resp.status}")
            body = _read_bounded(resp, budget, clock, started)
    except urllib.error.HTTPError as exc:
        exc.close()
        raise PolicyFetchError(f"HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise PolicyFetchError(str(exc.reason)) from exc
    except http.client.HTTPException as exc:
        raise PolicyFetchError(f"{type(exc).__name__}: {exc}") from exc
    except (OSError, ValueError) as exc:
        raise PolicyFetchError(str(exc)) from exc
    if len(body) > MAX_POLICY_BYTES:
        raise PolicyFetchError("policy larger than 64 KiB")
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyFetchError("policy is not valid UTF-8") from exc
