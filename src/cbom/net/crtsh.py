"""crt.sh Certificate Transparency client, with an injectable HTTP getter for offline tests."""
import http.client
import json
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import quote

from cbom import __version__
from cbom.core.scope import in_scope, normalize_host


@dataclass(frozen=True)
class HttpResponse:
    status: int  # 0 = network failure
    body: bytes = b""
    error: str | None = None


HttpGet = Callable[[str, float], HttpResponse]


def urllib_get(url: str, timeout_s: float) -> HttpResponse:
    request = urllib.request.Request(url, headers={"User-Agent": f"cbom/{__version__}"})
    try:
        with urllib.request.urlopen(request, timeout=timeout_s) as response:
            return HttpResponse(response.status, response.read())
    except urllib.error.HTTPError as exc:
        return HttpResponse(exc.code, error=str(exc))
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
        reason = getattr(exc, "reason", None) or exc
        return HttpResponse(0, error=str(reason) or type(exc).__name__)


_NAME_CHARS = re.compile(r"[a-z0-9.*-]+")


@dataclass(frozen=True)
class CtResult:
    names: frozenset[str]
    error: str | None


def parse_ct_json(body: bytes, domain: str) -> frozenset[str]:
    """Names from a crt.sh answer, normalised and restricted to `domain` and its subdomains.

    Wildcards such as `*.domain` are kept; `discover` handles them.
    Raises ValueError if the body is not a JSON array.
    """
    entries = json.loads(body)
    if not isinstance(entries, list):
        raise ValueError("crt.sh answer is not a JSON array")
    names: set[str] = set()
    for entry in entries:
        value = entry.get("name_value", "") if isinstance(entry, dict) else ""
        for raw in str(value).split("\n"):
            name = normalize_host(raw)
            if name and _NAME_CHARS.fullmatch(name) and in_scope(name, [domain]):
                names.add(name)
    return frozenset(names)


def _retryable(status: int) -> bool:
    return status == 0 or status == 429 or status >= 500


def fetch_ct_names(
    domain: str,
    *,
    http_get: HttpGet = urllib_get,
    retries: int = 2,
    backoff_s: float = 10.0,
    timeout_s: float = 60.0,
    sleep: Callable[[float], None] = time.sleep,
) -> CtResult:
    url = f"https://crt.sh/?q=%25.{quote(domain)}&output=json"
    for attempt in range(retries + 1):
        response = http_get(url, timeout_s)
        if response.status == 200:
            try:
                return CtResult(parse_ct_json(response.body, domain), None)
            except ValueError:  # includes json.JSONDecodeError
                return CtResult(frozenset(), "crt.sh returned invalid JSON")
        failure = response.error if response.status == 0 else f"HTTP {response.status}"
        if not _retryable(response.status):
            return CtResult(frozenset(), f"crt.sh unavailable: {failure}")
        if attempt == retries:
            return CtResult(frozenset(), f"crt.sh unavailable: {failure or 'network error'}")
        sleep(backoff_s * (attempt + 1))
    raise AssertionError("unreachable")
