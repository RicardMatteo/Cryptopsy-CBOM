"""Targets file parsing and scope enforcement for active scanning."""
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import cache

from publicsuffixlist import PublicSuffixList

_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")


def normalize_host(host: str) -> str:
    """Canonical form of a host or domain: trimmed, lowercase, no trailing dot."""
    return host.strip().lower().rstrip(".")


def is_valid_host(host: str) -> bool:
    return bool(host) and all(_LABEL.fullmatch(label) for label in host.split("."))


@cache
def _public_suffixes() -> PublicSuffixList:
    return PublicSuffixList()


def is_public_suffix(domain: str) -> bool:
    """Whether anyone can own a name under `domain` (com, gouv.fr, github.io; any single label, but localhost):
    as a scope, it would approve hosts that have nothing to do with each other."""
    return domain != "localhost" and _public_suffixes().publicsuffix(domain) == domain


@dataclass(frozen=True, order=True)
class Target:
    kind: str
    host: str
    port: int | None = None

    @property
    def uri(self) -> str:
        suffix = f":{self.port}" if self.port is not None else ""
        return f"{self.kind}://{self.host}{suffix}"


@dataclass(frozen=True)
class TargetsFile:
    scope: tuple[str, ...]
    targets: tuple[Target, ...]


class TargetsFileError(ValueError):
    def __init__(self, line_no: int | None, message: str):
        super().__init__(message if line_no is None else f"line {line_no}: {message}")
        self.line_no = line_no


class OutOfScopeError(Exception):
    pass


def in_scope(host: str, scope: Iterable[str]) -> bool:
    host = normalize_host(host)
    for domain in map(normalize_host, scope):
        if host == domain or host.endswith("." + domain):
            return True
    return False


def _lines(text: str):
    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if line:
            yield line_no, line.split()


def parse_targets_file(text: str, *, kinds: Mapping[str, bool], any_scope: bool = False) -> TargetsFile:
    """`any_scope` accepts a public suffix as scope: only to read back the file of a scan already done."""
    scope: list[str] = []
    for line_no, parts in _lines(text):
        if parts[0] != "scope":
            continue
        if len(parts) != 2:
            raise TargetsFileError(line_no, "expected 'scope <domain>'")
        domain = normalize_host(parts[1])
        if not is_valid_host(domain):
            raise TargetsFileError(line_no, f"invalid host '{parts[1]}'")
        if not any_scope and is_public_suffix(domain):
            raise TargetsFileError(line_no, f"scope '{domain}' is a public suffix, shared by unrelated owners: "
                                            "use the domains of the client")
        if domain not in scope:
            scope.append(domain)
    if not scope:
        raise TargetsFileError(None, "no scope line")

    targets: list[Target] = []
    for line_no, parts in _lines(text):
        if parts[0] == "scope":
            continue
        if len(parts) != 2:
            raise TargetsFileError(line_no, "expected '<kind> <host>[:<port>]'")
        kind, address = parts
        if kind not in kinds:
            raise TargetsFileError(line_no, f"unknown kind '{kind}'")
        host, sep, port_text = address.partition(":")
        port = None
        if sep:
            if not kinds[kind]:
                raise TargetsFileError(line_no, f"no port allowed for {kind}")
            if not (port_text.isascii() and port_text.isdigit() and 1 <= int(port_text) <= 65535):
                raise TargetsFileError(line_no, f"invalid port {port_text}")
            port = int(port_text)
        elif kinds[kind]:
            raise TargetsFileError(line_no, f"port required for {kind}")
        host = normalize_host(host)
        if not is_valid_host(host):
            raise TargetsFileError(line_no, f"invalid host '{address.partition(':')[0]}'")
        if not in_scope(host, scope):
            raise TargetsFileError(line_no, f"out of scope: {host} (scope: {', '.join(scope)})")
        target = Target(kind, host, port)
        if target not in targets:
            targets.append(target)
    return TargetsFile(tuple(scope), tuple(targets))


class ScopeGuard:
    def __init__(self, approved: Iterable[Target]):
        self._approved = frozenset(approved)

    def check(self, target: Target) -> None:
        if target not in self._approved:
            raise OutOfScopeError(f"{target.uri} is not in the approved targets file")
