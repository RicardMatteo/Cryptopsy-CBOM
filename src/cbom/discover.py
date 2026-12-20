"""Passive discovery: DNS and Certificate Transparency produce a reviewable targets file."""
import secrets
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime

from cbom.core.scope import is_valid_host, in_scope, normalize_host
from cbom.net.crtsh import CtResult
from cbom.net.dns import DnsStatus, Resolver


@dataclass(frozen=True)
class Candidate:
    kind: str
    host: str
    port: int | None
    origin: str
    proposed: bool
    reason: str | None = None


@dataclass(frozen=True)
class DiscoveryResult:
    scope: tuple[str, ...]
    candidates: tuple[Candidate, ...]
    warnings: tuple[str, ...]


def _lookup(resolver: Resolver, name: str) -> tuple[bool, frozenset[str], str | None]:
    """(resolves, addresses, first error) over A and AAAA."""
    answers = [resolver.query(name, rdtype) for rdtype in ("A", "AAAA")]
    resolves = any(a.status is DnsStatus.OK for a in answers)
    addresses = frozenset(r for a in answers if a.status is DnsStatus.OK for r in a.records)
    errors = [a.error or "dns error" for a in answers if a.status is DnsStatus.ERROR]
    return resolves, addresses, (errors[0] if errors else None)


def _default_probe_label() -> str:
    return f"cbom-probe-{secrets.token_hex(8)}"


def _probe_wildcard(resolver: Resolver, domain: str, label: str, warnings: list[str]) -> frozenset[str] | None:
    """One passive lookup of a random label under the domain.

    Returns the probe's addresses only when the probe is conclusive (answer, no error on either family)."""
    resolves, addresses, error = _lookup(resolver, f"{label}.{domain}")
    if resolves:
        warnings.append(f"{domain}: wildcard DNS, any name resolves; crt.sh names may be dead")
        if error:
            warnings.append(f"{domain}: wildcard check incomplete ({error})")
            return None
        return addresses
    if error:
        warnings.append(f"{domain}: wildcard check failed ({error})")
    return None


def _closest_domain(name: str, scope: Sequence[str]) -> str | None:
    """Most specific declared domain strictly containing name (None for a declared apex)."""
    if name in scope:
        return None
    parents = [d for d in scope if name.endswith("." + d)]
    return max(parents, key=len, default=None)


WILDCARD_SUFFIX = ", same address as wildcard"


def _shares_wildcard(resolver: Resolver, name: str, scope: Sequence[str],
                     probes: dict[str, frozenset[str] | None], answered: tuple[bool, frozenset[str], str | None]) -> bool:
    domain = _closest_domain(name, scope)
    wildcard = probes.get(domain) if domain else None
    _, addresses, error = answered
    return wildcard is not None and error is None and addresses == wildcard


def _service_candidates(resolver, domain, scope, rdtype, query_name, kind, default_port, label):
    answer = resolver.query(query_name, rdtype)
    if answer.status is not DnsStatus.OK:
        return
    for record in answer.records:
        host_text, sep, port_text = record.rpartition(":")
        if sep:
            if not (port_text.isascii() and port_text.isdigit() and 1 <= int(port_text) <= 65535):
                continue
            port = int(port_text)
        else:
            host_text, port = record, default_port
        host = normalize_host(host_text)
        if not host:  # null MX / SRV target "."
            continue
        origin = f"{label} {domain}"
        if not is_valid_host(host):
            yield Candidate(kind, host, port, origin, False, "invalid host name")
        elif in_scope(host, scope):
            yield Candidate(kind, host, port, origin, True)
        else:
            yield Candidate(kind, host, port, origin, False, "third-party host outside scope")


def discover(
    domains: Sequence[str],
    *,
    resolver: Resolver,
    ct_lookup: Callable[[str], CtResult],
    include_subdomains: bool = True,
    probe_label: Callable[[], str] = _default_probe_label,
) -> DiscoveryResult:
    scope = tuple(dict.fromkeys(normalize_host(d) for d in domains))
    found: dict[tuple[str, str, int | None], Candidate] = {}
    warnings: list[str] = []

    def add(candidate: Candidate) -> None:
        found.setdefault((candidate.kind, candidate.host, candidate.port), candidate)

    probes = {domain: _probe_wildcard(resolver, domain, probe_label(), warnings) for domain in scope}

    for domain in scope:
        add(Candidate("dns", domain, None, "declared", True))
        origins = {domain: "declared"}
        if include_subdomains:
            ct = ct_lookup(domain)
            if ct.error:
                warnings.append(f"{domain}: {ct.error}")
            for name in ct.names:
                origins.setdefault(normalize_host(name), "crt.sh")
        for name in sorted(origins):
            origin = origins[name]
            if name.startswith("*"):
                add(Candidate("tls", name, 443, origin, False, "wildcard name from crt.sh, not scannable"))
            elif not is_valid_host(name):
                add(Candidate("tls", name, 443, origin, False, "invalid host name"))
            else:
                answered = _lookup(resolver, name)
                if not answered[0]:
                    add(Candidate("tls", name, 443, origin, False, "does not resolve"))
                    continue
                if _shares_wildcard(resolver, name, scope, probes, answered):
                    origin += WILDCARD_SUFFIX
                add(Candidate("tls", name, 443, origin, True))
        policy_host = f"mta-sts.{domain}"
        if is_valid_host(policy_host):
            answered = _lookup(resolver, policy_host)
            if answered[0]:
                sts_origin = f"MTA-STS {domain}"
                if _shares_wildcard(resolver, policy_host, scope, probes, answered):
                    sts_origin += WILDCARD_SUFFIX
                add(Candidate("tls", policy_host, 443, sts_origin, True))
        for candidate in _service_candidates(resolver, domain, scope, "MX", domain, "smtp", 25, "MX"):
            add(candidate)
        for candidate in _service_candidates(
                resolver, domain, scope, "SRV", f"_imap._tcp.{domain}", "imap", 143, "SRV"):
            add(candidate)
    return DiscoveryResult(scope, tuple(found.values()), tuple(warnings))


def _address(candidate: Candidate) -> str:
    host = _one_line(candidate.host)
    return host if candidate.port is None else f"{host}:{candidate.port}"


def _one_line(text: str) -> str:
    """Escape every non-printable-ASCII character so no line separator can be emitted."""
    return " ".join(ascii(text)[1:-1].split())


def render_targets_file(result: DiscoveryResult, generated_at: datetime) -> str:
    lines = [
        f"# cbom targets generated {generated_at.isoformat()}",
        "# Review: comment out or delete any line you do not approve; only uncommented lines are scanned.",
        "",
    ]
    lines += [f"scope {domain}" for domain in result.scope]
    lines.append("")
    for c in result.candidates:
        if c.proposed:
            lines.append(f"{c.kind} {_address(c)}  # {_one_line(c.origin)}")
        else:
            lines.append(f"# {c.kind} {_address(c)}  # {_one_line(c.reason or '')} ({_one_line(c.origin)})")
    if result.warnings:
        lines.append("")
        lines += [f"# warning: {_one_line(w)}" for w in result.warnings]
    return "\n".join(lines) + "\n"
