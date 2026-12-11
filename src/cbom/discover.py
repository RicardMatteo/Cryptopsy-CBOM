"""Passive discovery: DNS and Certificate Transparency produce a reviewable targets file."""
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


def _resolves(resolver: Resolver, name: str) -> bool:
    return any(resolver.query(name, rdtype).status is DnsStatus.OK for rdtype in ("A", "AAAA"))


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
) -> DiscoveryResult:
    scope = tuple(dict.fromkeys(normalize_host(d) for d in domains))
    found: dict[tuple[str, str, int | None], Candidate] = {}
    warnings: list[str] = []

    def add(candidate: Candidate) -> None:
        found.setdefault((candidate.kind, candidate.host, candidate.port), candidate)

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
            elif _resolves(resolver, name):
                add(Candidate("tls", name, 443, origin, True))
            else:
                add(Candidate("tls", name, 443, origin, False, "does not resolve"))
        policy_host = f"mta-sts.{domain}"
        if is_valid_host(policy_host) and _resolves(resolver, policy_host):
            add(Candidate("tls", policy_host, 443, f"MTA-STS {domain}", True))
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
