"""DNS resolution behind a small protocol, so collectors can be tested offline."""
import base64
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

import dns.exception
import dns.resolver


class DnsStatus(StrEnum):
    OK = "ok"
    NXDOMAIN = "nxdomain"
    NODATA = "nodata"
    ERROR = "error"


@dataclass(frozen=True)
class DnsAnswer:
    status: DnsStatus
    records: tuple[str, ...] = ()
    error: str | None = None
    canonical_name: str | None = None


class Resolver(Protocol):
    def query(self, name: str, rdtype: str) -> DnsAnswer: ...


def _host(name) -> str:
    return name.to_text().rstrip(".").lower()


def _format(rdtype: str, rdata) -> str:
    if rdtype == "TXT":
        return b"".join(rdata.strings).decode("utf-8", errors="replace")
    if rdtype == "MX":
        return _host(rdata.exchange)
    if rdtype == "SRV":
        return f"{_host(rdata.target)}:{rdata.port}"
    if rdtype == "DNSKEY":
        return f"{rdata.flags} {rdata.protocol} {int(rdata.algorithm)} {base64.b64encode(rdata.key).decode()}"
    if rdtype == "DS":
        return f"{rdata.key_tag} {int(rdata.algorithm)} {int(rdata.digest_type)} {rdata.digest.hex()}"
    if rdtype == "TLSA":
        return f"{rdata.usage} {rdata.selector} {rdata.mtype} {rdata.cert.hex()}"
    return rdata.to_text()


class ResolverConfigurationError(Exception):
    """The system names no DNS server."""


class DnsPythonResolver:
    def __init__(self, timeout_s: float = 5.0):
        try:
            self._resolver = dns.resolver.Resolver()
        except dns.resolver.NoResolverConfiguration as exc:
            raise ResolverConfigurationError("no DNS server configured on this system (/etc/resolv.conf)") from exc
        self._resolver.lifetime = timeout_s

    def query(self, name: str, rdtype: str) -> DnsAnswer:
        try:
            answer = self._resolver.resolve(name, rdtype, search=False)  # absolute name only
            rdatas = list(answer)
        except dns.resolver.NXDOMAIN:
            return DnsAnswer(DnsStatus.NXDOMAIN)
        except dns.resolver.NoAnswer:
            return DnsAnswer(DnsStatus.NODATA)
        except dns.exception.DNSException as exc:
            return DnsAnswer(DnsStatus.ERROR, error=str(exc) or type(exc).__name__)
        if rdtype == "MX":
            rdatas.sort(key=lambda r: r.preference)
        canonical = _host(answer.canonical_name)
        if canonical == name.strip().lower().rstrip("."):
            canonical = None
        return DnsAnswer(DnsStatus.OK, tuple(_format(rdtype, r) for r in rdatas), canonical_name=canonical)
