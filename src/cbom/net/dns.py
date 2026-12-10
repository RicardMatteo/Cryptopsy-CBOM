"""DNS resolution behind a small protocol, so collectors can be tested offline."""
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
    return rdata.to_text()


class DnsPythonResolver:
    def __init__(self, timeout_s: float = 5.0):
        self._resolver = dns.resolver.Resolver()
        self._resolver.lifetime = timeout_s

    def query(self, name: str, rdtype: str) -> DnsAnswer:
        try:
            rdatas = list(self._resolver.resolve(name, rdtype))
        except dns.resolver.NXDOMAIN:
            return DnsAnswer(DnsStatus.NXDOMAIN)
        except dns.resolver.NoAnswer:
            return DnsAnswer(DnsStatus.NODATA)
        except dns.exception.DNSException as exc:
            return DnsAnswer(DnsStatus.ERROR, error=str(exc) or type(exc).__name__)
        if rdtype == "MX":
            rdatas.sort(key=lambda r: r.preference)
        return DnsAnswer(DnsStatus.OK, tuple(_format(rdtype, r) for r in rdatas))
