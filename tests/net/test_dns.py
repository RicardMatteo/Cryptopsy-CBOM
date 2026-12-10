import dns.exception, dns.rdata, dns.resolver
import pytest
from cbom.net.dns import DnsAnswer, DnsPythonResolver, DnsStatus

def answer_with(*rdatas):
    return lambda self, name, rdtype: list(rdatas)

@pytest.mark.parametrize("rdtype,text,expected", [
    ("TXT", '"v=spf1 " "-all"', ("v=spf1 -all",)),
    ("MX", "10 MX1.Example.com.", ("mx1.example.com",)),
    ("SRV", "0 5 143 imap.example.com.", ("imap.example.com:143",)),
])
def test_records_are_normalised(monkeypatch, rdtype, text, expected):
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", answer_with(dns.rdata.from_text("IN", rdtype, text)))
    assert DnsPythonResolver().query("example.com", rdtype) == DnsAnswer(DnsStatus.OK, expected)

def test_mx_sorted_by_preference(monkeypatch):
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", answer_with(
        dns.rdata.from_text("IN", "MX", "20 b.example.com."), dns.rdata.from_text("IN", "MX", "10 a.example.com.")))
    assert DnsPythonResolver().query("example.com", "MX").records == ("a.example.com", "b.example.com")

@pytest.mark.parametrize("exc,status", [(dns.resolver.NXDOMAIN(), DnsStatus.NXDOMAIN),
                                        (dns.resolver.NoAnswer(), DnsStatus.NODATA),
                                        (dns.exception.Timeout(), DnsStatus.ERROR)])
def test_failures_map_to_status(monkeypatch, exc, status):
    def boom(self, name, rdtype): raise exc
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", boom)
    result = DnsPythonResolver().query("example.com", "TXT")
    assert result.status is status and result.records == ()
    assert (result.error is not None) == (status is DnsStatus.ERROR)
