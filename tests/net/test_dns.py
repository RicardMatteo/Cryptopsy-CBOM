import dns.exception, dns.name, dns.rdata, dns.resolver
import pytest
from cbom.net.dns import DnsAnswer, DnsPythonResolver, DnsStatus
from helpers.dnsdata import DIGEST, KEY_B64, TLSA_HASH

class FakeAnswer(list):
    """What dnspython's Resolver.resolve returns: iterable rdatas plus the CNAME-followed name."""
    def __init__(self, rdatas, canonical):
        super().__init__(rdatas)
        self.canonical_name = dns.name.from_text(canonical)

def answer_with(*rdatas, canonical="example.com."):
    return lambda self, name, rdtype: FakeAnswer(rdatas, canonical)

@pytest.mark.parametrize("rdtype,text,expected", [
    ("TXT", '"v=spf1 " "-all"', ("v=spf1 -all",)),
    ("MX", "10 MX1.Example.com.", ("mx1.example.com",)),
    ("SRV", "0 5 143 imap.example.com.", ("imap.example.com:143",)),
    ("DNSKEY", f"257 3 13 {KEY_B64[:32]} {KEY_B64[32:]}", (f"257 3 13 {KEY_B64}",)),
    ("DS", f"2371 13 2 {DIGEST.upper()}", (f"2371 13 2 {DIGEST}",)),
    ("TLSA", f"3 1 1 {TLSA_HASH.upper()}", (f"3 1 1 {TLSA_HASH}",)),
])
def test_records_are_normalised(monkeypatch, rdtype, text, expected):
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", answer_with(dns.rdata.from_text("IN", rdtype, text)))
    assert DnsPythonResolver().query("example.com", rdtype) == DnsAnswer(DnsStatus.OK, expected)

def test_followed_cname_is_reported(monkeypatch):
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", answer_with(
        dns.rdata.from_text("IN", "TXT", '"v=DKIM1; p="'), canonical="protonmail.domainkey.d1.domains.proton.ch."))
    result = DnsPythonResolver().query("protonmail._domainkey.Example.com.", "TXT")
    assert result == DnsAnswer(DnsStatus.OK, ("v=DKIM1; p=",),
                               canonical_name="protonmail.domainkey.d1.domains.proton.ch")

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
