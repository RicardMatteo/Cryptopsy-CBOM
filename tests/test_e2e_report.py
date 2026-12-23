"""From local servers to the client report: scan, then report, without network."""
from html.parser import HTMLParser

import pytest

from cbom.cli import main
from cbom.core.store import ObservationStore
from cbom.report.model import build_report
from helpers.certs import make_leaf_pem
from helpers.dnsdata import KSK, SOA, ZSK
from helpers.fakes import FakeResolver, ok
from helpers.servers import free_port, serve
from helpers.sysresolver import SystemResolver

TABLE = {
    ("example.com", "TXT"): ok("v=spf1 -all"),
    ("_dmarc.example.com", "TXT"): ok("v=DMARC1; p=none; rua=mailto:dmarc@example.com"),
    ("example.com", "DNSKEY"): ok(KSK, ZSK),
    ("example.com", "DS"): ok(),  # signed zone that its parent does not reference
    ("example.com", "SOA"): ok(SOA),
}


@pytest.fixture(scope="module")
def leaf(tmp_path_factory):
    return make_leaf_pem(tmp_path_factory.mktemp("pki"))


@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setattr("cbom.cli.DnsPythonResolver", lambda **kw: FakeResolver(TABLE))

    def no_fetch(domain, timeout_s):
        raise AssertionError("MTA-STS policy fetched")
    monkeypatch.setattr("cbom.cli.fetch_mta_sts_policy", no_fetch)
    SystemResolver(monkeypatch, {})  # only localhost resolves: never leave 127.0.0.1


class Sections(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.ids += [value for name, value in attrs if name == "id"]


def test_scan_then_report(tmp_path, leaf, offline, capsys):
    closed = free_port()
    targets = tmp_path / "targets.txt"
    db, html = tmp_path / "m.sqlite", tmp_path / "rapport.html"
    with serve(*leaf, mode="tls") as srv:  # TLS 1.2 only, self-signed RSA 2048
        targets.write_text(f"scope example.com\nscope localhost\ndns example.com\ntls localhost:{srv.port}\n"
                           f"tls localhost:{closed}\n")
        assert main(["scan", str(targets), "--db", str(db), "--output", str(tmp_path / "cbom.json"),
                     "--interval", "0"]) == 0
    capsys.readouterr()

    assert main(["report", "--db", str(db), "--output", str(html)]) == 0
    summary = capsys.readouterr().out.strip()
    store = ObservationStore.open_read_only(db)
    run = store.latest_run()
    report = build_report(store.observations(run.run_id), run, store.run_state(run.run_id))
    store.close()

    found = {f.rule.id for f in report.findings}
    assert found == {"tls-no-13", "rsa-2030", "pqc-none", "dmarc-weak", "dnssec-no-ds", "cert-untrusted"}
    assert {(g.target, g.control) for g in report.gaps} == {
        (f"tls://localhost:{closed}", "Service TLS"), ("dns://example.com", "DKIM")}
    assert report.pqc.none == (f"tls://localhost:{srv.port}",)
    assert report.pqc.unknown == (f"tls://localhost:{closed}",)
    unverified = sum(c.unverified for c in report.coverage)
    assert summary == (f"6 findings (0 high, 3 medium, 3 info), {unverified} not verified -> {html}")

    text = html.read_text()
    parser = Sections()
    parser.feed(text)
    assert {"synthese", "constats", "post-quantique", "inventaire", "non-verifie", "methode",
            *(f"constat-{rule}" for rule in found)} <= set(parser.ids)

    again = tmp_path / "again.html"
    assert main(["report", "--db", str(db), "--output", str(again)]) == 0
    assert again.read_bytes() == html.read_bytes()
