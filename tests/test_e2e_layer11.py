import base64
import hashlib
import json
import ssl

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import cbom.cli as cbom_cli
from cbom.cli import main
from cbom.export.validate import validate_cbom
from cbom.net.dns import DnsAnswer, DnsStatus
from cbom.net.mtasts import FetchedPolicy
from helpers.certs import make_leaf_pem
from helpers.dnsdata import DS, KEY_B64, KSK, SOA, TLSA_HASH, ZSK
from helpers.exportdoc import component, props
from helpers.fakes import FakeResolver, ok
from helpers.servers import serve
from helpers.sysresolver import SystemResolver

DKIM_P = base64.b64encode(rsa.generate_private_key(65537, 2048).public_key().public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
KEY_HASH = hashlib.sha256(base64.b64decode(KEY_B64)).hexdigest()[:16]
PROTON_CNAME = "protonmail.domainkey.d1.domains.proton.ch"
POLICY = "version: STSv1\nmode: enforce\nmx: mail.protonmail.ch\nmx: mailsec.protonmail.ch\nmax_age: 604800\n"
TABLE = {
    ("example.com", "TXT"): ok("v=spf1 include:_spf.protonmail.ch -all"),
    ("_dmarc.example.com", "TXT"): ok("v=DMARC1; p=reject"),
    ("example.com", "MX"): ok("mail.protonmail.ch", "mailsec.protonmail.ch"),
    ("protonmail._domainkey.example.com", "TXT"): DnsAnswer(
        DnsStatus.OK, (f"v=DKIM1; k=rsa; p={DKIM_P}",), canonical_name=PROTON_CNAME),
    ("example.com", "DNSKEY"): ok(KSK, ZSK),
    ("example.com", "DS"): ok(DS),
    ("example.com", "SOA"): ok(SOA),
    ("_443._tcp.mta-sts.example.com", "TLSA"): ok(f"3 1 1 {TLSA_HASH}"),
    ("_mta-sts.example.com", "TXT"): ok("v=STSv1; id=20261210"),
    ("_smtp._tls.example.com", "TXT"): ok("v=TLSRPTv1; rua=mailto:tls@example.com"),
}


@pytest.fixture(scope="module")
def leaf(tmp_path_factory):
    return make_leaf_pem(tmp_path_factory.mktemp("pki"))


@pytest.fixture
def offline(monkeypatch):
    fetched = []
    monkeypatch.setattr("cbom.cli.DnsPythonResolver", lambda **kw: FakeResolver(TABLE))
    def fetch(domain, timeout_s, *, allow_private):
        fetched.append(domain)
        return FetchedPolicy(POLICY, framed=True)
    monkeypatch.setattr("cbom.cli.fetch_mta_sts_policy", fetch)
    SystemResolver(monkeypatch, {})  # only localhost resolves: never leave 127.0.0.1
    scopes = []
    real_build = cbom_cli.build_collectors
    def build(settings, scope=()):
        scopes.append(tuple(scope))
        return real_build(settings, scope)
    monkeypatch.setattr("cbom.cli.build_collectors", build)
    return fetched, scopes


def scan(tmp_path, lines):
    targets = tmp_path / "targets.txt"
    targets.write_text("\n".join(["scope example.com", "scope localhost", "dns example.com", *lines]) + "\n")
    rc = main(["scan", str(targets), "--db", str(tmp_path / "m.sqlite"),
               "--output", str(tmp_path / "cbom.json"), "--interval", "0"])
    return rc, (tmp_path / "cbom.json").read_text()


def test_scan_inventories_every_layer_1_1_source(tmp_path, leaf, offline):
    fetched, scopes = offline
    with serve(*leaf, mode="tls13") as srv:
        rc, text = scan(tmp_path, [f"tls localhost:{srv.port}", "tls mta-sts.example.com:443"])
    assert rc == 0
    validate_cbom(text)
    doc = json.loads(text)
    # 1. TLS key exchange groups
    x25519 = component(doc, "tls-group:x25519")
    assert props(x25519)["cbom:pqc"] == ["none"]
    assert x25519["evidence"]["occurrences"] == [{"location": f"tls://localhost:{srv.port}"}]
    if ssl.OPENSSL_VERSION_INFO >= (3, 5):
        assert props(component(doc, "tls-group:X25519MLKEM768"))["cbom:pqc"] == ["hybrid"]
    # 2. DNSSEC
    assert props(component(doc, "dnssec:example.com"))["cbom:dnssec:present"] == ["true"]
    ksk = component(doc, f"dnskey:example.com:13:2371:{KEY_HASH}")
    assert props(ksk)["cbom:dnssec:role"] == ["KSK"]
    assert ksk["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"] == 256
    assert props(component(doc, f"dnskey:example.com:13:2370:{KEY_HASH}"))["cbom:dnssec:role"] == ["ZSK"]
    assert component(doc, "dnssec-alg:13")["name"] == "ECDSAP256SHA256"
    # 3. DKIM through a provider CNAME
    dkim = component(doc, "dkim:example.com:protonmail")
    assert dkim["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"] == 2048
    assert props(dkim)["cbom:dkim:cname"] == [PROTON_CNAME]
    # 4. DANE, MTA-STS, TLS-RPT
    dane = props(component(doc, "dane:_443._tcp.mta-sts.example.com"))
    assert dane["cbom:dane:tlsa"] == [f"DANE-EE SPKI SHA2-256 {TLSA_HASH}"]
    assert dane["cbom:dane:dnssec"] == ["signed"] and dane["cbom:dane:zone"] == ["example.com"]
    assert props(component(doc, f"dane:_{srv.port}._tcp.localhost"))["cbom:dane:present"] == ["false"]
    sts = props(component(doc, "mta-sts:example.com"))
    assert sts["cbom:mtasts:mode"] == ["enforce"]
    assert sorted(sts["cbom:mtasts:mx"]) == ["mail.protonmail.ch", "mailsec.protonmail.ch"]
    assert props(component(doc, "tls-rpt:example.com"))["cbom:mail:present"] == ["true"]
    assert fetched == ["example.com"]  # only the approved mta-sts host
    assert scopes[-1] == ("example.com", "localhost")  # DANE gets the approved scope
    # The unreachable policy host is an explicit gap, not an omission.
    assert props(component(doc, "service:tls://mta-sts.example.com:443"))["cbom:status"] == ["undetermined"]
    # Re-export of the same run is byte-identical.
    again = tmp_path / "again.json"
    assert main(["export", "--db", str(tmp_path / "m.sqlite"), "--output", str(again)]) == 0
    assert again.read_text() == text


def test_policy_host_not_approved_leaves_mode_undetermined(tmp_path, offline):   # Review Focus 4
    fetched, _ = offline
    rc, text = scan(tmp_path, [])
    assert rc == 0 and fetched == []
    validate_cbom(text)
    p = props(component(json.loads(text), "mta-sts:example.com"))
    assert p["cbom:mtasts:mode"] == ["undetermined"]
    assert p["cbom:mtasts:mode_reason"] == ["tls mta-sts.example.com:443 is not an approved target"]
