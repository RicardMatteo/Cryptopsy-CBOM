import random
from datetime import datetime, timedelta, timezone

import pytest

from cbom.core.model import AssetKind, undetermined
from cbom.core.store import RunInfo, RunState, RunStatus
from cbom.report.coverage import unverified
from cbom.report.model import ABSENT, NOT_RECORDED, PRESENT, UNCHECKED, build_report
from cbom.report.rules import RULES_VERSION, Level
from helpers.factories import T0, make_observation

A, B, C = (f"tls://{x}.example.com:443" for x in "abc")
DNS = "dns://example.com"
TEXT = "scope example.com\nscope example.org  # second\n"
RUN = RunInfo("ab" * 16, T0, TEXT)
TABLES = ("certificats", "cles", "protocoles", "groupes", "dnssec", "dkim", "spf", "dmarc", "dane", "mta-sts")


def obs(kind, key, target=A, **attributes):
    weak = attributes.pop("weak", False)
    return make_observation(kind=kind, key=key, target=target, weak=weak, attributes=attributes)


def gap(kind, key, target=A, reason="scan command error: x"):
    return undetermined(kind, key, target, "test", reason, T0)


def cert(target=A, **kw):
    attributes = dict(subject="CN=a.example.com", common_name="a.example.com", issuer="CN=Example CA",
                      not_after=(T0 + timedelta(days=90)).isoformat(), position="leaf",
                      signature_algorithm={"name": "ecdsa-with-SHA256"},
                      public_key={"algorithm": "EC", "size": 256, "curve": "secp256r1", "spki_sha256": "cd" * 32})
    return obs(AssetKind.CERTIFICATE, "cert:sha256:aa", target, **{**attributes, **kw})


def group(name="X25519", pqc="none", target=A):
    return obs(AssetKind.TLS_GROUP, f"tls-group:{name}", target, group=name, group_type="elliptic-curve", pqc=pqc)


def protocol(target=A, version="TLSv1.3", **kw):
    return obs(AssetKind.PROTOCOL, f"protocol:{target}:{version}", target, version=version,
               cipher_suites=[{"name": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}], **kw)


def policy(name, domain="example.com", present=True, **kw):
    return obs(AssetKind.MAIL_POLICY, f"{name}:{domain}", f"dns://{domain}", policy=name, domain=domain,
               present=present, records=[f"v={name}"] if present else [], **kw)


def zone(present=True, ds=(), **kw):
    return obs(AssetKind.DNSSEC_ZONE, "dnssec:example.com", DNS, domain="example.com", present=present,
               ds_records=None if ds is None else list(ds), **kw)


def report(*observations, state=None, run=RUN):
    planned = len({o.target for o in observations})
    return build_report(observations, run, state or RunState(RunStatus.COMPLETE, planned))


def table(result, table_id):
    return next(t for t in result.inventory if t.id == table_id)


def test_header():
    run = RunInfo("ab" * 16, datetime(2026, 12, 20, 21, 13, tzinfo=timezone(timedelta(hours=1))), TEXT)
    result = report(protocol(), run=run)
    assert result.scope == ("example.com", "example.org")
    assert result.started_at == "20/12/2026 à 20:13 UTC"
    assert (result.run_id, result.target_count, result.rules_version) == ("ab" * 16, 1, RULES_VERSION)
    assert len(result.method) == 3 and all(title and text for title, text in result.method)
    assert "terminé" in result.status_text and "Non vérifié" not in result.status_text


def test_unreadable_targets_text_keeps_the_scope():
    result = report(run=RunInfo("ab" * 16, T0, "scope Example.com.\nodd line of text\nscope\n"))
    assert result.scope == ("example.com",)


def test_incomplete_run_lists_the_missing_target():
    result = report(group(), state=RunState(RunStatus.INCOMPLETE, 3, (B, DNS)))
    assert [(g.target, g.control) for g in result.gaps if g.target != A] == [(DNS, "Cible entière"),
                                                                             (B, "Cible entière")]
    assert result.pqc.unknown == (B,)
    assert "interrompu" in result.status_text and "2 cibles sur 3" in result.status_text
    assert result.target_count == 3


def test_interrupted_target_is_never_taken_for_an_absence():
    """The scan stopped between two writes of the same target: what is not stored is not absent."""
    seen = [protocol(version="TLSv1.2"), group(), policy("dmarc", "mail.example.com", present=False)]
    assert {f.rule.id for f in report(*seen).findings} == {"tls-no-13", "pqc-none", "dmarc-weak"}
    result = report(*seen, state=RunState(RunStatus.INCOMPLETE, 3, (A, DNS)))
    assert result.findings == ()
    assert result.pqc.unknown == (A,)
    assert {g.target for g in result.gaps if g.control == "Cible entière"} == {A, DNS}


def test_unknown_run_cannot_prove_completeness():
    run = RunInfo("ab" * 16, T0, TEXT + "tls a.example.com:443\ntls b.example.com:443\n")
    result = report(group(), state=RunState(RunStatus.UNKNOWN), run=run)
    assert "rien ne prouve" in result.status_text
    assert [g.target for g in result.gaps if g.control == "Cible entière"] == [B]  # declared, never observed
    assert result.pqc.unknown == (B,)
    assert result.target_count == 2


def test_no_finding_with_gaps_does_not_read_as_all_clear():
    result = report(gap(AssetKind.SERVICE, f"service:{A}"))
    assert result.findings == ()
    assert "ne signifie pas que tout va bien" in result.status_text


def test_every_tls_target_is_in_exactly_one_pqc_list():
    smtp, imap = "smtp://mail.example.com:25", "imap://mail.example.com:143"
    result = report(group(), group("X25519MLKEM768", "hybrid"), group(target=B), group(target=C),
                    gap(AssetKind.TLS_GROUP, "tls-group:unknown", C), group("MLKEM768", "pure", smtp),
                    gap(AssetKind.TLS_GROUP, "tls-group:unknown", smtp), protocol(imap), policy("spf"))
    assert result.pqc.hybrid == (smtp, A)
    assert result.pqc.none == (B,)
    assert result.pqc.unknown == (imap, C)


def test_counts_always_have_the_three_levels():
    assert report().counts == ((Level.HIGH, 0), (Level.MEDIUM, 0), (Level.INFO, 0))
    result = report(protocol(version="SSLv3"), protocol(B, "SSLv3"), protocol(), protocol(B))
    assert result.counts == ((Level.HIGH, 1), (Level.MEDIUM, 0), (Level.INFO, 0))


def test_partial_gap_keeps_its_row():
    result = report(zone(ds=None, gaps=["dnssec:ds_status: DNS error: timeout"]))
    (found,) = (g for g in result.gaps if g.control == "DNSSEC")
    assert found.partial
    assert table(result, "dnssec").rows == (("example.com", PRESENT, UNCHECKED, NOT_RECORDED),)


def test_sixty_targets_share_one_certificate_row():
    targets = [f"tls://h{i:02}.example.com:443" for i in range(60)]
    result = report(*(cert(t) for t in targets))
    assert table(result, "certificats").rows == ((
        "a.example.com", "CN=Example CA", "10/03/2027", "EC 256 bits (secp256r1)", "ecdsa-with-SHA256",
        ", ".join(targets)),)
    assert len(table(result, "cles").rows) == 1


def test_attribute_poor_rows():
    old_cert, old_protocol = cert(), protocol()
    del old_cert.attributes["common_name"]
    result = report(old_cert, old_protocol)
    assert table(result, "certificats").rows[0][0] == "CN=a.example.com"
    assert table(result, "protocoles").rows == (
        (A, "TLSv1.3", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", NOT_RECORDED),)


@pytest.mark.parametrize("determined", [True, False])
def test_rows_without_any_attribute(determined):
    rows = [make_observation(kind=k, key=f"{k}:x", determined=determined, attributes={}) for k in AssetKind]
    for name in ("spf", "dmarc", "mta-sts", "tls-rpt"):
        rows.append(make_observation(kind=AssetKind.MAIL_POLICY, key=f"{name}:example.com", target=DNS,
                                     determined=determined, attributes={}))
    result = report(*rows)
    assert result.findings == ()
    cells = [cell for t in result.inventory for row in t.rows for cell in row]
    assert not {PRESENT, ABSENT} & set(cells)
    assert bool(cells) is determined


def test_dns_tables():
    result = report(
        zone(ds=["1 13 2 ab"]),
        obs(AssetKind.DNSSEC_KEY, "dnskey:1", DNS, domain="example.com", algorithm=13, role="KSK", key_tag=1,
            algorithm_name="ECDSAP256SHA256", size=256),
        obs(AssetKind.DKIM_KEY, "dkim:example.com:s1", DNS, domain="example.com", selector="s1", algorithm="RSA",
            size=2048, revoked=False, weak=True),
        obs(AssetKind.DKIM_KEY, "dkim:example.com:s2", DNS, domain="example.com", selector="s2", algorithm="RSA",
            size=None, revoked=True),
        policy("spf", present=False), policy("dmarc", dmarc_policy=None), policy("tls-rpt", present=False),
        policy("mta-sts", sts_policy=None, sts_policy_reason="x"),
        policy("mta-sts", "example.org", sts_policy={"mode": "enforce", "mx": ["mx.example.org"], "max_age": 1}),
        obs(AssetKind.DANE, "dane:_443._tcp.a.example.com", name="_443._tcp.a.example.com", present=True,
            records=[{"usage": 3, "selector": 1, "matching_type": 1, "data": "ab"}], dnssec="island"))
    assert table(result, "dnssec").rows == (("example.com", PRESENT, "1 13 2 ab", "KSK 1, ECDSAP256SHA256 256 bits"),)
    assert table(result, "dkim").rows == (("example.com", "s1", "RSA 2048 bits", "publiée, à confirmer"),
                                          ("example.com", "s2", "RSA", "révoquée"))
    assert table(result, "spf").rows == (("example.com", ABSENT, "sans objet"),)
    assert table(result, "dmarc").rows == (("example.com", PRESENT, "aucune règle « p= »", "v=dmarc"),)
    assert table(result, "dane").rows == (
        ("_443._tcp.a.example.com", PRESENT, "3 1 1 ab", "zone signée sans DS chez le parent", A),)
    assert table(result, "mta-sts").rows == (
        ("MTA-STS", "example.com", PRESENT, UNCHECKED, UNCHECKED, "v=mta-sts"),
        ("MTA-STS", "example.org", PRESENT, "enforce", "mx.example.org", "v=mta-sts"),
        ("TLS-RPT", "example.com", ABSENT, "sans objet", "sans objet", "sans objet"))


def test_zero_observations_give_a_full_report():
    result = report(state=RunState(RunStatus.COMPLETE, 0))
    assert tuple(t.id for t in result.inventory) == TABLES
    for t in result.inventory:
        assert t.rows == () and t.columns and t.title
        assert t.empty.endswith("observé.") or t.empty.endswith("observée.")
    assert (result.findings, result.gaps, result.pqc.unknown) == ((), (), ())


@pytest.mark.parametrize("found, unchecked", [
    ([gap(AssetKind.SERVICE, f"service:{A}")], {"certificats", "cles", "protocoles", "groupes"}),
    ([gap(AssetKind.PROTOCOL, f"protocol:{A}:TLSv1.3")], {"protocoles"}),
    ([gap(AssetKind.MAIL_POLICY, "dmarc:example.com", DNS)], {"dmarc"}),
    ([gap(AssetKind.MAIL_POLICY, "tls-rpt:example.com", DNS)], {"mta-sts"}),
    ([undetermined(AssetKind.COLLECTOR_ERROR, "e", DNS, "dns.mailpolicy", "x", T0)], {"spf", "dmarc"}),
])
def test_empty_table_says_when_the_check_did_not_succeed(found, unchecked):
    sound = [protocol(), cert(), group(), obs(AssetKind.DANE, "dane:a", A, present=False), zone(present=False),
             obs(AssetKind.DKIM_KEY, "dkim:example.com:s1", DNS, algorithm="RSA", revoked=False), policy("spf"),
             policy("dmarc", dmarc_policy="reject"), policy("mta-sts", sts_policy={"mode": "enforce"}),
             policy("tls-rpt")]
    assert {t.id for t in report(*sound).inventory if "n'a pas abouti" in t.empty} == set()
    assert {t.id for t in report(*sound, *found).inventory if "n'a pas abouti" in t.empty} == unchecked


def test_missing_targets_show_in_the_empty_tables():
    result = report(state=RunState(RunStatus.INCOMPLETE, 1, (DNS,)))
    assert {t.id for t in result.inventory if "n'a pas abouti" in t.empty} == {"dnssec", "dkim", "spf", "dmarc",
                                                                              "mta-sts"}


def test_order_independent_of_input():
    observations = [
        cert(), cert(B, position="intermediate"), cert(C, common_name=None), protocol(), protocol(B, "TLSv1.0"),
        protocol(address="192.0.2.1"), group(), group(target=B), group("X25519MLKEM768", "hybrid"), zone(),
        zone(ds=None, gaps=["dnssec:ds_status: DNS error: x"]), policy("spf"), policy("dmarc", present=False),
        gap(AssetKind.SERVICE, f"service:{C}", C), gap(AssetKind.TLS_GROUP, "tls-group:unknown", C),
        obs(AssetKind.DKIM_KEY, "dkim:example.com:s1", DNS, domain="example.com", selector="s1", algorithm="RSA",
            size=1024, revoked=False, weak=True)]
    expected = report(*observations)
    hash(expected)                                            # tuples and frozen values all the way down
    for seed in range(10):
        assert report(*random.Random(seed).sample(observations, len(observations))) == expected


def test_several_records_are_separate_lines_of_one_cell():
    """A line break inside a record stays in its record: the reader can tell the two apart."""
    spf = obs(AssetKind.MAIL_POLICY, "spf:example.com", DNS, policy="spf", domain="example.com", present=True,
              records=["v=spf1 -all", "v=spf1\n+all"])
    result = report(spf, zone(ds=["2 13 2 ab", "1 13 2 cd"]))
    assert table(result, "spf").rows == (("example.com", PRESENT, ("v=spf1\n+all", "v=spf1 -all")),)
    assert table(result, "dnssec").rows[0][2] == ("1 13 2 cd", "2 13 2 ab")


@pytest.mark.parametrize("bad", ["tls a.example.com", "ssh a.example.com:22", "tls b.example.org:443",
                                 "tls a.example.com:99999", "smtp a.example.com:25 extra", "scope"])
def test_one_unreadable_target_line_keeps_the_others(bad):
    from cbom.report.model import _declared
    text = f"scope example.com\ntls a.example.com:443\n{bad}\ndns example.com  # domain\n"
    assert _declared(text) == (("example.com",), ("tls://a.example.com:443", "dns://example.com"))


def _named(control: str) -> set[str] | None:
    """Coverage controls a gap row speaks for; None: every control of its target."""
    if control in ("Cible entière", "Contrôle interrompu", "Politique de messagerie"):
        return None
    if control == "Service TLS":
        return {"Versions de TLS", "Certificats", "Échange de clés"}
    if control.startswith(("TLS ", "SSL ", "Version")):
        return {"Versions de TLS"}
    named = {"Certificat": "Certificats", "SPF": "SPF et DMARC", "DMARC": "SPF et DMARC", "TLS-RPT": "MTA-STS",
             "MTA-STS et TLS-RPT": "MTA-STS"}
    return {named.get(control, control)}


SCENARIOS = {
    "protocol only": ([protocol()], None),
    "certificate only, not declared": ([cert()], None),
    "rows without their proof": ([cert(not_after=None), protocol(version=None), group(pqc=None)], None),
    "unreachable service": ([gap(AssetKind.SERVICE, f"service:{A}")], None),
    "one domain row": ([policy("spf")], None),
    "missing target": ([group()], RunState(RunStatus.INCOMPLETE, 3, (B, DNS))),
    "unknown run": ([group()], RunState(RunStatus.UNKNOWN)),
    "partial row": ([zone(ds=None, gaps=["dnssec:ds_status: DNS error: timeout"])], None),
}


@pytest.mark.parametrize("name", SCENARIOS)
def test_every_unverified_control_has_its_line_in_non_verifie(name):
    observations, state = SCENARIOS[name]
    run = RunInfo("ab" * 16, T0, TEXT + "tls a.example.com:443\ntls b.example.com:443\n")
    result = report(*observations, state=state, run=run)
    missing = {g.target for g in result.gaps if g.control == "Cible entière"}
    pairs = unverified(observations, {o.target for o in observations} | {A, B} | missing, missing)
    assert pairs and len(pairs) == sum(c.unverified for c in result.coverage)
    for target, control in pairs:
        assert any(g.target == target and (_named(g.control) is None or control in _named(g.control))
                   for g in result.gaps), (target, control)
    assert "ne signifie pas que tout va bien" in result.status_text


def test_a_control_without_any_result_says_so():
    result = report(protocol())
    assert {(g.control, g.explanation, g.detail, g.partial) for g in result.gaps} == {
        (c, "Aucun résultat exploitable n'est enregistré pour ce contrôle.", "", False)
        for c in ("Certificats", "Échange de clés", "DANE")}
    assert "3 contrôles sur 4" in result.status_text


def test_the_header_counts_in_controls_like_the_summary():
    result = report(gap(AssetKind.SERVICE, f"service:{A}"), protocol(B), cert(B), group(target=B),
                    obs(AssetKind.DANE, "dane:b", B, present=False))
    assert "4 contrôles sur 8 n'ont pas pu être vérifiés" in result.status_text
    assert "élément" not in result.status_text
