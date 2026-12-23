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
TABLES = ("certificats", "cles", "protocoles", "groupes", "ssh-serveurs", "ssh-algorithmes", "ssh-cles", "dnssec",
          "dkim", "spf", "dmarc", "dane", "mta-sts")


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


def test_a_scope_refused_today_does_not_hide_the_targets_of_an_older_run():
    result = report(run=RunInfo("ab" * 16, T0, "scope com\ntls a.example.com:443\n"))
    assert result.scope == ("com",) and result.pqc.unknown == ("tls://a.example.com:443",)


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


@pytest.mark.parametrize("bad", ["tls a.example.com", "ssh a.example.com", "tls b.example.org:443",
                                 "tls a.example.com:99999", "smtp a.example.com:25 extra", "scope",
                                 "ftp a.example.com:21"])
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
    if control == "Service SSH":
        return {"Version SSH", "Algorithmes SSH", "Clés d'hôte SSH"}
    if control.endswith("SSH"):
        return {{"Clé d'hôte SSH": "Clés d'hôte SSH"}.get(control, control)}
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
    "unreachable ssh server": ([gap(AssetKind.SERVICE, "service:ssh://s1.example.com:22", "ssh://s1.example.com:22",
                                    "ssh connection failed: x")], None),
    "ssh collector error": ([undetermined(AssetKind.COLLECTOR_ERROR, "e", "ssh://s1.example.com:22", "ssh",
                                          "ssh failed: RuntimeError: x", T0)], None),
    "ssh server only": ([obs(AssetKind.SSH_SERVER, "ssh-server:s1.example.com:22", "ssh://s1.example.com:22",
                             protocol_version="2.0")], None),
    "truncated ssh list": ([obs(AssetKind.SSH_SERVER, "ssh-server:s1.example.com:22", "ssh://s1.example.com:22",
                                protocol_version="2.0", gaps=["kexinit: host_key list truncated at 128 names"])],
                           None),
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


S1, S2, S3 = (f"ssh://{x}.example.com:22" for x in ("s1", "s2", "s3"))


def ssh_server(target, **kw):
    host = target.partition("://")[2]
    attributes = dict(endpoint=host, address="192.0.2.7", banner="SSH-2.0-OpenSSH_9.9", protocol_version="2.0",
                      software="OpenSSH_9.9", comments="", kexinit={"kex": []}, extensions=[])
    return obs(AssetKind.SSH_SERVER, f"ssh-server:{host}", target, **{**attributes, **kw})


def ssh_alg(target, name, roles=("kex",), **kw):
    host = target.partition("://")[2]
    return obs(AssetKind.SSH_ALGORITHM, f"ssh-alg:{host}:{name}", target, name=name, roles=list(roles), **kw)


def ssh_key(target, key_type="ssh-ed25519", **kw):
    host = target.partition("://")[2]
    attributes = dict(type=key_type, announced=[key_type], algorithm="Ed25519", fingerprint_sha256="SHA256:abc",
                      kex_used="curve25519-sha256")
    return obs(AssetKind.SSH_HOST_KEY, f"ssh-hostkey:{host}:{key_type}", target, **{**attributes, **kw})


def test_ssh_targets_in_pqc_lists():
    result = report(group(),
                    ssh_server(S1), ssh_alg(S1, "mlkem768x25519-sha256", pqc="hybrid"),
                    ssh_alg(S1, "curve25519-sha256", pqc="none"),
                    ssh_server(S2), ssh_alg(S2, "curve25519-sha256", pqc="none"),
                    ssh_server(S3), ssh_alg(S3, "curve25519-sha256", pqc="none"),
                    ssh_alg(S3, "odd-kex@example.com", pqc="unknown"))
    assert result.pqc.hybrid == (S1,)
    assert result.pqc.none == (S2, A)
    assert result.pqc.unknown == (S3,)


def test_unfinished_ssh_target_is_pqc_unknown():
    """Review Focus: an interrupted run never turns a missing ssh target into pqc-none."""
    run = RunInfo("ab" * 16, T0, TEXT + "ssh s1.example.com:22\nssh s2.example.com:22\n")
    result = report(ssh_server(S1), ssh_alg(S1, "curve25519-sha256", pqc="none"),
                    state=RunState(RunStatus.INCOMPLETE, 2, (S2,)), run=run)
    assert result.pqc.unknown == (S2,)
    assert result.pqc.none == (S1,)
    assert all(p.target != S2 for f in result.findings for p in f.places)
    assert {(g.target, g.control) for g in result.gaps if g.target == S2} == {(S2, "Cible entière")}
    assert {c.control: c.unverified for c in result.coverage}["Version SSH"] == 1
    interrupted = report(ssh_server(S1), ssh_alg(S1, "curve25519-sha256", pqc="none"),
                         state=RunState(RunStatus.INCOMPLETE, 2, (S1,)), run=run)
    assert interrupted.pqc.unknown == (S1, S2) and interrupted.findings == ()


def test_unfinished_ssh_target_of_an_unknown_run_is_pqc_unknown():
    run = RunInfo("ab" * 16, T0, TEXT + "ssh s1.example.com:22\n")
    result = report(state=RunState(RunStatus.UNKNOWN), run=run)
    assert result.pqc.unknown == (S1,) and result.findings == ()


@pytest.mark.parametrize("bad", ["", "tls a.example.com\n", "ssh nowhere.example.net:22\n"])
def test_declared_keeps_ssh_lines(bad):
    from cbom.report.model import _declared
    text = f"scope example.com\nssh bastion.example.com:22\n{bad}tls a.example.com:443\n"
    assert _declared(text) == (("example.com",), ("ssh://bastion.example.com:22", "tls://a.example.com:443"))


LOOKS = ("Pour chaque serveur SSH déclaré : la version du protocole, les algorithmes proposés (échange de clés, "
         "clés d'hôte, chiffrements, MAC) et les clés d'hôte, sans jamais s'authentifier.")
NOT_WITH = ("Les applications mobiles, le JavaScript des sites et le réseau interne ne sont pas couverts, ni "
            "l'authentification et la configuration interne des serveurs SSH, ni les ports non déclarés.")
NOT_WITHOUT = ("SSH (aucune cible SSH déclarée), les applications mobiles, le JavaScript des sites et le réseau "
               "interne ne sont pas couverts.")
REST_NOT = (" Chaque service est inventorié sur une seule de ses adresses. Les clés DKIM ne sont cherchées que sous "
            "des noms de sélecteurs courants : d'autres peuvent exister.")
LOOKS_TLS = ("Pour chaque service déclaré (TLS direct, SMTP et IMAP avec STARTTLS) : les certificats présentés, les "
             "versions de TLS et les suites acceptées, les groupes d'échange de clés et l'enregistrement DANE. Pour "
             "chaque domaine déclaré : DNSSEC, DKIM, SPF, DMARC, MTA-STS et TLS-RPT. Seules les cibles approuvées "
             "avant le scan sont contactées.")


def test_method_with_and_without_ssh():
    without = dict(report(protocol()).method)
    assert without["Ce que l'outil regarde"] == LOOKS_TLS
    assert without["Ce que l'outil ne regarde pas"] == NOT_WITHOUT + REST_NOT
    with_ssh = report(protocol(), ssh_server(S1))
    assert [title for title, _ in with_ssh.method] == [title for title, _ in report().method]
    method = dict(with_ssh.method)
    assert method["Ce que l'outil regarde"] == LOOKS_TLS + " " + LOOKS
    assert method["Ce que l'outil ne regarde pas"] == NOT_WITH + REST_NOT
    assert method["Comment lire la confiance"] == without["Comment lire la confiance"]


def test_ssh_tables():
    result = report(ssh_server(S1, comments="Debian-1"), ssh_server(S2, software="dropbear_2022.83"),
                    ssh_alg(S1, "curve25519-sha256", pqc="none"), ssh_alg(S2, "curve25519-sha256", pqc="none"),
                    ssh_alg(S1, "mlkem768x25519-sha256", pqc="hybrid"),
                    ssh_alg(S1, "aes256-gcm@openssh.com", ("cipher",), directions=["c2s", "s2c"]),
                    ssh_alg(S1, "rsa-sha2-512", ("host-key",)),
                    ssh_alg(S1, "odd", ("kex",), pqc="unknown"),
                    ssh_key(S1), ssh_key(S1, "ssh-rsa", announced=["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"],
                                         algorithm="RSA", size=3072, fingerprint_sha256="SHA256:def"),
                    ssh_key(S2))
    assert table(result, "ssh-serveurs").columns == ("Service", "Version", "Logiciel", "Adresse testée")
    assert table(result, "ssh-serveurs").rows == (
        (S1, "2.0", "OpenSSH_9.9 Debian-1", "192.0.2.7"), (S2, "2.0", "dropbear_2022.83", "192.0.2.7"))
    assert table(result, "ssh-algorithmes").columns == ("Algorithme", "Rôles", "Post-quantique", "Vu sur")
    assert table(result, "ssh-algorithmes").rows == (
        ("aes256-gcm@openssh.com", "chiffrement", NOT_APPLICABLE_, S1),
        ("curve25519-sha256", "échange de clés", "non", f"{S1}, {S2}"),
        ("mlkem768x25519-sha256", "échange de clés", "oui, hybride", S1),
        ("odd", "échange de clés", UNCHECKED, S1),
        ("rsa-sha2-512", "clé d'hôte", NOT_APPLICABLE_, S1))
    assert table(result, "ssh-cles").columns == ("Type", "Clé", "Empreinte SHA-256", "Vu sur")
    assert table(result, "ssh-cles").rows == (
        ("rsa-sha2-512, rsa-sha2-256, ssh-rsa", "RSA 3072 bits", "SHA256:def", S1),
        ("ssh-ed25519", "Ed25519", "SHA256:abc", f"{S1}, {S2}"))


NOT_APPLICABLE_ = "sans objet"


def test_ssh_tables_say_when_the_check_did_not_succeed():
    result = report(gap(AssetKind.SERVICE, f"service:{S1}", S1, "ssh connection failed: x"))
    assert {t.id for t in result.inventory if "n'a pas abouti" in t.empty} == {
        "ssh-serveurs", "ssh-algorithmes", "ssh-cles"}
    result = report(ssh_server(S1), ssh_alg(S1, "curve25519-sha256", pqc="none"),
                    gap(AssetKind.SSH_HOST_KEY, "ssh-hostkey:s1.example.com:22:ssh-rsa", S1, "host key not "
                        "retrieved: connection refused"))
    assert {t.id for t in result.inventory if "n'a pas abouti" in t.empty} == {"ssh-cles"}


@pytest.mark.parametrize("found, flagged", [
    ([obs(AssetKind.SSH_SERVER, "ssh-server:s1.example.com:22", S1)], {"ssh-serveurs", "ssh-algorithmes", "ssh-cles"}),
    ([ssh_server(S1), ssh_alg(S1, "curve25519-sha256", pqc="none")], {"ssh-cles"}),
    ([gap(AssetKind.SERVICE, f"service:{S1}", S1, "ssh connection failed: x")],
     {"ssh-serveurs", "ssh-algorithmes", "ssh-cles"}),
])
def test_ssh_gaps_flag_only_the_ssh_tables(found, flagged):
    """Review: "Version SSH" must not flag the TLS table "protocoles"; unverified host keys must flag "ssh-cles"."""
    run = RunInfo("ab" * 16, T0, "scope example.com\nssh s1.example.com:22\n")
    result = report(*found, run=run)
    assert {t.id for t in result.inventory if "n'a pas abouti" in t.empty} == flagged


def test_a_gap_of_an_unknown_kind_of_target_still_flags_by_control():
    result = report(gap(AssetKind.PROTOCOL, "protocol:x:TLSv1.3", "odd://x"))
    assert "protocoles" in {t.id for t in result.inventory if "n'a pas abouti" in t.empty}


def test_ssh_target_with_truncated_kex_list_is_pqc_unknown():
    result = report(ssh_server(S1, truncated_lists=["kex"], gaps=["kexinit: kex list truncated at 128 names"]),
                    *(ssh_alg(S1, f"classic-{i}-sha256", pqc="none") for i in range(128)))
    assert result.pqc.unknown == (S1,) and result.pqc.none == ()
    assert "pqc-none" not in {f.rule.id for f in result.findings}
