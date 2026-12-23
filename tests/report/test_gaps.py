from dataclasses import replace

import pytest

from cbom.core.model import AssetKind, undetermined
from cbom.core.store import RunState, RunStatus
from cbom.report.gaps import UNEXPLAINED, Gap, collect, explain
from helpers.factories import T0, make_observation

A, B = "tls://a.example.com:443", "tls://b.example.com:443"
DNS = "dns://example.com"
DONE = RunState(RunStatus.COMPLETE, planned=1)


def gap(kind, key, reason="DNS error: timeout", target=DNS, source="test", detail=None):
    return undetermined(kind, key, target, source, reason, T0, detail=detail)


# Every family of reasons written by the collectors and the runner, older versions included.
@pytest.mark.parametrize("reason, words", [
    ("DNS resolution failed: a.example.com: Name or service not known", "traduit en adresse"),
    ("connectivity error: no TLS version or cipher suite accepted by the server (tried 192.0.2.1)", "a été joint"),
    ("connectivity error: the server only supports SSL 2.0 (tried 192.0.2.1)", "n'accepte que SSL 2.0"),
    ("connectivity error: connection timed out (tried 192.0.2.1, 192.0.2.2)", "dans le délai"),
    ("connectivity error: connection timed out (tried 192.0.2.1); other addresses not tried: 2", "dans le délai"),
    ("connectivity error: connection refused or reset by the server (tried 192.0.2.1)", "refusé ou coupé"),
    ("connectivity error: STARTTLS rejected by the server (tried 192.0.2.1)", "a refusé le passage"),
    ("connectivity error: STARTTLS not offered by the server (tried 192.0.2.1)", "ne propose pas STARTTLS"),
    ("TLS handshake timed out for 5 cipher suites", "impossible de dire"),
    ("TLS 1.3 handshake timed out: its key exchange groups are unknown", "post-quantiques"),
    ("connectivity error: STARTTLS negotiation failed (tried 192.0.2.1)", "a échoué"),
    ("connectivity error: TLS handshake timed out (tried 192.0.2.1)", "négociation TLS n'a pas abouti"),
    ("connectivity error: TLS handshake rejected by the server (tried 192.0.2.1)", "refusé la négociation TLS"),
    ("connectivity error: connection failed (tried 192.0.2.1)", "connexion au serveur a échoué"),
    ("connectivity error: no TLS connectivity (tried 192.0.2.1)", "Aucune connexion TLS"),
    ("connectivity error: OddError: a; b (tried 192.0.2.1)", "Aucune connexion TLS"),
    ("connectivity error: connection timed out (tried 192.0.2.1); connection failed (tried 2001:db8::1)",
     "aucune des adresses"),
    ('connectivity error: tool.errors.ServerTlsConfigurationNotSupported: a.example.com:443 -> "x".', "a été joint"),
    ('connectivity error: tool.errors.ServerTlsConfigurationNotSupported: a -> "Server only supports SSL 2.0',
     "n'accepte que SSL 2.0"),
    ("connectivity error: connection timed out", "dans le délai"),
    ("scan command error: BUG_IN_SSLYZE", "Le test a échoué"),
    ("non-public address refused: a.example.com: 10.0.0.1", "interne ou réservée"),
    ("time limit of the target reached", "avant la fin de ce test"),
    ("no clear answer to post-quantum key exchange: X25519MLKEM768", "impossible de dire s'il le refuse"),
    ("connectivity error: time limit of the target reached (tried 192.0.2.1)", "avant qu'une connexion TLS"),
    ("certificate could not be read by the scanner", "n'a pas pu être lu"),
    ("unreadable leaf certificate: bad", "n'a pas pu être lu"),
    ("unsupported public key type X (leaf certificate)", "type de clé"),
    ("DNS error: timeout", "requête DNS"),
    ("multiple v=spf1 records", "un seul est permis"),
    ("multiple DKIM records", "un seul est permis"),
    ("not a zone apex (CNAME to b.example.com)", "racine d'une zone"),
    ("not a zone apex", "racine d'une zone"),
    ("no DKIM key at known selectors (probed: s1, s2); MX lookup failed: x", "ne prouve pas"),
    ("wildcard DKIM record: selectors cannot be confirmed", "tout sélecteur"),
    ("wildcard check failed: timeout; DNS errors on: s1", "à confirmer"),
    ("DNS errors on: s1, s2", "sélecteurs DKIM"),
    ("MX lookup failed: timeout", "serveurs de messagerie"),
    ("unparseable DKIM public key: not an RSA key", "clé DKIM publiée"),
    ("dns.dane failed: RuntimeError: boom", "erreur de l'outil"),
])
def test_reason_families(reason, words):
    (found,) = collect([gap(AssetKind.SERVICE, "k", reason)], DONE)
    assert words in found.explanation
    assert found.explanation.endswith(".")
    assert found.detail == reason


@pytest.mark.parametrize("entry, words", [
    ("cert: other certificates of a.example.com:443 not checked (TLS 1.2 not accepted)", "autres certificats"),
    ("tls:cipher_suites: TLS handshake timed out for 3 cipher suites", "impossible de dire"),
    ("cert:trust: chain validation inconclusive: odd", "si l'autorité est reconnue"),
    ("dane:dnssec: DNSSEC state of the zone could not be read", "état DNSSEC"),
    ("dane:dnssec: the records are in an unapproved zone (b.example.net)", "hors du périmètre"),
    ("dnssec:ds_status: DNS error: timeout", "requête DNS"),
    ("mtasts:mode: tls mta-sts.example.com:443 is not an approved target", "cibles autorisées"),
    ("mtasts:mode: policy fetch failed: DNS resolution failed: x", "téléchargée"),
    ("mtasts:mode: invalid policy: missing or invalid max_age", "pas valide"),
    ("mtasts:policy: policy may be truncated", "incomplète"),
    ("dkim:selector: wildcard check failed: timeout", "à confirmer"),
])
def test_partial_gap_families(entry, words):
    (found,) = collect([make_observation(kind=AssetKind.DANE, attributes={"gaps": [entry]})], DONE)
    assert words in found.explanation
    assert (found.detail, found.partial, found.control) == (entry, True, "DANE")


@pytest.mark.parametrize("kind, key, source, control", [
    (AssetKind.SERVICE, f"service:{A}", "x", "Service TLS"),
    (AssetKind.PROTOCOL, f"protocol:{A}:TLSv1.3", "x", "TLS 1.3"),
    (AssetKind.PROTOCOL, f"protocol:{A}:SSLv2", "x", "SSL 2.0"),
    (AssetKind.PROTOCOL, "protocol:a.example.com:443", "x", "Version de TLS"),
    (AssetKind.TLS_GROUP, f"tls-group:unknown:{A}", "x", "Échange de clés"),
    (AssetKind.CERTIFICATE, "cert:unknown:a.example.com:443", "x", "Certificat"),
    (AssetKind.DKIM_KEY, "dkim:example.com:unknown-selectors", "x", "DKIM"),
    (AssetKind.DNSSEC_ZONE, "dnssec:example.com", "x", "DNSSEC"),
    (AssetKind.DANE, "dane:_443._tcp.a.example.com", "x", "DANE"),
    (AssetKind.MAIL_POLICY, "spf:example.com", "x", "SPF"),
    (AssetKind.MAIL_POLICY, "dmarc:example.com", "x", "DMARC"),
    (AssetKind.MAIL_POLICY, "mta-sts:example.com", "x", "MTA-STS"),
    (AssetKind.MAIL_POLICY, "tls-rpt:example.com", "x", "TLS-RPT"),
    (AssetKind.MAIL_POLICY, "odd", "x", "Politique de messagerie"),
    (AssetKind.COLLECTOR_ERROR, "collector-error:dns.dkim:x", "dns.dkim", "DKIM"),
    (AssetKind.COLLECTOR_ERROR, "collector-error:tls.scanner:x", "tls.scanner", "Service TLS"),
    (AssetKind.COLLECTOR_ERROR, "collector-error:odd:x", "odd", "Contrôle interrompu"),
])
def test_control_names(kind, key, source, control):
    (found,) = collect([gap(kind, key, source=source)], DONE)
    assert found.control == control


def test_unknown_reason_keeps_its_detail():
    (found,) = collect([gap(AssetKind.DANE, "k", "something new", detail="raw text")], DONE)
    assert found == Gap(DNS, "DANE", UNEXPLAINED, "something new [raw text]", False)


@pytest.mark.parametrize("kind", list(AssetKind))
def test_gap_without_any_attribute(kind):
    (found,) = collect([make_observation(kind=kind, key="k", determined=False, attributes={})], DONE)
    assert (found.explanation, found.detail) == (UNEXPLAINED, "")


def test_missing_targets():
    started = make_observation(target=B)
    state = RunState(RunStatus.INCOMPLETE, planned=3, missing=(B, A))
    assert collect([started], state) == (
        Gap(A, "Cible entière", "Le scan s'est arrêté avant cette cible.", "", False),
        Gap(B, "Cible entière", "Le scan s'est arrêté pendant le contrôle de cette cible.", "", False))
    (unknown,) = collect([], RunState(RunStatus.UNKNOWN, missing=(A,)))
    assert unknown.explanation == "Aucun résultat n'est enregistré pour cette cible."


def test_determined_without_gap_and_explain_empty():
    assert collect([make_observation()], DONE) == ()
    assert explain("") == UNEXPLAINED


# Databases written before partial gaps were recorded: the failure is only in the values.
OLDER = [
    (make_observation(kind=AssetKind.DNSSEC_ZONE, key="dnssec:example.com", target=DNS,
                      attributes={"domain": "example.com", "present": True, "ds_records": None}),
     "DNSSEC", "requête DNS"),
    (make_observation(kind=AssetKind.DANE, key="dane:_443._tcp.a.example.com", target=A,
                      attributes={"present": True, "records": [{"usage": 3}], "dnssec": None}), "DANE", "état DNSSEC"),
    (make_observation(kind=AssetKind.DANE, key="dane:_443._tcp.a.example.com", target=A,
                      attributes={"present": True, "records": [{"usage": 3}], "dnssec": "undetermined"}),
     "DANE", "état DNSSEC"),
    (make_observation(kind=AssetKind.MAIL_POLICY, key="mta-sts:example.com", target=DNS,
                      attributes={"policy": "mta-sts", "present": True, "sts_policy": None,
                                  "sts_policy_reason": "policy fetch failed: timeout"}), "MTA-STS", "téléchargée"),
    (make_observation(kind=AssetKind.MAIL_POLICY, key="mta-sts:example.com", target=DNS,
                      attributes={"policy": "mta-sts", "present": True, "sts_policy": None}),
     "MTA-STS", "pas pu être lue"),
]


@pytest.mark.parametrize("row, control, words", OLDER)
def test_older_rows_give_their_partial_gap(row, control, words):
    (found,) = collect([row], DONE)
    assert (found.control, found.partial) == (control, True)
    assert words in found.explanation


@pytest.mark.parametrize("row, control, words", OLDER)
def test_a_recorded_gap_is_not_counted_twice(row, control, words):
    recorded = replace(row, attributes={**row.attributes, "gaps": [p.detail for p in collect([row], DONE)]})
    assert len(collect([recorded], DONE)) == 1


@pytest.mark.parametrize("row, control, words", OLDER)
def test_older_rows_without_failure_give_no_gap(row, control, words):
    absent = replace(row, attributes={**row.attributes, "present": False})
    assert collect([absent], DONE) == ()


S = "ssh://s.example.com:22"


@pytest.mark.parametrize("reason, words", [
    ("DNS resolution failed: s.example.com: Name or service not known", "traduit en adresse"),
    ("ssh connection failed: timed out (tried 192.0.2.1); other addresses not tried: 2", "serveur SSH"),
    ("no SSH identification string", "ne s'est pas présenté comme un serveur SSH"),
    ("timed out before SSH identification string", "délai prévu"),
    ("server disconnected: too many connections", "a coupé la connexion"),
    ("server disconnected", "a coupé la connexion"),
])
def test_ssh_service_reasons(reason, words):
    (found,) = collect([gap(AssetKind.SERVICE, f"service:{S}", reason, S, "ssh")], DONE)
    assert (found.control, found.detail) == ("Service SSH", reason)
    assert words in found.explanation and found.explanation != UNEXPLAINED


@pytest.mark.parametrize("kind, reason, words", [
    (AssetKind.SSH_ALGORITHM, "SSH protocol 1 only: not inventoried", "SSH 1"),
    (AssetKind.SSH_HOST_KEY, "SSH protocol 1 only: not inventoried", "SSH 1"),
    (AssetKind.SSH_ALGORITHM, "key exchange init not read: server disconnected", "liste des algorithmes"),
    (AssetKind.SSH_HOST_KEY, "host key not retrieved: no common key exchange method", "aucune méthode"),
    (AssetKind.SSH_HOST_KEY, "host key not retrieved: connection limit of 8 reached", "nombre de connexions"),
    (AssetKind.SSH_HOST_KEY, "host key not retrieved: connection refused", "n'a pas pu être obtenue"),
    (AssetKind.SSH_HOST_KEY, "host key not retrieved: server sent a ssh-rsa key", "n'a pas pu être obtenue"),
    (AssetKind.SSH_HOST_KEY, "host key not retrieved: server disconnected: bye", "n'a pas pu être obtenue"),
])
def test_ssh_reasons(kind, reason, words):
    (found,) = collect([gap(kind, "k", reason, S, "ssh")], DONE)
    assert words in found.explanation and found.explanation.endswith(".")


@pytest.mark.parametrize("kind, source, control", [
    (AssetKind.SERVICE, "ssh", "Service SSH"),
    (AssetKind.COLLECTOR_ERROR, "ssh", "Service SSH"),
    (AssetKind.SSH_SERVER, "ssh", "Version SSH"),
    (AssetKind.SSH_ALGORITHM, "ssh", "Algorithmes SSH"),
    (AssetKind.SSH_HOST_KEY, "ssh", "Clé d'hôte SSH"),
])
def test_ssh_control_names(kind, source, control):
    (found,) = collect([gap(kind, "k", "x", S, source)], DONE)
    assert found.control == control


@pytest.mark.parametrize("truncated, controls", [
    ("kex", ["Algorithmes SSH"]), ("macs_s2c", ["Algorithmes SSH"]),
    ("host_key", ["Algorithmes SSH", "Clé d'hôte SSH"])])
def test_a_truncated_list_is_an_algorithm_gap(truncated, controls):
    entry = f"kexinit: {truncated} list truncated at 128 names"
    server = make_observation(kind=AssetKind.SSH_SERVER, key="ssh-server:s.example.com:22", target=S,
                              attributes={"protocol_version": "2.0", "truncated_lists": [truncated],
                                          "gaps": [entry]})
    found = collect([server], DONE)
    assert [(g.control, g.detail, g.partial) for g in found] == [(c, entry, True) for c in controls]
    assert all("trop longue" in g.explanation for g in found)
