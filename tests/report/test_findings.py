import random
import re
from datetime import timedelta

import pytest

from cbom.core.model import AssetKind, undetermined
from cbom.report.findings import evaluate
from cbom.report.rules import RULES, Level
from helpers.factories import T0, make_observation

A, B = "tls://a.example.com:443", "tls://b.example.com:443"
DNS = "dns://example.com"
SHA256 = {"name": "sha256WithRSAEncryption", "oid": "1.2.840.113549.1.1.11"}
SHA1 = {"name": "sha1WithRSAEncryption", "oid": "1.2.840.113549.1.1.5"}


def obs(kind, key, target=A, determined=True, weak=False, **attributes):
    return make_observation(kind=kind, key=key, target=target, determined=determined, weak=weak,
                            attributes=attributes)


def ids(*observations):
    return {f.rule.id for f in evaluate(observations)}


def cert(target=A, size=4096, algorithm="RSA", not_after=T0 + timedelta(days=90), signature=SHA256,
         position="leaf", subject="CN=a.example.com", issuer="CN=Example CA", **kw):
    return obs(AssetKind.CERTIFICATE, "cert:sha256:aa", target, subject=subject, issuer=issuer,
               common_name="a.example.com", not_after=not_after.isoformat(), signature_algorithm=signature,
               public_key={"algorithm": algorithm, "size": size}, position=position, **kw)


def protocol(version, *suites, target=A, **kw):
    return obs(AssetKind.PROTOCOL, f"protocol:{target}:{version}", target, version=version,
               cipher_suites=[{"name": s} for s in suites or ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",)], **kw)


TLS13 = protocol("TLSv1.3", "TLS_AES_128_GCM_SHA256")


def group(name="X25519", pqc="none", target=A, **kw):
    return obs(AssetKind.TLS_GROUP, f"tls-group:{name}", target, group=name, pqc=pqc, **kw)


def dkim(size=1024, revoked=False, selector="mail", **kw):
    return obs(AssetKind.DKIM_KEY, f"dkim:example.com:{selector}", DNS, domain="example.com", selector=selector,
               algorithm="RSA", size=size, revoked=revoked, **kw)


def dnskey(size=1024, algorithm=8, **kw):
    return obs(AssetKind.DNSSEC_KEY, f"dnskey:example.com:{algorithm}:1:ab", DNS, domain="example.com",
               algorithm=algorithm, size=size, role="ZSK", key_tag=1, **kw)


def dmarc(domain="example.com", present=True, policy="reject", **kw):
    attributes = {"dmarc_policy": policy} if present else {}
    return obs(AssetKind.MAIL_POLICY, f"dmarc:{domain}", f"dns://{domain}", policy="dmarc", domain=domain,
               present=present, **attributes, **kw)


def zone(ds_records=(), present=True, **kw):
    return obs(AssetKind.DNSSEC_ZONE, "dnssec:example.com", DNS, domain="example.com", present=present,
               ds_records=None if ds_records is None else list(ds_records), **kw)


def dane(dnssec="unsigned", present=True, **kw):
    return obs(AssetKind.DANE, "dane:_443._tcp.a.example.com", name="_443._tcp.a.example.com", present=present,
               dnssec=dnssec, **kw)


@pytest.mark.parametrize("rule, observations", [
    ("tls-ssl", [protocol("SSLv2"), TLS13]),
    ("tls-ssl", [protocol("SSLv3"), TLS13]),
    ("tls-old", [protocol("TLSv1.0"), TLS13]),
    ("tls-old", [protocol("TLSv1.1"), TLS13]),
    ("cert-expired", [cert(not_after=T0 - timedelta(days=1))]),
    ("cert-expiring", [cert(not_after=T0 + timedelta(days=10))]),
    ("rsa-short", [cert(size=1024)]),
    ("rsa-short", [dkim()]),
    *[("rsa-short", [dnskey(algorithm=a)]) for a in (5, 7, 8, 10)],
    ("cert-weak-hash", [cert(signature=SHA1)]),
    ("cert-weak-hash", [cert(signature={"name": "ecdsa-with-SHA1"}, position="intermediate")]),
    ("cert-weak-hash", [cert(signature={"name": "md5WithRSAEncryption"})]),
    ("tls-no-pfs", [protocol("TLSv1.2", "TLS_RSA_WITH_AES_128_GCM_SHA256"), TLS13]),
    ("tls-no-pfs", [protocol("TLSv1.2", "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256"), TLS13]),
    ("dmarc-weak", [dmarc(present=False)]),
    ("dmarc-weak", [dmarc(policy="none")]),
    ("dmarc-weak", [dmarc(policy="NONE")]),
    ("dmarc-weak", [dmarc(policy=None)]),
    ("dmarc-weak", [dmarc(policy="rejected")]),
    ("tlsa-unsigned", [dane("unsigned")]),
    ("tlsa-unsigned", [dane("island")]),
    ("dnssec-no-ds", [zone()]),
    ("rsa-2030", [cert(size=2048)]),
    ("rsa-2030", [dkim(size=2048)]),
    ("rsa-2030", [dnskey(size=2048)]),
    ("tls-no-13", [protocol("TLSv1.2")]),
    ("pqc-none", [group()]),
])
def test_rule_triggers_alone(rule, observations):
    assert ids(*observations) == {rule}


@pytest.mark.parametrize("observations", [
    [],
    [cert(), TLS13, protocol("TLSv1.2"), group(), group("X25519MLKEM768", "hybrid")],
    [group("MLKEM768", "pure")],
    [dmarc(), dane("signed"), dane("undetermined"), dane(None, present=False), zone(["1 8 2 ab"])],
    [zone(present=False)],
    [dmarc(policy="quarantine")],
    [dmarc(policy="Reject")],
    [obs(AssetKind.MAIL_POLICY, "dmarc:example.com", DNS, policy="dmarc", domain="example.com", present=True)],
    [obs(AssetKind.MAIL_POLICY, "spf:example.com", DNS, policy="spf", domain="example.com", present=False)],
    [dkim(size=None, revoked=True)],
    [dnskey(size=256, algorithm=13)],
    [protocol("TLSv1.2", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_PSK_DHE_WITH_AES_128_CCM_8"), TLS13],
])
def test_nothing_to_report(observations):
    assert evaluate(observations) == ()


def test_undetermined_never_triggers():
    unknown = dict(determined=False)
    assert evaluate([
        protocol("SSLv3", "TLS_RSA_WITH_RC4_128_SHA", **unknown), protocol("TLSv1.0", **unknown),
        protocol("TLSv1.2", **unknown), cert(size=1024, signature=SHA1, not_after=T0 - timedelta(1), **unknown),
        cert(size=2048, not_after=T0 + timedelta(1), **unknown), dkim(**unknown), dnskey(**unknown),
        dmarc(present=False, **unknown), dmarc(policy="none", **unknown), dane(**unknown), zone(**unknown),
        group(**unknown), obs(AssetKind.SERVICE, "service:x", **unknown),
        obs(AssetKind.COLLECTOR_ERROR, "collector-error:x", **unknown)]) == ()


@pytest.mark.parametrize("kind", list(AssetKind))
def test_rows_without_attributes_are_silent(kind):                    # Review Focus: older databases
    assert evaluate([obs(kind, "k")]) == ()


def test_certificate_is_named_without_common_name():
    old = cert(size=1024)
    del old.attributes["common_name"]
    (finding,) = evaluate([old])
    assert finding.places[0].subject == "CN=a.example.com"


@pytest.mark.parametrize("not_after, expected", [
    (T0 + timedelta(days=30), {"cert-expiring"}),
    (T0 + timedelta(days=30, seconds=1), set()),
    (T0, {"cert-expiring"}),
    (T0 - timedelta(seconds=1), {"cert-expired"}),
])
def test_expiry_boundaries(not_after, expected):
    assert ids(cert(not_after=not_after)) == expected


@pytest.mark.parametrize("make", [cert, dkim, dnskey])
@pytest.mark.parametrize("size, expected", [
    (2047, {"rsa-short"}), (2048, {"rsa-2030"}), (3071, {"rsa-2030"}), (3072, set())])
def test_rsa_boundaries(make, size, expected):
    assert ids(make(size=size)) == expected


def test_short_elliptic_curve_key_is_not_a_short_rsa_key():
    assert ids(cert(algorithm="EC", size=256)) == set()


def test_ds_unknown_is_silent():
    assert ids(zone(ds_records=None)) == set()


def test_root_signature_ignored():
    root = dict(signature=SHA1, subject="CN=Example Root", issuer="CN=Example Root")
    assert ids(cert(position="intermediate", **root)) == set()
    assert ids(cert(position="leaf", **root)) == {"cert-weak-hash"}


def test_parent_dmarc_covers_subdomain():
    sub = dmarc("mail.example.com", present=False)
    assert ids(sub, dmarc()) == set()
    assert ids(sub, dmarc("ample.com")) == {"dmarc-weak"}             # not a parent: no label boundary
    (finding,) = evaluate([sub, dmarc(present=False)])
    assert len(finding.places) == 2


@pytest.mark.parametrize("parent, expected", [
    (undetermined(AssetKind.MAIL_POLICY, "dmarc:example.com", DNS, "dns.mailpolicy", "DNS error: x", T0), set()),
    (undetermined(AssetKind.COLLECTOR_ERROR, f"collector-error:dns.mailpolicy:{DNS}", DNS, "dns.mailpolicy",
                  "x", T0), set()),
    (undetermined(AssetKind.COLLECTOR_ERROR, f"collector-error:dns.dkim:{DNS}", DNS, "dns.dkim", "x", T0),
     {"dmarc-weak"}),
    (undetermined(AssetKind.MAIL_POLICY, "spf:example.com", DNS, "dns.mailpolicy", "DNS error: x", T0),
     {"dmarc-weak"}),
    (undetermined(AssetKind.MAIL_POLICY, "dmarc:ample.com", "dns://ample.com", "dns.mailpolicy", "x", T0),
     {"dmarc-weak"}),
])
def test_missing_dmarc_depends_on_an_undetermined_parent(parent, expected):
    assert ids(dmarc("mail.example.com", present=False), parent) == expected


@pytest.mark.parametrize("policy, detail", [
    (None, "aucune règle « p= » : équivaut au mieux à « p=none »"),
    ("rejected", "règle « p=rejected » non valide : équivaut au mieux à « p=none »"),
])
def test_dmarc_without_usable_policy_is_named(policy, detail):
    (finding,) = evaluate([dmarc(policy=policy)])
    assert [p.detail for p in finding.places] == [detail]


def test_tlsa_rule_cites_the_general_and_the_smtp_source():
    (finding,) = evaluate([dane()])
    assert [(s.label, s.reference) for s in finding.rule.sources] == [
        ("RFC 6698", "§4.1"), ("RFC 7672", "§2.1 et §2.2 (SMTP)")]


def test_tls13_unknown_is_silent():
    old = protocol("TLSv1.2")
    gap = obs(AssetKind.PROTOCOL, f"protocol:{A}:TLSv1.3", determined=False, reason="scan command error")
    assert ids(old, gap) == set()
    assert ids(old, obs(AssetKind.SERVICE, f"service:{A}", determined=False, reason="x")) == set()
    assert ids(old, protocol("TLSv1.3", "TLS_AES_128_GCM_SHA256", target=B)) == {"tls-no-13"}


def test_pqc_silent_when_groups_undetermined():
    assert ids(group(), obs(AssetKind.TLS_GROUP, "tls-group:unknown", determined=False, reason="x")) == set()


def test_no_pfs_ignores_tls13_suites():
    assert ids(TLS13) == set()


def test_no_pfs_names_only_the_suites_at_fault():
    (finding,) = evaluate([TLS13, protocol("TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                                           "TLS_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA")])
    (place,) = finding.places
    assert place.subject == "TLSv1.2"
    assert place.detail == "TLS_RSA_WITH_AES_128_CBC_SHA, TLS_RSA_WITH_AES_256_CBC_SHA"


def test_same_certificate_on_two_targets_is_one_finding_with_two_places():
    (finding,) = evaluate([cert(B, size=1024), cert(A, size=1024), cert(A, size=1024)])
    assert [(p.target, p.subject, p.detail, p.confirmed) for p in finding.places] == [
        (t, "a.example.com", "RSA 1024 bits", True) for t in (A, B)]


def test_weak_dkim_place_is_not_confirmed():
    (finding,) = evaluate([dkim(weak=True)])
    assert [p.confirmed for p in finding.places] == [False]
    (finding,) = evaluate([dkim(weak=True), dkim()])
    assert [p.confirmed for p in finding.places] == [True]            # seen twice, confirmed once


def test_order_independent_of_input():
    observations = [protocol("SSLv3"), protocol("TLSv1.0", "TLS_RSA_WITH_AES_128_CBC_SHA"), protocol("TLSv1.2"),
                    protocol("TLSv1.2", target=B), cert(size=1024, signature=SHA1), cert(B, size=2048),
                    protocol("TLSv1.2", target=B, weak=True),
                    dkim(weak=True), dkim(), dkim(selector="s1"), dnskey(), dmarc(present=False), dane(), zone(),
                    group(), group("secp256r1")]
    expected = evaluate(observations)
    assert [f.rule for f in expected] == [r for r in RULES if r.id in {f.rule.id for f in expected}]
    for seed in range(10):
        shuffled = random.Random(seed).sample(observations, len(observations))
        assert evaluate(shuffled) == expected


def test_every_rule_is_complete():
    assert len({r.id for r in RULES}) == len(RULES) == 13
    levels = list(Level)
    assert [levels.index(r.level) for r in RULES] == sorted(levels.index(r.level) for r in RULES)
    for rule in RULES:
        assert all(text.strip() for text in (rule.title, rule.why, rule.action))
        assert len(re.findall(r"[.!?](?:\s|$)", rule.why)) <= 2, rule.id
        assert rule.sources
        assert all(s.label and s.reference and s.url.startswith("https://") for s in rule.sources)
