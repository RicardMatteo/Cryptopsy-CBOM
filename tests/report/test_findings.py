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


def spf(*records, **kw):
    return obs(AssetKind.MAIL_POLICY, "spf:example.com", DNS, policy="spf", domain="example.com",
               present=bool(records), records=list(records), **kw)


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
    *[("rsa-short", [dnskey(algorithm=a)]) for a in (8, 10)],
    *[("dnssec-obsolete", [dnskey(size=4096, algorithm=a)]) for a in (5, 7)],
    *[("dnssec-obsolete", [dnskey(size=None, algorithm=a)]) for a in (1, 3, 6)],
    ("dnssec-obsolete", [zone(["1 13 1 ab", "2 13 1 cd"])]),
    *[("spf-all", [spf(r)]) for r in ("v=spf1 +all", "v=spf1 all", "V=SPF1 mx ALL -all", "v=spf1 all redirect=x.fr")],
    *[("spf-none", [spf(*r)]) for r in ([], ["v=spf1 mx ?all"], ["v=spf1 mx"], ["v=spf1"])],
    ("cert-weak-hash", [cert(signature=SHA1)]),
    ("cert-weak-hash", [cert(signature={"name": "ecdsa-with-SHA1"}, position="intermediate")]),
    ("cert-weak-hash", [cert(signature={"name": "md5WithRSAEncryption"})]),
    *[("tls-cipher-weak", [protocol("TLSv1.2", f"TLS_{suite}"), TLS13]) for suite in (
        "ECDHE_RSA_WITH_RC4_128_SHA", "ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "ECDHE_RSA_WITH_NULL_SHA",
        "DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", "DHE_RSA_WITH_DES_CBC_SHA")],
    ("tls-anon", [protocol("TLSv1.2", "TLS_DH_anon_WITH_AES_128_CBC_SHA"), TLS13]),
    ("tls-anon", [protocol("TLSv1.2", "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"), TLS13]),
    ("cert-weak-key", [cert(algorithm="DSA", size=1024)]),
    ("cert-weak-key", [cert(algorithm="EC", size=192)]),
    ("cert-weak-key", [cert(algorithm="EC", size=224, position="intermediate")]),
    ("cert-weak-hash", [cert(signature={"name": "rsassaPss-sha1", "hash": "sha1"})]),
    ("cert-untrusted", [cert(trust="self-signed")]),
    ("cert-untrusted", [cert(trust="untrusted")]),
    ("cert-name", [cert(host_match=False)]),
    ("mail-no-starttls", [obs(AssetKind.STARTTLS, "starttls:x", "smtp://mx.example.com:25", present=False)]),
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
    *[[spf(r)] for r in ("v=spf1 mx -all", "v=spf1 include:_spf.example.net ~all", "v=spf1 redirect=_spf.example.net",
                         "v=spf1 -include:ip4._spf.example.com +all", "v=spf1 a:all.example.com -all")],
    [zone(["1 13 1 ab", "1 13 2 cd"])],
    [zone(["odd"])],
    [dkim(size=None, revoked=True)],
    [dnskey(size=256, algorithm=13)],
    [protocol("TLSv1.2", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_PSK_DHE_WITH_AES_128_CCM_8"), TLS13],
])
def test_nothing_to_report(observations):
    assert evaluate(observations) == ()


def test_trust_and_name_are_judged_for_clients_that_check_them():
    bad = dict(trust="self-signed", host_match=False)
    assert ids(cert(trust="trusted", host_match=True)) == set()
    assert ids(cert(position="intermediate", **bad)) == set()
    assert ids(cert("smtp://mx.example.com:25", **bad)) == set()      # opportunistic between mail servers
    for target in ("smtp://mx.example.com:587", "imap://mx.example.com:143", A):
        assert ids(cert(target, **bad)) == {"cert-untrusted", "cert-name"}
    (finding,) = evaluate([cert(host_match=False)])
    assert finding.places[0].detail == "ne couvre pas le nom a.example.com"


@pytest.mark.parametrize("suite, detail", [
    ({"dh_size": 1024}, "TLS_DHE_X (1024 bits)"), ({"dh_size": 2047}, "TLS_DHE_X (2047 bits)"),
    ({"dh_size": None}, "TLS_DHE_X (moins de 1024 bits)"), ({"dh_size": 2048}, None), ({}, None),
    ({"dh_size": "1024"}, None)])
def test_dh_size_boundaries(suite, detail):
    row = protocol("TLSv1.2")
    row.attributes["cipher_suites"] = [{"name": "TLS_DHE_X", **suite}]
    places = [p.detail for f in evaluate([row, TLS13]) if f.rule.id == "tls-dh-weak" for p in f.places]
    assert places == ([detail] if detail else [])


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


@pytest.mark.parametrize("lifetime, left, expected", [
    (90, 23, set()), (90, 22, {"cert-expiring"}), (47, 15, set()), (47, 11, {"cert-expiring"}),
    (6, 3, set()), (6, 1, {"cert-expiring"}), (398, 31, set()), (398, 30, {"cert-expiring"})])
def test_expiry_notice_follows_the_lifetime_of_the_certificate(lifetime, left, expected):
    end = T0 + timedelta(days=left)
    assert ids(cert(not_after=end, not_before=(end - timedelta(days=lifetime)).isoformat())) == expected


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
    assert len({r.id for r in RULES}) == len(RULES)
    levels = list(Level)
    assert [levels.index(r.level) for r in RULES] == sorted(levels.index(r.level) for r in RULES)
    for rule in RULES:
        assert all(text.strip() for text in (rule.title, rule.why, rule.action))
        assert len(re.findall(r"[.!?](?:\s|$)", rule.why)) <= 2, rule.id
        assert rule.sources
        assert all(s.label and s.reference and s.url.startswith("https://") for s in rule.sources)


ROOT = dict(subject="CN=Example Root", issuer="CN=Example Root")


@pytest.mark.parametrize("rule, root", [
    ("cert-expired", cert(not_after=T0 - timedelta(days=1), **ROOT, position="intermediate")),
    ("cert-expiring", cert(not_after=T0 + timedelta(days=3), **ROOT, position="intermediate")),
    ("rsa-short", cert(size=1024, **ROOT, position="intermediate")),
    ("rsa-2030", cert(size=2048, **ROOT, position="intermediate")),
])
def test_a_root_in_the_chain_is_not_judged(rule, root):
    """A client validates with its own copy of the root, not with the one the server sends."""
    assert rule not in ids(root)
    leaf = make_observation(**{**root.__dict__, "attributes": {**root.attributes, "position": "leaf"}})
    assert rule in ids(leaf)
    unknown = make_observation(**{**root.__dict__, "attributes": {
        k: v for k, v in root.attributes.items() if k != "position"}})
    assert rule in ids(unknown)  # an older row without position: taken for a leaf


def test_self_signed_leaf_with_sha1_is_reported():
    assert ids(cert(position="leaf", signature=SHA1, **ROOT)) == {"cert-weak-hash"}
    without_position = cert(signature=SHA1, **ROOT)
    without_position = make_observation(**{**without_position.__dict__, "attributes": {
        k: v for k, v in without_position.attributes.items() if k != "position"}})
    assert ids(without_position) == {"cert-weak-hash"}


@pytest.mark.parametrize("size, rule", [(1024, "rsa-short"), (2048, "rsa-2030")])
def test_rsamd5_is_rsa(size, rule):
    assert ids(dnskey(size=size, algorithm=1)) == {rule, "dnssec-obsolete"}


@pytest.mark.parametrize("parent, expected", [
    (dmarc(records=["v=DMARC1; p=reject"]), set()),
    (dmarc(records=["v=DMARC1; p=reject; sp=quarantine"]), set()),
    (dmarc(records=["v=DMARC1; p=reject; SP = None "]), {"dmarc-weak"}),
    (dmarc(policy="none", records=["v=DMARC1; p=none"]), {"dmarc-weak"}),
    (dmarc(policy="bogus", records=["v=DMARC1; p=bogus"]), {"dmarc-weak"}),
    (dmarc(policy=None, records=["v=DMARC1"]), {"dmarc-weak"}),
    (dmarc(records=["v=DMARC1; p=reject; sp=none"], weak=True), {"dmarc-weak"}),
    (dmarc(policy=["reject"], records=["v=DMARC1; p=reject"]), set()),  # unreadable: unknown
    (dmarc(), set()),  # older row without the record: sp unknown
])
def test_parent_dmarc_covers_a_subdomain_only_when_it_protects_it(parent, expected):
    sub = dmarc("mail.example.com", present=False)
    found = {(f.rule.id, p.subject) for f in evaluate([sub, parent]) for p in f.places}
    assert {rule for rule, subject in found if subject == "mail.example.com"} == expected


def test_nearest_parent_decides():
    sub = dmarc("a.mail.example.com", present=False)
    weak = dmarc("mail.example.com", policy="none", records=["v=DMARC1; p=none"])
    strong = dmarc(records=["v=DMARC1; p=reject"])
    assert "a.mail.example.com" in {p.subject for f in evaluate([sub, weak, strong]) for p in f.places}
    absent = dmarc("mail.example.com", present=False)
    assert evaluate([sub, absent, strong]) == ()  # without a record of its own, the next parent decides
