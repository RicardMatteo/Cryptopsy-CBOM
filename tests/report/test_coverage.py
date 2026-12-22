import pytest

from cbom.core.model import AssetKind, undetermined
from cbom.core.store import RunInfo, RunState, RunStatus
from cbom.report.coverage import Coverage
from cbom.report.model import build_report
from helpers.factories import T0, make_observation

A, B = "tls://a.example.com:443", "smtp://b.example.com:25"
DNS = "dns://example.com"
ON_SERVICES = ("Versions de TLS", "Certificats", "Échange de clés", "DANE")
ON_DOMAINS = ("DNSSEC", "SPF et DMARC", "DKIM", "MTA-STS")
TLS_CONTROLS = set(ON_SERVICES[:3])


def obs(kind, target, **attributes):
    return make_observation(kind=kind, key=f"{kind}:x", target=target, attributes=attributes)


def policy(name, target=DNS, **attributes):
    return make_observation(kind=AssetKind.MAIL_POLICY, key=f"{name}:example.com", target=target,
                            attributes={"policy": name, "present": True, **attributes})


CERT = dict(not_after="2027-01-01T00:00:00+00:00", public_key={"algorithm": "EC", "size": 256},
            signature_algorithm={"name": "ecdsa-with-SHA256"})
POLICY = {"dmarc": {"dmarc_policy": "reject"}, "mta-sts": {"sts_policy": {"mode": "enforce"}}}


def service(target=A):
    return [obs(AssetKind.PROTOCOL, target, version="TLSv1.3"), obs(AssetKind.CERTIFICATE, target, **CERT),
            obs(AssetKind.TLS_GROUP, target, pqc="none"), obs(AssetKind.DANE, target, present=False)]


def domain():
    return [obs(AssetKind.DNSSEC_ZONE, DNS, present=False),
            obs(AssetKind.DKIM_KEY, DNS, algorithm="RSA", revoked=False),
            *(policy(p, **POLICY.get(p, {})) for p in ("spf", "dmarc", "mta-sts", "tls-rpt"))]


def gap(kind, key, target=A, source="test"):
    return undetermined(kind, key, target, source, "x", T0)


def coverage(observations, state=None, targets_text=""):
    state = state or RunState(RunStatus.COMPLETE, len({o.target for o in observations}))
    return build_report(observations, RunInfo("ab" * 16, T0, targets_text), state).coverage


def unverified(observations, **kw):
    return {c.control for c in coverage(observations, **kw) if c.unverified}


def test_everything_verified_in_fixed_order():
    assert coverage([*domain(), *service(B), *service()]) == (
        *(Coverage(c, 2, 0) for c in ON_SERVICES), *(Coverage(c, 1, 0) for c in ON_DOMAINS))


def test_controls_without_target_are_omitted():
    assert tuple(c.control for c in coverage(service())) == ON_SERVICES
    assert tuple(c.control for c in coverage(domain())) == ON_DOMAINS
    assert coverage([]) == ()


@pytest.mark.parametrize("found, expected", [
    (gap(AssetKind.PROTOCOL, f"protocol:{A}:TLSv1.0"), {"Versions de TLS"}),
    (gap(AssetKind.CERTIFICATE, "cert:unknown"), {"Certificats"}),
    (gap(AssetKind.TLS_GROUP, "tls-group:unknown"), {"Échange de clés"}),
    (gap(AssetKind.DANE, "dane:x"), {"DANE"}),
    (gap(AssetKind.SERVICE, f"service:{A}"), TLS_CONTROLS),
    (gap(AssetKind.COLLECTOR_ERROR, "e", source="tls.sslyze"), TLS_CONTROLS),
    (gap(AssetKind.COLLECTOR_ERROR, "e", source="dns.dane"), {"DANE"}),
    (gap(AssetKind.COLLECTOR_ERROR, "e", source="unknown"), set(ON_SERVICES)),
    (gap(AssetKind.DNSSEC_ZONE, "dnssec:example.com", DNS), {"DNSSEC"}),
    (gap(AssetKind.DKIM_KEY, "dkim:example.com:unknown-selectors", DNS), {"DKIM"}),
    (gap(AssetKind.MAIL_POLICY, "spf:example.com", DNS), {"SPF et DMARC"}),
    (gap(AssetKind.MAIL_POLICY, "dmarc:example.com", DNS), {"SPF et DMARC"}),
    (gap(AssetKind.MAIL_POLICY, "mta-sts:example.com", DNS), {"MTA-STS"}),
    (gap(AssetKind.MAIL_POLICY, "tls-rpt:example.com", DNS), {"MTA-STS"}),
    (gap(AssetKind.COLLECTOR_ERROR, "e", DNS, "dns.mailpolicy"), {"SPF et DMARC"}),
    (gap(AssetKind.COLLECTOR_ERROR, "e", DNS, "dns.dnssec"), {"DNSSEC"}),
    (gap(AssetKind.COLLECTOR_ERROR, "e", DNS, "dns.dkim"), {"DKIM"}),
    (gap(AssetKind.COLLECTOR_ERROR, "e", DNS, "mail.mtasts"), {"MTA-STS"}),
])
def test_a_gap_outweighs_what_was_observed(found, expected):
    """Everything else on the target is determined, the checked control included."""
    assert unverified([*service(), *domain(), found]) == expected


def test_a_pair_counts_once():
    gaps = [gap(AssetKind.PROTOCOL, f"protocol:{A}:{v}") for v in ("TLSv1.0", "TLSv1.1")]
    assert coverage([*service(), *service(), *service(B), *gaps])[0] == Coverage("Versions de TLS", 1, 1)


def test_partial_gap_is_unverified():
    partial = obs(AssetKind.DNSSEC_ZONE, DNS, present=True, gaps=["dnssec:ds_status: DNS error: x"])
    assert unverified([*domain(), partial]) == {"DNSSEC"}
    assert unverified([*domain(), policy("mta-sts", sts_policy={}, gaps=["mtasts:mode: x"])]) == {"MTA-STS"}


def test_missing_target_is_unverified_whatever_was_stored():
    seen = [*service(), *domain()]
    state = RunState(RunStatus.INCOMPLETE, 3, (A, B))
    assert coverage(seen, state) == (*(Coverage(c, 0, 2) for c in ON_SERVICES),
                                     *(Coverage(c, 1, 0) for c in ON_DOMAINS))


def test_no_observation_is_not_a_verification():
    """A service that accepts no key exchange group, or a database older than a collector, leaves no row."""
    assert unverified([o for o in service() if o.kind is not AssetKind.TLS_GROUP]) == {"Échange de clés"}
    assert unverified([policy("spf")]) == set(ON_DOMAINS)
    declared = "scope example.com\ntls a.example.com:443\nsmtp b.example.com:25\n"
    assert coverage(service(), RunState(RunStatus.UNKNOWN), declared) == tuple(
        Coverage(c, 1, 1) for c in ON_SERVICES)
    assert coverage(service(), RunState(RunStatus.COMPLETE, 2), declared) == tuple(
        Coverage(c, 1, 1) for c in ON_SERVICES)


@pytest.mark.parametrize("older, control", [
    (obs(AssetKind.DNSSEC_ZONE, DNS, present=True, ds_records=None), "DNSSEC"),
    (obs(AssetKind.DANE, A, present=True, records=[{"usage": 3}], dnssec=None), "DANE"),
    (obs(AssetKind.DANE, A, present=True, records=[{"usage": 3}], dnssec="undetermined"), "DANE"),
    (policy("mta-sts", sts_policy=None), "MTA-STS"),
])
def test_older_rows_failure_in_values_is_unverified(older, control):
    assert unverified([*service(), *domain(), older]) == {control}


@pytest.mark.parametrize("poor, control", [
    (obs(AssetKind.CERTIFICATE, A), "Certificats"),
    (obs(AssetKind.PROTOCOL, A), "Versions de TLS"),
    (obs(AssetKind.TLS_GROUP, A, group="X25519"), "Échange de clés"),
    (obs(AssetKind.DANE, A), "DANE"),
    (obs(AssetKind.DNSSEC_ZONE, DNS), "DNSSEC"),
    (obs(AssetKind.DKIM_KEY, DNS), "DKIM"),
    (policy("dmarc"), "SPF et DMARC"),
    (obs(AssetKind.MAIL_POLICY, DNS, policy="spf"), "SPF et DMARC"),
    (obs(AssetKind.MAIL_POLICY, DNS, policy="tls-rpt"), "MTA-STS"),
])
def test_a_row_without_its_proof_is_unverified(poor, control):
    assert unverified([*service(), *domain(), poor]) == {control}


S = "ssh://s.example.com:22"
SSH_CONTROLS = ("Version SSH", "Algorithmes SSH", "Clés d'hôte SSH")


def ssh_ok(target=S):
    return [obs(AssetKind.SSH_SERVER, target, protocol_version="2.0", banner="SSH-2.0-OpenSSH_9.9"),
            make_observation(kind=AssetKind.SSH_ALGORITHM, key="ssh-alg:s.example.com:22:curve25519-sha256",
                             target=target, attributes={"name": "curve25519-sha256", "roles": ["kex"],
                                                        "pqc": "none"}),
            make_observation(kind=AssetKind.SSH_HOST_KEY, key="ssh-hostkey:s.example.com:22:ssh-ed25519",
                             target=target, attributes={"type": "ssh-ed25519", "algorithm": "Ed25519",
                                                        "fingerprint_sha256": "SHA256:x"})]


def test_ssh_target_fully_determined_is_verified():
    assert coverage(ssh_ok()) == tuple(Coverage(c, 1, 0) for c in SSH_CONTROLS)


def test_one_undetermined_host_key_type_leaves_host_keys_unverified():
    rsa = gap(AssetKind.SSH_HOST_KEY, "ssh-hostkey:s.example.com:22:rsa-sha2-512", S, "ssh")
    assert unverified([*ssh_ok(), rsa]) == {"Clés d'hôte SSH"}


@pytest.mark.parametrize("failure", [
    gap(AssetKind.SERVICE, f"service:{S}", S, "ssh"),
    gap(AssetKind.COLLECTOR_ERROR, "collector-error:ssh:x", S, "ssh"),
])
def test_unreachable_ssh_service_leaves_every_ssh_control_unverified(failure):
    assert coverage([failure]) == tuple(Coverage(c, 0, 1) for c in SSH_CONTROLS)
    assert coverage([failure, *service()]) == (
        *(Coverage(c, 1, 0) for c in ON_SERVICES), *(Coverage(c, 0, 1) for c in SSH_CONTROLS))


@pytest.mark.parametrize("truncated, controls", [
    ("ciphers_c2s", {"Algorithmes SSH"}),
    ("host_key", {"Algorithmes SSH", "Clés d'hôte SSH"}),
])
def test_a_truncated_list_leaves_algorithms_unverified_not_the_version(truncated, controls):
    server, *rest = ssh_ok()
    server = obs(AssetKind.SSH_SERVER, S, **server.attributes, truncated_lists=[truncated],
                 gaps=[f"kexinit: {truncated} list truncated at 128 names"])
    assert unverified([server, *rest]) == controls


@pytest.mark.parametrize("kind, attributes, control", [
    (AssetKind.SSH_SERVER, {"banner": "SSH-2.0-x"}, "Version SSH"),
    (AssetKind.SSH_ALGORITHM, {"roles": ["kex"]}, "Algorithmes SSH"),
    (AssetKind.SSH_ALGORITHM, {"name": "aes128-ctr"}, "Algorithmes SSH"),
    (AssetKind.SSH_HOST_KEY, {"algorithm": "Ed25519"}, "Clés d'hôte SSH"),
    (AssetKind.SSH_HOST_KEY, {"fingerprint_sha256": "SHA256:x"}, "Clés d'hôte SSH"),
])
def test_an_ssh_row_without_its_proof_is_unverified(kind, attributes, control):
    rows = [o for o in ssh_ok() if o.kind is not kind]
    assert unverified([*rows, obs(kind, S, **attributes)]) == {control}
