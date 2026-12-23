import socket
import ssl
from traceback import TracebackException
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, ec
from nassl.ephemeral_key_info import OpenSslGroupNameEnum as G
from sslyze import errors
from sslyze.plugins.certificate_info._cert_chain_analyzer import CertificateDeploymentAnalyzer
from sslyze.plugins.certificate_info.trust_stores.trust_store_repository import TrustStoresRepository
from sslyze.plugins.supported_groups_plugin import SupportedGroupsScanResult
from sslyze.scanner.scan_command_attempt import ScanCommandAttemptStatusEnum, ScanCommandErrorReasonEnum

from cbom.collectors.tls import (
    TlsCollector, _suite, certificate_observations, chain_trust, connectivity_gap, group_observations,
    observed_without_tls)
from cbom.collectors.x509 import certificate_observation
from cbom.core.pacing import ScanSettings
from cbom.core.model import AssetKind
from cbom.core.scope import OutOfScopeError, Target
from cbom.net.sshclient import _P1
from cbom.report.findings import evaluate
from helpers import servers
from helpers.certs import make_cert, make_leaf_pem, write_pem
from helpers.factories import T0, make_ctx
from helpers.servers import free_port, serve
from helpers.sysresolver import SystemResolver

FAST = ScanSettings(interval_s=0, network_timeout_s=1, network_max_retries=0, allow_private=True)


@pytest.fixture(scope="module")
def leaf(tmp_path_factory):
    return make_leaf_pem(tmp_path_factory.mktemp("pki"))


def test_direct_tls_endpoint(leaf):
    with serve(*leaf) as srv:
        target = Target("tls", "localhost", srv.port)
        obs = TlsCollector().collect(target, make_ctx([target]))
    protos = [o for o in obs if o.kind is AssetKind.PROTOCOL]
    assert [p.attributes["version"] for p in protos] == ["TLSv1.2"]
    assert protos[0].key == f"protocol:tls://localhost:{srv.port}:TLSv1.2"
    assert protos[0].attributes == {"endpoint": f"localhost:{srv.port}", "version": "TLSv1.2", "starttls": None,
        "address": "127.0.0.1",
        "cipher_suites": [{"name": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                           "openssl_name": "ECDHE-RSA-AES128-GCM-SHA256"}]}
    certs = [o for o in obs if o.kind is AssetKind.CERTIFICATE]
    assert len(certs) == 1 and certs[0].attributes["position"] == "leaf" and certs[0].target == target.uri
    assert all(o.source == "tls.sslyze" and o.determined for o in obs)


def test_guard_is_checked_before_connecting(leaf):
    with serve(*leaf) as srv:
        with pytest.raises(OutOfScopeError):
            TlsCollector().collect(Target("tls", "localhost", srv.port), make_ctx([]))
    assert srv.connections == 0


@pytest.mark.parametrize("kind", ["smtp", "imap"])
def test_starttls_endpoint(leaf, kind):
    with serve(*leaf, mode=kind) as srv:
        target = Target(kind, "localhost", srv.port)
        obs = TlsCollector().collect(target, make_ctx([target]))
    protos = [o for o in obs if o.kind is AssetKind.PROTOCOL]
    assert [(p.attributes["version"], p.attributes["starttls"]) for p in protos] == [("TLSv1.2", kind)]
    assert any(o.kind is AssetKind.CERTIFICATE for o in obs)
    assert [p.key for p in protos] == [f"protocol:{target.uri}:TLSv1.2"]  # kind is part of the key


def test_no_answer_to_tls13_is_not_a_refusal(leaf):
    with serve(*leaf, mode="tls13-mute") as srv:
        target = Target("tls", "localhost", srv.port)
        obs = TlsCollector().collect(target, make_ctx([target], FAST))
    versions = {o.key.rpartition(":")[2]: o for o in obs if o.kind is AssetKind.PROTOCOL}
    assert versions["TLSv1.2"].determined and not versions["TLSv1.3"].determined
    assert versions["TLSv1.3"].attributes["reason"] == "TLS handshake timed out for 5 cipher suites"
    (groups,) = [o for o in obs if o.kind is AssetKind.TLS_GROUP and not o.determined]
    assert groups.attributes["reason"] == "TLS 1.3 handshake timed out: its key exchange groups are unknown"
    assert not {"tls-no-13", "pqc-none"} & {f.rule.id for f in evaluate(obs)}


@pytest.mark.parametrize("mode, refused", [("pq-mute", False), ("pq-refused", True)])
def test_no_answer_to_post_quantum_groups_is_not_a_refusal(leaf, mode, refused):
    with serve(*leaf, mode=mode) as srv:
        target = Target("tls", "localhost", srv.port)
        obs = TlsCollector().collect(target, make_ctx([target], FAST))
    groups = [o for o in obs if o.kind is AssetKind.TLS_GROUP]
    assert any(o.determined and o.attributes["pqc"] == "none" for o in groups)
    assert not any(o.determined and o.attributes["pqc"] != "none" for o in groups)
    reasons = [o.attributes["reason"] for o in groups if not o.determined]
    assert ("pqc-none" in {f.rule.id for f in evaluate(obs)}) is refused
    if refused:
        assert reasons == []
    else:
        assert len(reasons) == 1 and reasons[0].startswith("no clear answer to post-quantum key exchange: ")


def test_size_of_the_dh_parameters_is_recorded(leaf, tmp_path):
    params = tmp_path / "dh.pem"
    params.write_bytes(dh.DHParameterNumbers(_P1, 2).parameters().parameter_bytes(
        serialization.Encoding.PEM, serialization.ParameterFormat.PKCS3))
    with serve(*leaf, dh_params=params) as srv:
        target = Target("tls", "localhost", srv.port)
        obs = TlsCollector().collect(target, make_ctx([target]))
    (proto,) = [o for o in obs if o.kind is AssetKind.PROTOCOL]
    assert {s["name"]: s.get("dh_size", "absent") for s in proto.attributes["cipher_suites"]} == {
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": "absent", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256": 1024}
    (finding,) = [f for f in evaluate(obs) if f.rule.id == "tls-dh-weak"]
    assert finding.places[0].detail == "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 (1024 bits)"


@pytest.mark.parametrize("name, size", [
    ("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", None), ("TLS_DH_anon_WITH_AES_128_GCM_SHA256", None),
    ("TLS_DH_RSA_WITH_AES_128_GCM_SHA256", "absent"), ("TLS_RSA_WITH_AES_128_GCM_SHA256", "absent")])
def test_ephemeral_dh_suite_without_a_key_had_its_parameters_refused(name, size):
    accepted = SimpleNamespace(cipher_suite=SimpleNamespace(name=name, openssl_name="x"), ephemeral_key=None)
    assert _suite(accepted).get("dh_size", "absent") == size


@pytest.mark.parametrize("mode", ["closed", "silent"])
def test_unreachable_or_plaintext_service_is_undetermined(leaf, mode):
    def run(port):
        target = Target("smtp", "127.0.0.1", port)  # "localhost" would also try ::1
        return target, TlsCollector().collect(target, make_ctx([target], FAST))
    if mode == "closed":
        target, obs = run(free_port())
    else:
        with serve(*leaf, mode=mode) as srv:
            target, obs = run(srv.port)
    assert len(obs) == 1
    assert obs[0].kind is AssetKind.SERVICE and obs[0].determined is False
    assert obs[0].key == f"service:{target.uri}"
    assert obs[0].attributes["reason"] == "connectivity error: " + {
        "closed": "connection refused or reset by the server",
        "silent": "STARTTLS negotiation failed"}[mode] + " (tried 127.0.0.1)"
    assert obs[0].attributes["detail"].startswith("sslyze.errors.") and target.uri[7:] in obs[0].attributes["detail"]


def test_smtp_server_without_starttls_is_a_fact_and_a_gap(leaf):
    with serve(*leaf, mode="smtp-plain") as srv:
        target = Target("smtp", "127.0.0.1", srv.port)
        gap, seen = TlsCollector().collect(target, make_ctx([target], FAST))
    assert not gap.determined and gap.attributes["reason"] == (
        "connectivity error: STARTTLS not offered by the server (tried 127.0.0.1)")
    assert seen.kind is AssetKind.STARTTLS and seen.determined and seen.attributes["present"] is False
    assert {f.rule.id for f in evaluate([gap, seen])} == {"mail-no-starttls"}


def test_ssl2_only_server_is_a_fact_and_other_refusals_are_not():
    message = "WARNING: Server only supports SSL 2.0 and is therefore affected"
    failure = ("192.0.2.1", trace_of(errors.ServerTlsConfigurationNotSupported, message))
    (seen,) = observed_without_tls(failure, TARGET, T0)
    assert (seen.kind, seen.attributes["version"], seen.determined) == (AssetKind.PROTOCOL, "SSLv2", True)
    assert {f.rule.id for f in evaluate([connectivity_gap([failure], TARGET, T0), seen])} == {"tls-ssl"}
    for cls, text in ((errors.ServerTlsConfigurationNotSupported, PROBING_FAILED),
                      (errors.ServerRejectedOpportunisticTlsNegotiation, "SMTP STARTTLS rejected: 454 later"),
                      (errors.ServerRejectedOpportunisticTlsNegotiation, "IMAP START TLS was rejected")):
        assert observed_without_tls(("192.0.2.1", trace_of(cls, text)), TARGET, T0) == []
    assert observed_without_tls(("192.0.2.1", None), TARGET, T0) == []


def test_unresolvable_host_is_undetermined(monkeypatch):
    system = SystemResolver(monkeypatch, {"gone.example.com": ["127.0.0.1"]})  # relative name: search domain
    target = Target("tls", "gone.example.com", 443)
    (obs,) = TlsCollector().collect(target, make_ctx([target]))
    assert obs.kind is AssetKind.SERVICE and obs.key == f"service:{target.uri}"
    assert obs.determined is False and obs.attributes["reason"].startswith("DNS resolution failed: ")
    assert system.names == ["gone.example.com."]


@pytest.mark.parametrize("kind", ["tls", "smtp", "imap"])
def test_search_domain_never_redirects_a_scan(leaf, monkeypatch, kind):
    with serve(*leaf, mode=kind) as srv:
        SystemResolver(monkeypatch, {"dead.example.com": ["127.0.0.1"],
                                     "dead.example.com.corp.test.": ["127.0.0.1"]})
        target = Target(kind, "dead.example.com", srv.port)
        (obs,) = TlsCollector().collect(target, make_ctx([target]))
    assert srv.connections == 0 and obs.determined is False


@pytest.mark.parametrize("kind", ["tls", "smtp", "imap"])
def test_name_that_leads_to_the_local_network_is_not_contacted(leaf, monkeypatch, connected, kind):
    SystemResolver(monkeypatch, {"intranet.example.com.": ["127.0.0.1"]})
    with serve(*leaf, mode=kind) as srv:
        target = Target(kind, "intranet.example.com", srv.port)
        (gap,) = TlsCollector().collect(target, make_ctx([target], ScanSettings(interval_s=0)))
    assert connected == [] and srv.connections == 0
    assert gap.kind is AssetKind.SERVICE and not gap.determined
    assert gap.attributes["reason"] == "non-public address refused: intranet.example.com: 127.0.0.1"


@pytest.mark.parametrize("kind", ["tls", "smtp", "imap"])
def test_absolute_name_is_resolved_once_and_sni_keeps_the_original_name(leaf, monkeypatch, kind):
    system = SystemResolver(monkeypatch, {"www.example.com.": ["127.0.0.1"]})
    with serve(*leaf, mode=kind) as srv:
        target = Target(kind, "www.example.com", srv.port)
        obs = TlsCollector().collect(target, make_ctx([target]))
    assert system.names == ["www.example.com."]
    assert set(srv.server_names) == {"www.example.com", None}  # None: the scanner's own no-SNI check
    assert [o.key for o in obs if o.kind is AssetKind.PROTOCOL] == [f"protocol:{target.uri}:TLSv1.2"]


@pytest.fixture
def connected(monkeypatch):
    """Every address the scanner opens a connection to."""
    addresses = []
    real = socket.create_connection

    def create_connection(address, *args, **kwargs):
        addresses.append(address[0])
        return real(address, *args, **kwargs)
    monkeypatch.setattr(socket, "create_connection", create_connection)
    return addresses


@pytest.mark.parametrize("kind", ["tls", "smtp", "imap"])
def test_next_address_is_tried_when_the_first_does_not_connect(leaf, monkeypatch, connected, kind):
    system = SystemResolver(monkeypatch, {"www.example.com.": ["127.0.0.2", "127.0.0.1", "127.0.0.3"]})
    with serve(*leaf, mode=kind) as srv:  # on 127.0.0.1 only
        target = Target(kind, "www.example.com", srv.port)
        obs = TlsCollector().collect(target, make_ctx([target], FAST))
    assert system.names == ["www.example.com."]  # one lookup for all the addresses
    assert connected[0] == "127.0.0.2" and set(connected[1:]) == {"127.0.0.1"}
    assert set(srv.server_names) == {"www.example.com", None}
    (proto,) = [o for o in obs if o.kind is AssetKind.PROTOCOL]
    assert proto.attributes["address"] == "127.0.0.1" and all(o.determined for o in obs)


LIMIT = "time limit of the target reached"


def test_past_the_time_limit_no_connection_is_opened_and_finished_tests_are_kept(leaf):
    with serve(*leaf, mode="tls12+13") as srv:
        target = Target("tls", "localhost", srv.port)
        settings = ScanSettings(interval_s=0, network_timeout_s=1, allow_private=True, target_timeout_s=60)
        obs = TlsCollector(clock=lambda: srv.connections).collect(target, make_ctx([target], settings))
        assert srv.connections <= 61
    versions = {o.key.rpartition(":")[2]: o for o in obs if o.kind is AssetKind.PROTOCOL}
    assert versions.pop("TLSv1.3").determined
    assert set(versions) == {"TLSv1.2", "TLSv1.1", "TLSv1.0", "SSLv3", "SSLv2"}
    assert {o.attributes["reason"] for o in versions.values()} == {LIMIT}
    assert [o for o in obs if o.kind is AssetKind.CERTIFICATE and o.determined]
    assert [o for o in obs if o.kind is AssetKind.TLS_GROUP and o.determined]


def test_unfinished_certificate_and_group_tests_prove_nothing(leaf):
    with serve(*leaf, mode="tls12+13") as srv:
        target = Target("tls", "localhost", srv.port)
        settings = ScanSettings(interval_s=0, network_timeout_s=1, allow_private=True, target_timeout_s=3)
        obs = TlsCollector(clock=lambda: srv.connections).collect(target, make_ctx([target], settings))
    assert {o.kind for o in obs} == {AssetKind.CERTIFICATE, AssetKind.TLS_GROUP, AssetKind.PROTOCOL}
    assert {(o.determined, o.attributes["reason"]) for o in obs} == {(False, LIMIT)}
    assert evaluate(obs) == ()


def test_time_limit_during_the_connectivity_test_ends_the_scan(connected):
    ticks = iter([0, 0])
    target = Target("tls", "localhost", 443)
    (gap,) = TlsCollector(clock=lambda: next(ticks, 1000)).collect(
        target, make_ctx([target], ScanSettings(interval_s=0, allow_private=True, target_timeout_s=0)))
    assert connected == [] and gap.kind is AssetKind.SERVICE
    assert gap.attributes["reason"].startswith(f"connectivity error: {LIMIT} (tried ")


def test_time_limit_applies_to_all_the_addresses_together(monkeypatch, connected):
    SystemResolver(monkeypatch, {"www.example.com.": ["127.0.0.2", "127.0.0.3"]})
    ticks = iter([0, 0])  # start, first connection
    target = Target("tls", "www.example.com", free_port())
    (gap,) = TlsCollector(clock=lambda: next(ticks, 1000)).collect(target, make_ctx([target], FAST))
    assert connected == ["127.0.0.2"]
    assert gap.attributes["reason"].endswith("(tried 127.0.0.2); other addresses not tried: 1")


@pytest.mark.parametrize("retries, lost", [(0, True), (1, False)])
def test_one_connection_without_answer_is_tried_again(leaf, monkeypatch, retries, lost):
    from itertools import count
    numbers = count(1)
    monkeypatch.setitem(servers.PREAMBLES, "imap-hiccup",
                        lambda sock: servers._silent(sock) if next(numbers) == 20 else servers._imap(sock))
    with serve(*leaf, mode="imap-hiccup") as srv:
        target = Target("imap", "localhost", srv.port)
        obs = TlsCollector().collect(target, make_ctx([target], ScanSettings(
            interval_s=0, network_timeout_s=1, network_max_retries=retries, allow_private=True)))
    assert any(not o.determined for o in obs) is lost


def test_at_most_three_addresses_are_tried_and_the_gap_names_them(monkeypatch, connected):
    system = SystemResolver(monkeypatch, {"www.example.com.": [f"127.0.0.{i}" for i in range(2, 7)]})
    target = Target("tls", "www.example.com", free_port())
    (gap,) = TlsCollector().collect(target, make_ctx([target], FAST))
    assert system.names == ["www.example.com."]
    assert connected == ["127.0.0.2", "127.0.0.3", "127.0.0.4"]
    assert gap.key == f"service:{target.uri}" and gap.determined is False
    assert gap.attributes["reason"] == ("connectivity error: connection refused or reset by the server "
                                        "(tried 127.0.0.2, 127.0.0.3, 127.0.0.4); other addresses not tried: 2")


def test_server_that_connects_but_fails_the_handshake_is_not_bypassed(leaf, monkeypatch, connected):
    SystemResolver(monkeypatch, {"www.example.com.": ["127.0.0.1", "127.0.0.2"]})
    with serve(*leaf, mode="smtp-plain") as srv:
        target = Target("smtp", "www.example.com", srv.port)
        gap, _ = TlsCollector().collect(target, make_ctx([target], FAST))
    assert set(connected) == {"127.0.0.1"}
    assert gap.attributes["reason"] == (
        "connectivity error: STARTTLS not offered by the server (tried 127.0.0.1); other addresses not tried: 1")


def test_unsupported_key_type_keeps_protocol_observations(leaf, monkeypatch):
    from cbom.collectors.x509 import UnsupportedPublicKeyError

    def unsupported(*args, **kwargs):
        raise UnsupportedPublicKeyError("X448PublicKey")
    monkeypatch.setattr("cbom.collectors.tls.certificate_observation", unsupported)
    with serve(*leaf) as srv:
        target = Target("tls", "localhost", srv.port)
        obs = TlsCollector().collect(target, make_ctx([target]))
    assert [o.attributes["version"] for o in obs if o.kind is AssetKind.PROTOCOL] == ["TLSv1.2"]
    (cert,) = [o for o in obs if o.kind is AssetKind.CERTIFICATE]
    assert cert.determined is False and cert.key.startswith(f"cert:unknown:localhost:{srv.port}:")
    assert "X448PublicKey" in cert.attributes["reason"]


@pytest.mark.parametrize("error", [
    ValueError("error parsing asn1 value"), UnsupportedAlgorithm("unsupported curve"),
    x509.DuplicateExtension("duplicate extension", x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME),
    x509.UnsupportedGeneralNameType("x400Address")])
def test_unreadable_certificates_are_separate_gaps_and_keep_the_rest(monkeypatch, error):
    leaf, bad1, bad2 = (make_cert(cn, key="ec-p256")[0] for cn in ("leaf.example.com", "bad1", "bad2"))
    real = certificate_observation

    def observe(cert, **kwargs):
        if cert in (bad1, bad2):
            raise error
        return real(cert, **kwargs)
    monkeypatch.setattr("cbom.collectors.tls.certificate_observation", observe)
    first, gap1, gap2 = certificate_observations([[leaf, bad1, bad2]], TARGET, T0)
    assert first.determined and first.attributes["subject"] == "CN=leaf.example.com"
    assert gap1.key != gap2.key
    for gap in (gap1, gap2):
        assert gap.kind is AssetKind.CERTIFICATE and gap.determined is False
        assert gap.key.startswith("cert:unknown:www.example.com:443:")
        assert gap.attributes["reason"] == f"unreadable intermediate certificate: {error}"
    # The same certificate keeps its key wherever it stands in the chain.
    assert [o.key for o in certificate_observations([[bad2, bad1]], TARGET, T0)] == [gap2.key, gap1.key]


def test_served_certificate_with_a_broken_extension_keeps_the_endpoint(tmp_path):
    cert, key = make_cert("broken.example.com")
    broken = x509.CertificateBuilder(
        issuer_name=cert.issuer, subject_name=cert.subject, public_key=cert.public_key(),
        serial_number=1, not_valid_before=cert.not_valid_before_utc, not_valid_after=cert.not_valid_after_utc,
    ).add_extension(x509.UnrecognizedExtension(
        x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME, b"not asn1"), critical=False).sign(key, hashes.SHA256())
    with serve(*write_pem(tmp_path, broken, key)) as srv:
        target = Target("tls", "localhost", srv.port)
        obs = TlsCollector().collect(target, make_ctx([target]))
    (gap,) = [o for o in obs if o.kind is AssetKind.CERTIFICATE]
    assert gap.determined is False
    assert gap.attributes["reason"] == "certificate could not be read by the scanner"
    assert gap.attributes["detail"].startswith("BUG_IN_SSLYZE: ValueError: ")
    assert "site-packages" not in gap.attributes["detail"]  # no path of the machine running the scan
    assert [o.attributes["version"] for o in obs if o.kind is AssetKind.PROTOCOL] == ["TLSv1.2"]


def test_scan_emits_no_trust_store_deprecation_warning(leaf):
    import warnings
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with serve(*leaf) as srv:
            target = Target("tls", "localhost", srv.port)
            TlsCollector().collect(target, make_ctx([target]))
    assert [str(w.message) for w in caught if "serial number" in str(w.message)] == []
    # The filter is scoped to the scan: it must not leak into the caller's warning filters.
    with warnings.catch_warnings(record=True) as after:
        warnings.simplefilter("always")
        warnings.warn_explicit("Parsed a serial number which wasn't positive", DeprecationWarning, "x.py", 1)
    assert len(after) == 1


TARGET = Target("tls", "www.example.com", 443)


def groups_attempt(ec, ffdh, pq):
    return SimpleNamespace(status=ScanCommandAttemptStatusEnum.COMPLETED, error_reason=None,
                           result=SupportedGroupsScanResult(
                               supported_elliptic_curve_groups=ec,
                               rejected_elliptic_curve_groups=None if ec is None else [],
                               supports_elliptic_curve_key_exchange=bool(ec),
                               supported_finite_field_dh_groups=ffdh, rejected_finite_field_dh_groups=[],
                               supported_post_quantum_groups=pq,
                               rejected_post_quantum_groups=None if pq is None else [],
                               supports_post_quantum_key_exchange=bool(pq)))


def test_groups_are_classified_by_type():
    obs = {o.key: o for o in group_observations(
        groups_attempt([G.x25519], [G.ffdhe2048], [G.X25519MLKEM768, G.MLKEM768]), TARGET, T0)}
    assert {k: (o.attributes["group_type"], o.attributes["pqc"]) for k, o in obs.items()} == {
        "tls-group:x25519": ("elliptic-curve", "none"), "tls-group:ffdhe2048": ("finite-field-dh", "none"),
        "tls-group:X25519MLKEM768": ("post-quantum-hybrid", "hybrid"),
        "tls-group:MLKEM768": ("post-quantum", "pure")}
    hybrid = obs["tls-group:X25519MLKEM768"]
    assert hybrid.kind is AssetKind.TLS_GROUP and hybrid.target == TARGET.uri and hybrid.source == "tls.sslyze"
    assert hybrid.attributes == {"group": "X25519MLKEM768", "group_type": "post-quantum-hybrid", "pqc": "hybrid"}
    assert hybrid.determined


def test_server_without_tls13_reports_no_pq_group():                  # Review Focus 2
    obs = group_observations(groups_attempt([G.secp256r1], [], None), TARGET, T0)
    assert [o.key for o in obs] == ["tls-group:secp256r1"]


def test_group_command_error_is_undetermined():                       # Review Focus 2
    attempt = SimpleNamespace(status=ScanCommandAttemptStatusEnum.ERROR, result=None, error_trace=None,
                              error_reason=ScanCommandErrorReasonEnum.CONNECTIVITY_ISSUE)
    (obs,) = group_observations(attempt, TARGET, T0)
    assert obs.kind is AssetKind.TLS_GROUP and obs.determined is False
    assert obs.key == "tls-group:unknown:tls://www.example.com:443"
    assert obs.attributes["reason"] == "scan command error: CONNECTIVITY_ISSUE"


def test_direct_endpoint_reports_key_exchange_groups(leaf):
    with serve(*leaf) as srv:
        target = Target("tls", "localhost", srv.port)
        obs = TlsCollector().collect(target, make_ctx([target]))
    groups = {o.attributes["group"]: o.attributes["pqc"] for o in obs if o.kind is AssetKind.TLS_GROUP}
    assert {"x25519", "secp256r1"} <= set(groups)
    assert set(groups.values()) == {"none"}  # TLS 1.2 only: no post-quantum claim


@pytest.mark.skipif(ssl.OPENSSL_VERSION_INFO < (3, 5), reason="local OpenSSL < 3.5 has no ML-KEM groups")
def test_tls13_endpoint_reports_hybrid_groups(leaf):
    with serve(*leaf, mode="tls13") as srv:
        target = Target("tls", "localhost", srv.port)
        obs = TlsCollector().collect(target, make_ctx([target]))
    groups = {o.attributes["group"]: o.attributes["pqc"] for o in obs if o.kind is AssetKind.TLS_GROUP}
    assert groups["X25519MLKEM768"] == "hybrid"


def trace_of(cls, message):
    error = cls(server_location=SimpleNamespace(display_string="www.example.com:443"),
                network_configuration=None, error_message=message)
    return TracebackException.from_exception(error)


PROBING_FAILED = "TLS probing failed: could not find a TLS version and cipher suite supported by the server"


@pytest.mark.parametrize("cls,message,reason", [
    (errors.ServerTlsConfigurationNotSupported, PROBING_FAILED, "no TLS version or cipher suite accepted by the server"),
    (errors.ServerTlsConfigurationNotSupported, "WARNING: Server only supports SSL 2.0 and is therefore affected",
     "the server only supports SSL 2.0"),
    (errors.ConnectionToServerTimedOut, "x", "connection timed out"),
    (errors.ServerRejectedConnection, "x", "connection refused or reset by the server"),
    (errors.ServerRejectedOpportunisticTlsNegotiation, "SMTP STARTTLS rejected: no", "STARTTLS rejected by the server"),
    (errors.ServerRejectedOpportunisticTlsNegotiation, "Server does not support STARTTLS with SMTP",
     "STARTTLS not offered by the server"),
    (errors.ServerRejectedOpportunisticTlsNegotiation, "Unexpected error while performing the SMTP EHLO handshake: x",
     "STARTTLS negotiation failed"),
    (errors.TlsHandshakeTimedOut, "x", "TLS handshake timed out"),
    (errors.ServerRejectedTlsHandshake, "x", "TLS handshake rejected by the server"),
    (errors.ConnectionToServerFailed, "x", "connection failed")])
def test_connectivity_reason_is_plain_and_the_raw_text_is_kept(cls, message, reason):
    gap = connectivity_gap([("192.0.2.1", trace_of(cls, message))], TARGET, T0)
    assert gap.attributes == {
        "reason": f"connectivity error: {reason} (tried 192.0.2.1)",
        "detail": f'sslyze.errors.{cls.__name__}: www.example.com:443 -> "{message}".'}


def test_unknown_connectivity_error_keeps_its_text_without_the_module_path():
    gap = connectivity_gap([("192.0.2.1", trace_of(errors.ConnectionToHttpProxyFailed, "a.b.c: no"))], TARGET, T0)
    raw = 'ConnectionToHttpProxyFailed: www.example.com:443 -> "a.b.c: no".'
    assert gap.attributes == {"reason": f"connectivity error: {raw} (tried 192.0.2.1)",
                              "detail": f"sslyze.errors.{raw}"}
    builtin = connectivity_gap([("192.0.2.1", TracebackException.from_exception(OSError("odd")))], TARGET, T0)
    assert builtin.attributes["reason"] == "connectivity error: OSError: odd (tried 192.0.2.1)"


def test_connectivity_error_without_a_trace_has_no_detail():
    assert connectivity_gap([("192.0.2.1", None)], TARGET, T0).attributes == {
        "reason": "connectivity error: no TLS connectivity (tried 192.0.2.1)"}


def test_addresses_failing_differently_keep_their_own_reason():
    failures = [("192.0.2.1", trace_of(errors.ConnectionToServerTimedOut, "x")),
                ("192.0.2.2", trace_of(errors.ServerRejectedConnection, "y"))]
    attributes = connectivity_gap(failures, TARGET, T0, untried=1).attributes
    assert attributes["reason"] == (
        "connectivity error: connection timed out (tried 192.0.2.1); "
        "connection refused or reset by the server (tried 192.0.2.2); other addresses not tried: 1")
    assert attributes["detail"] == (
        '192.0.2.1: sslyze.errors.ConnectionToServerTimedOut: www.example.com:443 -> "x".; '
        '192.0.2.2: sslyze.errors.ServerRejectedConnection: www.example.com:443 -> "y".')


# Not "tls13": the scanner looks for a second certificate with TLS 1.2 handshakes only (see README).
@pytest.mark.parametrize("mode", ["tls", "tls12+13"])
def test_server_with_an_rsa_and_an_ecdsa_certificate_reports_both(leaf, tmp_path, mode):
    ecdsa = write_pem(tmp_path, *make_cert("localhost", sans=["localhost"], key="ec-p256"))
    with serve(*leaf, mode=mode, ecdsa=ecdsa) as srv:
        target = Target("tls", "localhost", srv.port)
        obs = TlsCollector().collect(target, make_ctx([target]))
    certs = [o for o in obs if o.kind is AssetKind.CERTIFICATE]
    assert sorted((o.attributes["public_key"]["algorithm"], o.attributes["position"]) for o in certs) == [
        ("EC", "leaf"), ("RSA", "leaf")]


def unchecked(port, host="localhost"):
    return f"cert: other certificates of {host}:{port} not checked (TLS 1.2 not accepted)"


@pytest.mark.parametrize("mode,gap", [("tls13", True), ("tls", False), ("tls12+13", False)])
def test_endpoint_without_tls12_says_other_certificates_were_not_checked(leaf, tmp_path, mode, gap):
    ecdsa = write_pem(tmp_path, *make_cert("localhost", sans=["localhost"], key="ec-p256"))
    with serve(*leaf, mode=mode, ecdsa=ecdsa) as srv:
        target = Target("tls", "localhost", srv.port)
        obs = TlsCollector().collect(target, make_ctx([target]))
    certs = [o for o in obs if o.kind is AssetKind.CERTIFICATE]
    assert len(certs) == (1 if mode == "tls13" else 2)
    assert [o.partial_gaps for o in certs] == [(unchecked(srv.port),) if gap else ()] * len(certs)
    assert all(o.partial_gaps == () for o in obs if o not in certs)


def test_only_the_leaf_carries_the_unchecked_certificates_gap():
    chain = [make_cert(cn, key="ec-p256")[0] for cn in ("leaf", "intermediate")]
    obs = certificate_observations([chain], TARGET, T0, others_unchecked=True)
    assert [o.partial_gaps for o in obs] == [(unchecked(443, "www.example.com"),), ()]


def test_unreadable_leaf_says_other_certificates_were_not_checked(monkeypatch):
    def unreadable(cert, **kwargs):
        raise ValueError("bad")
    monkeypatch.setattr("cbom.collectors.tls.certificate_observation", unreadable)
    chain = [make_cert(cn, key="ec-p256")[0] for cn in ("leaf", "intermediate")]
    obs = certificate_observations([chain], TARGET, T0, others_unchecked=True)
    assert [o.attributes["reason"] for o in obs] == [
        f"unreadable leaf certificate: bad; {unchecked(443, 'www.example.com')}",
        "unreadable intermediate certificate: bad"]


@pytest.mark.parametrize("accepted,mute,expected", [
    (("TLSv1.3",), ("TLSv1.2",), False), (("TLSv1.3",), ("TLSv1.1",), True)])
def test_a_tls12_check_without_answer_is_not_a_refusal(accepted, mute, expected):
    from cbom.collectors.tls import VERSION_COMMANDS, _others_unchecked
    late = SimpleNamespace(error_message="Connection to server timed out during the TLS handshake")
    scan = SimpleNamespace(**{command.value: SimpleNamespace(
        status=ScanCommandAttemptStatusEnum.COMPLETED, result=SimpleNamespace(
            accepted_cipher_suites=["x"] if version in accepted else [],
            rejected_cipher_suites=[late] if version in mute else []))
        for command, version in VERSION_COMMANDS.items()})
    assert _others_unchecked(scan) is expected


@pytest.mark.parametrize("accepted,failed,expected", [
    (("TLSv1.3",), (), True), (("TLSv1.3", "TLSv1.1"), (), True), (("TLSv1.3",), ("TLSv1.0",), True),
    (("TLSv1.3", "TLSv1.2"), (), False), (("TLSv1.2",), (), False), ((), (), False),
    (("TLSv1.3",), ("TLSv1.2",), False),  # not known to be refused: the failed check is its own gap
])
def test_other_certificates_are_unchecked_when_tls13_is_accepted_and_tls12_refused(accepted, failed, expected):
    from types import SimpleNamespace as NS
    from cbom.collectors.tls import VERSION_COMMANDS, _others_unchecked
    from sslyze.scanner.scan_command_attempt import ScanCommandAttemptStatusEnum as Status
    scan = NS(**{command.value: NS(status=Status.ERROR, result=None) if version in failed else
                 NS(status=Status.COMPLETED, result=NS(accepted_cipher_suites=["x"] if version in accepted else [],
                                                       rejected_cipher_suites=[]))
                 for command, version in VERSION_COMMANDS.items()})
    assert _others_unchecked(scan) is expected


def issued(cn, issuer, issuer_key, key, *, ca=False, aki=True):
    from datetime import UTC, datetime, timedelta
    now = datetime.now(UTC)

    def name(value):
        return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, value)])
    builder = x509.CertificateBuilder(
        issuer_name=name(issuer), subject_name=name(cn), public_key=key.public_key(), serial_number=7,
        not_valid_before=now - timedelta(days=9), not_valid_after=now + timedelta(days=90))
    builder = builder.add_extension(x509.BasicConstraints(ca, None), critical=True)
    if aki:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    if ca:
        builder = builder.add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False).add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    else:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def deployed(host, *chain):
    return CertificateDeploymentAnalyzer(
        x509.DNSName(host), [c.public_bytes(serialization.Encoding.PEM).decode() for c in chain], None,
        TrustStoresRepository.get_default().get_all_stores()).perform()


@pytest.mark.filterwarnings("ignore:Parsed a serial number")
def test_chain_trust_tells_an_unknown_authority_from_an_inconclusive_validation():
    ca, middle, key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
    inter = issued("inter", "root", ca, middle, ca=True)
    leaf = issued("www.example.com", "inter", middle, key)
    assert chain_trust(deployed("www.example.com", leaf, inter)) == ("untrusted", None)
    assert chain_trust(deployed("www.example.com", leaf)) == ("untrusted", None)
    # The name has its own rule: it does not decide of the authority.
    assert chain_trust(deployed("other.example.com", leaf)) == ("untrusted", None)
    assert chain_trust(deployed("www.example.com", make_cert("www.example.com", ["www.example.com"])[0])) == (
        "self-signed", None)
    verdict, doubt = chain_trust(deployed("www.example.com", issued("www.example.com", "inter", middle, key,
                                                                   aki=False)))
    assert verdict is None and "authorityKeyIdentifier" in doubt and "Certificate(" not in doubt


def test_leaf_carries_its_trust_and_whether_it_covers_the_host():
    chain = [make_cert(cn, sans=[cn], key="ec-p256")[0] for cn in ("www.example.com", "inter")]
    leaf, inter = certificate_observations([chain], TARGET, T0, trust={chain[0]: ("untrusted", None)})
    assert (leaf.attributes["trust"], leaf.attributes["host_match"]) == ("untrusted", True)
    assert not {"trust", "host_match"} & set(inter.attributes)
    (other,) = certificate_observations([[chain[1]]], TARGET, T0, trust={chain[1]: (None, "odd")}, others_unchecked=True)
    assert other.attributes["host_match"] is False and "trust" not in other.attributes
    assert other.partial_gaps == (unchecked(443, "www.example.com"),
                                  "cert:trust: chain validation inconclusive: odd")


def test_chains_of_one_endpoint_share_their_common_certificates():
    rsa, ec, shared, cross = (make_cert(cn, key="ec-p256")[0] for cn in ("rsa", "ec", "shared", "cross"))
    obs = certificate_observations([[rsa, shared, shared], [ec, shared, cross]], TARGET, T0)
    assert [(o.attributes["common_name"], o.attributes["position"]) for o in obs] == [
        ("rsa", "leaf"), ("shared", "intermediate"), ("ec", "leaf"), ("cross", "intermediate")]
    # A certificate served as a leaf in one deployment is a leaf, whatever the order.
    for chains in ([[rsa, ec], [ec]], [[ec], [rsa, ec]]):
        positions = {o.attributes["common_name"]: o.attributes["position"]
                     for o in certificate_observations(chains, TARGET, T0)}
        assert positions == {"rsa": "leaf", "ec": "leaf"}


def test_unreadable_certificate_of_one_deployment_keeps_the_other(monkeypatch):
    good, bad, shared = (make_cert(cn, key="ec-p256")[0] for cn in ("good", "bad", "shared"))
    real = certificate_observation

    def observe(cert, **kwargs):
        if cert == bad:
            raise ValueError("error parsing asn1 value")
        return real(cert, **kwargs)
    monkeypatch.setattr("cbom.collectors.tls.certificate_observation", observe)
    gap, *rest = certificate_observations([[bad, shared], [good, shared]], TARGET, T0)
    assert gap.determined is False and gap.attributes["reason"].startswith("unreadable leaf certificate: ")
    assert [o.attributes["common_name"] for o in rest] == ["shared", "good"] and all(o.determined for o in rest)
