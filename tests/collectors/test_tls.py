import pytest
from sslyze import ServerHostnameCouldNotBeResolved

from cbom.collectors.tls import TlsCollector
from cbom.core.pacing import ScanSettings
from cbom.core.model import AssetKind
from cbom.core.scope import OutOfScopeError, Target
from helpers.certs import make_leaf_pem
from helpers.factories import make_ctx
from helpers.servers import free_port, serve

FAST = ScanSettings(interval_s=0, network_timeout_s=1, network_max_retries=0)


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


@pytest.mark.parametrize("mode", ["closed", "silent", "smtp-plain"])
def test_unreachable_or_plaintext_service_is_undetermined(leaf, mode):
    def run(port):
        target = Target("smtp", "localhost", port)
        return target, TlsCollector().collect(target, make_ctx([target], FAST))
    if mode == "closed":
        target, obs = run(free_port())
    else:
        with serve(*leaf, mode=mode) as srv:
            target, obs = run(srv.port)
    assert len(obs) == 1
    assert obs[0].kind is AssetKind.SERVICE and obs[0].determined is False
    assert obs[0].key == f"service:{target.uri}"
    assert obs[0].attributes["reason"].startswith("connectivity error: ")


def test_unresolvable_host_is_undetermined(monkeypatch):
    def unresolvable(*args, **kwargs):
        raise ServerHostnameCouldNotBeResolved("nope")
    monkeypatch.setattr("cbom.collectors.tls.ServerNetworkLocation", unresolvable)
    target = Target("tls", "gone.example.com", 443)
    (obs,) = TlsCollector().collect(target, make_ctx([target]))
    assert obs.kind is AssetKind.SERVICE and obs.key == f"service:{target.uri}"
    assert obs.determined is False and obs.attributes["reason"].startswith("DNS resolution failed: ")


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
    assert cert.determined is False and cert.key == f"cert:unknown:localhost:{srv.port}"
    assert "X448PublicKey" in cert.attributes["reason"]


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
