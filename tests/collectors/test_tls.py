import pytest

from cbom.collectors.tls import TlsCollector
from cbom.core.model import AssetKind
from cbom.core.scope import OutOfScopeError, Target
from helpers.certs import make_leaf_pem
from helpers.factories import make_ctx
from helpers.servers import free_port, serve


@pytest.fixture(scope="module")
def leaf(tmp_path_factory):
    return make_leaf_pem(tmp_path_factory.mktemp("pki"))


def test_direct_tls_endpoint(leaf):
    with serve(*leaf) as srv:
        target = Target("tls", "localhost", srv.port)
        obs = TlsCollector().collect(target, make_ctx([target]))
    protos = [o for o in obs if o.kind is AssetKind.PROTOCOL]
    assert [p.attributes["version"] for p in protos] == ["TLSv1.2"]
    assert protos[0].key == f"protocol:localhost:{srv.port}:TLSv1.2"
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


def test_unreachable_endpoint_is_undetermined():
    target = Target("tls", "localhost", free_port())
    obs = TlsCollector().collect(target, make_ctx([target]))
    assert len(obs) == 1 and not obs[0].determined and obs[0].kind is AssetKind.PROTOCOL
