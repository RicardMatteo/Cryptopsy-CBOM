from pathlib import Path

import pytest

from cbom.collectors import ssh as ssh_module
from cbom.collectors.ssh import (
    CLASSIC_KEX, HYBRID_KEX, MAX_HOST_KEY_CONNECTIONS, PAUSE_S, PSEUDO_KEX, SshCollector, kex_pqc)
from cbom.core.model import AssetKind
from cbom.core.pacing import ScanSettings
from cbom.core.scope import OutOfScopeError, Target
from cbom.net.resolve import NameResolutionError
from cbom.net.sshclient import ConnectFailed, Hello
from cbom.net.sshwire import Banner, HostKey, KexInit, SshWireError, split_identification, split_packet
from helpers.factories import make_ctx
from helpers.sshserver import Script, serve_ssh

DATA = Path(__file__).parent.parent / "data" / "ssh"
TARGET = Target("ssh", "bastion.example.com", 22)
EP = "bastion.example.com:22"
FAST = ScanSettings(interval_s=0, network_timeout_s=1, network_max_retries=0)

MODERN_KEX = ("mlkem768x25519-sha256", "curve25519-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com")
MODERN_HOST_KEYS = ("ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256")


def banner(raw="SSH-2.0-OpenSSH_10.2", version="2.0", software="OpenSSH_10.2", comments=None, skipped=0):
    return Banner(raw, version, software, comments, skipped)


def kexinit(kex=MODERN_KEX, host_key=MODERN_HOST_KEYS, truncated=()):
    ciphers = ("chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr")
    return KexInit(kex=tuple(kex), host_key=tuple(host_key),
                   ciphers_c2s=ciphers, ciphers_s2c=("aes256-gcm@openssh.com",),
                   macs_c2s=("hmac-sha2-256-etm@openssh.com",), macs_s2c=("hmac-sha2-256-etm@openssh.com",),
                   compression_c2s=("none", "zlib@openssh.com"), compression_s2c=("none",),
                   first_kex_packet_follows=False, truncated=tuple(truncated))


def key_for(key_type):
    if key_type.endswith("-cert-v01@openssh.com"):
        base = "ssh-rsa-cert-v01@openssh.com" if "rsa" in key_type else key_type
        return HostKey(base, "RSA", 2048, None, "SHA256:cert", {"key": {}, "principals": ["a"]})
    if key_type.startswith("rsa-sha2-") or key_type == "ssh-rsa":
        return HostKey("ssh-rsa", "RSA", 3072, None, "SHA256:rsa", None)
    if key_type.startswith("ecdsa-"):
        return HostKey(key_type, "ECDSA", 256, "nistp256", "SHA256:ecdsa", None)
    return HostKey(key_type, "Ed25519", None, None, f"SHA256:{key_type}", None)


class FakeTransport:
    """Scripted `hello` results (one per call, the last repeats) and host keys by requested type."""

    def __init__(self, hellos=None, keys=None):
        self.hellos = list(hellos or [Hello(banner(), kexinit(), None)])
        self.keys = keys or {}
        self.calls: list[tuple] = []

    def hello(self, address, port, timeout_s):
        self.calls.append(("hello", address, port, timeout_s))
        result = self.hellos[min(sum(c[0] == "hello" for c in self.calls) - 1, len(self.hellos) - 1)]
        if isinstance(result, Exception):
            raise result
        return result

    def fetch_host_key(self, address, port, key_type, server_kex, timeout_s):
        self.calls.append(("fetch", address, port, key_type, tuple(server_kex), timeout_s))
        result = self.keys.get(key_type)
        if isinstance(result, list):
            result = result.pop(0) if len(result) > 1 else result[0]
        if isinstance(result, Exception):
            raise result
        return result if result is not None else (key_for(key_type), "curve25519-sha256")

    def fetched(self):
        return [c[3] for c in self.calls if c[0] == "fetch"]


def test_name_that_leads_to_the_local_network_is_not_contacted(monkeypatch):
    from types import SimpleNamespace
    from cbom.core.pacing import ScanSettings
    from helpers.sysresolver import SystemResolver

    def forbidden(*args):
        raise AssertionError("connected")
    SystemResolver(monkeypatch, {f"{TARGET.host}.": ["192.168.1.1"]})
    (gap,) = SshCollector(SimpleNamespace(hello=forbidden, fetch_host_key=forbidden)).collect(
        TARGET, make_ctx([TARGET], ScanSettings(interval_s=0)))
    assert gap.attributes["reason"] == f"non-public address refused: {TARGET.host}: 192.168.1.1"


@pytest.fixture
def addresses(monkeypatch):
    """resolve_absolute replaced; set `.value` to the addresses or an exception."""
    class Resolved:
        value = ("192.0.2.1",)
        calls: list[str] = []

    def fake(host, *, allow_private):
        Resolved.calls.append(host)
        if isinstance(Resolved.value, Exception):
            raise Resolved.value
        return Resolved.value

    monkeypatch.setattr(ssh_module, "resolve_absolute", fake)
    return Resolved


def collect(transport, settings=FAST, target=TARGET):
    sleeps: list[float] = []
    obs = SshCollector(transport, sleep=sleeps.append).collect(target, make_ctx([target], settings))
    return obs, sleeps


def by_kind(obs, kind):
    return [o for o in obs if o.kind is kind]


def by_key(obs):
    return {o.key: o for o in obs}


# --- scope -----------------------------------------------------------------


def test_out_of_scope_before_any_call(addresses):
    transport = FakeTransport()
    with pytest.raises(OutOfScopeError):
        SshCollector(transport, sleep=lambda s: None).collect(TARGET, make_ctx([]))
    assert transport.calls == [] and addresses.calls == []


def test_collector_shape():
    collector = SshCollector()
    assert collector.name == "ssh" and collector.kinds == {"ssh": True}
    assert MAX_HOST_KEY_CONNECTIONS == 8 and PAUSE_S == 0.5


# --- full inventory ----------------------------------------------------------


def test_modern_server(addresses):
    transport = FakeTransport()
    obs, _ = collect(transport)
    assert all(o.determined and o.target == "ssh://bastion.example.com:22" and o.source == "ssh" for o in obs)
    (server,) = by_kind(obs, AssetKind.SSH_SERVER)
    assert server.key == f"ssh-server:{EP}"
    a = server.attributes
    assert a["endpoint"] == EP and a["address"] == "192.0.2.1"
    assert a["banner"] == "SSH-2.0-OpenSSH_10.2" and a["protocol_version"] == "2.0"
    assert a["software"] == "OpenSSH_10.2" and a["comments"] is None and a["pre_banner_lines"] == 0
    assert a["kexinit"]["compression_c2s"] == ["none", "zlib@openssh.com"]
    assert a["kexinit"]["kex"] == list(MODERN_KEX)
    assert set(a["kexinit"]) == {"kex", "host_key", "ciphers_c2s", "ciphers_s2c", "macs_c2s", "macs_s2c",
                                 "compression_c2s", "compression_s2c"}
    assert a["first_kex_packet_follows"] is False
    assert "gaps" not in a

    algs = {o.attributes["name"]: o for o in by_kind(obs, AssetKind.SSH_ALGORITHM)}
    assert all(o.key == f"ssh-alg:{EP}:{name}" for name, o in algs.items())
    assert "none" not in algs and "zlib@openssh.com" not in algs
    gcm = algs["aes256-gcm@openssh.com"].attributes
    assert gcm == {"name": "aes256-gcm@openssh.com", "roles": ["cipher"], "directions": ["c2s", "s2c"]}
    assert algs["aes128-ctr"].attributes["directions"] == ["c2s"]
    assert algs["hmac-sha2-256-etm@openssh.com"].attributes["roles"] == ["mac"]
    assert algs["mlkem768x25519-sha256"].attributes == {
        "name": "mlkem768x25519-sha256", "roles": ["kex"], "pqc": "hybrid"}
    assert algs["curve25519-sha256"].attributes["pqc"] == "none"
    assert algs["rsa-sha2-256"].attributes == {"name": "rsa-sha2-256", "roles": ["host-key"]}

    keys = by_key(by_kind(obs, AssetKind.SSH_HOST_KEY))
    # One per key format: the RSA key is fetched once, under the first RSA name announced.
    assert set(keys) == {f"ssh-hostkey:{EP}:ssh-ed25519", f"ssh-hostkey:{EP}:ecdsa-sha2-nistp256",
                         f"ssh-hostkey:{EP}:rsa-sha2-512"}
    assert transport.fetched() == ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"]
    rsa = keys[f"ssh-hostkey:{EP}:rsa-sha2-512"].attributes
    assert rsa == {"type": "rsa-sha2-512", "announced": ["rsa-sha2-512", "rsa-sha2-256"], "algorithm": "RSA",
                   "size": 3072, "fingerprint_sha256": "SHA256:rsa", "kex_used": "curve25519-sha256"}
    ecdsa = keys[f"ssh-hostkey:{EP}:ecdsa-sha2-nistp256"].attributes
    assert ecdsa["curve"] == "nistp256" and "size" not in ecdsa and "certificate" not in ecdsa
    ed = keys[f"ssh-hostkey:{EP}:ssh-ed25519"].attributes
    assert ed["announced"] == ["ssh-ed25519"] and "size" not in ed and "curve" not in ed
    # The server's KEXINIT goes to every host-key fetch; every connection uses the network timeout.
    assert all(c[-1] == 1 for c in transport.calls)
    assert all(c[4] == MODERN_KEX for c in transport.calls if c[0] == "fetch")


def test_rsa_names_share_one_connection_whatever_the_order(addresses):
    transport = FakeTransport([Hello(banner(), kexinit(host_key=("ssh-rsa", "ssh-ed25519", "rsa-sha2-256")), None)])
    obs, _ = collect(transport)
    assert transport.fetched() == ["ssh-rsa", "ssh-ed25519"]
    rsa = by_key(obs)[f"ssh-hostkey:{EP}:ssh-rsa"].attributes
    assert rsa["announced"] == ["ssh-rsa", "rsa-sha2-256"]


def test_certificate_is_its_own_format(addresses):
    names = ("rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-512", "rsa-sha2-256-cert-v01@openssh.com")
    transport = FakeTransport([Hello(banner(), kexinit(host_key=names), None)])
    obs, _ = collect(transport)
    assert transport.fetched() == ["rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-512"]
    cert = by_key(obs)[f"ssh-hostkey:{EP}:rsa-sha2-512-cert-v01@openssh.com"].attributes
    assert cert["announced"] == ["rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com"]
    assert cert["certificate"] == {"key": {}, "principals": ["a"]}


def test_unexpected_key_type_is_a_gap(addresses):
    wrong = HostKey("ssh-ed25519", "Ed25519", None, None, "SHA256:x", None)
    transport = FakeTransport(keys={"ecdsa-sha2-nistp256": (wrong, "curve25519-sha256")})
    obs, _ = collect(transport)
    gap = by_key(obs)[f"ssh-hostkey:{EP}:ecdsa-sha2-nistp256"]
    assert not gap.determined
    assert gap.attributes["reason"] == "host key not retrieved: server sent a ssh-ed25519 key"


# --- pseudo and unknown kex names ---------------------------------------------


def test_pseudo_kex_names_are_extensions(addresses):  # Review Focus
    kex = ("curve25519-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com")
    obs, _ = collect(FakeTransport([Hello(banner(), kexinit(kex=kex), None)]))
    (server,) = by_kind(obs, AssetKind.SSH_SERVER)
    assert server.attributes["extensions"] == ["ext-info-s", "kex-strict-s-v00@openssh.com"]
    names = {o.attributes["name"] for o in by_kind(obs, AssetKind.SSH_ALGORITHM)}
    assert "ext-info-s" not in names and "kex-strict-s-v00@openssh.com" not in names
    assert not any(o.attributes.get("pqc") == "unknown" for o in obs)
    assert [o.attributes["pqc"] for o in by_kind(obs, AssetKind.SSH_ALGORITHM) if "pqc" in o.attributes] == ["none"]


def test_unknown_kex_name_is_unknown(addresses):
    obs, _ = collect(FakeTransport([Hello(banner(), kexinit(kex=("foo-kex@example.com",)), None)]))
    alg = by_key(obs)[f"ssh-alg:{EP}:foo-kex@example.com"]
    assert alg.determined and alg.attributes["pqc"] == "unknown"


@pytest.mark.parametrize("name, pqc", [
    ("mlkem768x25519-sha256", "hybrid"), ("sntrup761x25519-sha512@openssh.com", "hybrid"),
    ("mlkem1024nistp384-sha384", "hybrid"), ("curve25519-sha256@libssh.org", "none"),
    ("diffie-hellman-group-exchange-sha256", "none"), ("diffie-hellman-group1-sha1", "none"),
    ("rsa1024-sha1", "none"), ("gss-group14-sha256-toWM5Slw5Ew8Mqkay+al2g==", "none"),
    ("gss-curve25519-sha256-x", "none"), ("ecdh-sha2-nistp521", "none"), ("foo@example.com", "unknown"),
])
def test_kex_pqc(name, pqc):
    assert kex_pqc(name) == pqc


def test_kex_sets_are_disjoint():
    assert not (HYBRID_KEX & CLASSIC_KEX) and not (PSEUDO_KEX & (HYBRID_KEX | CLASSIC_KEX))
    assert {"ext-info-c", "kex-strict-c-v00@openssh.com", "kex-strict-s", "kex-strict-c"} <= PSEUDO_KEX


# --- gaps ------------------------------------------------------------------------


def test_dns_failure(addresses):
    addresses.value = NameResolutionError("bastion.example.com: no address")
    transport = FakeTransport()
    (gap,), _ = collect(transport)
    assert gap.kind is AssetKind.SERVICE and gap.key == "service:ssh://bastion.example.com:22"
    assert not gap.determined
    assert gap.attributes["reason"] == "DNS resolution failed: bastion.example.com: no address"
    assert transport.calls == []


def test_connect_failed_on_every_address(addresses):
    addresses.value = ("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4")
    transport = FakeTransport([ConnectFailed("[Errno 111] Connection refused")])
    (gap,), _ = collect(transport)
    assert gap.kind is AssetKind.SERVICE and not gap.determined
    assert gap.attributes["reason"] == (
        "ssh connection failed: [Errno 111] Connection refused (tried 192.0.2.1, 192.0.2.2, 192.0.2.3); "
        "other addresses not tried: 1")
    assert [c[1] for c in transport.calls] == ["192.0.2.1", "192.0.2.2", "192.0.2.3"]


@pytest.mark.parametrize("reason", ["no SSH identification string", "timed out before SSH identification string"])
def test_no_identification_string(addresses, reason):
    addresses.value = ("192.0.2.1", "192.0.2.2")
    transport = FakeTransport([SshWireError(reason)])
    (gap,), _ = collect(transport)
    assert gap.kind is AssetKind.SERVICE and not gap.determined and gap.attributes["reason"] == reason
    assert len(transport.calls) == 1  # the server answered: no other address, no retry


def test_protocol_1_only(addresses):
    hello = Hello(banner("SSH-1.5-OldServer", "1.5", "OldServer"), None, "unexpected SSH message 0")
    transport = FakeTransport([hello])
    obs, _ = collect(transport)
    keys = by_key(obs)
    server = keys[f"ssh-server:{EP}"]
    assert server.determined and server.attributes["protocol_version"] == "1.5"
    assert "kexinit" not in server.attributes
    for key in (f"ssh-alg:{EP}:unknown", f"ssh-hostkey:{EP}:unknown"):
        assert not keys[key].determined
        assert keys[key].attributes["reason"] == "SSH protocol 1 only: not inventoried"
    assert len(obs) == 3 and transport.fetched() == []


def test_banner_199_is_inventoried(addresses):
    transport = FakeTransport([Hello(banner("SSH-1.99-Cisco-1.25", "1.99", "Cisco-1.25"), kexinit(), None)])
    obs, _ = collect(transport)
    assert all(o.determined for o in obs)
    assert len(by_kind(obs, AssetKind.SSH_HOST_KEY)) == 3 and by_kind(obs, AssetKind.SSH_ALGORITHM)


def test_kexinit_not_read(addresses):
    transport = FakeTransport([Hello(banner(), None, "server closed the connection")])
    obs, _ = collect(transport)
    keys = by_key(obs)
    server = keys[f"ssh-server:{EP}"]
    assert server.determined and "kexinit" not in server.attributes
    for key in (f"ssh-alg:{EP}:unknown", f"ssh-hostkey:{EP}:unknown"):
        assert not keys[key].determined
        assert keys[key].attributes["reason"] == "key exchange init not read: server closed the connection"
    assert transport.fetched() == []


def test_one_host_key_failing(addresses):
    transport = FakeTransport(keys={"ecdsa-sha2-nistp256": SshWireError("server disconnected: too many")})
    obs, _ = collect(transport)
    keys = by_key(by_kind(obs, AssetKind.SSH_HOST_KEY))
    gap = keys[f"ssh-hostkey:{EP}:ecdsa-sha2-nistp256"]
    assert not gap.determined
    assert gap.attributes["reason"] == "host key not retrieved: server disconnected: too many"
    assert keys[f"ssh-hostkey:{EP}:ssh-ed25519"].determined and keys[f"ssh-hostkey:{EP}:rsa-sha2-512"].determined


def test_no_common_kex_stops_host_key_connections(addresses):
    transport = FakeTransport(keys={"ssh-ed25519": SshWireError("no common key exchange method")})
    obs, _ = collect(transport)
    keys = by_kind(obs, AssetKind.SSH_HOST_KEY)
    assert transport.fetched() == ["ssh-ed25519"]
    assert len(keys) == 3 and not any(k.determined for k in keys)
    assert {k.attributes["reason"] for k in keys} == {"host key not retrieved: no common key exchange method"}


def test_host_key_connection_refused(addresses):
    transport = FakeTransport(keys={"ssh-ed25519": ConnectFailed("[Errno 111] Connection refused")})
    obs, _ = collect(transport)
    gap = by_key(obs)[f"ssh-hostkey:{EP}:ssh-ed25519"]
    assert gap.attributes == {"reason": "host key not retrieved: connection failed",
                              "detail": "[Errno 111] Connection refused"}


def test_retries_only_before_connection(addresses):
    settings = ScanSettings(interval_s=0, network_timeout_s=1, network_max_retries=2)
    refused = ConnectFailed("refused")
    transport = FakeTransport([refused, refused, Hello(banner(), kexinit(), None)])
    obs, _ = collect(transport, settings)
    assert [c[0] for c in transport.calls].count("hello") == 3
    assert by_kind(obs, AssetKind.SSH_SERVER)[0].determined

    transport = FakeTransport([SshWireError("no SSH identification string"), Hello(banner(), kexinit(), None)])
    (gap,), _ = collect(transport, settings)
    assert len(transport.calls) == 1 and not gap.determined

    transport = FakeTransport(keys={"ssh-ed25519": [refused, (key_for("ssh-ed25519"), "curve25519-sha256")],
                                    "ecdsa-sha2-nistp256": SshWireError("server disconnected")})
    obs, _ = collect(transport, settings)
    assert transport.fetched() == ["ssh-ed25519", "ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"]
    assert by_key(obs)[f"ssh-hostkey:{EP}:ssh-ed25519"].determined


def test_cap_of_eight(addresses):  # Review Focus
    names = tuple(f"type{i}@example.com" for i in range(128))  # 1 000 announced, 128 kept by the parser
    transport = FakeTransport([Hello(banner(), kexinit(host_key=names, truncated=("host_key",)), None)])
    obs, _ = collect(transport)
    assert transport.fetched() == list(names[:8])
    keys = by_kind(obs, AssetKind.SSH_HOST_KEY)
    assert sum(k.determined for k in keys) == 8
    rest = [k for k in keys if not k.determined]
    assert len(rest) == 120
    assert {k.attributes["reason"] for k in rest} == {"host key not retrieved: connection limit of 8 reached"}
    server = by_kind(obs, AssetKind.SSH_SERVER)[0].attributes
    assert server["gaps"] == ["kexinit: host_key list truncated at 128 names"]
    assert server["truncated_lists"] == ["host_key"]


def test_oversized_cipher_list_from_the_wire(addresses):  # Review Focus, ~34 000 bytes
    from cbom.net.sshwire import kexinit_payload, packet, parse_kexinit
    ciphers = [f"cipher{i:05d}-{'x' * 40}@example.com" for i in range(260)]
    raw = packet(kexinit_payload(["curve25519-sha256"], ["ssh-ed25519"], ciphers, ["hmac-sha2-256"]))
    assert 33000 < len(raw) < 35000
    _, payload, _ = split_packet(raw)
    parsed = parse_kexinit(payload)
    obs, _ = collect(FakeTransport([Hello(banner(), parsed, None)]))
    names = [o.attributes["name"] for o in by_kind(obs, AssetKind.SSH_ALGORITHM)
             if "cipher" in o.attributes["roles"]]
    assert len(names) == 128
    server = by_kind(obs, AssetKind.SSH_SERVER)[0].attributes
    assert "kexinit: ciphers_c2s list truncated at 128 names" in server["gaps"]


def test_pause_between_connections(addresses):
    _, sleeps = collect(FakeTransport(), ScanSettings(interval_s=2, network_timeout_s=1, network_max_retries=0))
    assert sleeps == [PAUSE_S] * 3  # hello + 3 host keys = 4 connections
    _, sleeps = collect(FakeTransport(), ScanSettings(interval_s=0, network_timeout_s=1, network_max_retries=0))
    assert sleeps == [0] * 3
    _, sleeps = collect(FakeTransport(), ScanSettings(interval_s=0.2, network_timeout_s=1, network_max_retries=0))
    assert sleeps == [0.2] * 3
    # Retries and the next address are connection attempts too.
    addresses.value = ("192.0.2.1", "192.0.2.2")
    transport = FakeTransport([ConnectFailed("refused"), ConnectFailed("refused"), Hello(banner(), kexinit(), None)])
    _, sleeps = collect(transport, ScanSettings(interval_s=2, network_timeout_s=1, network_max_retries=1))
    assert len(sleeps) == len(transport.calls) - 1 == 5


def test_moves_to_answering_address(addresses):  # Review Focus
    addresses.value = ("192.0.2.1", "192.0.2.2")
    transport = FakeTransport([ConnectFailed("refused"), Hello(banner(), kexinit(), None)])
    obs, _ = collect(transport)
    assert [c[1] for c in transport.calls] == ["192.0.2.1"] + ["192.0.2.2"] * 4
    assert by_kind(obs, AssetKind.SSH_SERVER)[0].attributes["address"] == "192.0.2.2"
    assert addresses.calls == ["bastion.example.com"]


def test_untrusted_banner_is_stored_as_parsed(addresses):
    b = banner("SSH-2.0-Evil\\x1b[31m comment", "2.0", "Evil\\x1b[31m", "comment", skipped=3)
    obs, _ = collect(FakeTransport([Hello(b, kexinit(), None)]))
    a = by_kind(obs, AssetKind.SSH_SERVER)[0].attributes
    assert a["banner"] == "SSH-2.0-Evil\\x1b[31m comment" and a["comments"] == "comment"
    assert a["pre_banner_lines"] == 3


# --- real client against the local fake server ------------------------------------


def test_real_client_against_recorded_modern_server():
    modern = DATA / "modern"
    hello_bytes = (modern / "hello.bin").read_bytes()
    scripts = [Script(hello_bytes)] + [Script((modern / f"hostkey-{t}.bin").read_bytes())
                                       for t in ("ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512")]
    with serve_ssh(scripts) as server:
        target = Target("ssh", "localhost", server.port)
        obs = SshCollector(sleep=lambda s: None).collect(target, make_ctx([target], FAST))
    assert all(o.determined for o in obs), [o.attributes for o in obs if not o.determined]
    keys = {o.attributes["type"]: o.attributes for o in by_kind(obs, AssetKind.SSH_HOST_KEY)}
    assert set(keys) == {"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"}
    assert keys["rsa-sha2-512"]["size"] == 3072
    server_obs = by_kind(obs, AssetKind.SSH_SERVER)[0].attributes
    assert server_obs["address"] == "127.0.0.1"
    assert server_obs["extensions"] == ["ext-info-s", "kex-strict-s-v00@openssh.com"]
    assert split_identification(hello_bytes)[0].raw == server_obs["banner"]
    assert len(server.received) == 4
