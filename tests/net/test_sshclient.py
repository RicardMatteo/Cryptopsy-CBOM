import struct
import time
from pathlib import Path

import pytest

from cbom.net import sshclient
from cbom.net.sshclient import CLIENT_ID, SUPPORTED_KEX, ConnectFailed, Hello, fetch_host_key, hello
from cbom.net.sshwire import (
    SshWireError,
    kexinit_payload,
    packet,
    parse_kexinit,
    split_identification,
    split_packet,
)
from helpers.servers import free_port
from helpers.sshserver import Script, serve_ssh

DATA = Path(__file__).parent.parent / "data" / "ssh"
TIMEOUT_S = 2.0

FINGERPRINTS = {
    line.split()[0]: line.split()[2]
    for line in (DATA / "keys" / "fingerprints.txt").read_text().splitlines()
}

HOSTKEY_FIXTURES = [
    ("modern", "ssh-ed25519", "modern-ed25519.pub", "Ed25519", None),
    ("modern", "ecdsa-sha2-nistp256", "modern-ecdsa-256.pub", "ECDSA", 256),
    ("modern", "rsa-sha2-512", "modern-rsa-3072.pub", "RSA", 3072),
    ("weak", "ssh-dss", "weak-dsa-1024.pub", "DSA", 1024),
    ("weak", "ssh-rsa", "weak-rsa-1024.pub", "RSA", 1024),
]


def _bytes(name: str, file: str) -> bytes:
    return (DATA / name / file).read_bytes()


def _server_kexinit(name: str):
    _, rest = split_identification(_bytes(name, "hello.bin"))
    _, payload, _ = split_packet(rest)
    return parse_kexinit(payload)


def _client_messages(sent: bytes) -> tuple[str, list[int]]:
    split = split_identification(sent)
    assert split is not None
    banner, rest = split
    types = []
    while rest:
        mtype, _, rest = split_packet(rest)
        types.append(mtype)
    return banner.raw, types


def _str(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _disconnect(description: bytes) -> bytes:
    return packet(b"\x01" + struct.pack(">I", 3) + _str(description) + _str(b""))


def _kexinit_only(kex: list[str]) -> bytes:
    return packet(kexinit_payload(kex, ["ssh-ed25519"], ["aes128-ctr"], ["hmac-sha2-256"]))


BANNER = b"SSH-2.0-OpenSSH_10.2\r\n"


# --- hello -----------------------------------------------------------------


@pytest.mark.parametrize("name", ["modern", "weak"])
def test_hello(name):
    raw = _bytes(name, "hello.bin")
    expected_banner, rest = split_identification(raw)
    with serve_ssh([Script(raw)]) as ssh:
        result = hello("127.0.0.1", ssh.port, TIMEOUT_S)
    assert isinstance(result, Hello)
    assert result.banner == expected_banner
    assert result.kexinit == _server_kexinit(name)
    assert result.kexinit_error is None
    assert ssh.received == [CLIENT_ID]


def test_hello_modern_lists():
    with serve_ssh([Script(_bytes("modern", "hello.bin"))]) as ssh:
        result = hello("127.0.0.1", ssh.port, TIMEOUT_S)
    assert result.banner.software == "OpenSSH_10.2"
    assert result.kexinit.kex[0] == "mlkem768x25519-sha256"


def test_hello_weak_lists():
    with serve_ssh([Script(_bytes("weak", "hello.bin"))]) as ssh:
        result = hello("127.0.0.1", ssh.port, TIMEOUT_S)
    assert result.kexinit.kex == ("diffie-hellman-group1-sha1",)
    assert result.kexinit.host_key == ("ssh-rsa", "ssh-dss")


def test_hello_counts_pre_banner_lines():
    raw = b"hello\r\nworld\r\n" + _bytes("modern", "hello.bin")
    with serve_ssh([Script(raw)]) as ssh:
        result = hello("127.0.0.1", ssh.port, TIMEOUT_S)
    assert result.banner.skipped_lines == 2
    assert result.kexinit is not None


def test_hello_close_after_banner():
    with serve_ssh([Script(BANNER, close_after_client_bytes=0)]) as ssh:
        result = hello("127.0.0.1", ssh.port, TIMEOUT_S)
    assert result.banner.software == "OpenSSH_10.2"
    assert result.kexinit is None
    assert result.kexinit_error == "server closed the connection"


def test_hello_disconnect_instead_of_kexinit():
    with serve_ssh([Script(BANNER + _disconnect(b"Too many users"))]) as ssh:
        result = hello("127.0.0.1", ssh.port, TIMEOUT_S)
    assert result.kexinit is None
    assert result.kexinit_error == "server disconnected: Too many users"


def test_hello_bad_packet_is_kexinit_error():
    with serve_ssh([Script(BANNER + b"\xff\xff\xff\xff" + b"\x00" * 16)]) as ssh:
        result = hello("127.0.0.1", ssh.port, TIMEOUT_S)
    assert result.kexinit is None
    assert result.kexinit_error == "invalid SSH packet length"


def test_hello_timeout_after_banner():
    with serve_ssh([Script(BANNER)]) as ssh:
        result = hello("127.0.0.1", ssh.port, 0.3)
    assert result.kexinit is None
    assert result.kexinit_error == "timed out"


def test_not_ssh():
    with serve_ssh([Script(b"HTTP/1.1 400 Bad Request\r\n\r\n", close_after_client_bytes=0)]) as ssh:
        with pytest.raises(SshWireError) as err:
            hello("127.0.0.1", ssh.port, TIMEOUT_S)
    assert err.value.reason == "no SSH identification string"


def test_silent_server_times_out_before_banner():
    with serve_ssh([Script(b"")]) as ssh:
        with pytest.raises(SshWireError) as err:
            hello("127.0.0.1", ssh.port, 0.3)
    assert err.value.reason == "timed out before SSH identification string"


def test_refused_connection_is_connect_failed():
    port = free_port()
    with pytest.raises(ConnectFailed):
        hello("127.0.0.1", port, TIMEOUT_S)
    with pytest.raises(ConnectFailed):
        fetch_host_key("127.0.0.1", port, "ssh-ed25519", ("curve25519-sha256",), TIMEOUT_S)


def test_reset_after_accept_is_not_connect_failed():
    with serve_ssh([Script(b"", refuse=True)]) as ssh:
        with pytest.raises(SshWireError) as err:
            hello("127.0.0.1", ssh.port, TIMEOUT_S)
    assert not isinstance(err.value, ConnectFailed)
    assert err.value.reason == "no SSH identification string"


# --- host keys -------------------------------------------------------------


@pytest.mark.parametrize("name, key_type, pub, algorithm, size", HOSTKEY_FIXTURES)
def test_fetch_host_key_each_fixture(name, key_type, pub, algorithm, size):
    raw = _bytes(name, f"hostkey-{key_type}.bin")
    server_kex = _server_kexinit(name).kex
    with serve_ssh([Script(raw)]) as ssh:
        key, kex_used = fetch_host_key("127.0.0.1", ssh.port, key_type, server_kex, TIMEOUT_S)
    assert key.fingerprint_sha256 == FINGERPRINTS[pub]
    assert key.algorithm == algorithm
    assert key.size == size
    assert kex_used in SUPPORTED_KEX
    assert kex_used in server_kex
    assert kex_used == ("curve25519-sha256" if name == "modern" else "diffie-hellman-group1-sha1")


def test_client_never_authenticates():
    connections = [(_bytes(n, "hello.bin"), None) for n in ("modern", "weak")]
    connections += [(_bytes(n, f"hostkey-{t}.bin"), (n, t)) for n, t, *_ in HOSTKEY_FIXTURES]
    received = []
    for raw, fetch in connections:
        with serve_ssh([Script(raw)]) as ssh:
            if fetch is None:
                hello("127.0.0.1", ssh.port, TIMEOUT_S)
            else:
                name, key_type = fetch
                fetch_host_key("127.0.0.1", ssh.port, key_type, _server_kexinit(name).kex, TIMEOUT_S)
        received += ssh.received
    assert len(received) == len(connections)
    for i, sent in enumerate(received):
        first, types = _client_messages(sent)
        assert first == "SSH-2.0-cbom"
        assert set(types) <= {1, 20, 30}
        assert 5 not in types
        assert 21 not in types
        assert all(t < 50 for t in types)
        assert types == ([] if connections[i][1] is None else [20, 30])


def test_client_kexinit_offers_one_kex_and_one_host_key():
    raw = _bytes("weak", "hostkey-ssh-dss.bin")
    with serve_ssh([Script(raw)]) as ssh:
        fetch_host_key("127.0.0.1", ssh.port, "ssh-dss", ("diffie-hellman-group1-sha1",), TIMEOUT_S)
    _, rest = split_identification(ssh.received[0])
    mtype, payload, _ = split_packet(rest)
    offer = parse_kexinit(payload)
    assert offer.kex == ("diffie-hellman-group1-sha1",)
    assert offer.host_key == ("ssh-dss",)
    # The weak server only accepts its own cipher, MAC and compression.
    assert offer.ciphers_c2s == ("3des-cbc",)
    assert offer.macs_c2s == ("hmac-md5",)
    assert offer.compression_c2s == ("none",)


def test_no_common_kex():
    raw = BANNER + _kexinit_only(["sntrup761x25519-sha512@openssh.com"])
    with serve_ssh([Script(raw)]) as ssh:
        with pytest.raises(SshWireError) as err:
            fetch_host_key("127.0.0.1", ssh.port, "ssh-ed25519", ("curve25519-sha256",), TIMEOUT_S)
    assert err.value.reason.startswith("no common key exchange method")
    # Nothing after the identification: no client KEXINIT, no message 30.
    assert ssh.received == [CLIENT_ID]


def test_no_common_kex_in_hello_list_skips_connection():
    with serve_ssh([Script(_bytes("modern", "hello.bin"))]) as ssh:
        with pytest.raises(SshWireError) as err:
            fetch_host_key(
                "127.0.0.1", ssh.port, "ssh-ed25519", ("sntrup761x25519-sha512@openssh.com",), TIMEOUT_S
            )
    assert err.value.reason.startswith("no common key exchange method")
    assert ssh.received == []


def test_disconnect_after_kexinit():
    raw = BANNER + _kexinit_only(["curve25519-sha256"]) + _disconnect(b"no matching host key\x1b[0m")
    with serve_ssh([Script(raw)]) as ssh:
        with pytest.raises(SshWireError) as err:
            fetch_host_key("127.0.0.1", ssh.port, "ssh-ed25519", ("curve25519-sha256",), TIMEOUT_S)
    assert err.value.reason == "server disconnected: no matching host key\\x1b[0m"


def test_server_closes_after_kexinit():
    raw = BANNER + _kexinit_only(["curve25519-sha256"])
    with serve_ssh([Script(raw, close_after_client_bytes=len(CLIENT_ID) + 1)]) as ssh:
        with pytest.raises(SshWireError) as err:
            fetch_host_key("127.0.0.1", ssh.port, "ssh-ed25519", ("curve25519-sha256",), TIMEOUT_S)
    assert err.value.reason == "server closed the connection"


def test_fetch_times_out_waiting_for_31():
    raw = BANNER + _kexinit_only(["curve25519-sha256"])
    with serve_ssh([Script(raw)]) as ssh:
        with pytest.raises(SshWireError) as err:
            fetch_host_key("127.0.0.1", ssh.port, "ssh-ed25519", ("curve25519-sha256",), 0.3)
    assert err.value.reason == "timed out"


def test_ignore_and_debug_messages_are_skipped():
    reply = _bytes("modern", "hostkey-ssh-ed25519.bin")
    banner, rest = split_identification(reply)
    _, _, after_kexinit = split_packet(rest)
    kexinit_packet = rest[: len(rest) - len(after_kexinit)]
    noise = packet(b"\x02" + _str(b"pad")) + packet(b"\x04\x00" + _str(b"hi") + _str(b""))
    raw = BANNER + noise + kexinit_packet + noise + after_kexinit
    with serve_ssh([Script(raw)]) as ssh:
        key, _ = fetch_host_key("127.0.0.1", ssh.port, "ssh-ed25519", ("curve25519-sha256",), TIMEOUT_S)
    assert key.fingerprint_sha256 == FINGERPRINTS["modern-ed25519.pub"]


def test_unsupported_key_format():
    blob = _str(b"ssh-unknown") + _str(b"x")
    reply31 = packet(b"\x1f" + _str(blob) + _str(b"\x00" * 32) + _str(b"sig"))
    raw = BANNER + _kexinit_only(["curve25519-sha256"]) + reply31
    with serve_ssh([Script(raw)]) as ssh:
        with pytest.raises(SshWireError) as err:
            fetch_host_key("127.0.0.1", ssh.port, "ssh-unknown", ("curve25519-sha256",), TIMEOUT_S)
    assert err.value.reason == "unsupported key format ssh-unknown"


def test_truncated_31():
    raw = BANNER + _kexinit_only(["curve25519-sha256"]) + packet(b"\x1f\x00\x00\x10\x00ab")
    with serve_ssh([Script(raw)]) as ssh:
        with pytest.raises(SshWireError):
            fetch_host_key("127.0.0.1", ssh.port, "ssh-ed25519", ("curve25519-sha256",), TIMEOUT_S)


@pytest.mark.parametrize("kex", SUPPORTED_KEX)
def test_every_supported_kex_sends_a_valid_message_30(kex):
    raw = BANNER + _kexinit_only([kex])
    with serve_ssh([Script(raw)]) as ssh:
        with pytest.raises(SshWireError):
            fetch_host_key("127.0.0.1", ssh.port, "ssh-ed25519", (kex,), 0.3)
    _, rest = split_identification(ssh.received[0])
    _, _, rest = split_packet(rest)
    mtype, payload, rest = split_packet(rest)
    assert (mtype, rest) == (30, b"")
    (n,) = struct.unpack(">I", payload[1:5])
    value = payload[5 : 5 + n]
    assert len(payload) == 5 + n
    if kex.startswith("curve25519"):
        assert len(value) == 32
    elif kex.startswith("ecdh-sha2-nistp"):
        bits = int(kex[-3:])
        assert value[0] == 4 and len(value) == 1 + 2 * ((bits + 7) // 8)
    else:
        p = sshclient._DH_GROUPS[kex]
        e = int.from_bytes(value, "big")
        assert value[0] < 0x80
        assert 1 < e < p - 1


def test_supported_kex_list():
    for name in (
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group14-sha256",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group1-sha1",
    ):
        assert name in SUPPORTED_KEX
    assert not any("group-exchange" in k for k in SUPPORTED_KEX)


def test_dh_groups_are_the_rfc_primes():
    bits = {"diffie-hellman-group1-sha1": 1024, "diffie-hellman-group14-sha1": 2048,
            "diffie-hellman-group14-sha256": 2048, "diffie-hellman-group16-sha512": 4096}
    for name, size in bits.items():
        p = sshclient._DH_GROUPS[name]
        assert p.bit_length() == size
        # RFC 2409 / 3526 primes: top and bottom 64 bits all ones, and prime.
        assert p >> (size - 64) == 2**64 - 1 and p & (2**64 - 1) == 2**64 - 1
        assert all(pow(a, p - 1, p) == 1 for a in (2, 3, 5, 7, 11, 13))


# --- Review Focus: tarpit and drip -------------------------------------------


def test_tarpit_ends():
    timeout_s = 0.5
    with serve_ssh([Script(b"x\r\n" * 100_000)]) as ssh:
        start = time.monotonic()
        with pytest.raises(SshWireError, match="no SSH identification string"):
            hello("127.0.0.1", ssh.port, timeout_s)
        assert time.monotonic() - start < 4 * timeout_s + 1


def test_drip_ends():
    timeout_s = 0.5
    with serve_ssh([Script(_bytes("modern", "hello.bin"), drip_s=0.4)]) as ssh:
        start = time.monotonic()
        with pytest.raises(SshWireError) as err:
            hello("127.0.0.1", ssh.port, timeout_s)
        assert time.monotonic() - start < 4 * timeout_s + 1
    assert err.value.reason == "timed out before SSH identification string"


def test_drip_ends_fetch():
    timeout_s = 0.5
    raw = _bytes("modern", "hostkey-ssh-ed25519.bin")
    with serve_ssh([Script(raw, drip_s=0.4)]) as ssh:
        start = time.monotonic()
        with pytest.raises(SshWireError) as err:
            fetch_host_key("127.0.0.1", ssh.port, "ssh-ed25519", ("curve25519-sha256",), timeout_s)
        assert time.monotonic() - start < 4 * timeout_s + 1
    assert err.value.reason == "timed out"
