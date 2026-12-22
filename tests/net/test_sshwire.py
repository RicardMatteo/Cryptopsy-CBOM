import base64
import random
import re
import struct
from pathlib import Path

import pytest

from cbom.net import sshwire
from cbom.net.sshwire import (
    MAX_NAMES,
    SshWireError,
    escape,
    fingerprint,
    kexinit_payload,
    packet,
    parse_host_key,
    parse_kexinit,
    split_identification,
    split_packet,
)

DATA = Path(__file__).parent.parent / "data" / "ssh"


def _hello(name):
    return (DATA / name / "hello.bin").read_bytes()


def _kexinit(name):
    banner, rest = split_identification(_hello(name))
    mtype, payload, _ = split_packet(rest)
    assert mtype == 20
    return banner, parse_kexinit(payload)


def _str(b):
    return struct.pack(">I", len(b)) + b


# --- banners ---------------------------------------------------------------


@pytest.mark.parametrize(
    "line, version, software, comments",
    [
        (b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", "2.0", "OpenSSH_9.6p1", "Ubuntu-3ubuntu13"),
        (b"SSH-2.0-dropbear_2022.83\r\n", "2.0", "dropbear_2022.83", None),
        (b"SSH-2.0-Cisco-1.25\r\n", "2.0", "Cisco-1.25", None),
        (b"SSH-2.0-ROSSSH\r\n", "2.0", "ROSSSH", None),
        (b"SSH-1.99-OpenSSH_3.9p1\r\n", "1.99", "OpenSSH_3.9p1", None),
        (b"SSH-1.5-1.2.27\r\n", "1.5", "1.2.27", None),
        (b"SSH-2.0-OpenSSH_9.6\n", "2.0", "OpenSSH_9.6", None),
    ],
)
def test_banners(line, version, software, comments):
    b, rest = split_identification(line + b"tail")
    assert (b.protocol_version, b.software, b.comments) == (version, software, comments)
    assert b.skipped_lines == 0
    assert "\r" not in b.raw and "\n" not in b.raw
    assert rest == b"tail"


def test_fixture_banners():
    assert _kexinit("weak")[0].software == "OpenSSH_6.7p1-hpn14v4"
    assert _kexinit("modern")[0].software == "OpenSSH_10.2"


def test_pre_banner_lines_counted():
    b, _ = split_identification(b"hello\r\nwelcome\r\n\r\nSSH-2.0-x\r\n")
    assert b.skipped_lines == 3


def test_incomplete_needs_more():
    assert split_identification(b"SSH-2.0-Open") is None
    assert split_identification(b"") is None


def test_long_banner_rejected():
    with pytest.raises(SshWireError):
        split_identification(b"SSH-2.0-" + b"a" * 248 + b"\r\n")
    with pytest.raises(SshWireError):
        split_identification(b"SSH-2.0-" + b"a" * 400)


def test_html_rejected():
    with pytest.raises(SshWireError) as e:
        split_identification(b"<html>\x00<body>\r\n" + b"x" * 300)
    assert e.value.reason == "no SSH identification string"
    with pytest.raises(SshWireError):
        split_identification(b"HTTP/1.1 400 Bad Request\r\n" + b"\x00" * 10 + b"\n")


def test_too_many_junk_lines():
    with pytest.raises(SshWireError):
        split_identification(b"junk\r\n" * 65 + b"SSH-2.0-x\r\n")
    assert split_identification(b"junk\r\n" * 64 + b"SSH-2.0-x\r\n")[0].skipped_lines == 64


def test_escaping():
    b, _ = split_identification(b"SSH-2.0-x \x1b[31mred \xe2\x80\xae\r\n")
    assert "\x1b" not in b.raw and "\u202e" not in b.raw
    assert "\\x1b" in b.comments
    assert escape(b"\xe2\x80\xae") == "\\xe2\\x80\\xae"


# --- KEXINIT ---------------------------------------------------------------


def test_kexinit_weak_fixture():
    _, k = _kexinit("weak")
    assert "diffie-hellman-group1-sha1" in k.kex
    assert "3des-cbc" in k.ciphers_c2s
    assert "ssh-dss" in k.host_key
    assert "hmac-md5" in k.macs_s2c
    assert k.truncated == ()


def test_kexinit_modern_fixture():
    _, k = _kexinit("modern")
    assert k.kex[0] == "mlkem768x25519-sha256"
    assert "ssh-ed25519" in k.host_key
    _, rest = split_identification(_hello("modern"))
    payload = split_packet(rest)[1]
    assert ",".join(k.kex).encode() in payload


def test_kexinit_builder_round_trip():
    p = kexinit_payload(["a", "b"], ["ssh-rsa"], ["aes128-ctr"], ["hmac-sha2-256"])
    k = parse_kexinit(p)
    assert k.kex == ("a", "b") and k.macs_c2s == ("hmac-sha2-256",)
    assert not k.first_kex_packet_follows


def test_name_list_caps():
    p = kexinit_payload(["k"], [f"t{i}" for i in range(1000)], ["c"], ["m"])
    k = parse_kexinit(p)
    assert len(k.host_key) == MAX_NAMES
    assert k.truncated == ("host_key",)


def test_oversized_cipher_list_under_packet_limit():
    names = [f"c{i:04d}" for i in range(2850)]  # twice in the packet: about 34 000 bytes
    p = kexinit_payload(["k"], ["h"], names, ["m"])
    assert 33000 < len(p) < 35000
    k = parse_kexinit(split_packet(packet(p))[1])
    assert len(k.ciphers_c2s) == MAX_NAMES
    assert set(k.truncated) == {"ciphers_c2s", "ciphers_s2c"}


def test_long_name_cut():
    k = parse_kexinit(kexinit_payload(["x" * 100], ["h"], ["c"], ["m"]))
    assert k.kex == ("x" * 64 + "...",)


def test_malformed_explicit():
    _, rest = split_identification(_hello("weak"))
    good = split_packet(rest)[1]
    with pytest.raises(SshWireError):
        parse_kexinit(good[:50])
    with pytest.raises(SshWireError):
        parse_kexinit(good[:-1])  # missing reserved field
    with pytest.raises(SshWireError):
        parse_kexinit(good[:17] + struct.pack(">I", 10**6) + good[21:])
    with pytest.raises(SshWireError):
        split_packet(struct.pack(">I", 40000) + b"\x00" * 10)
    with pytest.raises(SshWireError):
        split_packet(struct.pack(">IB", 20, 30) + b"\x00" * 19)
    assert split_packet(rest[:10]) is None


def test_malformed_never_raise_other():
    rng = random.Random(1234)
    data = _hello("weak")
    for _ in range(500):
        b = bytearray(data[: rng.randrange(1, len(data) + 1)])
        for _ in range(rng.randrange(0, 4)):
            b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
        try:
            r = split_identification(bytes(b))
            if r:
                p = split_packet(r[1])
                if p:
                    parse_kexinit(p[1])
        except SshWireError:
            pass


# --- host keys -------------------------------------------------------------


def _pub_blob(path):
    return base64.b64decode(path.read_text().split()[1])


def _fingerprint_lines():
    for line in (DATA / "keys" / "fingerprints.txt").read_text().splitlines():
        name, size, fp, *_ = line.split()
        yield name, int(size), fp


@pytest.mark.parametrize("name, size, fp", list(_fingerprint_lines()))
def test_host_key_fingerprints(name, size, fp):
    blob = _pub_blob(DATA / "keys" / name)
    hk = parse_host_key(blob)
    assert hk.fingerprint_sha256 == fp
    if hk.certificate is None:
        assert fingerprint(blob) == fp
    if hk.certificate is None:
        if hk.algorithm == "Ed25519":
            assert hk.size is None
        else:
            assert hk.size == size


def test_key_kinds():
    k = lambda n: parse_host_key(_pub_blob(DATA / "keys" / n))  # noqa: E731
    assert [k(f"rsa-{n}.pub").size for n in (1024, 2048, 3072)] == [1024, 2048, 3072]
    assert k("rsa-1024.pub").algorithm == "RSA"
    assert [k(f"ecdsa-{n}.pub").curve for n in (256, 384, 521)] == ["nistp256", "nistp384", "nistp521"]
    assert k("ecdsa-521.pub").algorithm == "ECDSA"
    assert k("ed25519.pub").curve is None
    assert k("weak-dsa-1024.pub").algorithm == "DSA"


def test_certificate():
    blob = _pub_blob(DATA / "keys" / "host-ed25519-cert.pub")
    hk = parse_host_key(blob)
    c = hk.certificate
    assert hk.type == "ssh-ed25519-cert-v01@openssh.com"
    assert c["key"]["algorithm"] == "Ed25519"
    assert c["principals"] == ["localhost"]
    assert c["valid_after"].startswith("2026-12-2") and c["valid_before"].startswith("2036-12-2")
    ca = _pub_blob(DATA / "keys" / "ca-ed25519.pub")
    assert c["ca_fingerprint_sha256"] == fingerprint(ca)
    assert c["key"]["fingerprint_sha256"] == hk.fingerprint_sha256
    assert hk.fingerprint_sha256 != fingerprint(blob)


def test_unknown_key_type():
    with pytest.raises(SshWireError) as e:
        parse_host_key(_str(b"ssh-foo") + b"\x00" * 8)
    assert e.value.reason == "unsupported key format ssh-foo"


@pytest.mark.parametrize(
    "fixture, algorithm",
    [
        ("modern/hostkey-ssh-ed25519.bin", "Ed25519"),
        ("modern/hostkey-ecdsa-sha2-nistp256.bin", "ECDSA"),
        ("modern/hostkey-rsa-sha2-512.bin", "RSA"),
        ("weak/hostkey-ssh-dss.bin", "DSA"),
        ("weak/hostkey-ssh-rsa.bin", "RSA"),
    ],
)
def test_host_key_from_recorded_reply(fixture, algorithm):
    _, rest = split_identification((DATA / fixture).read_bytes())
    while True:
        mtype, payload, rest = split_packet(rest)
        if mtype == 31:
            break
    blob = _Blob(payload)
    hk = parse_host_key(blob)
    assert hk.algorithm == algorithm
    assert hk.fingerprint_sha256.startswith("SHA256:")


def _Blob(payload):
    n = struct.unpack(">I", payload[1:5])[0]
    return payload[5 : 5 + n]


def test_recorded_fingerprints_match_keys():
    _, rest = split_identification((DATA / "modern/hostkey-ssh-ed25519.bin").read_bytes())
    while True:
        mtype, payload, rest = split_packet(rest)
        if mtype == 31:
            break
    fps = {fp for _, _, fp in _fingerprint_lines()}
    assert parse_host_key(_Blob(payload)).fingerprint_sha256 in fps


def test_packet_round_trip():
    for n in range(0, 40):
        p = bytes([20]) + b"x" * n
        wire = packet(p)
        assert len(wire) % 8 == 0
        t, payload, rest = split_packet(wire + b"more")
        assert (t, payload, rest) == (20, p, b"more")


def test_host_key_malformed_never_raise_other():
    rng = random.Random(4321)
    blobs = [_pub_blob(p) for p in sorted((DATA / "keys").glob("*.pub"))]
    for blob in blobs:
        for cut in range(len(blob)):
            try:
                parse_host_key(blob[:cut])
            except SshWireError:
                pass
        for _ in range(300):
            b = bytearray(blob[: rng.randrange(1, len(blob) + 1)])
            for _ in range(rng.randrange(1, 4)):
                b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
            try:
                parse_host_key(bytes(b))
            except SshWireError:
                pass


def test_unsupported_curve_reason_is_capped():
    blob = _str(b"ecdsa-sha2-nistp256") + _str(b"\xff" * 500) + _str(b"\x04")
    with pytest.raises(SshWireError) as exc:
        parse_host_key(blob)
    assert len(exc.value.reason) <= len("unsupported curve ") + sshwire.MAX_NAME
