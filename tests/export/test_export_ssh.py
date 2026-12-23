import json
import random
from dataclasses import replace

import pytest
from cbom.core.model import AssetKind, Method, Observation, undetermined
from cbom.export.cyclonedx import build_bom, to_json
from cbom.export.validate import validate_cbom
from helpers.exportdoc import RUN, component, export_doc, props
from helpers.factories import T0, make_observation

TARGET = "ssh://bastion.example.com:22"
HP = "bastion.example.com:22"


def server(banner="SSH-2.0-OpenSSH_10.2", kex=("mlkem768x25519-sha256", "curve25519-sha256"),
           host_key=("ssh-ed25519", "rsa-sha2-512"), extensions=("ext-info-s",), **extra):
    kexinit = {"kex": list(kex) + list(extensions), "host_key": list(host_key),
               "ciphers_c2s": ["chacha20-poly1305@openssh.com", "aes128-ctr"],
               "ciphers_s2c": ["chacha20-poly1305@openssh.com"],
               "macs_c2s": ["hmac-sha2-256-etm@openssh.com"], "macs_s2c": ["hmac-sha2-256-etm@openssh.com"],
               "compression_c2s": ["none", "zlib@openssh.com"], "compression_s2c": ["none"]}
    attributes = {"endpoint": HP, "address": "192.0.2.10", "banner": banner, "protocol_version": "2.0",
                  "software": "OpenSSH_10.2", "comments": None, "pre_banner_lines": 0, "kexinit": kexinit,
                  "first_kex_packet_follows": False, "extensions": list(extensions)}
    attributes.update(extra)
    return make_observation(kind=AssetKind.SSH_SERVER, key=f"ssh-server:{HP}", target=TARGET, source="ssh",
                            attributes=attributes)


def alg(name, roles, pqc=None, directions=None):
    attributes = {"name": name, "roles": sorted(roles)}
    if directions:
        attributes["directions"] = directions
    if pqc:
        attributes["pqc"] = pqc
    return make_observation(kind=AssetKind.SSH_ALGORITHM, key=f"ssh-alg:{HP}:{name}", target=TARGET,
                            source="ssh", attributes=attributes)


def host_key(type_="ssh-ed25519", **extra):
    attributes = {"type": type_, "announced": [type_], "algorithm": "Ed25519",
                  "fingerprint_sha256": "SHA256:abc", "kex_used": "curve25519-sha256"}
    attributes.update(extra)
    return make_observation(kind=AssetKind.SSH_HOST_KEY, key=f"ssh-hostkey:{HP}:{type_}", target=TARGET,
                            source="ssh", attributes=attributes)


def modern():
    return [server(),
            alg("mlkem768x25519-sha256", ["kex"], "hybrid"), alg("curve25519-sha256", ["kex"], "none"),
            alg("ssh-ed25519", ["host-key"]), alg("rsa-sha2-512", ["host-key"]),
            alg("chacha20-poly1305@openssh.com", ["cipher"], directions=["c2s", "s2c"]),
            alg("aes128-ctr", ["cipher"], directions=["c2s"]),
            alg("hmac-sha2-256-etm@openssh.com", ["mac"], directions=["c2s", "s2c"]),
            host_key()]


def weak():
    return [server(banner="SSH-1.99-Old", kex=("diffie-hellman-group1-sha1",), host_key=("ssh-dss", "ssh-rsa"),
                   extensions=()),
            alg("diffie-hellman-group1-sha1", ["kex"], "none"),
            alg("ssh-dss", ["host-key"]), alg("ssh-rsa", ["host-key"]),
            alg("3des-cbc", ["cipher"], directions=["c2s"]), alg("arcfour256", ["cipher"], directions=["s2c"]),
            alg("hmac-md5", ["mac"], directions=["c2s"]),
            host_key("ssh-rsa", algorithm="RSA", size=1024, fingerprint_sha256="SHA256:weak")]


@pytest.mark.parametrize("observations", [modern(), weak()], ids=["modern", "weak"])
def test_ssh_components_validate(observations):
    validate_cbom(to_json(build_bom(observations, RUN)))


def test_server_component():
    c = component(export_doc(modern()), f"ssh-server:{HP}")
    assert c["name"] == f"SSH {HP}"
    protocol = c["cryptoProperties"]["protocolProperties"]
    assert c["cryptoProperties"]["assetType"] == "protocol"
    assert protocol["type"] == "ssh" and protocol["version"] == "2.0"
    assert props(c)["cbom:ssh:software"] == ["OpenSSH_10.2"]
    assert props(c)["cbom:ssh:banner"] == ["SSH-2.0-OpenSSH_10.2"]
    assert props(c)["cbom:ssh:address"] == ["192.0.2.10"]
    assert props(c)["cbom:ssh:compression"] == ["none", "zlib@openssh.com"]
    assert props(c)["cbom:ssh:extension"] == ["ext-info-s"]


def test_server_refs_point_to_components():
    doc = export_doc(modern())
    refs = component(doc, f"ssh-server:{HP}")["cryptoProperties"]["protocolProperties"]["cryptoRefArray"]
    assert refs == sorted(refs) and refs
    assert f"ssh-alg:{HP}:ext-info-s" not in refs
    known = {c["bom-ref"] for c in doc["components"]}
    assert set(refs) <= known
    assert f"ssh-alg:{HP}:aes128-ctr" in refs and f"ssh-alg:{HP}:hmac-sha2-256-etm@openssh.com" in refs


@pytest.mark.parametrize("name,roles,pqc,primitive", [
    ("mlkem768x25519-sha256", ["kex"], "hybrid", "kem"),
    ("curve25519-sha256", ["kex"], "none", "key-agree"),
    ("diffie-hellman-group-exchange-sha256", ["kex"], "unknown", "key-agree"),
    ("ssh-ed25519", ["host-key"], None, "signature"),
    ("chacha20-poly1305@openssh.com", ["cipher"], None, "ae"),
    ("aes256-gcm@openssh.com", ["cipher"], None, "ae"),
    ("AEAD_AES_128_GCM", ["cipher"], None, "ae"),
    ("3des-cbc", ["cipher"], None, "block-cipher"),
    ("aes128-ctr", ["cipher"], None, "block-cipher"),
    ("arcfour256", ["cipher"], None, "stream-cipher"),
    ("none", ["cipher"], None, "other"),
    ("hmac-sha2-256", ["mac"], None, "mac"),
    ("curve25519-sha256", ["host-key", "kex"], "none", "key-agree")])
def test_algorithm_primitive(name, roles, pqc, primitive):
    c = component(export_doc([alg(name, roles, pqc)]), f"ssh-alg:{HP}:{name}")
    assert c["name"] == name
    assert c["cryptoProperties"] == {"assetType": "algorithm", "algorithmProperties": {"primitive": primitive}}
    assert props(c)["cbom:ssh:role"] == roles
    assert props(c).get("cbom:pqc") == ([pqc] if pqc else None)


def test_algorithm_directions():
    c = component(export_doc([alg("aes128-ctr", ["cipher"], directions=["c2s", "s2c"])]), f"ssh-alg:{HP}:aes128-ctr")
    assert props(c)["cbom:ssh:direction"] == ["c2s", "s2c"]


def test_host_key_material():
    doc = export_doc(weak())
    c = component(doc, f"ssh-hostkey:{HP}:ssh-rsa")
    assert c["name"] == "RSA-1024 (SHA256:weak)"
    material = c["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert c["cryptoProperties"]["assetType"] == "related-crypto-material"
    assert material["type"] == "public-key" and material["size"] == 1024
    assert material["algorithmRef"] == f"ssh-alg:{HP}:ssh-rsa"
    assert props(c)["cbom:ssh:fingerprint_sha256"] == ["SHA256:weak"]
    assert props(c)["cbom:key:algorithm"] == ["RSA"]


def test_host_key_curve_and_certificate():
    obs = host_key("ecdsa-sha2-nistp256-cert-v01@openssh.com", algorithm="ECDSA", curve="nistp256",
                   announced=["ecdsa-sha2-nistp256-cert-v01@openssh.com"],
                   certificate={"key": {"type": "ecdsa-sha2-nistp256"}, "ca_fingerprint_sha256": "SHA256:ca",
                                "principals": ["a", "b"], "valid_after": "2026-01-01T00:00:00+00:00",
                                "valid_before": "2027-01-01T00:00:00+00:00"})
    observations = [obs, alg(obs.attributes["type"], ["host-key"])]
    validate_cbom(to_json(build_bom(observations, RUN)))
    c = component(export_doc(observations), obs.key)
    assert c["name"].startswith("ECDSA-nistp256 (")
    assert "size" not in c["cryptoProperties"]["relatedCryptoMaterialProperties"]
    p = props(c)
    assert p["cbom:ssh:curve"] == ["nistp256"]
    assert p["cbom:ssh:cert:ca_fingerprint_sha256"] == ["SHA256:ca"]
    assert p["cbom:ssh:cert:principal"] == ["a", "b"]
    assert p["cbom:ssh:cert:valid_before"] == ["2027-01-01T00:00:00+00:00"]


def test_undetermined_ssh_gaps():
    observations = [
        undetermined(AssetKind.SSH_ALGORITHM, f"ssh-alg:{HP}:unknown", TARGET, "ssh", "no KEXINIT received", T0),
        undetermined(AssetKind.SSH_HOST_KEY, f"ssh-hostkey:{HP}:ssh-rsa", TARGET, "ssh", "connection reset", T0)]
    validate_cbom(to_json(build_bom(observations, RUN)))
    doc = export_doc(observations)
    a = component(doc, observations[0].key)
    k = component(doc, observations[1].key)
    assert a["cryptoProperties"] == {"assetType": "algorithm"}
    assert k["cryptoProperties"] == {"assetType": "related-crypto-material"}
    assert props(a)["cbom:status"] == ["undetermined"]
    assert props(a)["cbom:undetermined_reason"] == ["no KEXINIT received"]
    assert props(k)["cbom:undetermined_reason"] == ["connection reset"]


def test_ssh_export_deterministic():
    other = [replace(o, key=o.key.replace(HP, "mx.example.com:22"), target="ssh://mx.example.com:22")
             for o in weak()]
    observations = modern() + other
    expected = to_json(build_bom(observations, RUN))
    for seed in range(3):
        shuffled = list(observations)
        random.Random(seed).shuffle(shuffled)
        assert to_json(build_bom(shuffled, RUN)) == expected


def test_hostile_banner_is_escaped():
    doc = export_doc([server(banner="\u202e<x>")])
    assert props(component(doc, f"ssh-server:{HP}"))["cbom:ssh:banner"] == ["\\u202e<x>"]
    assert "\u202e" not in json.dumps(doc, ensure_ascii=False)
