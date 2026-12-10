import pytest
from cbom.core.model import AssetKind, undetermined
from cbom.export.cyclonedx import build_bom, to_json
from cbom.export.validate import validate_cbom
from helpers.exportdoc import RUN, component, export_doc, props
from helpers.factories import T0, make_observation


def group(name, group_type, pqc, target="tls://www.example.com:443"):
    return make_observation(kind=AssetKind.TLS_GROUP, key=f"tls-group:{name}", target=target,
                            source="tls.sslyze",
                            attributes={"group": name, "group_type": group_type, "pqc": pqc})


@pytest.mark.parametrize("name,group_type,pqc,primitive", [
    ("x25519", "elliptic-curve", "none", "key-agree"),
    ("X25519MLKEM768", "post-quantum-hybrid", "hybrid", "kem"),
    ("MLKEM1024", "post-quantum", "pure", "kem")])
def test_group_is_an_algorithm_with_explicit_pqc_flag(name, group_type, pqc, primitive):
    c = component(export_doc([group(name, group_type, pqc)]), f"tls-group:{name}")
    assert c["type"] == "cryptographic-asset" and c["name"] == name
    assert c["cryptoProperties"] == {"assetType": "algorithm", "algorithmProperties": {"primitive": primitive}}
    assert props(c)["cbom:pqc"] == [pqc]
    assert props(c)["cbom:tls:group_type"] == [group_type]
    assert props(c)["cbom:status"] == ["determined"]


def test_group_seen_on_two_endpoints_is_one_component():
    observations = [group("X25519MLKEM768", "post-quantum-hybrid", "hybrid", target=t)
                    for t in ("tls://www.example.com:443", "smtp://mx.example.com:25")]
    validate_cbom(to_json(build_bom(observations, RUN)))
    doc = export_doc(observations)
    assert [c["bom-ref"] for c in doc["components"]] == ["tls-group:X25519MLKEM768"]
    assert [o["location"] for o in doc["components"][0]["evidence"]["occurrences"]] == [
        "smtp://mx.example.com:25", "tls://www.example.com:443"]


def test_undetermined_groups_are_an_algorithm_gap():
    obs = undetermined(AssetKind.TLS_GROUP, "tls-group:unknown:tls://www.example.com:443",
                       "tls://www.example.com:443", "tls.sslyze",
                       "scan command error: CONNECTIVITY_ISSUE", T0)
    validate_cbom(to_json(build_bom([obs], RUN)))
    c = component(export_doc([obs]), obs.key)
    assert c["cryptoProperties"] == {"assetType": "algorithm"}
    assert props(c)["cbom:status"] == ["undetermined"]
    assert props(c)["cbom:undetermined_reason"] == ["scan command error: CONNECTIVITY_ISSUE"]
