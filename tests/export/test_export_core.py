import json

import pytest

from cbom.core.model import AssetKind, Method, undetermined
from cbom.export.cyclonedx import build_bom, to_json
from cbom.export.validate import CbomValidationError, validate_cbom
from helpers.exportdoc import RUN, component, export_doc, props
from helpers.factories import T0, make_observation


def spf(**overrides):
    base = dict(kind=AssetKind.MAIL_POLICY, key="spf:example.com", target="dns://example.com",
                source="dns.mailpolicy", attributes={"policy": "spf", "domain": "example.com",
                                                     "present": True, "records": ["v=spf1 -all"]})
    return make_observation(**{**base, **overrides})


def test_detected_asset_carries_full_provenance():
    c = component(export_doc([spf()]), "spf:example.com")
    assert c["type"] == "cryptographic-asset" and c["name"] == "SPF example.com"
    assert c["cryptoProperties"] == {"assetType": "protocol", "protocolProperties": {"type": "other"}}
    p = props(c)
    assert p["cbom:status"] == ["determined"] and p["cbom:provenance:method"] == ["detected"]
    assert p["cbom:provenance:confidence"] == ["high"] and p["cbom:provenance:source"] == ["dns.mailpolicy"]
    assert p["cbom:provenance:observed_at"] == ["2026-12-10T09:00:00+00:00"]
    assert p["cbom:mail:present"] == ["true"] and p["cbom:mail:record"] == ["v=spf1 -all"]
    identity = c["evidence"]["identity"][0]
    assert identity["confidence"] == 1.0 and identity["methods"][0]["technique"] == "dynamic-analysis"
    assert c["evidence"]["occurrences"] == [{"location": "dns://example.com"}]


@pytest.mark.parametrize("method,weak,label,score,technique", [
    (Method.INFERRED, False, "medium", 0.6, "other"),
    (Method.INFERRED, True, "low", 0.3, "other"),
    (Method.DECLARED, False, "low", 0.3, "attestation")])
def test_non_detected_assets_are_never_presented_as_certain(method, weak, label, score, technique):
    c = component(export_doc([spf(method=method, weak=weak)]), "spf:example.com")
    assert props(c)["cbom:provenance:method"] == [method.value]
    assert props(c)["cbom:provenance:confidence"] == [label]
    assert c["evidence"]["identity"][0]["confidence"] == score
    assert c["evidence"]["identity"][0]["methods"][0]["technique"] == technique


def test_undetermined_service_is_an_explicit_component():
    obs = undetermined(AssetKind.SERVICE, "service:smtp://mx.example.com:25", "smtp://mx.example.com:25",
                       "tls.scanner", "connectivity error: timed out", T0)
    c = component(export_doc([obs]), "service:smtp://mx.example.com:25")
    assert c["name"] == "smtp://mx.example.com:25"
    assert c["type"] == "application" and "cryptoProperties" not in c
    assert props(c)["cbom:asset"] == ["service"]
    assert c["bom-ref"] == "service:smtp://mx.example.com:25"
    assert c["evidence"]["occurrences"] == [{"location": "smtp://mx.example.com:25"}]
    assert props(c)["cbom:status"] == ["undetermined"]
    assert props(c)["cbom:undetermined_reason"] == ["connectivity error: timed out"]


def test_collector_error_is_an_explicit_component_distinct_from_a_service():
    uri = "tls://a.example.com:443"
    obs = undetermined(AssetKind.COLLECTOR_ERROR, f"collector-error:dns.mailpolicy:{uri}", uri,
                       "dns.mailpolicy", "dns.mailpolicy failed: ValueError: boom", T0)
    c = component(export_doc([obs]), f"collector-error:dns.mailpolicy:{uri}")
    assert c["name"] == f"dns.mailpolicy on {uri}" and c["type"] == "application"
    assert "cryptoProperties" not in c
    assert props(c)["cbom:asset"] == ["collector-error"]
    assert props(c)["cbom:status"] == ["undetermined"]
    assert props(c)["cbom:undetermined_reason"] == ["dns.mailpolicy failed: ValueError: boom"]


def test_undetermined_certificate_stays_schema_valid():
    obs = undetermined(AssetKind.CERTIFICATE, "cert:unknown:www.example.com:443", "tls://www.example.com:443",
                       "tls.scanner", "scan command error: timeout", T0)
    validate_cbom(to_json(build_bom([obs], RUN)))
    c = component(export_doc([obs]), "cert:unknown:www.example.com:443")
    assert c["cryptoProperties"] == {"assetType": "certificate"}
    assert props(c)["cbom:status"] == ["undetermined"]


def test_observations_with_same_key_are_merged():
    later = T0.replace(hour=10)
    doc = export_doc([spf(), spf(target="dns://example.com", source="manual", observed_at=later)])
    assert [c["bom-ref"] for c in doc["components"]] == ["spf:example.com"]
    assert sorted(props(doc["components"][0])["cbom:provenance:source"]) == ["dns.mailpolicy", "manual"]
    assert props(doc["components"][0])["cbom:provenance:observed_at"] == ["2026-12-10T10:00:00+00:00"]


def test_primary_observation_is_the_most_confident_regardless_of_order():
    declared = spf(method=Method.DECLARED, source="manual")
    for order in ([spf(), declared], [declared, spf()]):
        c = component(export_doc(order), "spf:example.com")
        assert props(c)["cbom:provenance:method"] == ["detected"]
        assert props(c)["cbom:provenance:confidence"] == ["high"]


def test_dmarc_without_policy_tag_is_valid():
    obs = spf(key="dmarc:example.com", attributes={"policy": "dmarc", "domain": "example.com",
                                                   "present": True, "records": ["v=DMARC1"],
                                                   "dmarc_policy": None})
    validate_cbom(to_json(build_bom([obs], RUN)))
    assert "cbom:dmarc:policy" not in props(component(export_doc([obs]), "dmarc:example.com"))


def test_dmarc_policy_is_exported():
    obs = spf(key="dmarc:example.com", attributes={"policy": "dmarc", "domain": "example.com",
                                                   "present": True, "records": ["v=DMARC1; p=reject"],
                                                   "dmarc_policy": "reject"})
    assert props(component(export_doc([obs]), "dmarc:example.com"))["cbom:dmarc:policy"] == ["reject"]


def test_output_is_valid_cyclonedx_1_6():
    text = to_json(build_bom([spf()], RUN))
    validate_cbom(text)
    doc = json.loads(text)
    assert doc["specVersion"] == "1.6"
    assert doc["metadata"]["tools"]["components"][0]["name"] == "cbom"
    assert {"name": "cbom:run_id", "value": RUN.run_id} in doc["metadata"]["properties"]


def test_validator_rejects_invalid_document():
    with pytest.raises(CbomValidationError):
        validate_cbom('{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "bogus", "name": "x"}]}')


def _document(*properties):
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": "x", "properties": list(p)} for p in properties]})


def test_validator_rejects_equal_components_whatever_the_order_of_their_fields():
    text = ('{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": '
            '[{"type": "library", "name": "x"}, {"type": "library", "name": "y"}, {"name": "x", "type": "library"}]}')
    with pytest.raises(CbomValidationError, match=r"^\$\.components: array has non-unique elements$"):
        validate_cbom(text)
    a, b = {"name": "a", "value": "1"}, {"name": "b", "value": "1"}
    validate_cbom(_document([a], [b], [a, b], [b, a]))  # the order inside an array counts


def test_uniqueness_follows_json_equality():
    from cbom.export.validate import _LinearValidator
    unique = _LinearValidator({"uniqueItems": True}).is_valid
    assert not unique([1, 1.0]) and not unique([{"a": [True]}, {"a": [True]}])
    assert unique([1, True]) and unique([{"a": 0}, {"a": False}]) and unique([[], {}]) and unique(["1", 1, None])


def test_validation_error_is_one_short_line():
    with pytest.raises(CbomValidationError) as err:
        validate_cbom(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": "x\n" * 5000}))
    assert "\n" not in str(err.value) and str(err.value).startswith("$.components: ") and len(str(err.value)) < 300


def test_reexport_of_the_same_run_is_byte_identical():
    first, second = to_json(build_bom([spf()], RUN)), to_json(build_bom([spf()], RUN))
    assert first == second
    doc = json.loads(first)
    assert doc["serialNumber"] == "urn:uuid:01234567-89ab-cdef-0123-456789abcdef"
    assert doc["metadata"]["timestamp"].startswith("2026-12-10T09:00:00")


def test_undetermined_component_is_reported_with_low_confidence():
    obs = undetermined(AssetKind.SERVICE, "service:smtp://mx.example.com:25", "smtp://mx.example.com:25",
                       "tls.sslyze", "connectivity error: timed out", T0)
    c = component(export_doc([obs]), obs.key)
    p = props(c)
    assert p["cbom:provenance:confidence"] == ["low"] and p["cbom:provenance:method"] == ["detected"]
    assert p["cbom:status"] == ["undetermined"]
    identity = c["evidence"]["identity"][0]
    assert identity["confidence"] == 0.3 and identity["methods"][0]["confidence"] == 0.3


@pytest.mark.parametrize("kind", [AssetKind.SERVICE, AssetKind.CERTIFICATE, AssetKind.PROTOCOL])
def test_undetermined_detail_is_exported_for_any_kind_when_present(kind):
    args = (kind, "gap:x", "tls://www.example.com:443", "tls.scanner", "connectivity error: connection refused", T0)
    with_detail = props(component(export_doc([undetermined(*args, detail="raw.Error: text")]), "gap:x"))
    assert with_detail["cbom:undetermined_detail"] == ["raw.Error: text"]
    assert with_detail["cbom:undetermined_reason"] == ["connectivity error: connection refused"]
    # Observations stored by earlier scans have no detail: nothing is added.
    without = props(component(export_doc([undetermined(*args)]), "gap:x"))
    assert without == {k: v for k, v in with_detail.items() if k != "cbom:undetermined_detail"}


def test_detail_of_a_determined_observation_is_not_a_gap():
    obs = spf()
    obs.attributes["detail"] = "x"
    assert "cbom:undetermined_detail" not in props(component(export_doc([obs]), "spf:example.com"))
