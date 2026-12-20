from datetime import UTC, datetime
import pytest
from cbom.core.model import AssetKind, Confidence, Method, confidence_for, undetermined
from helpers.factories import T0, make_observation

def test_confidence_is_derived_from_method():
    assert confidence_for(Method.DETECTED) is Confidence.HIGH
    assert confidence_for(Method.INFERRED) is Confidence.MEDIUM
    assert confidence_for(Method.INFERRED, weak=True) is Confidence.LOW
    assert confidence_for(Method.DECLARED) is Confidence.LOW
    assert confidence_for(Method.DETECTED, weak=True) is Confidence.MEDIUM  # seen, but not fully confirmed

def test_observation_confidence_follows_method():
    assert make_observation(method=Method.INFERRED).confidence is Confidence.MEDIUM
    assert make_observation(method=Method.INFERRED, weak=True).confidence is Confidence.LOW

def test_naive_timestamp_is_rejected():
    with pytest.raises(ValueError, match="timezone"):
        make_observation(observed_at=datetime(2026, 12, 10))

def test_attributes_must_be_json_serialisable():
    with pytest.raises(TypeError):
        make_observation(attributes={"when": datetime.now(UTC)})

def test_undetermined_observation_carries_reason():
    obs = undetermined(AssetKind.SERVICE, "service:smtp://mx.example.com:25",
                       "smtp://mx.example.com:25", "tls.sslyze", "connectivity error: timed out", T0)
    assert obs.determined is False
    assert obs.method is Method.DETECTED
    assert obs.attributes == {"reason": "connectivity error: timed out"}

def test_partial_gaps_come_from_the_gaps_attribute_of_a_determined_observation():
    assert make_observation(attributes={"gaps": ["x: failed"]}).partial_gaps == ("x: failed",)
    assert make_observation().partial_gaps == ()  # nothing missing, or a database older than `gaps`
    assert make_observation(attributes={"gaps": ["x: failed"]}, determined=False).partial_gaps == ()
