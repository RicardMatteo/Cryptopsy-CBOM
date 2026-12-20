import json

import pytest

from cbom.core.store import RunState, RunStatus
from cbom.export.cyclonedx import build_bom, to_json
from cbom.export.validate import validate_cbom
from helpers.exportdoc import RUN, component, props
from helpers.factories import make_observation

A, B, C = (f"tls://{n}.example.com:443" for n in "abc")
HALFWAY = [make_observation(key=f"protocol:{t}:TLSv1.2", target=t,
                            attributes={"version": "TLSv1.2", "endpoint": t.removeprefix("tls://")})
           for t in (A, B)]


def export(observations, *state):
    text = to_json(build_bom(observations, RUN, *state))
    validate_cbom(text)
    return text


def status(doc):
    return [p["value"] for p in doc["metadata"]["properties"] if p["name"] == "cbom:run_status"]


@pytest.mark.parametrize("state,expected", [
    ((RunState(RunStatus.COMPLETE, planned=2),), "complete"),
    ((RunState(RunStatus.INCOMPLETE, planned=2),), "incomplete"),
    ((RunState(RunStatus.UNKNOWN),), "unknown"),
    ((), "unknown")])  # a caller that does not say never gets a completeness claim
def test_run_status_is_in_the_metadata(state, expected):
    doc = json.loads(export(HALFWAY, *state))
    assert status(doc) == [expected]
    assert len(doc["components"]) == 2


def test_unprocessed_targets_are_explicit_undetermined_components():
    doc = json.loads(export(HALFWAY, RunState(RunStatus.INCOMPLETE, planned=3, missing=(B, C))))
    assert len(doc["components"]) == 4  # the halfway target keeps its observation and gets a gap
    for target in (B, C):
        gap = component(doc, f"not-scanned:{target}")
        assert gap["type"] == "application" and gap["name"] == target and "cryptoProperties" not in gap
        assert props(gap) == {
            "cbom:asset": ["not-scanned"], "cbom:status": ["undetermined"],
            "cbom:undetermined_reason": ["scan interrupted before this target was completed"]}
    component(doc, f"protocol:{B}:TLSv1.2")


def test_run_interrupted_before_any_observation_is_valid():
    doc = json.loads(export([], RunState(RunStatus.INCOMPLETE, planned=1, missing=(A,))))
    assert [c["name"] for c in doc["components"]] == [A]


def test_incomplete_export_is_byte_identical():
    state = RunState(RunStatus.INCOMPLETE, planned=3, missing=(B, C))
    assert export(HALFWAY, state) == export(HALFWAY, state)
