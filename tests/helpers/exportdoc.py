import json

from cbom.core.store import RunInfo
from cbom.export.cyclonedx import build_bom, to_json
from helpers.factories import T0

RUN = RunInfo("0123456789abcdef0123456789abcdef", T0, "scope example.com\n")


def export_doc(observations) -> dict:
    return json.loads(to_json(build_bom(observations, RUN)))


def component(doc: dict, ref: str) -> dict:
    return next(c for c in doc["components"] if c["bom-ref"] == ref)


def props(comp: dict) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for p in comp.get("properties", []):
        out.setdefault(p["name"], []).append(p["value"])
    return out
