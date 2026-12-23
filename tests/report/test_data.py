import csv
import io
import json

from cbom.core.model import AssetKind, undetermined
from cbom.core.store import RunInfo, RunState, RunStatus
from cbom.report.data import to_csv, to_json
from cbom.report.model import build_report
from helpers.factories import T0, make_observation

A, B = "tls://a.example.com:443", "tls://b.example.com:443"
RUN = RunInfo("ab" * 16, T0, "scope example.com\ntls a.example.com:443\ntls b.example.com:443\n")


def report(name="a.example.com"):
    certificate = {"common_name": name, "subject": "CN=x", "issuer": "CN=CA", "position": "leaf",
                   "not_after": "2020-01-01T00:00:00+00:00", "signature_algorithm": {"name": "ecdsa-with-SHA256"},
                   "public_key": {"algorithm": "EC", "size": 256, "curve": "secp256r1", "spki_sha256": "cd"}}
    return build_report([
        make_observation(kind=AssetKind.PROTOCOL, key=f"protocol:{A}:TLSv1.0", target=A,
                         attributes={"version": "TLSv1.0", "cipher_suites": []}),
        make_observation(kind=AssetKind.CERTIFICATE, key="cert:sha256:aa", target=A, attributes=certificate),
        undetermined(AssetKind.SERVICE, f"service:{B}", B, "tls.sslyze",
                     "connectivity error: connection timed out (tried 192.0.2.1)", T0),
    ], RUN, RunState(RunStatus.COMPLETE, 2))


def rows(text):
    assert text.startswith("\ufeff")
    return list(csv.DictReader(io.StringIO(text[1:], newline=""), delimiter=";"))


def test_json_holds_every_place_and_every_gap_of_the_report():
    source = report()
    doc = json.loads(to_json(source, RUN))
    assert (doc["run_id"], doc["run_status"], doc["scope"]) == (RUN.run_id, "complete", ["example.com"])
    assert doc["started_at"] == T0.isoformat()
    assert {f["rule"]: [p["target"] for p in f["places"]] for f in doc["findings"]} == {
        f.rule.id: [p.target for p in f.places] for f in source.findings}
    assert {f["level"] for f in doc["findings"]} <= {"high", "medium", "info"}
    assert all(f["sources"] and f["action"] for f in doc["findings"])
    assert len(doc["not_verified"]) == len(source.gaps) and B in {g["target"] for g in doc["not_verified"]}


def test_csv_has_one_line_per_place_and_the_unverified_points():
    source = report()
    lines = rows(to_csv(source))
    found = [r for r in lines if r["type"] == "finding"]
    assert [(r["rule"], r["target"]) for r in found] == [(f.rule.id, p.target) for f in source.findings
                                                         for p in f.places]
    unverified = [r for r in lines if r["type"] == "not-verified"]
    assert len(unverified) == len(source.gaps) and B in {r["target"] for r in unverified}
    assert len(found) + len(unverified) == len(lines)


def test_network_text_is_neither_a_formula_nor_a_new_line_of_the_csv():
    for name, shown in (('=HYPERLINK("http://x";"y")', '\'=HYPERLINK("http://x";"y")'), ("@SUM(1)", "'@SUM(1)"),
                        ("+1", "'+1"), ("-1", "'-1"), ("a\nfinding;x\u202e", "a\\u000afinding;x\\u202e")):
        text = to_csv(report(name))
        assert shown in {r["subject"] for r in rows(text)}
        assert len(text.splitlines()) == len(rows(text)) + 1


def test_json_keeps_the_exact_text_without_raw_control_characters():
    text = to_json(report("a\u202e\x1b[31mb"), RUN)
    assert text.isascii() and "\x1b" not in text
    assert "a\u202e\x1b[31mb" in {p["subject"] for f in json.loads(text)["findings"] for p in f["places"]}
