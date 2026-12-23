"""The findings of the report for other tools: JSON for scripts, CSV for a spreadsheet.

Both also hold what could not be verified: without it, no finding on a target would read as nothing to report."""
import csv
import io
import json

from cbom.core.store import RunInfo
from cbom.export.text import printable
from cbom.report.model import Report

_COLUMNS = ("type", "level", "rule", "title", "target", "subject", "detail", "confirmed", "action", "sources")
_FORMULA = ("=", "+", "-", "@")


def to_json(report: Report, run: RunInfo) -> str:
    """Observed values are exact; every character outside ASCII is escaped, so none can act on a terminal."""
    return json.dumps({
        "run_id": run.run_id, "started_at": run.started_at.isoformat(), "run_status": report.status.value,
        "scope": report.scope, "rules_version": report.rules_version,
        "findings": [{
            "rule": f.rule.id, "level": f.rule.level.name.lower(), "title": f.rule.title, "why": f.rule.why,
            "action": f.rule.action,
            "sources": [{"label": s.label, "reference": s.reference, "url": s.url} for s in f.rule.sources],
            "places": [{"target": p.target, "subject": p.subject, "detail": p.detail, "confirmed": p.confirmed}
                       for p in f.places]} for f in report.findings],
        "not_verified": [{"target": g.target, "control": g.control, "explanation": g.explanation,
                          "detail": g.detail, "partial": g.partial} for g in report.gaps],
    }, indent=2) + "\n"


def _cell(value: str) -> str:
    """Text read from the network must not become a formula when the file is opened."""
    value = printable(value)
    return f"'{value}" if value.startswith(_FORMULA) else value


def to_csv(report: Report) -> str:
    """One line per place of a finding. Semicolons and the byte order mark are what a French Excel expects."""
    text = io.StringIO()
    writer = csv.writer(text, delimiter=";")
    writer.writerow(_COLUMNS)
    for f in report.findings:
        rule = f.rule
        sources = ", ".join(f"{s.label} {s.reference}" for s in rule.sources)
        for p in f.places:
            writer.writerow(map(_cell, (
                "finding", rule.level.value, rule.id, rule.title, p.target, p.subject, p.detail,
                "oui" if p.confirmed else "à confirmer", rule.action, sources)))
    for g in report.gaps:
        detail = f"{g.explanation} ({g.detail})" if g.detail else g.explanation
        writer.writerow(map(_cell, ("not-verified", "", "", g.control, g.target, "", detail, "", "", "")))
    return "\ufeff" + text.getvalue()
