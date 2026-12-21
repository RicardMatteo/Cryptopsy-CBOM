"""The report as one standalone HTML page. Every displayed string is made printable, then escaped."""
from collections.abc import Sequence

from jinja2 import Environment, PackageLoader, StrictUndefined

from cbom.export.text import printable
from cbom.report.findings import Place
from cbom.report.gaps import Gap
from cbom.report.model import Report


def _finalize(value: object) -> object:
    return printable(value) if isinstance(value, str) else value


def _count(number: int, singular: str, plural: str) -> str:
    return f"{number} {singular if number < 2 else plural}"


def _objects(places: Sequence[Place]) -> list[tuple[str, str, bool, list[str]]]:
    """(subject, detail, confirmed, targets): one certificate seen on sixty services is one entry."""
    groups: dict[tuple[str, str, bool], list[str]] = {}
    for p in places:
        groups.setdefault((p.subject, p.detail, p.confirmed), []).append(p.target)
    return [(*key, targets) for key, targets in groups.items()]


def _causes(gaps: Sequence[Gap]) -> list[tuple[str, str, str, bool, list[str]]]:
    """(control, explanation, detail, partial, targets), one row per cause."""
    groups: dict[tuple[str, str, str, bool], list[str]] = {}
    for g in gaps:
        groups.setdefault((g.control, g.explanation, g.detail, g.partial), []).append(g.target)
    return [(*key, targets) for key, targets in sorted(groups.items())]


_ENV = Environment(loader=PackageLoader("cbom.report", "templates"), autoescape=True, undefined=StrictUndefined,
                   finalize=_finalize, trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)
_ENV.globals.update(count=_count, objects=_objects, causes=_causes)


def render(report: Report) -> str:
    return _ENV.get_template("report.html.j2").render(report=report)
