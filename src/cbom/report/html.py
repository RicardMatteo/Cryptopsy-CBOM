"""The report as one standalone HTML page. Every displayed string is made printable, then escaped."""
from collections.abc import Sequence

from jinja2 import Environment, PackageLoader, StrictUndefined

from cbom.export.text import printable
from cbom.report.findings import Place
from cbom.report.gaps import Gap
from cbom.report.model import UNCHECKED, Report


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


_PROTOCOLS = {"tls": "TLS", "smtp": "SMTP avec STARTTLS", "imap": "IMAP avec STARTTLS"}
_ORDER = (*_PROTOCOLS, "dns")


def _split(target: str) -> tuple[str, str, int | None] | None:
    """(kind, name, port) of a target URI the report knows how to shorten; None for anything else."""
    kind, sep, rest = target.partition("://")
    if not sep or kind not in _ORDER or not rest:
        return None
    if kind == "dns":
        return kind, rest, None
    name, sep, port = rest.rpartition(":")
    if not sep or not name or not port.isdigit():
        return None
    return kind, name, int(port)


def _short(target: str) -> str:
    """A target as a reader names it: the host and port, the protocol when the port does not say it."""
    parts = _split(target)
    if parts is None:
        return target
    kind, name, port = parts
    if port is None:
        return name
    return f"{name}:{port}" + ("" if kind == "tls" else f" ({kind.upper()})")


def _services(targets: Sequence[str]) -> list[tuple[str, list[str]]]:
    """(label, names) per protocol and port, so that sixty services read as one list. An unparsable target is
    kept whole, in a last group."""
    groups: dict[tuple[int, int, str], list[str]] = {}
    for target in targets:
        parts = _split(target)
        if parts is None:
            groups.setdefault((len(_ORDER), 0, "Autres cibles"), []).append(target)
            continue
        kind, name, port = parts
        label = "DNS" if port is None else f"{_PROTOCOLS[kind]}, port {port}"
        groups.setdefault((_ORDER.index(kind), port or 0, label), []).append(name)
    return [(label, names) for (_, _, label), names in sorted(groups.items())]


def _causes(gaps: Sequence[Gap]) -> list[tuple[str, str, str, bool, list[str]]]:
    """(control, explanation, detail, partial, targets), one row per cause."""
    groups: dict[tuple[str, str, str, bool], list[str]] = {}
    for g in gaps:
        groups.setdefault((g.control, g.explanation, g.detail, g.partial), []).append(g.target)
    return [(*key, targets) for key, targets in sorted(groups.items())]


_ENV = Environment(loader=PackageLoader("cbom.report", "templates"), autoescape=True, undefined=StrictUndefined,
                   finalize=_finalize, trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)
_ENV.globals.update(count=_count, objects=_objects, causes=_causes, short=_short, services=_services,
                    unchecked=UNCHECKED, dense=120)


def render(report: Report) -> str:
    return _ENV.get_template("report.html.j2").render(report=report)
