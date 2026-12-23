"""The report as one standalone HTML page. Every displayed string is made printable, then escaped."""
from collections.abc import Sequence

from jinja2 import Environment, PackageLoader, StrictUndefined

from cbom.export.text import printable
from cbom.report.findings import Place
from cbom.report.gaps import Gap
from cbom.report.model import NOT_RECORDED, UNCHECKED, Report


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


_PROTOCOLS = {"tls": "TLS", "smtp": "SMTP avec STARTTLS", "imap": "IMAP avec STARTTLS", "ssh": "SSH"}
_ORDER = (*_PROTOCOLS, "dns")


def _split(target: str) -> tuple[str, str, int | None] | None:
    """(kind, name, port) of a target URI the report knows how to shorten; None for anything else."""
    kind, sep, rest = target.partition("://")
    if not sep or kind not in _ORDER or not rest:
        return None
    if kind == "dns":
        return kind, rest, None
    name, sep, port = rest.rpartition(":")
    if not sep or not name or not (port.isascii() and port.isdigit()):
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


def _seen(places: str) -> str:
    """An inventory "Vu sur" cell, in the short form; a piece that is not a target stays as it is."""
    return ", ".join(_short(target) for target in places.split(", "))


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


TARGET = "\x00cible\x00"  # in a message shown once for a group: the place of each target of the group


def _forms(target: str) -> tuple[str, ...]:
    """How a message may write its target, from the most to the least precise."""
    parts, rest = _split(target), target.partition("://")[2]
    return tuple(dict.fromkeys(f for f in (target, rest, parts and parts[1]) if f))


def _template(gaps: Sequence[Gap]) -> str | None:
    """The one message of these gaps once each target is replaced by TARGET, when they differ by nothing else.
    Each message writes its target the same way, so that putting the target back gives the message exactly."""
    for index in range(3):
        templates = set()
        for g in gaps:
            forms = _forms(g.target)
            if TARGET in g.detail or index >= len(forms) or forms[index] not in g.detail:
                break
            templates.add(g.detail.replace(forms[index], TARGET))
        else:
            if len(templates) == 1:
                return templates.pop()
    return None


def _causes(gaps: Sequence[Gap]) -> list[tuple[str, str, bool, list[str], list[tuple[list[str], str]]]]:
    """(control, explanation, partial, targets, messages), one row per cause. Each distinct message is shown once,
    with the targets it concerns ([] for all of them); messages that differ only by their target make one, where
    TARGET marks the place of each."""
    groups: dict[tuple[str, str, bool], list[Gap]] = {}
    for g in gaps:
        groups.setdefault((g.control, g.explanation, g.partial), []).append(g)
    causes = []
    for key, members in sorted(groups.items()):
        targets = list(dict.fromkeys(g.target for g in members))
        details: dict[str, list[str]] = {}
        for g in members:
            details.setdefault(g.detail, []).append(g.target)
        if len(details) == 1:
            messages = [([], detail) for detail in details if detail]
        elif (template := _template(members)) is not None:
            messages = [([], template)]
        else:
            messages = [(list(dict.fromkeys(where)), detail) for detail, where in sorted(details.items()) if detail]
        causes.append((*key, targets, messages))
    return causes


_ENV = Environment(loader=PackageLoader("cbom.report", "templates"), autoescape=True, undefined=StrictUndefined,
                   finalize=_finalize, trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)
_ENV.globals.update(count=_count, objects=_objects, causes=_causes, short=_short, seen=_seen, services=_services,
                    unchecked=(UNCHECKED, NOT_RECORDED), target=TARGET, dense=120)


def render(report: Report) -> str:
    return _ENV.get_template("report.html.j2").render(report=report)
