"""How many targets each control was verified on. Without proof, a control counts as unverified."""
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from cbom.core.model import AssetKind, Observation
from cbom.report.values import partial_gaps, policy, proves


@dataclass(frozen=True)
class Coverage:
    control: str
    verified: int
    unverified: int


# Control -> the parts it is made of: an asset kind, or the policy of a mail record. Each part needs a
# determined observation. Display order.
_SERVICE_CONTROLS: dict[str, frozenset[str]] = {
    "Versions de TLS": frozenset({AssetKind.PROTOCOL}),
    "Certificats": frozenset({AssetKind.CERTIFICATE}),
    "Échange de clés": frozenset({AssetKind.TLS_GROUP}),
    "DANE": frozenset({AssetKind.DANE}),
}
_DOMAIN_CONTROLS: dict[str, frozenset[str]] = {
    "DNSSEC": frozenset({AssetKind.DNSSEC_ZONE}),
    "SPF et DMARC": frozenset({"spf", "dmarc"}),
    "DKIM": frozenset({AssetKind.DKIM_KEY}),
    "MTA-STS": frozenset({"mta-sts", "tls-rpt"}),
}
_CONTROLS = {**_SERVICE_CONTROLS, **_DOMAIN_CONTROLS}
_EXPECTED = {"tls": tuple(_SERVICE_CONTROLS), "smtp": tuple(_SERVICE_CONTROLS), "imap": tuple(_SERVICE_CONTROLS),
             "dns": tuple(_DOMAIN_CONTROLS)}
_TLS = ("Versions de TLS", "Certificats", "Échange de clés")  # what an unreachable service leaves unknown
_COLLECTORS = {"dns.dane": ("DANE",), "dns.dnssec": ("DNSSEC",), "dns.dkim": ("DKIM",),
               "dns.mailpolicy": ("SPF et DMARC",), "mail.mtasts": ("MTA-STS",)}


def _expected(target: str) -> tuple[str, ...]:
    return _EXPECTED.get(target.partition("://")[0], ())


def _part(o: Observation) -> str:
    if o.kind is AssetKind.MAIL_POLICY:
        return policy(o)
    return o.kind


def _concerned(o: Observation) -> tuple[str, ...]:
    """Controls that an undetermined, partial or unproving observation leaves in doubt; all of them when unknown."""
    if o.kind is AssetKind.SERVICE:
        return _TLS
    if o.kind is AssetKind.COLLECTOR_ERROR:
        controls = _TLS if o.source.startswith("tls.") else _COLLECTORS.get(o.source, ())
    else:
        controls = tuple(c for c, parts in _CONTROLS.items() if _part(o) in parts)
    return controls or _expected(o.target)


def unverified(observations: Sequence[Observation], targets: Iterable[str],
               missing: Iterable[str]) -> set[tuple[str, str]]:
    """The (target, control) pairs, expected from the scheme of the target, that nothing proves."""
    doubtful = {(o.target, c) for o in observations
                if not o.determined or partial_gaps(o) or not proves(o) for c in _concerned(o)}
    doubtful |= {(t, c) for t in missing for c in _expected(t)}
    proved = {(o.target, _part(o)) for o in observations if o.determined}
    return {(target, control) for target in set(targets) for control in _expected(target)
            if (target, control) in doubtful or not all((target, p) in proved for p in _CONTROLS[control])}


def explained(observations: Sequence[Observation], missing: Iterable[str]) -> set[tuple[str, str]]:
    """The pairs that a gap of these observations, or a missing target, already speaks for."""
    pairs = {(o.target, c) for o in observations if not o.determined or partial_gaps(o) for c in _concerned(o)}
    return pairs | {(t, c) for t in missing for c in _expected(t)}


def measure(observations: Sequence[Observation], targets: Iterable[str],
            missing: Iterable[str]) -> tuple[Coverage, ...]:
    """One count per (target, control) pair expected from the scheme of the target."""
    targets, missing = set(targets), tuple(missing)
    counts = {c: [0, 0] for c in _CONTROLS}
    for target in targets:
        for control in _expected(target):
            counts[control][0] += 1
    for _, control in unverified(observations, targets, missing):
        counts[control][0] -= 1
        counts[control][1] += 1
    return tuple(Coverage(c, *n) for c, n in counts.items() if sum(n))
