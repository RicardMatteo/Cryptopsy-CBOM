"""Apply the rules to the observations of a run. An undetermined observation never triggers a rule."""
import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cbom.core.model import AssetKind, Confidence, Observation
from cbom.report.rules import RULES, Rule

EXPIRY_NOTICE = timedelta(days=30)
_SSL = ("SSLv2", "SSLv3")
_OLD_TLS = ("TLSv1.0", "TLSv1.1")
_BEFORE_TLS13 = (*_SSL, *_OLD_TLS, "TLSv1.2")
_DNSSEC_RSA = (5, 7, 8, 10)
# RFC 9989 section 4.10.1: p=none when the record has a valid rua, no DMARC processing otherwise.
_AS_NONE = "équivaut au mieux à « p=none »"


@dataclass(frozen=True)
class Place:
    target: str
    subject: str
    detail: str
    confirmed: bool


@dataclass(frozen=True)
class Finding:
    rule: Rule
    places: tuple[Place, ...]


Condition = Callable[[Sequence[Observation]], Iterator[Place]]


def _place(subject: str, detail: str, *seen: Observation) -> Place:
    return Place(seen[0].target, subject, detail, all(o.confidence is Confidence.HIGH for o in seen))


def _known(observations: Sequence[Observation], kind: AssetKind) -> Iterator[Observation]:
    return (o for o in observations if o.kind is kind and o.determined)


def _by_target(observations: Sequence[Observation]) -> Iterator[list[Observation]]:
    targets: dict[str, list[Observation]] = {}
    for o in observations:
        targets.setdefault(o.target, []).append(o)
    yield from targets.values()


def _certificate_name(o: Observation) -> str:
    attrs = o.attributes
    return attrs.get("common_name") or next(iter(attrs.get("san_dns") or ()), None) or attrs.get("subject") or o.key


def _protocol(versions: Sequence[str]) -> Condition:
    def condition(observations):
        for o in _known(observations, AssetKind.PROTOCOL):
            if o.attributes.get("version") in versions:
                yield _place(o.attributes["version"], "version acceptée", o)
    return condition


def _expiry(observations: Sequence[Observation]) -> Iterator[tuple[Observation, datetime]]:
    for o in _known(observations, AssetKind.CERTIFICATE):
        try:
            not_after = datetime.fromisoformat(o.attributes["not_after"])
        except (KeyError, TypeError, ValueError):  # damaged row: the date is unknown
            continue
        yield o, not_after if not_after.tzinfo else not_after.replace(tzinfo=UTC)


def _cert_expired(observations):
    for o, not_after in _expiry(observations):
        if not_after < o.observed_at:
            yield _place(_certificate_name(o), f"expiré le {not_after:%d/%m/%Y}", o)


def _cert_expiring(observations):
    for o, not_after in _expiry(observations):
        if o.observed_at <= not_after <= o.observed_at + EXPIRY_NOTICE:
            yield _place(_certificate_name(o), f"expire le {not_after:%d/%m/%Y}", o)


def _rsa_keys(observations: Sequence[Observation]) -> Iterator[tuple[Observation, str, int]]:
    for o in observations:
        if not o.determined:
            continue
        attrs = o.attributes
        if o.kind is AssetKind.CERTIFICATE:
            key = attrs.get("public_key") or {}
            rsa, size, subject = key.get("algorithm") == "RSA", key.get("size"), _certificate_name(o)
        elif o.kind is AssetKind.DKIM_KEY:
            rsa, size = attrs.get("algorithm") == "RSA", attrs.get("size")
            subject = f"DKIM {attrs.get('selector', '?')}._domainkey.{attrs.get('domain', '?')}"
        elif o.kind is AssetKind.DNSSEC_KEY:
            rsa, size = attrs.get("algorithm") in _DNSSEC_RSA, attrs.get("size")
            subject = f"DNSKEY {attrs.get('domain', '?')} {attrs.get('role', '?')} {attrs.get('key_tag', '?')}"
        else:
            continue
        if rsa and size is not None:  # a revoked DKIM key has no size
            yield o, subject, size


def _rsa(smallest: int, largest: int) -> Condition:
    def condition(observations):
        for o, subject, size in _rsa_keys(observations):
            if smallest <= size <= largest:
                yield _place(subject, f"RSA {size} bits", o)
    return condition


def _cert_weak_hash(observations):
    for o in _known(observations, AssetKind.CERTIFICATE):
        attrs = o.attributes
        if attrs.get("position") != "leaf" and attrs.get("subject") == attrs.get("issuer"):
            continue  # a root is trusted for itself: its own signature proves nothing
        name = (attrs.get("signature_algorithm") or {}).get("name") or ""
        if re.search("sha1|md5", name, re.IGNORECASE):
            yield _place(_certificate_name(o), f"signature {name}", o)


def _tls_no_pfs(observations):
    for o in _known(observations, AssetKind.PROTOCOL):
        if o.attributes.get("version") not in _BEFORE_TLS13:
            continue
        names = {suite["name"] for suite in o.attributes.get("cipher_suites") or () if suite.get("name")}
        static = sorted(n for n in names if not {"ECDHE", "DHE"} & set(n.split("_")))
        if static:
            yield _place(o.attributes["version"], ", ".join(static), o)


def _dmarc_unknown(observations: Sequence[Observation]) -> Iterator[str]:
    """Domains whose DMARC lookup did not succeed: such a gap has no `domain` attribute."""
    for o in observations:
        if o.determined:
            continue
        if o.kind is AssetKind.MAIL_POLICY and o.key.startswith("dmarc:"):
            yield o.key.removeprefix("dmarc:")
        elif o.kind is AssetKind.COLLECTOR_ERROR and o.source == "dns.mailpolicy":
            yield o.target.partition("://")[2]


def _dmarc_weak(observations):
    records = [o for o in _known(observations, AssetKind.MAIL_POLICY)
               if o.attributes.get("policy") == "dmarc" and o.attributes.get("domain")]
    # A parent domain provides the policy, or may do so when its own lookup failed.
    parents = {o.attributes["domain"] for o in records if o.attributes.get("present")} | {*_dmarc_unknown(observations)}
    for o in records:
        domain, present = o.attributes["domain"], o.attributes.get("present")
        if present is False and not any(domain.endswith(f".{parent}") for parent in parents):
            yield _place(domain, "aucun enregistrement DMARC", o)
        elif present and "dmarc_policy" in o.attributes:
            policy = o.attributes["dmarc_policy"]
            if not policy:
                yield _place(domain, f"aucune règle « p= » : {_AS_NONE}", o)
            elif policy.lower() == "none":
                yield _place(domain, "p=none", o)
            elif policy.lower() not in ("quarantine", "reject"):
                yield _place(domain, f"règle « p={policy} » non valide : {_AS_NONE}", o)


def _tlsa_unsigned(observations):
    details = {"unsigned": "zone non signée", "island": "zone signée sans DS chez le parent"}
    for o in _known(observations, AssetKind.DANE):
        if o.attributes.get("present") and o.attributes.get("dnssec") in details:
            yield _place(o.attributes.get("name") or o.key, details[o.attributes["dnssec"]], o)


def _dnssec_no_ds(observations):
    for o in _known(observations, AssetKind.DNSSEC_ZONE):
        if o.attributes.get("present") and o.attributes.get("ds_records") == []:  # None: lookup failed
            yield _place(o.attributes.get("domain") or o.key, "clés publiées, aucun DS chez le parent", o)


def _tls_no_13(observations):
    for group in _by_target(observations):
        if any(not o.determined and (o.kind is AssetKind.SERVICE
                                     or o.kind is AssetKind.PROTOCOL and o.key.endswith(":TLSv1.3")) for o in group):
            continue
        protocols = list(_known(group, AssetKind.PROTOCOL))
        accepted = {o.attributes.get("version") for o in protocols}
        older = [v for v in _BEFORE_TLS13 if v in accepted]
        if older and "TLSv1.3" not in accepted:
            yield _place("TLS", f"versions acceptées : {', '.join(older)}", *protocols)


def _pqc_none(observations):
    for group in _by_target([o for o in observations if o.kind is AssetKind.TLS_GROUP]):
        if all(o.determined and o.attributes.get("pqc") == "none" for o in group):
            names = sorted({o.attributes.get("group") or o.key for o in group})
            yield _place("Échange de clés", f"groupes acceptés : {', '.join(names)}", *group)


CONDITIONS: dict[str, Condition] = {
    "tls-ssl": _protocol(_SSL),
    "tls-old": _protocol(_OLD_TLS),
    "cert-expired": _cert_expired,
    "cert-expiring": _cert_expiring,
    "rsa-short": _rsa(0, 2047),
    "cert-weak-hash": _cert_weak_hash,
    "tls-no-pfs": _tls_no_pfs,
    "dmarc-weak": _dmarc_weak,
    "tlsa-unsigned": _tlsa_unsigned,
    "dnssec-no-ds": _dnssec_no_ds,
    "rsa-2030": _rsa(2048, 3071),
    "tls-no-13": _tls_no_13,
    "pqc-none": _pqc_none,
}


def _merged(places: Iterator[Place]) -> tuple[Place, ...]:
    """Sorted, one place per (target, subject, detail): confirmed as soon as one observation confirms it."""
    confirmed: dict[tuple[str, str, str], bool] = {}
    for p in places:
        where = (p.target, p.subject, p.detail)
        confirmed[where] = confirmed.get(where, False) or p.confirmed
    return tuple(Place(*where, confirmed[where]) for where in sorted(confirmed))


def evaluate(observations: Sequence[Observation]) -> tuple[Finding, ...]:
    findings = (Finding(rule, _merged(CONDITIONS[rule.id](observations))) for rule in RULES)
    return tuple(f for f in findings if f.places)
