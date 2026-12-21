"""Apply the rules to the observations of a run. An undetermined observation never triggers a rule."""
import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cbom.core.model import AssetKind, Confidence, Observation
from cbom.report.rules import RULES, Rule
from cbom.report.values import flag, mapping, mappings, number, text, texts

EXPIRY_NOTICE = timedelta(days=30)
_SSL = ("SSLv2", "SSLv3")
_OLD_TLS = ("TLSv1.0", "TLSv1.1")
_BEFORE_TLS13 = (*_SSL, *_OLD_TLS, "TLSv1.2")
_DNSSEC_RSA = (1, 5, 7, 8, 10)  # RSAMD5, RSASHA1, RSASHA1-NSEC3-SHA1, RSASHA256, RSASHA512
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


def certificate_name(o: Observation) -> str:
    attrs = o.attributes
    san = next(iter(texts(attrs, "san_dns") or ()), None)
    return text(attrs, "common_name") or san or text(attrs, "subject") or o.key


def _protocol(versions: Sequence[str]) -> Condition:
    def condition(observations):
        for o in _known(observations, AssetKind.PROTOCOL):
            if (version := text(o.attributes, "version")) in versions:
                yield _place(version, "version acceptée", o)
    return condition


def _sent_root(o: Observation) -> bool:
    """A self-issued certificate above the leaf: clients validate with their own copy, not with this one.
    Without a position (older rows), the certificate is taken for a leaf."""
    attrs = o.attributes
    position = text(attrs, "position")
    return position is not None and position != "leaf" and text(attrs, "subject") == text(attrs, "issuer")


def _expiry(observations: Sequence[Observation]) -> Iterator[tuple[Observation, datetime]]:
    for o in _known(observations, AssetKind.CERTIFICATE):
        if _sent_root(o):
            continue
        try:
            not_after = datetime.fromisoformat(text(o.attributes, "not_after") or "")
        except ValueError:  # damaged row: the date is unknown
            continue
        yield o, not_after if not_after.tzinfo else not_after.replace(tzinfo=UTC)


def _cert_expired(observations):
    for o, not_after in _expiry(observations):
        if not_after < o.observed_at:
            yield _place(certificate_name(o), f"expiré le {not_after:%d/%m/%Y}", o)


def _cert_expiring(observations):
    for o, not_after in _expiry(observations):
        if o.observed_at <= not_after <= o.observed_at + EXPIRY_NOTICE:
            yield _place(certificate_name(o), f"expire le {not_after:%d/%m/%Y}", o)


def _rsa_keys(observations: Sequence[Observation]) -> Iterator[tuple[Observation, str, int]]:
    for o in observations:
        if not o.determined:
            continue
        attrs = o.attributes
        if o.kind is AssetKind.CERTIFICATE:
            if _sent_root(o):
                continue
            key = mapping(attrs, "public_key") or {}
            rsa, size, subject = text(key, "algorithm") == "RSA", number(key, "size"), certificate_name(o)
        elif o.kind is AssetKind.DKIM_KEY:
            rsa, size = text(attrs, "algorithm") == "RSA", number(attrs, "size")
            subject = f"DKIM {text(attrs, 'selector') or '?'}._domainkey.{text(attrs, 'domain') or '?'}"
        elif o.kind is AssetKind.DNSSEC_KEY:
            rsa, size = number(attrs, "algorithm") in _DNSSEC_RSA, number(attrs, "size")
            tag = number(attrs, "key_tag")
            subject = (f"DNSKEY {text(attrs, 'domain') or '?'} {text(attrs, 'role') or '?'} "
                       f"{'?' if tag is None else tag}")
        else:
            continue
        if rsa and size is not None:  # a revoked DKIM key has no size; an unreadable one is unknown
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
        if _sent_root(o):
            continue  # a root is trusted for itself: its own signature proves nothing
        name = text(mapping(attrs, "signature_algorithm") or {}, "name") or ""
        if re.search("sha1|md5", name, re.IGNORECASE):
            yield _place(certificate_name(o), f"signature {name}", o)


def _tls_no_pfs(observations):
    for o in _known(observations, AssetKind.PROTOCOL):
        if (version := text(o.attributes, "version")) not in _BEFORE_TLS13:
            continue
        names = {text(suite, "name") for suite in mappings(o.attributes, "cipher_suites") or ()} - {None, ""}
        static = sorted(n for n in names if not {"ECDHE", "DHE"} & set(n.split("_")))
        if static:
            yield _place(version, ", ".join(static), o)


def _dmarc_unknown(observations: Sequence[Observation]) -> Iterator[str]:
    """Domains whose DMARC lookup did not succeed: such a gap has no `domain` attribute."""
    for o in observations:
        if o.determined:
            continue
        if o.kind is AssetKind.MAIL_POLICY and o.key.startswith("dmarc:"):
            yield o.key.removeprefix("dmarc:")
        elif o.kind is AssetKind.COLLECTOR_ERROR and o.source == "dns.mailpolicy":
            yield o.target.partition("://")[2]


_UNKNOWN = object()  # a DMARC record that cannot be judged


def _dmarc_weakness(o: Observation) -> str | None | object:
    """Why a present DMARC record does not ask to block (None if it does), or _UNKNOWN when unreadable."""
    rule = o.attributes.get("dmarc_policy", _UNKNOWN)  # None: the record has no p= tag
    if rule is not None and not isinstance(rule, str):
        return _UNKNOWN
    if not rule:
        return f"aucune règle « p= » : {_AS_NONE}"
    if rule.lower() == "none":
        return "p=none"
    if rule.lower() not in ("quarantine", "reject"):
        return f"règle « p={rule} » non valide : {_AS_NONE}"
    return None


def _subdomain_rule(o: Observation) -> str | None:
    """The sp= tag of the record, lower case; None when absent or unreadable."""
    records = texts(o.attributes, "records")
    if not records:
        return None
    for tag in records[0].split(";"):
        name, sep, value = tag.partition("=")
        if sep and name.strip().lower() == "sp":
            return value.strip().lower()
    return None


def _cover(parent: Observation | None) -> str | None:
    """Why the record of a parent leaves its subdomains unprotected; None if it protects them or may do so."""
    if parent is None or flag(parent.attributes, "present") is not True:
        return None  # lookup failed or presence unreadable: it may provide a policy
    weakness, domain = _dmarc_weakness(parent), text(parent.attributes, "domain")
    if weakness is _UNKNOWN:
        return None
    if weakness is not None:
        return f"celui de {domain} n'impose pas de blocage"
    if _subdomain_rule(parent) == "none":  # unknown in older rows without the record: taken as protecting
        return f"celui de {domain} ne bloque rien pour ses sous-domaines (« sp=none »)"
    return None


def _dmarc_weak(observations):
    records = [o for o in _known(observations, AssetKind.MAIL_POLICY)
               if text(o.attributes, "policy") == "dmarc" and text(o.attributes, "domain")]
    # Policy discovery walks up the tree: the nearest parent with a record, or whose lookup failed, decides.
    parents: dict[str, Observation | None] = {
        text(o.attributes, "domain"): o for o in records if flag(o.attributes, "present") is not False}
    parents |= dict.fromkeys(_dmarc_unknown(observations))
    for o in records:
        domain, present = text(o.attributes, "domain"), flag(o.attributes, "present")
        if present is False:
            nearest = max((p for p in parents if domain.endswith(f".{p}")), key=len, default=None)
            if nearest is None:
                yield _place(domain, "aucun enregistrement DMARC", o)
            elif (why := _cover(parents[nearest])) is not None:
                yield _place(domain, f"aucun enregistrement DMARC, et {why}", o, parents[nearest])
        elif present:
            weakness = _dmarc_weakness(o)
            if weakness is not None and weakness is not _UNKNOWN:
                yield _place(domain, weakness, o)


def _tlsa_unsigned(observations):
    details = {"unsigned": "zone non signée", "island": "zone signée sans DS chez le parent"}
    for o in _known(observations, AssetKind.DANE):
        if flag(o.attributes, "present") and (state := text(o.attributes, "dnssec")) in details:
            yield _place(text(o.attributes, "name") or o.key, details[state], o)


def _dnssec_no_ds(observations):
    for o in _known(observations, AssetKind.DNSSEC_ZONE):
        if flag(o.attributes, "present") and texts(o.attributes, "ds_records") == ():  # None: lookup failed
            yield _place(text(o.attributes, "domain") or o.key, "clés publiées, aucun DS chez le parent", o)


def _tls_no_13(observations):
    for group in _by_target(observations):
        if any(not o.determined and (o.kind is AssetKind.SERVICE
                                     or o.kind is AssetKind.PROTOCOL and o.key.endswith(":TLSv1.3")) for o in group):
            continue
        protocols = list(_known(group, AssetKind.PROTOCOL))
        accepted = {text(o.attributes, "version") for o in protocols}
        older = [v for v in _BEFORE_TLS13 if v in accepted]
        if older and "TLSv1.3" not in accepted:
            yield _place("TLS", f"versions acceptées : {', '.join(older)}", *protocols)


def _pqc_none(observations):
    for group in _by_target([o for o in observations if o.kind is AssetKind.TLS_GROUP]):
        if all(o.determined and text(o.attributes, "pqc") == "none" for o in group):
            names = sorted({text(o.attributes, "group") or o.key for o in group})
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
