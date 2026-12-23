"""Apply the rules to the observations of a run. An undetermined observation never triggers a rule."""
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cbom.core.model import AssetKind, Confidence, Observation
from cbom.report.rules import RULES, Rule
from cbom.report.values import flag, mapping, mappings, number, partial_gaps, text, texts, truncated_list

EXPIRY_NOTICE = timedelta(days=30)
_LIFETIME_LEFT = 4  # automatic renewal is due with a third of the lifetime left: below a quarter, it is late
_SSL = ("SSLv2", "SSLv3")
_OLD_TLS = ("TLSv1.0", "TLSv1.1")
_BEFORE_TLS13 = (*_SSL, *_OLD_TLS, "TLSv1.2")
_DNSSEC_RSA = (1, 5, 7, 8, 10)  # RSAMD5, RSASHA1, RSASHA1-NSEC3-SHA1, RSASHA256, RSASHA512
_DNSSEC_OBSOLETE = {1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1"}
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


def _date(attrs: Mapping, name: str) -> datetime | None:
    try:
        date = datetime.fromisoformat(text(attrs, name) or "")
    except ValueError:  # damaged row: the date is unknown
        return None
    return date if date.tzinfo else date.replace(tzinfo=UTC)


def _expiry(observations: Sequence[Observation]) -> Iterator[tuple[Observation, datetime]]:
    for o in _known(observations, AssetKind.CERTIFICATE):
        if not _sent_root(o) and (not_after := _date(o.attributes, "not_after")) is not None:
            yield o, not_after


def _cert_expired(observations):
    for o, not_after in _expiry(observations):
        if not_after < o.observed_at:
            yield _place(certificate_name(o), f"expiré le {not_after:%d/%m/%Y}", o)


def _cert_expiring(observations):
    for o, not_after in _expiry(observations):
        not_before = _date(o.attributes, "not_before")
        notice = EXPIRY_NOTICE if not_before is None else min(EXPIRY_NOTICE, (not_after - not_before) / _LIFETIME_LEFT)
        if o.observed_at <= not_after <= o.observed_at + notice:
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
        elif o.kind is AssetKind.SSH_HOST_KEY:
            rsa, size = text(attrs, "algorithm") == "RSA", number(attrs, "size")
            subject = f"clé d'hôte {text(attrs, 'type') or '?'}"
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


_MIN_CURVE_BITS = 250  # ANSSI-PG-083, RègleCourbeElliptiqueGFp.1: order of the subgroup


def _cert_weak_key(observations):
    for o in _known(observations, AssetKind.CERTIFICATE):
        if _sent_root(o):
            continue
        key = mapping(o.attributes, "public_key") or {}
        algorithm, size, curve = text(key, "algorithm"), number(key, "size"), text(key, "curve")
        if algorithm == "DSA":
            yield _place(certificate_name(o), "DSA" if size is None else f"DSA {size} bits", o)
        elif algorithm == "EC" and size is not None and size < _MIN_CURVE_BITS:
            yield _place(certificate_name(o), f"courbe de {size} bits" + (f" ({curve})" if curve else ""), o)


def _judged_by_clients(observations: Sequence[Observation]) -> Iterator[Observation]:
    """Server certificates whose clients check the name and the authority. Between mail servers (port 25)
    encryption is opportunistic: most senders check neither, and DANE allows a self-signed certificate."""
    for o in _known(observations, AssetKind.CERTIFICATE):
        if text(o.attributes, "position") == "leaf" and not (
                o.target.startswith("smtp://") and o.target.endswith(":25")):
            yield o


_UNTRUSTED = {"self-signed": "certificat auto-signé",
              "untrusted": "chaîne reçue non rattachée à une autorité publique reconnue"}


def _cert_untrusted(observations):
    for o in _judged_by_clients(observations):
        if (detail := _UNTRUSTED.get(text(o.attributes, "trust"))) is not None:
            yield _place(certificate_name(o), detail, o)


def _cert_name(observations):
    for o in _judged_by_clients(observations):
        if flag(o.attributes, "host_match") is False:
            host = o.target.partition("://")[2].rpartition(":")[0]
            yield _place(certificate_name(o), f"ne couvre pas le nom {host}", o)


def _suite_names(o: Observation) -> set[str]:
    return {text(suite, "name") for suite in mappings(o.attributes, "cipher_suites") or ()} - {None, ""}


def _tls_suites(faults: frozenset[str]) -> Condition:
    """Accepted suites whose name holds one of these words."""
    def condition(observations):
        for o in _known(observations, AssetKind.PROTOCOL):
            seen = sorted(n for n in _suite_names(o) if faults & set(n.split("_")))
            if seen:
                yield _place(text(o.attributes, "version") or "TLS", ", ".join(seen), o)
    return condition


# No encryption, broken stream cipher, export keys, blocks of 64 bits (DES, triple DES, RC2, IDEA).
_WEAK_TLS_CIPHERS = frozenset({"NULL", "RC4", "EXPORT", "EXPORT40", "DES40", "DES", "3DES", "RC2", "IDEA"})


def _tls_dh_weak(observations):
    for o in _known(observations, AssetKind.PROTOCOL):
        weak = set()
        for suite in mappings(o.attributes, "cipher_suites") or ():
            name, size = text(suite, "name"), number(suite, "dh_size")
            if name and "dh_size" in suite and suite["dh_size"] is None:  # refused by the scanner as too short
                weak.add(f"{name} (moins de 1024 bits)")
            elif name and size is not None and size < 2048:
                weak.add(f"{name} ({size} bits)")
        if weak:
            yield _place(text(o.attributes, "version") or "TLS", ", ".join(sorted(weak)), o)


def _mail_no_starttls(observations):
    for o in _known(observations, AssetKind.STARTTLS):
        if flag(o.attributes, "present") is False:
            yield _place("STARTTLS", "non proposé : le service ne chiffre pas les échanges", o)


def _tls_no_pfs(observations):
    for o in _known(observations, AssetKind.PROTOCOL):
        if (version := text(o.attributes, "version")) not in _BEFORE_TLS13:
            continue
        # Anonymous suites are ephemeral: their fault is another one, with its own rule.
        static = sorted(n for n in _suite_names(o) if not {"ECDHE", "DHE", "anon"} & set(n.split("_")))
        if static:
            yield _place(version, ", ".join(static), o)


_SPF_ALL = re.compile(r"([+?~-]?)all")


def _spf_default(record: str) -> str | None:
    """What the record says of a sender it does not name: "+", "?", "~" or "-"; None when another record decides
    (redirect=), or when the senders refused before a final "+all" do."""
    terms = [term.lower() for term in record.split()[1:]]
    for index, term in enumerate(terms):
        if found := _SPF_ALL.fullmatch(term):  # the terms after it are ignored
            qualifier = found[1] or "+"
            refused = any(t.startswith(("-", "~", "?")) for t in terms[:index])
            return None if qualifier == "+" and refused else qualifier
    return None if any(t.startswith("redirect=") for t in terms) else "?"


def _spf(observations: Sequence[Observation]) -> Iterator[tuple[Observation, str, str | None]]:
    """(observation, domain, record) per domain whose SPF was read; the record is None when there is none."""
    for o in _known(observations, AssetKind.MAIL_POLICY):
        domain, present = text(o.attributes, "domain"), flag(o.attributes, "present")
        if text(o.attributes, "policy") != "spf" or domain is None:
            continue
        records = texts(o.attributes, "records")
        if present is False:
            yield o, domain, None
        elif present and records and len(records) == 1:
            yield o, domain, records[0]


def _spf_all(observations):
    for o, domain, record in _spf(observations):
        if record is not None and _spf_default(record) == "+":
            yield _place(domain, "« +all » : tout serveur est autorisé", o)


def _spf_none(observations):
    for o, domain, record in _spf(observations):
        if record is None:
            yield _place(domain, "aucun enregistrement SPF", o)
        elif _spf_default(record) == "?":
            yield _place(domain, "SPF neutre envers les serveurs non listés (« ?all », ou pas de « all »)", o)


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


def _dnssec_obsolete(observations):
    for o in _known(observations, AssetKind.DNSSEC_KEY):
        if (name := _DNSSEC_OBSOLETE.get(number(o.attributes, "algorithm"))) is not None:
            tag = number(o.attributes, "key_tag")
            yield _place(f"DNSKEY {text(o.attributes, 'domain') or '?'} {text(o.attributes, 'role') or '?'} "
                         f"{'?' if tag is None else tag}", f"algorithme {name}", o)
    for o in _known(observations, AssetKind.DNSSEC_ZONE):
        records = [r.split() for r in texts(o.attributes, "ds_records") or ()]  # key tag, algorithm, digest type, digest
        # A SHA-1 digest beside a stronger one is ignored by resolvers.
        if flag(o.attributes, "present") and records and all(len(r) == 4 and r[2] == "1" for r in records):
            yield _place(text(o.attributes, "domain") or o.key, "enregistrements DS en SHA-1 seulement", o)


_SSH_KINDS = (AssetKind.SSH_SERVER, AssetKind.SSH_ALGORITHM, AssetKind.SSH_HOST_KEY)


def _ssh_algorithms(observations: Sequence[Observation], role: str) -> Iterator[Observation]:
    """Determined algorithm rows of one role; a damaged row has no name or roles and is skipped."""
    for o in _known(observations, AssetKind.SSH_ALGORITHM):
        if text(o.attributes, "name") is not None and role in (texts(o.attributes, "roles") or ()):
            yield o


def _ssh_names(role: str, subject: str, wanted: Callable[[str], bool]) -> Condition:
    """One place per target, listing the announced names of `role` that `wanted` accepts."""
    def condition(observations):
        for group in _by_target(list(_ssh_algorithms(observations, role))):
            seen = [o for o in group if wanted(text(o.attributes, "name"))]
            if seen:
                yield _place(subject, ", ".join(sorted(text(o.attributes, "name") for o in seen)), *seen)
    return condition


def _ssh_v1(observations):
    for o in _known(observations, AssetKind.SSH_SERVER):
        version = text(o.attributes, "protocol_version")
        if version is not None and version.startswith("1."):
            yield _place("Version SSH", f"protocole {version}", o)


_GSS_GROUP1 = "gss-group1-sha1-"
_WEAK_KEX = ("diffie-hellman-group1-sha1", "rsa1024-sha1")
_SHA1_KEX = ("diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1")
_WEAK_CIPHERS = ("3des-cbc", "3des-ctr", "blowfish-cbc", "blowfish-ctr", "cast128-cbc", "cast128-ctr",
                 "idea-cbc", "idea-ctr", "des-cbc", "none")
_CBC = ("aes128-cbc", "aes192-cbc", "aes256-cbc", "rijndael-cbc@lysator.liu.se")
_SHA1_MACS = ("hmac-sha1", "hmac-sha1-96", "hmac-sha1-etm@openssh.com", "hmac-sha1-96-etm@openssh.com")


def _weak_kex(name: str) -> bool:
    return name in _WEAK_KEX or name.startswith(_GSS_GROUP1)


def _sha1_kex(name: str) -> bool:
    """SHA-1 key exchanges not already judged as too weak (group1, rsa1024)."""
    if _weak_kex(name):
        return False
    return name in _SHA1_KEX or (name.startswith("gss-") and "-sha1-" in name)


def _ssh_dss(observations):
    yield from _ssh_names("host-key", "Algorithmes de clé d'hôte SSH", lambda n: n in ("ssh-dss", "ssh-dss-cert-v01@openssh.com"))(observations)
    for o in _known(observations, AssetKind.SSH_HOST_KEY):
        if text(o.attributes, "algorithm") == "DSA":
            size = number(o.attributes, "size")
            detail = "DSA" if size is None else f"DSA {size} bits"
            yield _place(f"clé d'hôte {text(o.attributes, 'type') or '?'}", detail, o)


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


def _tls_pqc_none(observations):
    for group in _by_target([o for o in observations if o.kind is AssetKind.TLS_GROUP]):
        if all(o.determined and text(o.attributes, "pqc") == "none" for o in group):
            names = sorted({text(o.attributes, "group") or o.key for o in group})
            yield _place("Échange de clés", f"groupes acceptés : {', '.join(names)}", *group)


def _kex_list_truncated(o: Observation) -> bool:
    if not o.determined:
        return False
    return "kex" in (texts(o.attributes, "truncated_lists") or ()) or any(
        truncated_list(g) == "kex" for g in partial_gaps(o))


def _damaged_kex_row(o: Observation) -> bool:
    """A determined row whose name or roles cannot be read may be a key exchange method."""
    if not o.determined:
        return False
    roles = texts(o.attributes, "roles")
    return (text(o.attributes, "name") is None or roles is None) and (roles is None or "kex" in roles)


def _ssh_pqc_none(observations):
    """Decided only when the KEXINIT was read and every algorithm of the endpoint was read too."""
    for group in _by_target([o for o in observations if o.kind in _SSH_KINDS]):
        servers = [o for o in group if o.kind is AssetKind.SSH_SERVER]
        if not any(o.determined and mapping(o.attributes, "kexinit") is not None for o in servers):
            continue
        if any(not o.determined for o in group if o.kind is AssetKind.SSH_ALGORITHM):
            continue
        if any(_kex_list_truncated(o) for o in servers):
            continue  # the names after the cut were never read: a hybrid method may be among them
        if any(_damaged_kex_row(o) for o in group if o.kind is AssetKind.SSH_ALGORITHM):
            continue
        kex = list(_ssh_algorithms(group, "kex"))
        if kex and all(text(o.attributes, "pqc") == "none" for o in kex):
            names = sorted({text(o.attributes, "name") or o.key for o in kex})
            yield _place("Échange de clés SSH", ", ".join(names), *kex)


def _pqc_none(observations):
    yield from _tls_pqc_none(observations)
    yield from _ssh_pqc_none(observations)


CONDITIONS: dict[str, Condition] = {
    "tls-ssl": _protocol(_SSL),
    "tls-old": _protocol(_OLD_TLS),
    "cert-expired": _cert_expired,
    "cert-expiring": _cert_expiring,
    "rsa-short": _rsa(0, 2047),
    "cert-weak-hash": _cert_weak_hash,
    "cert-weak-key": _cert_weak_key,
    "cert-untrusted": _cert_untrusted,
    "cert-name": _cert_name,
    "tls-cipher-weak": _tls_suites(_WEAK_TLS_CIPHERS),
    "tls-anon": _tls_suites(frozenset({"anon"})),
    "tls-dh-weak": _tls_dh_weak,
    "mail-no-starttls": _mail_no_starttls,
    "spf-all": _spf_all,
    "tls-no-pfs": _tls_no_pfs,
    "spf-none": _spf_none,
    "dmarc-weak": _dmarc_weak,
    "tlsa-unsigned": _tlsa_unsigned,
    "dnssec-no-ds": _dnssec_no_ds,
    "dnssec-obsolete": _dnssec_obsolete,
    "ssh-v1": _ssh_v1,
    "ssh-kex-weak": _ssh_names("kex", "Échange de clés SSH", _weak_kex),
    "ssh-cipher-weak": _ssh_names("cipher", "Chiffrements SSH",
                                  lambda n: n.startswith("arcfour") or n in _WEAK_CIPHERS),
    "ssh-dss": _ssh_dss,
    "ssh-cipher-cbc": _ssh_names("cipher", "Chiffrements SSH", lambda n: n in _CBC),
    "ssh-sha1-kex": _ssh_names("kex", "Échange de clés SSH", _sha1_kex),
    "ssh-sha1-hostkey": _ssh_names("host-key", "Algorithmes de clé d'hôte SSH", lambda n: n in ("ssh-rsa", "ssh-rsa-cert-v01@openssh.com")),
    "ssh-mac-weak": _ssh_names("mac", "MAC SSH", lambda n: n.startswith(("hmac-md5", "umac-64"))),
    "ssh-mac-sha1": _ssh_names("mac", "MAC SSH", lambda n: n in _SHA1_MACS),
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
