"""Everything the report shows, computed from one stored run. Observed values stay raw: rendering escapes them."""
import json
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from cbom.core.model import AssetKind, Confidence, Observation, undetermined
from cbom.core.scope import TargetsFileError, is_valid_host, normalize_host, parse_targets_file
from cbom.core.store import RunInfo, RunState, RunStatus
from cbom.report.coverage import Coverage, explained, measure, unverified
from cbom.report.findings import Finding, certificate_name, evaluate
from cbom.report.gaps import WHOLE_TARGET, Gap, collect
from cbom.report.rules import RULES_VERSION, Level
from cbom.report.values import flag, mapping, mappings, number, policy, text, texts

PRESENT, ABSENT = "présent", "absent"
UNCHECKED = "non vérifié"
NOT_RECORDED = "non enregistré"  # the attribute is missing from the stored row
NOT_APPLICABLE = "sans objet"
_TLS_KINDS = ("tls", "smtp", "imap")
_PQC_KINDS = (*_TLS_KINDS, "ssh")  # the services the post-quantum section speaks of
_TARGET_KINDS = {**dict.fromkeys(_PQC_KINDS, True), "dns": False}  # kind -> takes a port


@dataclass(frozen=True)
class Pqc:
    """Every TLS and SSH target in exactly one list, both kinds merged."""
    hybrid: tuple[str, ...]
    none: tuple[str, ...]
    unknown: tuple[str, ...]


@dataclass(frozen=True)
class Table:
    id: str
    title: str
    columns: tuple[str, ...]
    rows: tuple[tuple[Cell, ...], ...]
    empty: str  # what to say when there is no row


@dataclass(frozen=True)
class Report:
    scope: tuple[str, ...]
    run_id: str
    started_at: str
    target_count: int
    status: RunStatus
    status_text: str
    rules_version: str
    findings: tuple[Finding, ...]
    counts: tuple[tuple[Level, int], ...]
    pqc: Pqc
    coverage: tuple[Coverage, ...]
    inventory: tuple[Table, ...]
    gaps: tuple[Gap, ...]
    method: tuple[tuple[str, str], ...]


Cell = str | tuple[str, ...]  # a tuple: one line per record, in a cell that holds several
Row = tuple[Cell, ...]
Rows = Callable[[Sequence[Observation]], Iterable[Row]]


def _of_kind(observations: Sequence[Observation], kind: AssetKind) -> list[Observation]:
    return [o for o in observations if o.kind is kind and o.determined]


def _merged(observations: Iterable[Observation],
            key: Callable[[Observation], str] = lambda o: o.key) -> Iterator[tuple[Observation, str]]:
    """One (observation, targets) per key, whatever the input order."""
    groups: dict[str, list[Observation]] = {}
    for o in observations:
        groups.setdefault(key(o), []).append(o)
    for group in groups.values():
        chosen = max(group, key=lambda o: (o.confidence is Confidence.HIGH, o.observed_at,
                                           json.dumps(o.attributes, sort_keys=True, default=str)))
        yield chosen, ", ".join(sorted({o.target for o in group}))


def _text(value: object) -> str:
    """A stored text or number; anything else, or nothing, was not recorded in a readable form."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)) or value == "":
        return NOT_RECORDED
    return str(value)


def _lines(values: Iterable[str]) -> Cell:
    """Several records stay apart, so that a line break inside one of them cannot pass for a new record."""
    lines = tuple(sorted(set(values)))
    return lines[0] if len(lines) == 1 else lines or ""


def _state(o: Observation) -> str:
    return {True: PRESENT, False: ABSENT}.get(flag(o.attributes, "present"), NOT_RECORDED)


def _records(o: Observation) -> str:
    if flag(o.attributes, "present") is False:
        return NOT_APPLICABLE
    return _lines(texts(o.attributes, "records") or ()) or NOT_RECORDED


def _day(value: object) -> str:
    try:
        return f"{datetime.fromisoformat(value):%d/%m/%Y}" if isinstance(value, str) else NOT_RECORDED
    except ValueError:
        return _text(value)


def _key_type(attrs: Mapping) -> str:
    size, curve = number(attrs, "size"), text(attrs, "curve")
    described = _text(text(attrs, "algorithm")) + (f" {size} bits" if size is not None else "")
    return f"{described} ({curve})" if curve else described


def _certificates(observations):
    for o, seen in _merged(_of_kind(observations, AssetKind.CERTIFICATE)):
        attrs = o.attributes
        yield (certificate_name(o), _text(attrs.get("issuer")), _day(attrs.get("not_after")),
               _key_type(mapping(attrs, "public_key") or {}),
               _text((mapping(attrs, "signature_algorithm") or {}).get("name")), seen)


def _keys(observations):
    """One row per public key: a renewed certificate often keeps it."""
    holders = [o for o in _of_kind(observations, AssetKind.CERTIFICATE) if mapping(o.attributes, "public_key")]

    def key_id(o: Observation) -> str:
        return text(o.attributes["public_key"], "spki_sha256") or o.key

    names: dict[str, set[str]] = {}
    for o in holders:
        names.setdefault(key_id(o), set()).add(certificate_name(o))
    for o, seen in _merged(holders, key_id):
        key = o.attributes["public_key"]
        yield _key_type(key), _text(key.get("spki_sha256")), ", ".join(sorted(names[key_id(o)])), seen


def _protocols(observations):
    for o, target in _merged(_of_kind(observations, AssetKind.PROTOCOL), lambda o: f"{o.target} {o.key}"):
        attrs = o.attributes
        suites = mappings(attrs, "cipher_suites")
        names = (text(s, "name") or text(s, "openssl_name") for s in suites or ())
        accepted = NOT_RECORDED if suites is None else _text(", ".join(filter(None, names)))
        yield target, _text(attrs.get("version")), accepted, _text(attrs.get("address"))


_GROUP_TYPES = {"elliptic-curve": "courbe elliptique", "finite-field-dh": "Diffie-Hellman sur corps fini",
                "post-quantum": "post-quantique", "post-quantum-hybrid": "hybride"}
_PQC = {"none": "non", "hybrid": "oui, hybride", "pure": "oui, seul"}


def _groups(observations):
    for o, seen in _merged(_of_kind(observations, AssetKind.TLS_GROUP)):
        kind, pqc = text(o.attributes, "group_type"), text(o.attributes, "pqc")
        yield (text(o.attributes, "group") or o.key, _text(_GROUP_TYPES.get(kind, kind)), _text(_PQC.get(pqc, pqc)),
               seen)


def _dnssec(observations):
    keys: dict[str, set[str]] = {}
    for o in _of_kind(observations, AssetKind.DNSSEC_KEY):
        attrs = o.attributes
        size = f" {number(attrs, 'size')} bits" if number(attrs, "size") is not None else ""
        algorithm = text(attrs, "algorithm_name") or number(attrs, "algorithm")
        keys.setdefault(_domain(o), set()).add(
            f"{_text(attrs.get('role'))} {_text(attrs.get('key_tag'))}, {_text(algorithm)}{size}")
    zones = {_domain(o): o for o, _ in _merged(_of_kind(observations, AssetKind.DNSSEC_ZONE))}
    for domain in zones.keys() | keys.keys():
        zone = zones.get(domain)
        state, ds = (_state(zone), texts(zone.attributes, "ds_records")) if zone else (UNCHECKED, None)
        none = NOT_APPLICABLE if state == ABSENT else NOT_RECORDED
        yield (domain, state, UNCHECKED if ds is None else _lines(ds) or ABSENT,
               _lines(keys.get(domain, ())) or none)


def _domain(o: Observation) -> str:
    return text(o.attributes, "domain") or o.target.partition("://")[2]


def _dkim(observations):
    for o, _ in _merged(_of_kind(observations, AssetKind.DKIM_KEY)):
        attrs = o.attributes
        state = {True: "révoquée", False: "publiée"}.get(flag(attrs, "revoked"), NOT_RECORDED)
        yield (_domain(o), text(attrs, "selector") or o.key.rpartition(":")[2], _key_type(attrs),
               state if o.confidence is Confidence.HIGH else f"{state}, à confirmer")


def _policies(observations: Sequence[Observation], name: str) -> Iterator[Observation]:
    return (o for o, _ in _merged(_of_kind(observations, AssetKind.MAIL_POLICY)) if policy(o) == name)


def _spf(observations):
    for o in _policies(observations, "spf"):
        yield _domain(o), _state(o), _records(o)


def _dmarc(observations):
    for o in _policies(observations, "dmarc"):
        rule = o.attributes.get("dmarc_policy", 0)
        if flag(o.attributes, "present") is False:
            rule = NOT_APPLICABLE
        elif rule is None or rule == "":
            rule = "aucune règle « p= »"
        elif not isinstance(rule, str):
            rule = NOT_RECORDED  # missing from an older database, or unreadable
        yield _domain(o), _state(o), rule, _records(o)


_ZONE_STATES = {"signed": "zone signée", "unsigned": "zone non signée", "undetermined": UNCHECKED,
                "island": "zone signée sans DS chez le parent"}


def _dane(observations):
    for o, seen in _merged(_of_kind(observations, AssetKind.DANE)):
        attrs = o.attributes
        if flag(attrs, "present") is False:
            records = dnssec = NOT_APPLICABLE
        else:
            records = _lines(" ".join(_text(r.get(f)) for f in ("usage", "selector", "matching_type", "data"))
                             for r in mappings(attrs, "records") or ()) or NOT_RECORDED
            state = text(attrs, "dnssec")
            dnssec = _text(_ZONE_STATES.get(state, state))
        yield text(attrs, "name") or o.key.partition(":")[2], _state(o), records, dnssec, seen


def _mta_sts(observations):
    for o in _policies(observations, "mta-sts"):
        if flag(o.attributes, "present") is False:
            mode = servers = NOT_APPLICABLE
        else:
            sts = mapping(o.attributes, "sts_policy")  # None: the policy could not be read
            mx = None if sts is None else texts(sts, "mx")
            mode = UNCHECKED if sts is None else _text(text(sts, "mode"))
            servers = UNCHECKED if sts is None else NOT_RECORDED if mx is None else _text(", ".join(mx))
        yield "MTA-STS", _domain(o), _state(o), mode, servers, _records(o)
    for o in _policies(observations, "tls-rpt"):
        yield "TLS-RPT", _domain(o), _state(o), NOT_APPLICABLE, NOT_APPLICABLE, _records(o)


_SSH_ROLES = {"kex": "échange de clés", "host-key": "clé d'hôte", "cipher": "chiffrement", "mac": "MAC"}


def _ssh_servers(observations):
    for o, target in _merged(_of_kind(observations, AssetKind.SSH_SERVER), lambda o: f"{o.target} {o.key}"):
        attrs = o.attributes
        software = " ".join(filter(None, (text(attrs, "software"), text(attrs, "comments"))))
        yield target, _text(attrs.get("protocol_version")), _text(software), _text(attrs.get("address"))


def _ssh_algorithm(o: Observation) -> tuple[str, str, str]:
    """(name, roles, post-quantum): what one row shows, the same on every server that offers it."""
    attrs = o.attributes
    roles = texts(attrs, "roles")
    order = list(_SSH_ROLES)
    ordered = sorted(set(roles or ()), key=lambda r: (order.index(r) if r in order else len(order), r))
    shown = NOT_RECORDED if roles is None else _text(", ".join(_SSH_ROLES.get(r, r) for r in ordered))
    pqc = text(attrs, "pqc")
    if roles is not None and "kex" not in roles:
        quantum = NOT_APPLICABLE
    else:
        quantum = UNCHECKED if pqc == "unknown" else _text(_PQC.get(pqc, pqc))
    return _text(attrs.get("name")), shown, quantum


def _ssh_algorithms(observations):
    for o, seen in _merged(_of_kind(observations, AssetKind.SSH_ALGORITHM), lambda o: repr(_ssh_algorithm(o))):
        yield *_ssh_algorithm(o), seen


def _ssh_keys(observations):
    """One row per host key: a server and its twin often share one."""
    keys = _of_kind(observations, AssetKind.SSH_HOST_KEY)
    for o, seen in _merged(keys, lambda o: text(o.attributes, "fingerprint_sha256") or f"{o.target} {o.key}"):
        attrs = o.attributes
        announced = texts(attrs, "announced") or ((text(attrs, "type"),) if text(attrs, "type") else ())
        yield (_text(", ".join(announced)), _key_type(attrs), _text(attrs.get("fingerprint_sha256")), seen)


# id, title, columns, rows, sentence when empty, beginnings of the controls that feed the table, target kinds
_SERVICE = "Service TLS"
_SSH_SERVICE = "Service SSH"
_ANY = "Contrôle interrompu"
_TABLES: tuple[tuple[str, str, tuple[str, ...], Rows, str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("certificats", "Certificats", ("Nom", "Émetteur", "Expire le", "Clé", "Signature", "Vu sur"), _certificates,
     "Aucun certificat n'a été observé.", (_SERVICE, "Certificat"), _TLS_KINDS),
    ("cles", "Clés publiques des certificats", ("Clé", "Empreinte SHA-256", "Certificats", "Vu sur"), _keys,
     "Aucune clé de certificat n'a été observée.", (_SERVICE, "Certificat"), _TLS_KINDS),
    ("protocoles", "Protocoles et suites", ("Service", "Version", "Suites acceptées", "Adresse testée"), _protocols,
     "Aucune version de TLS n'a été observée.", (_SERVICE, "Version", "TLS ", "SSL "), _TLS_KINDS),
    ("groupes", "Groupes d'échange de clés", ("Groupe", "Type", "Post-quantique", "Vu sur"), _groups,
     "Aucun groupe d'échange de clés n'a été observé.", (_SERVICE, "Échange de clés"), _TLS_KINDS),
    ("ssh-serveurs", "Serveurs SSH", ("Service", "Version", "Logiciel", "Adresse testée"), _ssh_servers,
     "Aucun serveur SSH n'a été observé.", (_SSH_SERVICE, "Version SSH"), ("ssh",)),
    ("ssh-algorithmes", "Algorithmes SSH", ("Algorithme", "Rôles", "Post-quantique", "Vu sur"), _ssh_algorithms,
     "Aucun algorithme SSH n'a été observé.", (_SSH_SERVICE, "Algorithmes SSH"), ("ssh",)),
    ("ssh-cles", "Clés d'hôte SSH", ("Type", "Clé", "Empreinte SHA-256", "Vu sur"), _ssh_keys,
     "Aucune clé d'hôte SSH n'a été observée.", (_SSH_SERVICE, "Clé d'hôte SSH", "Clés d'hôte SSH"),
     ("ssh",)),
    ("dnssec", "DNSSEC", ("Domaine", "DNSSEC", "DS chez le parent", "Clés publiées"), _dnssec,
     "Aucune information DNSSEC n'a été observée.", ("DNSSEC",), ("dns",)),
    ("dkim", "DKIM", ("Domaine", "Sélecteur", "Clé", "État"), _dkim,
     "Aucune clé DKIM n'a été observée.", ("DKIM",), ("dns",)),
    ("spf", "SPF", ("Domaine", "État", "Enregistrement"), _spf,
     "Aucune information SPF n'a été observée.", ("SPF", "Politique"), ("dns",)),
    ("dmarc", "DMARC", ("Domaine", "État", "Règle", "Enregistrement"), _dmarc,
     "Aucune information DMARC n'a été observée.", ("DMARC", "SPF et DMARC", "Politique"), ("dns",)),
    ("dane", "DANE", ("Nom", "État", "Enregistrements TLSA", "DNSSEC", "Vu sur"), _dane,
     "Aucune information DANE n'a été observée.", ("DANE",), _TLS_KINDS),
    ("mta-sts", "MTA-STS et TLS-RPT", ("Contrôle", "Domaine", "État", "Mode", "Serveurs autorisés", "Enregistrement"),
     _mta_sts, "Aucune information MTA-STS ou TLS-RPT n'a été observée.", ("MTA-STS", "TLS-RPT", "Politique"),
     ("dns",)),
)


def _kind(target: str) -> str:
    return target.partition("://")[0]


def _order(row: Row) -> tuple[tuple[str, ...], ...]:
    return tuple((cell,) if isinstance(cell, str) else cell for cell in row)


def _inventory(observations: Sequence[Observation], gaps: Sequence[Gap]) -> tuple[Table, ...]:
    """A table says its check did not succeed everywhere when a gap of its own kind of target speaks of it; the
    gap of a target whose kind the report does not know matches on its control alone."""
    known = {kind for *_, kinds in _TABLES for kind in kinds}
    tables = []
    for table_id, title, columns, rows, empty, controls, kinds in _TABLES:
        if any((_kind(g.target) in kinds or _kind(g.target) not in known)
               and (g.control in (WHOLE_TARGET, _ANY) or g.control.startswith(controls)) for g in gaps):
            empty += " Ce contrôle n'a pas abouti partout : voir « Non vérifié »."
        tables.append(Table(table_id, title, columns, tuple(sorted(set(rows(observations)), key=_order)), empty))
    return tuple(tables)


def _declared(targets_text: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(scope, targets) of the targets file stored with the run. A file that cannot be parsed as a whole keeps
    every line that can: one bad line must not hide the other targets."""
    try:
        parsed = parse_targets_file(targets_text, kinds=_TARGET_KINDS, any_scope=True)
        return parsed.scope, tuple(t.uri for t in parsed.targets)
    except TargetsFileError:
        pass
    lines = [words for words in (line.split("#", 1)[0].split() for line in targets_text.splitlines()) if words]
    scope = tuple(dict.fromkeys(normalize_host(w[1]) for w in lines if len(w) == 2 and w[0] == "scope"))
    header = "".join(f"scope {domain}\n" for domain in scope if is_valid_host(domain))
    targets: dict[str, None] = {}
    for words in lines:
        if words[0] == "scope":
            continue
        try:
            parsed = parse_targets_file(header + " ".join(words), kinds=_TARGET_KINDS, any_scope=True)
        except TargetsFileError:
            continue
        targets |= dict.fromkeys(t.uri for t in parsed.targets)
    return scope, tuple(targets)


def _not_finished(target: str, run: RunInfo) -> Iterator[Observation]:
    """What an unprocessed target leaves unknown, so that no rule takes it for an absence."""
    kind, _, host = target.partition("://")
    if kind == "dns":
        unknown = ((AssetKind.MAIL_POLICY, f"dmarc:{host}"),)
    elif kind == "ssh":
        unknown = ((AssetKind.SERVICE, f"service:{target}"), (AssetKind.SSH_ALGORITHM, f"ssh-alg:{host}:unknown"))
    else:
        unknown = ((AssetKind.SERVICE, f"service:{target}"), (AssetKind.TLS_GROUP, f"tls-group:unknown:{target}"))
    for asset, key in unknown:
        yield undetermined(asset, key, target, "report", "target not finished", run.started_at)


def _pqc(observations: Sequence[Observation], findings: Sequence[Finding], targets: Iterable[str]) -> Pqc:
    services = {t for t in targets if _kind(t) in _PQC_KINDS}
    hybrid = services & ({o.target for o in _of_kind(observations, AssetKind.TLS_GROUP)
                          if text(o.attributes, "pqc") in ("hybrid", "pure")}
                         | {o.target for o in _of_kind(observations, AssetKind.SSH_ALGORITHM)
                            if text(o.attributes, "pqc") == "hybrid"})
    none = services & {p.target for f in findings if f.rule.id == "pqc-none" for p in f.places}
    return Pqc(*(tuple(sorted(group)) for group in (hybrid, none, services - hybrid - none)))


def _count(number: int, singular: str, plural: str) -> str:
    return f"{number} {singular if number < 2 else plural}"


def _status_text(state: RunState, coverage: Sequence[Coverage], gaps: Sequence[Gap]) -> str:
    if state.status is RunStatus.COMPLETE:
        text = f"Scan terminé : {_count(state.planned, 'cible prévue, traitée', 'cibles prévues, toutes traitées')}."
    elif state.status is RunStatus.UNKNOWN:
        text = ("Cette base n'indique pas si le scan est allé à son terme : rien ne prouve que toutes les cibles "
                "prévues ont été traitées.")
    elif state.missing:
        text = (f"Scan interrompu : {_count(len(state.missing), 'cible', 'cibles')} sur {state.planned} sans contrôle "
                "complet. Les résultats sont partiels.")
    else:
        text = "Scan interrompu avant sa clôture : toutes les cibles prévues ont pourtant été traitées."
    doubtful = sum(c.unverified for c in coverage)
    total = doubtful + sum(c.verified for c in coverage)
    if doubtful:  # the same unit as the summary: controls, one per target and kind of check
        text += (f" {doubtful} {'contrôle' if doubtful < 2 else 'contrôles'} sur {total} "
                 f"{"n'a pas pu être vérifié" if doubtful < 2 else "n'ont pas pu être vérifiés"} : l'absence de "
                 "constat sur ces points ne signifie pas que tout va bien.")
    elif gaps:  # gaps on targets of a kind no control is counted for
        text += (f" La partie « Non vérifié » contient {_count(len(gaps), 'élément', 'éléments')} : l'absence de "
                 "constat sur ces points ne signifie pas que tout va bien.")
    return text


def _unexplained(observations: Sequence[Observation], targets: Iterable[str],
                 missing: Sequence[str]) -> Iterator[Gap]:
    """A control counted as unverified without any gap to say why: no row, or rows that prove nothing."""
    for target, control in sorted(unverified(observations, targets, missing) - explained(observations, missing)):
        yield Gap(target, control, "Aucun résultat exploitable n'est enregistré pour ce contrôle.", "", False)


_LOOKS = ("Pour chaque service déclaré (TLS direct, SMTP et IMAP avec STARTTLS) : les certificats présentés, les "
          "versions de TLS et les suites acceptées, les groupes d'échange de clés et l'enregistrement DANE. Pour "
          "chaque domaine déclaré : DNSSEC, DKIM, SPF, DMARC, MTA-STS et TLS-RPT. Seules les cibles approuvées avant "
          "le scan sont contactées.")
_LOOKS_SSH = ("Pour chaque serveur SSH déclaré : la version du protocole, les algorithmes proposés (échange de clés, "
              "clés d'hôte, chiffrements, MAC) et les clés d'hôte, sans jamais s'authentifier.")
_NOT_COVERED = ("SSH (aucune cible SSH déclarée), les applications mobiles, le JavaScript des sites et le réseau "
                "interne ne sont pas couverts.")
_NOT_COVERED_SSH = ("Les applications mobiles, le JavaScript des sites et le réseau interne ne sont pas couverts, ni "
                    "l'authentification et la configuration interne des serveurs SSH, ni les ports non déclarés.")
_NOT_LOOKED = (" Chaque service est inventorié sur une seule de ses adresses. Les clés DKIM ne sont cherchées que sous "
               "des noms de sélecteurs courants : d'autres peuvent exister.")
_CONFIDENCE = (
    ("Comment lire la confiance",
     "Un élément confirmé a été observé directement pendant le scan. Un élément à confirmer repose sur un indice plus "
     "faible : vérifiez-le avant d'agir. Ce qui n'a pas pu être contrôlé ne donne jamais lieu à un constat et figure "
     "dans « Non vérifié », avec la raison. Les résultats décrivent l'état à la date du scan."),
)


def _method(targets: Iterable[str]) -> tuple[tuple[str, str], ...]:
    """What the tool looks at, and does not, for the kinds of targets of this run."""
    ssh = any(_kind(t) == "ssh" for t in targets)
    return (("Ce que l'outil regarde", f"{_LOOKS} {_LOOKS_SSH}" if ssh else _LOOKS),
            ("Ce que l'outil ne regarde pas", (_NOT_COVERED_SSH if ssh else _NOT_COVERED) + _NOT_LOOKED),
            *_CONFIDENCE)


def build_report(observations: Sequence[Observation], run: RunInfo, state: RunState) -> Report:
    scope, declared = _declared(run.targets_text)
    observed = {o.target for o in observations}
    if state.status is RunStatus.UNKNOWN:  # older database: the targets file is the only trace of what was planned
        state = replace(state, missing=tuple(t for t in declared if t not in observed))
    targets = observed | {*declared, *state.missing}
    findings = evaluate([*observations, *(o for target in state.missing for o in _not_finished(target, run))])
    coverage = measure(observations, targets, state.missing)
    gaps = tuple(sorted((*collect(observations, state), *_unexplained(observations, targets, state.missing)),
                        key=lambda g: (g.target, g.control, g.detail, g.partial)))
    return Report(
        scope=scope, run_id=run.run_id,
        started_at=f"{run.started_at.astimezone(UTC):%d/%m/%Y à %H:%M} UTC",
        target_count=state.planned or len(targets),
        status=state.status, status_text=_status_text(state, coverage, gaps), rules_version=RULES_VERSION,
        findings=findings, counts=tuple((level, sum(f.rule.level is level for f in findings)) for level in Level),
        pqc=_pqc(observations, findings, targets), coverage=coverage,
        inventory=_inventory(observations, gaps), gaps=gaps,
        method=_method(targets))
