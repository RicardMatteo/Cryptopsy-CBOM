"""Reading stored attributes. Rows come from databases of every version, some damaged: a value of the wrong
type is unknown, never an error, never proof of anything."""
from collections.abc import Mapping

from cbom.core.model import AssetKind, Observation

_ZONE_STATES = ("signed", "unsigned", "island")  # what DANE needs to know about the zone of its records


def text(attrs: Mapping, name: str) -> str | None:
    value = attrs.get(name)
    return value if isinstance(value, str) else None


def number(attrs: Mapping, name: str) -> int | None:
    value = attrs.get(name)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def flag(attrs: Mapping, name: str) -> bool | None:
    value = attrs.get(name)
    return value if isinstance(value, bool) else None


def mapping(attrs: Mapping, name: str) -> Mapping | None:
    value = attrs.get(name)
    return value if isinstance(value, Mapping) else None


def texts(attrs: Mapping, name: str) -> tuple[str, ...] | None:
    """A list of strings; None when it is missing or holds anything else."""
    value = attrs.get(name)
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return tuple(value)
    return None


def mappings(attrs: Mapping, name: str) -> tuple[Mapping, ...] | None:
    value = attrs.get(name)
    if isinstance(value, list) and all(isinstance(v, Mapping) for v in value):
        return tuple(value)
    return None


def policy(o: Observation) -> str:
    """spf, dmarc, mta-sts or tls-rpt for a mail policy row."""
    return text(o.attributes, "policy") or o.key.partition(":")[0]


def _derived(o: Observation) -> list[str]:
    """What older versions left unread without saying so in `gaps`: "<property>: <reason>"."""
    attrs = o.attributes
    if flag(attrs, "present") is not True:
        return []
    if o.kind is AssetKind.DNSSEC_ZONE and texts(attrs, "ds_records") is None:
        return ["dnssec:ds_status: DNS error: cause not recorded"]
    if o.kind is AssetKind.DANE and text(attrs, "dnssec") not in _ZONE_STATES:
        return ["dane:dnssec: DNSSEC state of the zone could not be read"]
    if o.kind is AssetKind.MAIL_POLICY and policy(o) == "mta-sts" and mapping(attrs, "sts_policy") is None:
        return [f"mtasts:mode: {text(attrs, 'sts_policy_reason') or 'policy could not be read'}"]
    return []


def partial_gaps(o: Observation) -> tuple[str, ...]:
    """The partial gaps of a determined row: those it records, and those its values show."""
    if not o.determined:
        return ()
    stored = o.attributes.get("gaps")
    recorded = [] if stored is None else [str(g) for g in stored] if isinstance(stored, list) else [str(stored)]
    properties = {g.partition(": ")[0] for g in recorded}
    return (*recorded, *(g for g in _derived(o) if g.partition(": ")[0] not in properties))


def truncated_list(gap: str) -> str | None:
    """The KEXINIT list a partial gap "kexinit: <list> list truncated at <n> names" of an SSH server speaks of."""
    prop, _, reason = gap.partition(": ")
    name, sep, _ = reason.partition(" list truncated at ")
    return name if prop == "kexinit" and sep and name and " " not in name else None


def proves(o: Observation) -> bool:
    """Whether a determined row holds what its control needs; a row from an older or damaged database may not."""
    attrs = o.attributes
    if o.kind is AssetKind.CERTIFICATE:
        key, signature = mapping(attrs, "public_key"), mapping(attrs, "signature_algorithm")
        return (text(attrs, "not_after") is not None and key is not None and text(key, "algorithm") is not None
                and signature is not None and text(signature, "name") is not None)
    if o.kind is AssetKind.PROTOCOL:
        return text(attrs, "version") is not None
    if o.kind is AssetKind.TLS_GROUP:
        return text(attrs, "pqc") in ("none", "hybrid", "pure")
    if o.kind is AssetKind.SSH_SERVER:
        return text(attrs, "protocol_version") is not None
    if o.kind is AssetKind.SSH_ALGORITHM:
        return text(attrs, "name") is not None and texts(attrs, "roles") is not None
    if o.kind is AssetKind.SSH_HOST_KEY:
        return text(attrs, "algorithm") is not None and text(attrs, "fingerprint_sha256") is not None
    if o.kind is AssetKind.DKIM_KEY:
        return text(attrs, "algorithm") is not None and flag(attrs, "revoked") is not None
    if o.kind in (AssetKind.DNSSEC_ZONE, AssetKind.MAIL_POLICY, AssetKind.DANE):
        present = flag(attrs, "present")
        if present is None:
            return False
        if present and o.kind is AssetKind.DANE:
            return bool(mappings(attrs, "records"))
        if present and o.kind is AssetKind.MAIL_POLICY and policy(o) == "mta-sts":
            sts = mapping(attrs, "sts_policy") or {}
            return text(sts, "mode") is not None and ("mx" not in sts or texts(sts, "mx") is not None)
        if present and o.kind is AssetKind.MAIL_POLICY and policy(o) == "dmarc":
            rule = attrs.get("dmarc_policy", 0)  # None: a record without p=
            return rule is None or isinstance(rule, str)
    return True
