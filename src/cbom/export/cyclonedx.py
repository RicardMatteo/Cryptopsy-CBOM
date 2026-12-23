"""CycloneDX 1.6 export: the CBOM is derived from observations, never the reverse."""
import json
import re
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import datetime
from decimal import Decimal
from uuid import UUID

from cyclonedx.model import Property
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.component_evidence import (
    AnalysisTechnique, ComponentEvidence, Identity, IdentityField, Method as EvidenceMethod, Occurrence)
from cyclonedx.model.crypto import (
    AlgorithmProperties, CertificateProperties, CryptoAssetType, CryptoPrimitive, CryptoProperties,
    ProtocolProperties, ProtocolPropertiesCipherSuite, ProtocolPropertiesType,
    RelatedCryptoMaterialProperties, RelatedCryptoMaterialType)
from cyclonedx.output.json import JsonV1Dot6

from cbom import __version__
from cbom.core.model import AssetKind, Confidence, Method, Observation
from cbom.core.store import RunInfo, RunState, RunStatus
from cbom.export.text import printable
from cbom.export.validate import validate_cbom

PREFIX = "cbom:"

CONFIDENCE_SCORE = {Confidence.HIGH: Decimal("1.0"), Confidence.MEDIUM: Decimal("0.6"),
                    Confidence.LOW: Decimal("0.3")}
TECHNIQUE = {Method.DETECTED: AnalysisTechnique.DYNAMIC_ANALYSIS,
             Method.DECLARED: AnalysisTechnique.ATTESTATION,
             Method.INFERRED: AnalysisTechnique.OTHER}

_RANK = {Confidence.HIGH: 2, Confidence.MEDIUM: 1, Confidence.LOW: 0}

ComponentBuilder = Callable[[Observation], list[Component]]


def _prop(name: str, value: str) -> Property:
    return Property(name=PREFIX + name, value=printable(value))


def _primary(group: Sequence[Observation]) -> Observation:
    """Most confident observation, then most recent; ties broken deterministically."""
    return max(group, key=lambda o: (_RANK[o.confidence], o.observed_at, o.source, o.target,
                                     o.method.value, sorted(o.attributes)))


def _mail_policy(obs: Observation) -> list[Component]:
    attrs = obs.attributes
    comp = Component(
        type=ComponentType.CRYPTOGRAPHIC_ASSET, name=f"{attrs['policy'].upper()} {attrs['domain']}",
        bom_ref=obs.key,
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.PROTOCOL,
            protocol_properties=ProtocolProperties(type=ProtocolPropertiesType.OTHER)))
    comp.properties.add(_prop("mail:present", "true" if attrs.get("present") else "false"))
    for record in attrs.get("records", []):
        comp.properties.add(_prop("mail:record", record))
    if attrs.get("dmarc_policy") is not None:
        comp.properties.add(_prop("dmarc:policy", attrs["dmarc_policy"]))
    if attrs["policy"] == "mta-sts" and attrs.get("present"):
        sts = attrs.get("sts_policy")
        if sts is not None:
            comp.properties.add(_prop("mtasts:mode", sts["mode"]))
            for mx in sts.get("mx", []):
                comp.properties.add(_prop("mtasts:mx", mx))
            if sts.get("max_age") is not None:
                comp.properties.add(_prop("mtasts:max_age", str(sts["max_age"])))
        else:
            # No policy fetched: the mode is unknown, never reported as absent.
            comp.properties.add(_prop("mtasts:mode", "undetermined"))
            comp.properties.add(_prop("mtasts:mode_reason", attrs.get("sts_policy_reason") or "unknown"))
    return [comp]


# One "type=value" of an RFC 4514 string; a separator inside a value is escaped and does not end it.
_SUBJECT_ATTRIBUTE = re.compile(r"([^=,+]+)=((?:\\.|[^\\,+])*)(?:[,+]|$)", re.DOTALL)
_SUBJECT_ESCAPE = re.compile(r"\\([0-9A-Fa-f]{2}|.)", re.DOTALL)


def _cn_of(subject: str) -> str | None:
    """Unescaped CN of a subject string, None when it has none."""
    for name, value in _SUBJECT_ATTRIBUTE.findall(subject):
        if name == "CN":
            return _SUBJECT_ESCAPE.sub(lambda m: chr(int(m[1], 16)) if len(m[1]) == 2 else m[1], value)
    return None


def _certificate_label(attrs: dict) -> str | None:
    """CN, else first SAN. Older databases have no `common_name`: it is then read from the subject text."""
    cn = attrs["common_name"] if "common_name" in attrs else _cn_of(attrs["subject"])
    return cn or next(iter(attrs.get("san_dns", [])), None)


def _certificate_name(obs: Observation) -> str:
    return _certificate_label(obs.attributes) or f"certificate {obs.key.rpartition(':')[2][:8]}"


def _key_label(owner: Observation) -> str:
    """Suffix telling public keys of the same type apart: name of the cert carrying it, else a fingerprint prefix."""
    return _certificate_label(owner.attributes) or f"key {owner.attributes['public_key']['spki_sha256'][:8]}"


def _key_owners(primaries: Sequence[Observation]) -> dict[str, Observation]:
    """Per public key, the certificate that names it: leaf first, then by subject and key, order-independent."""
    owners: dict[str, Observation] = {}
    for obs in primaries:
        if obs.kind is not AssetKind.CERTIFICATE or not obs.determined:
            continue
        ref = f"key:sha256:{obs.attributes['public_key']['spki_sha256']}"
        rank = lambda o: (o.attributes["position"] != "leaf", str(o.attributes["subject"]), o.key)  # noqa: E731
        if ref not in owners or rank(obs) < rank(owners[ref]):
            owners[ref] = obs
    return owners


def _certificate(obs: Observation) -> list[Component]:
    attrs = obs.attributes
    sig, pub = attrs["signature_algorithm"], attrs["public_key"]
    # RSASSA-PSS has one OID for every hash: without it, two different algorithms would share a component.
    sig_ref = f"algo:{sig['oid']}:{sig['hash']}" if sig.get("hash") else f"algo:{sig['oid']}"
    key_ref = f"key:sha256:{pub['spki_sha256']}"
    cert = Component(
        type=ComponentType.CRYPTOGRAPHIC_ASSET, name=_certificate_name(obs), bom_ref=obs.key,
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.CERTIFICATE,
            certificate_properties=CertificateProperties(
                subject_name=printable(attrs["subject"]), issuer_name=printable(attrs["issuer"]),
                not_valid_before=datetime.fromisoformat(attrs["not_before"]),
                not_valid_after=datetime.fromisoformat(attrs["not_after"]),
                certificate_format="X.509",
                signature_algorithm_ref=BomRef(sig_ref), subject_public_key_ref=BomRef(key_ref))))
    for name in attrs.get("san_dns", []):
        cert.properties.add(_prop("cert:san", name))
    cert.properties.add(_prop("cert:serial", attrs["serial"]))
    cert.properties.add(_prop("cert:position", attrs["position"]))
    algorithm = Component(
        type=ComponentType.CRYPTOGRAPHIC_ASSET, name=sig["name"], bom_ref=sig_ref,
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.ALGORITHM, oid=sig["oid"],
            algorithm_properties=AlgorithmProperties(primitive=CryptoPrimitive.SIGNATURE)))
    key = Component(
        type=ComponentType.CRYPTOGRAPHIC_ASSET, name=f"{pub['algorithm']}-{pub['size']}", bom_ref=key_ref,
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
            related_crypto_material_properties=RelatedCryptoMaterialProperties(
                type=RelatedCryptoMaterialType.PUBLIC_KEY, size=pub["size"])))
    if pub.get("curve"):
        key.properties.add(_prop("key:curve", pub["curve"]))
    return [cert, algorithm, key]


def _protocol(obs: Observation) -> list[Component]:
    attrs = obs.attributes
    # No IANA identifiers: the TLS scanner does not provide the codes.
    comp = Component(
        type=ComponentType.CRYPTOGRAPHIC_ASSET, name=f"{attrs['version']} {attrs['endpoint']}",
        bom_ref=obs.key,
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.PROTOCOL,
            protocol_properties=ProtocolProperties(
                type=ProtocolPropertiesType.TLS, version=attrs["version"],
                cipher_suites=[ProtocolPropertiesCipherSuite(name=cs["name"])
                               for cs in attrs.get("cipher_suites", [])])))
    if attrs.get("starttls"):
        comp.properties.add(_prop("tls:starttls", attrs["starttls"]))
    if attrs.get("address"):
        comp.properties.add(_prop("tls:address", attrs["address"]))
    for suite in attrs.get("cipher_suites", []):
        if "dh_size" in suite:
            size = "too-short" if suite["dh_size"] is None else suite["dh_size"]
            comp.properties.add(_prop("tls:dh_size", f"{suite['name']} {size}"))
    return [comp]


def _starttls(obs: Observation) -> list[Component]:
    attrs = obs.attributes
    comp = Component(
        type=ComponentType.CRYPTOGRAPHIC_ASSET, name=f"STARTTLS {attrs['endpoint']}", bom_ref=obs.key,
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.PROTOCOL,
            protocol_properties=ProtocolProperties(type=ProtocolPropertiesType.TLS)))
    comp.properties.add(_prop("starttls:present", "true" if attrs.get("present") else "false"))
    if attrs.get("address"):
        comp.properties.add(_prop("tls:address", attrs["address"]))
    return [comp]


def _tls_group(obs: Observation) -> list[Component]:
    attrs = obs.attributes
    pqc = attrs["pqc"]
    primitive = CryptoPrimitive.KEM if pqc in ("hybrid", "pure") else CryptoPrimitive.KEY_AGREE
    comp = Component(
        type=ComponentType.CRYPTOGRAPHIC_ASSET, name=attrs["group"], bom_ref=obs.key,
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.ALGORITHM,
            algorithm_properties=AlgorithmProperties(primitive=primitive)))
    comp.properties.add(_prop("pqc", pqc))
    comp.properties.add(_prop("tls:group_type", attrs["group_type"]))
    return [comp]


def _dnssec_zone(obs: Observation) -> list[Component]:
    attrs = obs.attributes
    comp = Component(
        type=ComponentType.CRYPTOGRAPHIC_ASSET, name=f"DNSSEC {attrs['domain']}", bom_ref=obs.key,
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.PROTOCOL,
            protocol_properties=ProtocolProperties(type=ProtocolPropertiesType.OTHER)))
    comp.properties.add(_prop("dnssec:present", "true" if attrs.get("present") else "false"))
    ds_records = attrs.get("ds_records")
    # A failed DS lookup is not an absent DS: keep the three states apart.
    status = "undetermined" if ds_records is None else "present" if ds_records else "absent"
    comp.properties.add(_prop("dnssec:ds_status", status))
    for record in ds_records or []:
        comp.properties.add(_prop("dnssec:ds", record))
    return [comp]


def _dnssec_key(obs: Observation) -> list[Component]:
    attrs = obs.attributes
    algo_ref = f"dnssec-alg:{attrs['algorithm']}"
    key = Component(
        type=ComponentType.CRYPTOGRAPHIC_ASSET,
        name=f"DNSKEY {attrs['domain']} {attrs['role']} {attrs['key_tag']}", bom_ref=obs.key,
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
            related_crypto_material_properties=RelatedCryptoMaterialProperties(
                type=RelatedCryptoMaterialType.PUBLIC_KEY, size=attrs.get("size"),
                algorithm_ref=BomRef(algo_ref))))
    key.properties.add(_prop("dnssec:key_tag", str(attrs["key_tag"])))
    key.properties.add(_prop("dnssec:role", attrs["role"]))
    key.properties.add(_prop("dnssec:flags", str(attrs["flags"])))
    algorithm = Component(
        type=ComponentType.CRYPTOGRAPHIC_ASSET, name=attrs["algorithm_name"], bom_ref=algo_ref,
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.ALGORITHM,
            algorithm_properties=AlgorithmProperties(primitive=CryptoPrimitive.SIGNATURE)))
    algorithm.properties.add(_prop("dnssec:algorithm", str(attrs["algorithm"])))
    return [key, algorithm]


def _dkim_key(obs: Observation) -> list[Component]:
    attrs = obs.attributes
    comp = Component(
        type=ComponentType.CRYPTOGRAPHIC_ASSET,
        name=f"DKIM {attrs['selector']}._domainkey.{attrs['domain']}", bom_ref=obs.key,
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
            related_crypto_material_properties=RelatedCryptoMaterialProperties(
                type=RelatedCryptoMaterialType.PUBLIC_KEY, size=attrs.get("size"))))
    comp.properties.add(_prop("dkim:selector", attrs["selector"]))
    comp.properties.add(_prop("dkim:revoked", "true" if attrs.get("revoked") else "false"))
    comp.properties.add(_prop("key:algorithm", attrs["algorithm"]))
    if attrs.get("cname") is not None:
        comp.properties.add(_prop("dkim:cname", attrs["cname"]))
    return [comp]


TLSA_USAGE = {0: "PKIX-TA", 1: "PKIX-EE", 2: "DANE-TA", 3: "DANE-EE"}
TLSA_SELECTOR = {0: "Cert", 1: "SPKI"}
TLSA_MATCHING = {0: "Full", 1: "SHA2-256", 2: "SHA2-512"}


def _dane(obs: Observation) -> list[Component]:
    attrs = obs.attributes
    comp = Component(
        type=ComponentType.CRYPTOGRAPHIC_ASSET, name=f"DANE {attrs['name']}", bom_ref=obs.key,
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.PROTOCOL,
            protocol_properties=ProtocolProperties(type=ProtocolPropertiesType.OTHER)))
    comp.properties.add(_prop("dane:present", "true" if attrs.get("present") else "false"))
    for rec in attrs.get("records", []):
        usage = TLSA_USAGE.get(rec["usage"], str(rec["usage"]))
        selector = TLSA_SELECTOR.get(rec["selector"], str(rec["selector"]))
        matching = TLSA_MATCHING.get(rec["matching_type"], str(rec["matching_type"]))
        comp.properties.add(_prop("dane:tlsa", f"{usage} {selector} {matching} {rec['data']}"))
    if attrs.get("dnssec") is not None:
        comp.properties.add(_prop("dane:dnssec", attrs["dnssec"]))
    if attrs.get("zone") is not None:
        comp.properties.add(_prop("dane:zone", attrs["zone"]))
    return [comp]


_SSH_AEAD = {"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
             "AEAD_AES_128_GCM", "AEAD_AES_256_GCM"}
_SSH_KEXINIT_ROLES = (("kex", "kex"), ("host_key", "host-key"), ("ciphers_c2s", "cipher"),
                      ("ciphers_s2c", "cipher"), ("macs_c2s", "mac"), ("macs_s2c", "mac"))


def _ssh_server(obs: Observation) -> list[Component]:
    attrs = obs.attributes
    kexinit = attrs.get("kexinit", {})
    pseudo = set(attrs.get("extensions", []))
    prefix = obs.key.removeprefix("ssh-server:")
    names = {name for list_name, role in _SSH_KEXINIT_ROLES for name in kexinit.get(list_name, [])
             if not (role == "kex" and name in pseudo)}
    comp = Component(
        type=ComponentType.CRYPTOGRAPHIC_ASSET, name=f"SSH {attrs['endpoint']}", bom_ref=obs.key,
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.PROTOCOL,
            protocol_properties=ProtocolProperties(
                type=ProtocolPropertiesType.SSH, version=attrs["protocol_version"],
                crypto_refs=[BomRef(f"ssh-alg:{prefix}:{name}") for name in sorted(names)])))
    for prop, value in (("software", attrs.get("software")), ("banner", attrs.get("banner")),
                        ("address", attrs.get("address"))):
        if value:
            comp.properties.add(_prop(f"ssh:{prop}", value))
    compression = dict.fromkeys(kexinit.get("compression_c2s", []) + kexinit.get("compression_s2c", []))
    for name in compression:
        comp.properties.add(_prop("ssh:compression", name))
    for name in attrs.get("extensions", []):
        comp.properties.add(_prop("ssh:extension", name))
    return [comp]


def _ssh_primitive(attrs: dict) -> CryptoPrimitive:
    roles, name = attrs["roles"], attrs["name"]
    if "kex" in roles:
        return CryptoPrimitive.KEM if attrs.get("pqc") == "hybrid" else CryptoPrimitive.KEY_AGREE
    if "host-key" in roles:
        return CryptoPrimitive.SIGNATURE
    if "cipher" in roles:
        if name in _SSH_AEAD:
            return CryptoPrimitive.AE
        if name.startswith("arcfour"):
            return CryptoPrimitive.STREAM_CIPHER
        return CryptoPrimitive.OTHER if name == "none" else CryptoPrimitive.BLOCK_CIPHER
    return CryptoPrimitive.MAC


def _ssh_algorithm(obs: Observation) -> list[Component]:
    attrs = obs.attributes
    comp = Component(
        type=ComponentType.CRYPTOGRAPHIC_ASSET, name=attrs["name"], bom_ref=obs.key,
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.ALGORITHM,
            algorithm_properties=AlgorithmProperties(primitive=_ssh_primitive(attrs))))
    for role in attrs["roles"]:
        comp.properties.add(_prop("ssh:role", role))
    for direction in attrs.get("directions", []):
        comp.properties.add(_prop("ssh:direction", direction))
    if "pqc" in attrs:
        comp.properties.add(_prop("pqc", attrs["pqc"]))
    return [comp]


def _ssh_host_key(obs: Observation) -> list[Component]:
    attrs = obs.attributes
    detail = attrs.get("size") if attrs.get("size") is not None else attrs.get("curve")
    label = f"{attrs['algorithm']}-{detail}" if detail is not None else attrs["algorithm"]
    algorithm_ref = obs.key.replace("ssh-hostkey:", "ssh-alg:", 1)
    comp = Component(
        type=ComponentType.CRYPTOGRAPHIC_ASSET, name=f"{label} ({attrs['fingerprint_sha256']})", bom_ref=obs.key,
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
            related_crypto_material_properties=RelatedCryptoMaterialProperties(
                type=RelatedCryptoMaterialType.PUBLIC_KEY, size=attrs.get("size"),
                algorithm_ref=BomRef(algorithm_ref))))
    comp.properties.add(_prop("ssh:fingerprint_sha256", attrs["fingerprint_sha256"]))
    comp.properties.add(_prop("key:algorithm", attrs["algorithm"]))
    if attrs.get("curve") is not None:
        comp.properties.add(_prop("ssh:curve", attrs["curve"]))
    for name, value in (attrs.get("certificate") or {}).items():
        if isinstance(value, list):
            for item in value:
                comp.properties.add(_prop(f"ssh:cert:{name.removesuffix('s')}", str(item)))
        elif isinstance(value, dict):
            continue
        elif value is not None:
            comp.properties.add(_prop(f"ssh:cert:{name}", str(value)))
    return [comp]


_UNDETERMINED_ASSET: dict[AssetKind, CryptoAssetType] = {
    AssetKind.CERTIFICATE: CryptoAssetType.CERTIFICATE,
    AssetKind.TLS_GROUP: CryptoAssetType.ALGORITHM,
    AssetKind.DKIM_KEY: CryptoAssetType.RELATED_CRYPTO_MATERIAL,
    AssetKind.SSH_ALGORITHM: CryptoAssetType.ALGORITHM,
    AssetKind.SSH_HOST_KEY: CryptoAssetType.RELATED_CRYPTO_MATERIAL,
}


def _undetermined(obs: Observation) -> list[Component]:
    if obs.kind is AssetKind.SERVICE:
        # A service we could not reach is not a crypto asset: CycloneDX 1.6 has no service
        # component type, and nothing is known about its protocol. Emit a plain application
        # component, explicitly tagged cbom:asset=service, so no tool counts it as a protocol.
        comp = Component(type=ComponentType.APPLICATION, name=obs.target, bom_ref=obs.key)
        comp.properties.add(_prop("asset", "service"))
        return [comp]
    if obs.kind is AssetKind.COLLECTOR_ERROR:
        # A collector crash is not a reachability gap: name the collector, keep it out of crypto assets.
        comp = Component(type=ComponentType.APPLICATION, name=f"{obs.source} on {obs.target}",
                         bom_ref=obs.key)
        comp.properties.add(_prop("asset", "collector-error"))
        return [comp]
    if obs.kind in _UNDETERMINED_ASSET:
        crypto = CryptoProperties(asset_type=_UNDETERMINED_ASSET[obs.kind])
    else:
        crypto = CryptoProperties(
            asset_type=CryptoAssetType.PROTOCOL,
            protocol_properties=ProtocolProperties(type=ProtocolPropertiesType.UNKNOWN))
    comp = Component(type=ComponentType.CRYPTOGRAPHIC_ASSET, name=obs.key, bom_ref=obs.key,
                     crypto_properties=crypto)
    if obs.kind is AssetKind.PROTOCOL and obs.attributes.get("address"):
        comp.properties.add(_prop("tls:address", obs.attributes["address"]))
    # Records that contradict each other are the finding.
    record_property = {AssetKind.MAIL_POLICY: "mail:record", AssetKind.DKIM_KEY: "dkim:record"}.get(obs.kind)
    if record_property:
        for record in obs.attributes.get("records", []):
            comp.properties.add(_prop(record_property, record))
    return [comp]


BUILDERS: dict[AssetKind, ComponentBuilder] = {
    AssetKind.MAIL_POLICY: _mail_policy,
    AssetKind.CERTIFICATE: _certificate,
    AssetKind.PROTOCOL: _protocol,
    AssetKind.STARTTLS: _starttls,
    AssetKind.TLS_GROUP: _tls_group,
    AssetKind.DNSSEC_ZONE: _dnssec_zone,
    AssetKind.DNSSEC_KEY: _dnssec_key,
    AssetKind.DKIM_KEY: _dkim_key,
    AssetKind.DANE: _dane,
    AssetKind.SSH_SERVER: _ssh_server,
    AssetKind.SSH_ALGORITHM: _ssh_algorithm,
    AssetKind.SSH_HOST_KEY: _ssh_host_key,
}


def _decorate(comp: Component, primary: Observation, evidence: Sequence[Observation]) -> None:
    # An undetermined observation is a gap, not a finding: never report it with certainty.
    confidence = primary.confidence if primary.determined else Confidence.LOW
    score = CONFIDENCE_SCORE[confidence]
    comp.evidence = ComponentEvidence(
        identity=[Identity(
            field=IdentityField.NAME, confidence=score,
            methods=[EvidenceMethod(technique=TECHNIQUE[primary.method], confidence=score)])],
        occurrences=[Occurrence(location=t) for t in sorted({o.target for o in evidence})])
    comp.properties.add(_prop("status", "determined" if primary.determined else "undetermined"))
    if not primary.determined:
        comp.properties.add(_prop("undetermined_reason", str(primary.attributes.get("reason", ""))))
        if primary.attributes.get("detail"):
            comp.properties.add(_prop("undetermined_detail", str(primary.attributes["detail"])))
    # Every gap of the merged observations, as the summary counts them; not on the algorithm or key derived from them.
    for gap in {gap for o in evidence if o.key == comp.bom_ref.value for gap in o.partial_gaps}:
        comp.properties.add(_prop("partial_gap", gap))
    comp.properties.add(_prop("provenance:method", primary.method.value))
    comp.properties.add(_prop("provenance:confidence", confidence.value))
    for source in sorted({o.source for o in evidence}):
        comp.properties.add(_prop("provenance:source", source))
    comp.properties.add(_prop("provenance:observed_at",
                              max(o.observed_at for o in evidence).isoformat()))


def _not_scanned(target: str) -> Component:
    """Gap for a planned target the run never finished: nothing was observed, so no provenance is claimed."""
    comp = Component(type=ComponentType.APPLICATION, name=target, bom_ref=f"not-scanned:{target}")
    comp.properties.add(_prop("asset", "not-scanned"))
    comp.properties.add(_prop("status", "undetermined"))
    comp.properties.add(_prop("undetermined_reason", "scan not finished: this target was not completed"))
    return comp


def _build(primary: Observation) -> list[Component] | None:
    """The components of an observation; None for a row of an older or damaged database that lacks a value they
    need, or holds one of another type."""
    builder = BUILDERS[primary.kind] if primary.determined else _undetermined
    try:
        components = builder(primary)
        for comp in components:
            hash(comp)  # the library accepts any value, and only fails when it stores the component
    except (KeyError, TypeError, ValueError, AttributeError):
        return None
    return components


def build_bom(observations: Sequence[Observation], run: RunInfo,
              state: RunState = RunState(RunStatus.UNKNOWN)) -> Bom:
    groups: dict[str, list[Observation]] = {}
    for obs in observations:
        groups.setdefault(obs.key, []).append(obs)

    components: dict[str, Component] = {}
    evidence_obs: dict[str, list[Observation]] = {}
    for key, group in groups.items():
        built = _build(_primary(group))
        if built is None:  # as in the report: a gap, which does not cost the rest of the inventory
            group = groups[key] = [replace(o, determined=False, attributes={
                "reason": "stored observation could not be read"}) for o in group]
            built = _undetermined(_primary(group))
        for comp in built:
            ref = comp.bom_ref.value
            components.setdefault(ref, comp)
            evidence_obs.setdefault(ref, []).extend(group)

    # Serial number and timestamp derive from the run so re-exports are byte-identical.
    bom = Bom(serial_number=UUID(run.run_id))
    bom.metadata.timestamp = run.started_at
    bom.metadata.tools.components.add(
        Component(type=ComponentType.APPLICATION, name="cbom", version=__version__))
    bom.metadata.properties.add(_prop("run_id", run.run_id))
    bom.metadata.properties.add(_prop("run_status", state.status.value))
    owners = _key_owners([_primary(g) for g in groups.values()])
    for ref, owner in owners.items():
        components[ref].name = f"{components[ref].name} ({_key_label(owner)})"
    for ref, comp in components.items():
        evidence = evidence_obs[ref]
        _decorate(comp, _primary(evidence), evidence)
        comp.name = printable(comp.name)
        bom.components.add(comp)
    for target in state.missing:
        bom.components.add(_not_scanned(target))
    return bom


def to_json(bom: Bom) -> str:
    doc = json.loads(JsonV1Dot6(bom).output_as_string())
    # The library orders occurrences by an identity-derived key; make the order stable.
    for comp in doc.get("components", []):
        occurrences = comp.get("evidence", {}).get("occurrences")
        if occurrences:
            occurrences.sort(key=lambda o: o["location"])
    text = json.dumps(doc)
    validate_cbom(text)
    return text
