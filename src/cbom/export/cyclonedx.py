"""CycloneDX 1.6 export: the CBOM is derived from observations, never the reverse."""
from collections.abc import Callable, Sequence
from decimal import Decimal

from cyclonedx.model import Property
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.component_evidence import (
    AnalysisTechnique, ComponentEvidence, Identity, IdentityField, Method as EvidenceMethod, Occurrence)
from cyclonedx.model.crypto import (
    CryptoAssetType, CryptoProperties, ProtocolProperties, ProtocolPropertiesType)
from cyclonedx.output.json import JsonV1Dot6

from cbom import __version__
from cbom.core.model import AssetKind, Confidence, Method, Observation
from cbom.core.store import RunInfo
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
    return Property(name=PREFIX + name, value=value)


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
    return [comp]


def _undetermined(obs: Observation) -> list[Component]:
    if obs.kind is AssetKind.CERTIFICATE:
        crypto = CryptoProperties(asset_type=CryptoAssetType.CERTIFICATE)
    else:
        crypto = CryptoProperties(
            asset_type=CryptoAssetType.PROTOCOL,
            protocol_properties=ProtocolProperties(type=ProtocolPropertiesType.UNKNOWN))
    return [Component(type=ComponentType.CRYPTOGRAPHIC_ASSET, name=obs.key, bom_ref=obs.key,
                      crypto_properties=crypto)]


BUILDERS: dict[AssetKind, ComponentBuilder] = {
    AssetKind.MAIL_POLICY: _mail_policy,
}


def _decorate(comp: Component, primary: Observation, evidence: Sequence[Observation]) -> None:
    score = CONFIDENCE_SCORE[primary.confidence]
    comp.evidence = ComponentEvidence(
        identity=[Identity(
            field=IdentityField.NAME, confidence=score,
            methods=[EvidenceMethod(technique=TECHNIQUE[primary.method], confidence=score)])],
        occurrences=[Occurrence(location=t) for t in sorted({o.target for o in evidence})])
    comp.properties.add(_prop("status", "determined" if primary.determined else "undetermined"))
    if not primary.determined:
        comp.properties.add(_prop("undetermined_reason", str(primary.attributes.get("reason", ""))))
    comp.properties.add(_prop("provenance:method", primary.method.value))
    comp.properties.add(_prop("provenance:confidence", primary.confidence.value))
    for source in sorted({o.source for o in evidence}):
        comp.properties.add(_prop("provenance:source", source))
    comp.properties.add(_prop("provenance:observed_at",
                              max(o.observed_at for o in evidence).isoformat()))


def build_bom(observations: Sequence[Observation], run: RunInfo) -> Bom:
    groups: dict[str, list[Observation]] = {}
    for obs in observations:
        groups.setdefault(obs.key, []).append(obs)

    components: dict[str, Component] = {}
    evidence_obs: dict[str, list[Observation]] = {}
    for group in groups.values():
        primary = _primary(group)
        builder = BUILDERS[primary.kind] if primary.determined else _undetermined
        for comp in builder(primary):
            ref = comp.bom_ref.value
            components.setdefault(ref, comp)
            evidence_obs.setdefault(ref, []).extend(group)

    bom = Bom()
    bom.metadata.tools.components.add(
        Component(type=ComponentType.APPLICATION, name="cbom", version=__version__))
    bom.metadata.properties.add(_prop("run_id", run.run_id))
    for ref, comp in components.items():
        evidence = evidence_obs[ref]
        _decorate(comp, _primary(evidence), evidence)
        bom.components.add(comp)
    return bom


def to_json(bom: Bom) -> str:
    text = JsonV1Dot6(bom).output_as_string()
    validate_cbom(text)
    return text
