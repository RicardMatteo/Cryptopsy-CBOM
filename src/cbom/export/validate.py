"""Validation of a serialized CBOM against the official CycloneDX 1.6 JSON schema."""
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator


class CbomValidationError(Exception):
    """The document does not conform to the CycloneDX 1.6 schema."""


def validate_cbom(json_text: str) -> None:
    error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json_text)
    if error is not None:
        raise CbomValidationError(str(error))
