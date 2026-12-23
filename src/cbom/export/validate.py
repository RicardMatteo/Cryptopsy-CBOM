"""Validation of a serialized CBOM against the official CycloneDX 1.6 JSON schema."""
from collections.abc import Hashable, Iterator

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from jsonschema import Draft7Validator, ValidationError
from jsonschema.validators import extend

_MESSAGE_MAX = 200  # some messages quote the whole document


class CbomValidationError(Exception):
    """The document does not conform to the CycloneDX 1.6 schema."""


def _hashable(value) -> Hashable:
    """Equal for equal JSON values only: 1 and 1.0 are the same number, but true is not 1."""
    if isinstance(value, dict):
        return "object", frozenset((name, _hashable(item)) for name, item in value.items())
    if isinstance(value, list):
        return "array", tuple(map(_hashable, value))
    return ("boolean", value) if isinstance(value, bool) else value


def _unique_items(validator, unique: bool, instance, schema) -> Iterator[ValidationError]:
    if (unique and validator.is_type(instance, "array")
            and len(set(map(_hashable, instance))) != len(instance)):
        yield ValidationError("array has non-unique elements")


# jsonschema compares the items of an array of objects two by two: minutes for the components of a large scan.
_LinearValidator = extend(Draft7Validator, {"uniqueItems": _unique_items})


class _CbomValidator(JsonStrictValidator):
    @property
    def _validator(self):
        library = super()._validator
        return _LinearValidator(library.schema, registry=library._registry, format_checker=library.format_checker)


def validate_cbom(json_text: str) -> None:
    error = _CbomValidator(SchemaVersion.V1_6).validate_str(json_text)
    if error is not None:
        message = error.data.message
        if len(message) > _MESSAGE_MAX:
            message = f"{message[:_MESSAGE_MAX]}..."
        raise CbomValidationError(f"{error.data.json_path}: {message}")
