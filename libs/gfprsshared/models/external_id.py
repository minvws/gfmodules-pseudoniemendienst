import re
from typing import Annotated, Any, Self

from pydantic import BeforeValidator, GetCoreSchemaHandler
from pydantic.json_schema import JsonSchemaValue
from pydantic_core import PydanticCustomError, core_schema

from gfprsshared.models.identifier_type import IdentifierType
from gfprsshared.models.oin import Oin

_URA_PATTERN = re.compile(r"^\d{1,8}$", re.ASCII)
_KVK_PATTERN = re.compile(r"^\d{8}$", re.ASCII)

EXTERNAL_ID_PATTERN = r"^(oin|ura|kvk):.+$"
EXTERNAL_ID_EXAMPLES = ["oin:00000099000000001000", "ura:12345678", "kvk:12345678"]
EXTERNAL_ID_DESCRIPTION = (
    "Organization identifier prefixed with its type: 'oin:' + 20-character OIN, "
    "'ura:' + URA number of at most 8 digits (left-padded with zeros) or 'kvk:' + 8-digit KVK number."
)


def _normalize(identifier_type: IdentifierType, identifier: str) -> str:
    match identifier_type:
        case IdentifierType.OIN:
            return Oin(identifier).value
        case IdentifierType.URA:
            if not _URA_PATTERN.match(identifier):
                raise ValueError(
                    f"Invalid URA number {identifier!r}. Expected 8 digits or less."
                )
            return identifier.zfill(8)
        case IdentifierType.KVK:
            if not _KVK_PATTERN.match(identifier):
                raise ValueError(
                    f"Invalid KVK number {identifier!r}. Expected 8 digits."
                )
            return identifier


class ExternalId:
    """
    Organization identifier that carries its type as a prefix: `<type>:<identifier>`, for example
    `oin:00000099000000001000`, `ura:12345678` or `kvk:12345678`. A URA shorter than 8 digits is left-padded with
    zeros.
    """

    type: IdentifierType
    identifier: str

    _ERROR_TYPE = "invalid_external_id"
    _ERROR_MESSAGE = "Invalid external id"

    def __init__(self, value: Any) -> None:
        if isinstance(value, ExternalId):
            value = value.value

        if not isinstance(value, str):
            raise TypeError(f"External id must be a string, got {type(value).__name__}")

        prefix, separator, identifier = value.partition(":")
        if not separator:
            raise ValueError(
                f"Invalid external id {value!r}. Expected <type>:<identifier>"
            )

        try:
            self.type = IdentifierType(prefix)
        except ValueError:
            allowed = ", ".join(IdentifierType)
            raise ValueError(
                f"Unknown external id type {prefix!r}. Expected one of: {allowed}"
            ) from None

        self.identifier = _normalize(self.type, identifier)

    @classmethod
    def with_oin_fallback(cls, value: "ExternalId | Oin | str") -> Self:
        """
        Parses the value, treating an Oin or a value without a type prefix as an OIN: the identifiers were OIN-only
        before (gfmodules-coordination-private#1218).
        """
        if isinstance(value, Oin):
            value = f"{IdentifierType.OIN}:{value.value}"
        elif isinstance(value, str) and ":" not in value:
            value = f"{IdentifierType.OIN}:{value}"
        return cls(value)

    @property
    def value(self) -> str:
        return f"{self.type}:{self.identifier}"

    @property
    def key_identifier(self) -> str:
        """
        The organization part of key derivation input: the bare OIN, as for the keys that existed before external
        ids, and <type>:<identifier> for the other types, so that a URA and a KVK with the same number never share a
        key.
        """
        if self.type == IdentifierType.OIN:
            return self.identifier
        return self.value

    def __str__(self) -> str:
        return self.value

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.value})"

    def __eq__(self, other: object) -> bool:
        if isinstance(other, ExternalId):
            return self.value == other.value
        return False

    def __hash__(self) -> int:
        return hash(self.value)

    @classmethod
    def __get_pydantic_core_schema__(
        cls, _source_type: Any, _handler: GetCoreSchemaHandler
    ) -> core_schema.CoreSchema:
        return core_schema.no_info_plain_validator_function(
            cls._pydantic_validate,
            serialization=core_schema.to_string_ser_schema(),
        )

    @classmethod
    def _pydantic_validate(cls, value: Any) -> Self:
        if isinstance(value, cls):
            return value
        try:
            return cls(value)
        except (ValueError, TypeError) as e:
            raise PydanticCustomError(
                cls._ERROR_TYPE,
                "{message}. Format: oin:<oin>, ura:<ura> or kvk:<kvk>: {error}",
                {"message": cls._ERROR_MESSAGE, "error": str(e)},
            ) from e

    @classmethod
    def __get_pydantic_json_schema__(
        cls, _schema: core_schema.CoreSchema, _handler: Any
    ) -> JsonSchemaValue:
        return {
            "type": "string",
            "pattern": EXTERNAL_ID_PATTERN,
            "examples": EXTERNAL_ID_EXAMPLES,
            "description": EXTERNAL_ID_DESCRIPTION,
        }


class RecipientOrganization(ExternalId):
    """The organization a pseudonym or personal id is exchanged to, as given in a request: always with its type."""

    _ERROR_TYPE = "invalid_recipient_organization"
    _ERROR_MESSAGE = "Invalid recipient organization"


def _default_to_oin(value: Any) -> Any:
    if isinstance(value, str) and ":" not in value:
        return f"{IdentifierType.OIN}:{value}"
    return value


# An ExternalId field that treats a value without a type as an OIN: the gateway passes the represented organization
# (x-gf-sub) as the client sent it (gfmodules-coordination-private#1200).
OinFallbackExternalId = Annotated[ExternalId, BeforeValidator(_default_to_oin)]
