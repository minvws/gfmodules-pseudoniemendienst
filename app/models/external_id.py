import re
from typing import Any, Self

from app.models.identifier_type import IdentifierType
from app.models.oin import Oin

_URA_PATTERN = re.compile(r"^\d{1,8}$", re.ASCII)
_KVK_PATTERN = re.compile(r"^\d{8}$", re.ASCII)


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

    def __str__(self) -> str:
        return self.value

    def __repr__(self) -> str:
        return f"ExternalId({self.value})"

    def __eq__(self, other: object) -> bool:
        if isinstance(other, ExternalId):
            return self.value == other.value
        return False

    def __hash__(self) -> int:
        return hash(self.value)
