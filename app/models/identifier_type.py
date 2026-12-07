from enum import StrEnum
from typing import Protocol


class IdentifierType(StrEnum):
    """
    The type of an organization identifier, used as the prefix of an external id (`<type>:<identifier>`).
    """

    OIN = "oin"
    URA = "ura"
    KVK = "kvk"


class OrganizationIdentifier(Protocol):
    """
    An organization identifier with an explicit type: an Oin (always of type oin) or an ExternalId.
    """

    @property
    def type(self) -> IdentifierType: ...

    @property
    def identifier(self) -> str: ...


def key_identifier(organization: OrganizationIdentifier) -> str:
    """
    The organization part of key derivation input: the bare OIN, as for the keys that exist already, and
    <type>:<identifier> for the other types, so that a URA and a KVK with the same number never share a key.
    """
    if organization.type == IdentifierType.OIN:
        return organization.identifier
    return f"{organization.type}:{organization.identifier}"
