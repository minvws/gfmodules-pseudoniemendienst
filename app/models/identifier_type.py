from enum import StrEnum


class IdentifierType(StrEnum):
    """
    The type of an organization identifier, used as the prefix of an external id (`<type>:<identifier>`).
    """

    OIN = "oin"
    URA = "ura"
    KVK = "kvk"
