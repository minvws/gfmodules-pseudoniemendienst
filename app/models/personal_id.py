from typing import Literal

from app.enums.identifier_type import IdentifierType

BSN_LENGTH = 9

ValidationErrorKind = Literal["formaat", "lengte", "elfproef"]


class PersonalIdValidationError(ValueError):
    """
    A personal ID that does not validate. ``kind`` is the PRS-PSE-005
    ``validation_error`` value: the shape of the input (formaat), the number of
    digits (lengte) or the BSN check digit test (elfproef). The offending value
    is deliberately not part of the message, so it can never end up in a log.
    """

    def __init__(self, kind: ValidationErrorKind, message: str) -> None:
        super().__init__(message)
        self.kind: ValidationErrorKind = kind


def _validate_bsn(number: str) -> None:
    """A BSN is nine digits that satisfy the elfproef (Dutch 11-test)."""
    if not number.isdigit():
        raise PersonalIdValidationError("formaat", "BSN must consist of digits")
    if len(number) != BSN_LENGTH:
        raise PersonalIdValidationError("lengte", "BSN must be 9 digits")
    digits = [int(c) for c in number]
    weighted = sum(d * (BSN_LENGTH - i) for i, d in enumerate(digits[:-1]))
    if (weighted - digits[-1]) % 11 != 0:
        raise PersonalIdValidationError("elfproef", "BSN fails the elfproef")


def _parse_identifier_type(raw: str) -> IdentifierType:
    try:
        return IdentifierType(raw)
    except ValueError:
        allowed_types = ", ".join(sorted(member.value for member in IdentifierType))
        raise PersonalIdValidationError(
            "formaat", f"id_type must be one of: {allowed_types}"
        ) from None


class PersonalId:
    def __init__(
        self, country_code: str, id_type: IdentifierType, id_number: str
    ) -> None:
        if not country_code or len(country_code) != 2 or not country_code.isalpha():
            raise PersonalIdValidationError(
                "formaat", "country_code must be a 2-letter ISO country code"
            )

        if not isinstance(id_type, IdentifierType):
            raise TypeError("id_type must be an IdentifierType")

        id_number = id_number.strip()
        if id_type == IdentifierType.BSN:
            _validate_bsn(id_number)

        self.__country_code = country_code.upper()
        self.__id_type = id_type
        self.__id_number = id_number

    def __eq__(self, other: object) -> bool:
        """
        Compares two PersonalId instances for equality
        """
        if isinstance(other, self.__class__):
            return self.__dict__ == other.__dict__
        else:
            return False

    def as_str(self) -> str:
        """
        Returns the personal ID as a colon-separated string: "country_code:id_type:id_number"
        """
        return f"{self.__country_code}:{self.__id_type}:{self.__id_number}"

    def as_dict(self) -> dict[str, str]:
        """
        Returns the personal ID as a dictionary with keys: landCode, type, value
        """
        return {
            "landCode": self.__country_code,
            "type": self.__id_type.value,
            "value": self.__id_number,
        }

    def country_code(self) -> str:
        """
        Returns the country code of the personal ID
        """
        return self.__country_code

    def id_type(self) -> IdentifierType:
        """
        Returns the ID type of the personal ID
        """
        return self.__id_type

    def id_number(self) -> str:
        """
        Returns the ID number of the personal ID
        """
        return self.__id_number

    @classmethod
    def from_str(cls, s: str) -> "PersonalId":
        """
        Creates a PersonalId instance from a colon-separated string: "landCode:type:value"
        """
        parts = s.split(":")
        if len(parts) != 3:
            raise PersonalIdValidationError("formaat", "Invalid personal ID format")

        return PersonalId(parts[0], _parse_identifier_type(parts[1]), parts[2])

    @classmethod
    def from_dict(cls, d: dict[str, str]) -> "PersonalId":
        """
        Creates a PersonalId instance from a dictionary
        """
        try:
            return PersonalId(
                d["landCode"], _parse_identifier_type(d["type"]), d["value"]
            )
        except KeyError as e:
            raise PersonalIdValidationError(
                "formaat", f"Missing key in personal ID dictionary: {e}"
            )

    @classmethod
    def parse(cls, raw: str | dict[str, str]) -> "PersonalId":
        """
        Creates a PersonalId instance from either request form: the
        "landCode:type:value" string or the {landCode, type, value} dictionary
        """
        if isinstance(raw, str):
            return cls.from_str(raw)
        return cls.from_dict(raw)
