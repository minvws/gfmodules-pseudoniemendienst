import json

import pytest

from app.enums.identifier_type import IdentifierType
from app.models.personal_id import PersonalId, PersonalIdValidationError


@pytest.mark.parametrize("id_type", ["bsn", "Bsn", "bSn"])
@pytest.mark.parametrize("source", ["string", "dict"])
def test_personal_id_rejects_noncanonical_identifier_type(
    id_type: str, source: str
) -> None:
    raw: str | dict[str, str] = (
        f"NL:{id_type}:950000012"
        if source == "string"
        else {"landCode": "NL", "type": id_type, "value": "950000012"}
    )

    with pytest.raises(PersonalIdValidationError) as error:
        PersonalId.parse(raw)

    assert error.value.kind == "formaat"
    assert "950000012" not in str(error.value)


@pytest.mark.parametrize("source", ["string", "dict"])
def test_personal_id_accepts_canonical_identifier_type(source: str) -> None:
    if source == "string":
        personal_id = PersonalId.from_str("NL:BSN:950000012")
    else:
        personal_id = PersonalId.from_dict(
            {"landCode": "NL", "type": "BSN", "value": "950000012"}
        )

    assert personal_id.id_type() == "BSN"
    assert personal_id.as_str() == "NL:BSN:950000012"
    assert personal_id.as_dict() == {
        "landCode": "NL",
        "type": "BSN",
        "value": "950000012",
    }
    assert personal_id == PersonalId("NL", IdentifierType.BSN, "950000012")


@pytest.mark.parametrize("id_type", ["BSN", "bsn", "Bsn"])
def test_personal_id_constructor_requires_identifier_type(id_type: str) -> None:
    with pytest.raises(TypeError, match="id_type must be an IdentifierType"):
        PersonalId("NL", id_type, "950000012")  # type: ignore[arg-type]


def test_personal_id_uses_identifier_type_enum() -> None:
    personal_id = PersonalId("NL", IdentifierType.BSN, "950000012")
    id_type = personal_id.id_type()

    assert id_type is IdentifierType.BSN
    assert IdentifierType.BSN.value == "BSN"
    assert PersonalId("NL", id_type, "950000012").id_type() is id_type
    assert type(personal_id.as_dict()["type"]) is str
    assert json.loads(json.dumps(personal_id.as_dict())) == {
        "landCode": "NL",
        "type": "BSN",
        "value": "950000012",
    }


def test_personal_id() -> None:
    p = PersonalId("NL", IdentifierType.BSN, "950000012")
    assert p.country_code() == "NL"
    assert p.id_type() == "BSN"
    assert p.id_number() == "950000012"
    assert p.as_str() == "NL:BSN:950000012"
    assert p.as_dict() == {
        "landCode": "NL",
        "type": "BSN",
        "value": "950000012",
    }


def test_from_string() -> None:
    p = PersonalId.from_str("NL:BSN:950000012")
    assert p.country_code() == "NL"
    assert p.id_type() == "BSN"
    assert p.id_number() == "950000012"

    with pytest.raises(ValueError) as e:
        PersonalId.from_str("NL-BSN-950000012")

    assert "Invalid personal ID format" in str(e.value)


def test_invalid_country_code() -> None:
    with pytest.raises(ValueError) as e:
        PersonalId("NLD", IdentifierType.BSN, "950000012")
        assert "country_code must be a 2-letter ISO country code" in str(e.value)

    with pytest.raises(ValueError) as e:
        PersonalId("N1", IdentifierType.BSN, "950000012")
        assert "country_code must be a 2-letter ISO country code" in str(e.value)


@pytest.mark.parametrize(
    "raw",
    [
        "NL:invalid:950000012",
        {"landCode": "NL", "type": "invalid", "value": "950000012"},
    ],
)
def test_invalid_id_type(raw: str | dict[str, str]) -> None:
    with pytest.raises(PersonalIdValidationError) as e:
        PersonalId.parse(raw)

    assert e.value.kind == "formaat"
    assert str(e.value) == "id_type must be one of: BSN"


def test_from_dict() -> None:
    p = PersonalId.from_dict({"landCode": "NL", "type": "BSN", "value": "950000012"})
    assert p.country_code() == "NL"
    assert p.id_type() == "BSN"
    assert p.id_number() == "950000012"

    with pytest.raises(ValueError):
        PersonalId.from_dict(
            {"landCode": "NL", "type": "BSN", "incorrect_key": "950000012"}
        )


def test_equality() -> None:
    p1 = PersonalId("NL", IdentifierType.BSN, "950000012")
    p2 = PersonalId("NL", IdentifierType.BSN, "950000012")
    p3 = PersonalId("NL", IdentifierType.BSN, "950000024")
    assert p1 == p2
    assert p1 != p3
    assert p1 != "not a PersonalId"


@pytest.mark.parametrize(
    "value,kind",
    [
        ("95000001a", "formaat"),
        ("9500 0012", "formaat"),
        ("95000001", "lengte"),
        ("9500000123", "lengte"),
        ("950000013", "elfproef"),
        ("123456789", "elfproef"),
    ],
)
def test_bsn_validation_reports_the_kind_of_failure(value: str, kind: str) -> None:
    with pytest.raises(PersonalIdValidationError) as e:
        PersonalId("NL", IdentifierType.BSN, value)

    assert e.value.kind == kind
    assert value not in str(e.value)


@pytest.mark.parametrize("value", ["950000012", "950000024", "999991772", "111222333"])
def test_bsn_that_passes_the_elfproef_is_accepted(value: str) -> None:
    assert PersonalId("NL", IdentifierType.BSN, value).id_number() == value


def test_format_failures_report_formaat() -> None:
    with pytest.raises(PersonalIdValidationError) as e:
        PersonalId.from_str("NL-BSN-950000012")
    assert e.value.kind == "formaat"

    with pytest.raises(PersonalIdValidationError) as e:
        PersonalId.from_dict({"landCode": "NL", "type": "BSN"})
    assert e.value.kind == "formaat"

    with pytest.raises(PersonalIdValidationError) as e:
        PersonalId.from_str("NL:passport:950000012")
    assert e.value.kind == "formaat"


def test_parse_accepts_string_and_dict() -> None:
    expected = PersonalId("NL", IdentifierType.BSN, "950000012")

    assert PersonalId.parse("NL:BSN:950000012") == expected
    assert (
        PersonalId.parse({"landCode": "NL", "type": "BSN", "value": "950000012"})
        == expected
    )


@pytest.mark.parametrize("raw", ["NL:BSN", {"landCode": "NL", "type": "BSN"}])
def test_parse_rejects_malformed_input(raw: str | dict[str, str]) -> None:
    with pytest.raises(PersonalIdValidationError) as e:
        PersonalId.parse(raw)

    assert e.value.kind == "formaat"
