from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from gfprsshared.models.external_id import (
    ExternalId,
    OinFallbackExternalId,
    RecipientOrganization,
)
from gfprsshared.models.identifier_type import IdentifierType
from gfprsshared.models.oin import Oin

OIN = "00000099000000001000"


@pytest.mark.parametrize(
    "value, identifier_type, identifier",
    [
        (f"oin:{OIN}", IdentifierType.OIN, OIN),
        ("ura:12345678", IdentifierType.URA, "12345678"),
        ("ura:123", IdentifierType.URA, "00000123"),
        ("kvk:12345678", IdentifierType.KVK, "12345678"),
    ],
)
def test_should_parse_each_type(
    value: str, identifier_type: IdentifierType, identifier: str
) -> None:
    external_id = ExternalId(value)

    assert external_id.type == identifier_type
    assert external_id.identifier == identifier
    assert str(external_id) == f"{identifier_type}:{identifier}"


@pytest.mark.parametrize(
    "value, message",
    [
        (OIN, "Expected <type>:<identifier>"),
        ("abc:12345678", "Unknown external id type 'abc'"),
        ("oin:12345678", "Invalid OIN"),
        ("ura:123456789", "Invalid URA number"),
        ("kvk:1234567", "Invalid KVK number"),
    ],
)
def test_should_reject_invalid_values(value: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        ExternalId(value)


@pytest.mark.parametrize("value", [None, 12345678])
def test_should_reject_non_strings(value: Any) -> None:
    with pytest.raises(TypeError):
        ExternalId(value)


@pytest.mark.parametrize("value", [OIN, Oin(OIN), f"oin:{OIN}"])
def test_with_oin_fallback_should_type_oins(value: Any) -> None:
    assert ExternalId.with_oin_fallback(value) == ExternalId(f"oin:{OIN}")


def test_with_oin_fallback_should_keep_other_types() -> None:
    assert ExternalId.with_oin_fallback("kvk:12345678").type == IdentifierType.KVK


def test_should_compare_on_value_across_subclasses() -> None:
    assert RecipientOrganization("ura:123") == ExternalId("ura:00000123")
    assert ExternalId("ura:12345678") != ExternalId("kvk:12345678")
    assert ExternalId(f"oin:{OIN}") != f"oin:{OIN}"


def test_key_identifier_should_keep_the_bare_oin_and_type_other_identifiers() -> None:
    assert ExternalId(f"oin:{OIN}").key_identifier == OIN
    assert ExternalId("ura:12345678").key_identifier == "ura:12345678"
    assert ExternalId("kvk:12345678").key_identifier == "kvk:12345678"


class _Recipient(BaseModel):
    recipient: RecipientOrganization


class _Header(BaseModel):
    organization: OinFallbackExternalId


@pytest.mark.parametrize(
    "value", [f"oin:{OIN}", "ura:12345678", "ura:123", "kvk:12345678"]
)
def test_recipient_should_accept_each_type(value: str) -> None:
    model = _Recipient.model_validate({"recipient": value})

    assert isinstance(model.recipient, RecipientOrganization)
    assert model.recipient == ExternalId(value)
    assert model.model_dump(mode="json") == {"recipient": str(ExternalId(value))}


@pytest.mark.parametrize("value", [OIN, "abc:12345678", "kvk:1", "", None, 1])
def test_recipient_should_require_a_valid_type(value: Any) -> None:
    with pytest.raises(ValidationError) as e:
        _Recipient.model_validate({"recipient": value})

    error = e.value.errors()[0]
    assert error["type"] == "invalid_recipient_organization"
    assert error["msg"].startswith("Invalid recipient organization")


@pytest.mark.parametrize(
    "value, expected",
    [
        (OIN, f"oin:{OIN}"),
        (f"oin:{OIN}", f"oin:{OIN}"),
        ("ura:12345678", "ura:12345678"),
        ("kvk:12345678", "kvk:12345678"),
    ],
)
def test_oin_fallback_should_type_bare_values(value: str, expected: str) -> None:
    assert _Header.model_validate({"organization": value}).organization == ExternalId(
        expected
    )


@pytest.mark.parametrize("value", ["12345678", "abc:12345678", None])
def test_oin_fallback_should_reject_invalid_values(value: Any) -> None:
    with pytest.raises(ValidationError) as e:
        _Header.model_validate({"organization": value})

    assert e.value.errors()[0]["type"] == "invalid_external_id"
