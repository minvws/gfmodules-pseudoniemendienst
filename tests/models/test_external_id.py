from typing import Any

import pytest

from app.models.external_id import ExternalId
from app.models.identifier_type import IdentifierType, key_identifier
from app.models.oin import Oin, RecipientOrganizationOin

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


@pytest.mark.parametrize(
    "value",
    [OIN, Oin(OIN), RecipientOrganizationOin(f"oin:{OIN}"), f"oin:{OIN}"],
)
def test_with_oin_fallback_should_type_oins(value: Any) -> None:
    assert ExternalId.with_oin_fallback(value) == ExternalId(f"oin:{OIN}")


def test_with_oin_fallback_should_keep_other_types() -> None:
    assert ExternalId.with_oin_fallback("kvk:12345678").type == IdentifierType.KVK


def test_oin_and_recipient_should_expose_type_and_bare_identifier() -> None:
    for oin in (Oin(OIN), RecipientOrganizationOin(f"oin:{OIN}")):
        assert oin.type == IdentifierType.OIN
        assert oin.identifier == OIN


def test_key_identifier_should_keep_the_bare_oin_and_type_other_identifiers() -> None:
    assert key_identifier(Oin(OIN)) == OIN
    assert key_identifier(ExternalId(f"oin:{OIN}")) == OIN
    assert key_identifier(ExternalId("ura:12345678")) == "ura:12345678"
    assert key_identifier(ExternalId("kvk:12345678")) == "kvk:12345678"
