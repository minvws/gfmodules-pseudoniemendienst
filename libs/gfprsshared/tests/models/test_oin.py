import pytest

from gfprsshared.models.external_id import ExternalId
from gfprsshared.models.oin import Oin


# Test cases using fixtures
def test_oin_value_should_match_input(valid_organization_id: ExternalId) -> None:
    oin = Oin(valid_organization_id.identifier)
    assert oin.value == "00000099000000002000"


def test_oin_prefix_should_be_8_digits(valid_organization_id: ExternalId) -> None:
    oin = Oin(valid_organization_id.identifier)
    assert oin.prefix == "00000099"
    assert len(oin.prefix) == 8


def test_oin_number_should_be_after_prefix(valid_organization_id: ExternalId) -> None:
    oin = Oin(valid_organization_id.identifier)
    assert oin.number == "000000002000"


def test_oin_mainnumber_should_be_correct(valid_organization_id: ExternalId) -> None:
    oin = Oin(valid_organization_id.identifier)
    # For "00000099000000002000" (8 + 12)
    # prefix = "00000099", number = "000000002000"
    # The number ends with "000", so suffix = "000"
    # mainnumber = number without suffix = "000000002"
    assert oin.mainnumber == "000000002"
    assert oin.suffix == "000"


def test_oin_str_should_return_value(valid_organization_id: ExternalId) -> None:
    oin = Oin(valid_organization_id.identifier)
    assert str(oin) == "00000099000000002000"


def test_oin_equality_with_same_value(valid_organization_id: ExternalId) -> None:
    oin = Oin(valid_organization_id.identifier)
    oin2 = Oin("00000099000000002000")
    assert oin == oin2
    assert oin == "00000099000000002000"


def test_oin_equality_with_different_value(
    valid_organization_id: ExternalId, valid_organization_id_2: ExternalId
) -> None:
    oin = Oin(valid_organization_id.identifier)
    oin_2 = Oin(valid_organization_id_2.identifier)
    assert oin != oin_2
    assert oin != "00000099000000003000"


def test_oin_hashing(valid_organization_id: ExternalId) -> None:
    oin = Oin(valid_organization_id.identifier)
    oin2 = Oin("00000099000000002000")
    assert hash(oin) == hash(oin2)


# Test cases for 9-character mainnumber
def test_oin_with_9_char_mainnumber() -> None:
    # 8 digit prefix + 9 alphanumeric + 3 zeros = 20 characters
    oin = Oin("00000099123456789000")
    assert oin.prefix == "00000099"
    assert oin.number == "123456789000"
    assert oin.mainnumber == "123456789"
    assert oin.suffix == "000"


# Error cases
def test_oin_should_raise_when_wrong_length() -> None:
    with pytest.raises(ValueError, match="Expected 20 characters"):
        Oin("123")


def test_oin_should_raise_when_invalid_format() -> None:
    with pytest.raises(ValueError, match="Invalid OIN"):
        Oin("0000009900000000100X")


def test_oin_should_raise_when_negative_integer() -> None:
    with pytest.raises(ValueError, match="must be a positive integer"):
        Oin(-123)


def test_oin_should_raise_when_wrong_type() -> None:
    with pytest.raises(ValueError, match="must be a string or integer"):
        Oin([1, 2, 3])
