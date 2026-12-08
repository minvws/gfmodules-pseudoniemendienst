import base64
from unittest.mock import MagicMock, patch

import pytest
from requests import ConnectionError, HTTPError

from app.models.external_id import ExternalId
from app.models.identifier_type import OrganizationIdentifier
from app.models.oin import Oin, RecipientOrganizationOin
from app.services.hkdf import hkdf_derive
from app.services.irreversible.keys import (
    HsmIrreversibleKeyOperations,
    IrreversibleKeyLabel,
    LocalIrreversibleKeyOperations,
)

OIN = "00000099000000001000"
MASTER_KEY = b"\x01" * 32

# The same OIN organization in each of its forms
SAME_OIN: list[OrganizationIdentifier] = [
    Oin(OIN),
    RecipientOrganizationOin(f"oin:{OIN}"),
    ExternalId(f"oin:{OIN}"),
]


def test_irreversible_key_label_str_should_format_correctly(
    valid_organization_id: Oin,
) -> None:
    label = IrreversibleKeyLabel(oin=valid_organization_id, version=1)
    expected = f"oin-{valid_organization_id.value}-irp-v1-hmac"
    assert str(label) == expected


def test_local_irreversible_key_operations_hmac_should_return_valid_hash(
    local_irreversible_key_operations: LocalIrreversibleKeyOperations,
    valid_organization_id: Oin,
) -> None:
    result = local_irreversible_key_operations.hmac(
        valid_organization_id, 1, b"test_data"
    )
    assert isinstance(result, bytes)
    assert len(result) == 32  # SHA256 produces 32-byte digest


def test_local_irreversible_key_operations_hmac_should_known_answser() -> None:
    mock_oin = Oin("00000099000000001000")
    # pre computed master key
    local_master_key = "ZodqnfgZRNwTYpCU0difJi4ceqSG7JnVQkBqJUsa6uo="
    # pre computed value of the hex output of the hmac method
    expected = "7818bb33637da213389ff891ca8e7803e31a5a202a22318b55d96b75edf34199"
    local_irreversible_key_operation = LocalIrreversibleKeyOperations(
        base64.b64decode(local_master_key)
    )
    actual = local_irreversible_key_operation.hmac(mock_oin, 1, b"some-data")

    assert bytes.fromhex(expected) == actual


def test_local_irreversible_key_operations_destroy_should_return_false(
    local_irreversible_key_operations: LocalIrreversibleKeyOperations,
    valid_organization_id: Oin,
) -> None:
    result = local_irreversible_key_operations.destroy(valid_organization_id, 1)
    assert result is False


@patch("app.services.irreversible.keys.HsmClient.hmac")
def test_hsm_irreversible_key_operations_hmac_should_return_result(
    mock_hmac: MagicMock,
    hsm_irreversible_key_operations: HsmIrreversibleKeyOperations,
    valid_organization_id: Oin,
) -> None:
    mock_hmac.return_value = b"test_hmac_result"

    result = hsm_irreversible_key_operations.hmac(
        valid_organization_id, 1, b"test_data"
    )

    assert result == b"test_hmac_result"
    mock_hmac.assert_called_once()


@patch("app.services.irreversible.keys.HsmClient.hmac")
def test_hsm_irreversible_key_operations_hmac_should_raise_when_hsm_unreachable(
    mock_hmac: MagicMock,
    hsm_irreversible_key_operations: HsmIrreversibleKeyOperations,
    valid_organization_id: Oin,
) -> None:
    mock_hmac.side_effect = ConnectionError("Connection failed")

    with pytest.raises(ConnectionError):
        hsm_irreversible_key_operations.hmac(valid_organization_id, 1, b"test_data")


@patch("app.services.irreversible.keys.HsmClient.hmac")
def test_hsm_irreversible_key_operations_hmac_should_raise_when_hsm_error(
    mock_hmac: MagicMock,
    hsm_irreversible_key_operations: HsmIrreversibleKeyOperations,
    valid_organization_id: Oin,
) -> None:
    mock_hmac.side_effect = HTTPError("HTTP error")

    with pytest.raises(HTTPError):
        hsm_irreversible_key_operations.hmac(valid_organization_id, 1, b"test_data")


@patch("app.services.irreversible.keys.HsmClient.destroy_if_present")
def test_hsm_irreversible_key_operations_destroy_should_call_client(
    mock_destroy_if_present: MagicMock,
    hsm_irreversible_key_operations: HsmIrreversibleKeyOperations,
    valid_organization_id: Oin,
) -> None:
    mock_destroy_if_present.return_value = True

    result = hsm_irreversible_key_operations.destroy(valid_organization_id, 1)

    assert result is True
    mock_destroy_if_present.assert_called_once_with(
        f"oin-{valid_organization_id.value}-irp-v1-hmac"
    )


@patch("app.services.irreversible.keys.HsmClient.destroy_if_present")
def test_hsm_irreversible_key_operations_destroy_should_raise_when_hsm_unreachable(
    mock_destroy_if_present: MagicMock,
    hsm_irreversible_key_operations: HsmIrreversibleKeyOperations,
    valid_organization_id: Oin,
) -> None:
    mock_destroy_if_present.side_effect = ConnectionError("Connection failed")

    with pytest.raises(ConnectionError):
        hsm_irreversible_key_operations.destroy(valid_organization_id, 1)


@pytest.mark.parametrize("organization", SAME_OIN)
def test_irreversible_key_label_of_an_oin_is_unchanged(
    organization: OrganizationIdentifier,
) -> None:
    # The label of the HSM keys that exist already
    assert str(IrreversibleKeyLabel(organization, 3)) == f"oin-{OIN}-irp-v3-hmac"


@pytest.mark.parametrize("identifier_type", ["ura", "kvk"])
def test_irreversible_key_label_of_other_types_carries_their_type(
    identifier_type: str,
) -> None:
    organization = ExternalId(f"{identifier_type}:12345678")

    assert (
        str(IrreversibleKeyLabel(organization, 1))
        == f"{identifier_type}-12345678-irp-v1-hmac"
    )


@pytest.mark.parametrize("organization", SAME_OIN)
def test_local_irreversible_key_of_an_oin_is_unchanged(
    organization: OrganizationIdentifier,
) -> None:
    operations = LocalIrreversibleKeyOperations(MASTER_KEY)

    # The derivation input the local key was created with before external ids
    assert operations._key(organization, 1) == hkdf_derive(
        MASTER_KEY, f"prs:irp:hmac:{OIN}:v1".encode(), 32
    )


def test_local_irreversible_keys_differ_for_a_ura_and_a_kvk_with_the_same_number() -> (
    None
):
    operations = LocalIrreversibleKeyOperations(MASTER_KEY)

    assert operations._key(ExternalId("ura:12345678"), 1) != operations._key(
        ExternalId("kvk:12345678"), 1
    )
