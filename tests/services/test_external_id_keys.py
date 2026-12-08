import pytest

from app.models.external_id import ExternalId, RecipientOrganization
from app.services.hkdf import hkdf_derive
from app.services.irreversible.keys import (
    IrreversibleKeyLabel,
    LocalIrreversibleKeyOperations,
)
from app.services.oprf.evaluators import OprfHsmKeyLabel
from app.services.reversible.keys import (
    LocalReversibleKeyOperations,
    ReversibleKeyLabel,
)

OIN = "00000099000000001000"
MASTER_KEY = b"\x01" * 32

SAME_OIN: list[ExternalId] = [
    ExternalId(f"oin:{OIN}"),
    RecipientOrganization(f"oin:{OIN}"),
]


@pytest.mark.parametrize("organization", SAME_OIN)
def test_oin_labels_are_unchanged(organization: ExternalId) -> None:
    # The labels of the HSM keys that existed before external ids
    assert str(OprfHsmKeyLabel(organization, 3)) == f"oin-{OIN}-oprf-v3"
    assert str(IrreversibleKeyLabel(organization, 3)) == f"oin-{OIN}-irp-v3-hmac"
    assert str(ReversibleKeyLabel(organization, 3, "aes")) == f"oin-{OIN}-rp-v3-aes"
    assert str(ReversibleKeyLabel(organization, 3, "hmac")) == f"oin-{OIN}-rp-v3-hmac"


@pytest.mark.parametrize("identifier_type", ["ura", "kvk"])
def test_other_types_label_with_their_type(identifier_type: str) -> None:
    organization = RecipientOrganization(f"{identifier_type}:12345678")

    assert (
        str(OprfHsmKeyLabel(organization, 1)) == f"{identifier_type}-12345678-oprf-v1"
    )
    assert (
        str(IrreversibleKeyLabel(organization, 1))
        == f"{identifier_type}-12345678-irp-v1-hmac"
    )
    assert (
        str(ReversibleKeyLabel(organization, 1, "aes"))
        == f"{identifier_type}-12345678-rp-v1-aes"
    )


@pytest.mark.parametrize("organization", SAME_OIN)
def test_local_oin_keys_are_unchanged(organization: ExternalId) -> None:
    # The derivation input the local keys were created with before external ids
    assert LocalReversibleKeyOperations(MASTER_KEY)._key(
        organization, 1, "aes"
    ) == hkdf_derive(MASTER_KEY, f"prs:rp:aes:{OIN}:v1".encode(), 32)
    assert LocalIrreversibleKeyOperations(MASTER_KEY)._key(
        organization, 1
    ) == hkdf_derive(MASTER_KEY, f"prs:irp:hmac:{OIN}:v1".encode(), 32)


def test_local_keys_differ_for_a_ura_and_a_kvk_with_the_same_number() -> None:
    ura, kvk = ExternalId("ura:12345678"), ExternalId("kvk:12345678")
    reversible = LocalReversibleKeyOperations(MASTER_KEY)
    irreversible = LocalIrreversibleKeyOperations(MASTER_KEY)

    assert reversible._key(ura, 1, "aes") != reversible._key(kvk, 1, "aes")
    assert irreversible._key(ura, 1) != irreversible._key(kvk, 1)
