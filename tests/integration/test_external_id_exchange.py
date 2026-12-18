"""
Exchanges between organizations of each external id type (gfmodules-coordination-private#1202).
"""

from datetime import UTC, datetime

import pytest
from gfprsshared.enums.personal_id_type import PersonalIdType
from gfprsshared.models.external_id import ExternalId
from gfprsshared.models.personal_id import PersonalId
from starlette.testclient import TestClient

from app.db.models.hsm_key_versions import HsmKeyVersionEntity
from app.db.models.organization import OrganizationEntity
from app.db.session import DbSession
from app.services.jwt_signer import JwtSigningService
from app.services.organization_public_key_service import OrganizationPublicKeyService
from tests.conftest import (
    ALL_SCOPES,
    decrypt_signed,
    personal_id_types,
    setup_org_and_key,
)

ENDPOINT = "/exchange/irreversible-pseudonym"
TEST_SCOPE = "test_scope"


def _organization(db_session: DbSession, external_id: str) -> OrganizationEntity:
    types = personal_id_types(db_session, [PersonalIdType.IRREVERSIBLE_PSEUDONYM])
    org = OrganizationEntity(
        external_id=ExternalId(external_id),
        name=external_id,
        receive_personal_id_types=list(types),
        request_personal_id_types=list(types),
        hsm_key_versions=[HsmKeyVersionEntity(version=1, from_dt=datetime.now(UTC))],
    )
    db_session.add(org)
    db_session.commit()
    return org


def _exchange(
    client: TestClient,
    sender: str,
    recipient: str,
    personal_id: PersonalId,
    valid_client_common_name: str,
    expected_audiences: list[str],
) -> tuple[int, str]:
    response = client.post(
        ENDPOINT,
        json={
            "personalId": personal_id.as_str(),
            "recipientOrganization": recipient,
            "recipientScope": TEST_SCOPE,
        },
        headers={
            "x-gf-sub": sender,
            "x-gf-act-sub": sender,
            "x-gf-act-cn": valid_client_common_name,
            "x-gf-audience": expected_audiences[0],
            "x-gf-scope": ALL_SCOPES,
        },
    )
    return response.status_code, response.text


@pytest.mark.parametrize(
    "sender, recipient",
    [
        ("ura:12345678", "kvk:12345678"),
        ("kvk:87654321", "ura:00000123"),
        ("oin:00000099000000004000", "ura:00000123"),
        ("ura:12345678", "oin:00000099000000004000"),
    ],
)
def test_exchange_between_external_id_types(
    client: TestClient,
    db_session: DbSession,
    organization_public_key_service: OrganizationPublicKeyService,
    jwt_signing_service: JwtSigningService,
    mock_personal_id: PersonalId,
    valid_client_common_name: str,
    expected_audiences: list[str],
    sender: str,
    recipient: str,
) -> None:
    _organization(db_session, sender)
    recipient_org = _organization(db_session, recipient)
    private_key = setup_org_and_key(
        organization_public_key_service, recipient_org, [TEST_SCOPE]
    )

    status, body = _exchange(
        client,
        sender,
        recipient,
        mock_personal_id,
        valid_client_common_name,
        expected_audiences,
    )

    assert status == 201
    _, _, claims = decrypt_signed(body, private_key, jwt_signing_service)
    assert claims["aud"] == recipient
    assert claims["subject"].startswith("pseudonym:irreversible:")


def test_a_ura_padded_in_the_request_reaches_the_same_recipient(
    client: TestClient,
    db_session: DbSession,
    organization_public_key_service: OrganizationPublicKeyService,
    jwt_signing_service: JwtSigningService,
    mock_personal_id: PersonalId,
    valid_client_common_name: str,
    expected_audiences: list[str],
) -> None:
    _organization(db_session, "kvk:87654321")
    recipient_org = _organization(db_session, "ura:00000123")
    private_key = setup_org_and_key(
        organization_public_key_service, recipient_org, [TEST_SCOPE]
    )

    status, body = _exchange(
        client,
        "kvk:87654321",
        "ura:123",
        mock_personal_id,
        valid_client_common_name,
        expected_audiences,
    )

    assert status == 201
    _, _, claims = decrypt_signed(body, private_key, jwt_signing_service)
    assert claims["aud"] == "ura:00000123"


def test_a_ura_and_a_kvk_with_the_same_number_get_different_pseudonyms(
    client: TestClient,
    db_session: DbSession,
    organization_public_key_service: OrganizationPublicKeyService,
    jwt_signing_service: JwtSigningService,
    mock_personal_id: PersonalId,
    valid_client_common_name: str,
    expected_audiences: list[str],
) -> None:
    _organization(db_session, "oin:00000099000000004000")
    subjects = []
    for recipient in ("ura:12345678", "kvk:12345678"):
        org = _organization(db_session, recipient)
        private_key = setup_org_and_key(
            organization_public_key_service, org, [TEST_SCOPE]
        )
        status, body = _exchange(
            client,
            "oin:00000099000000004000",
            recipient,
            mock_personal_id,
            valid_client_common_name,
            expected_audiences,
        )
        assert status == 201
        _, _, claims = decrypt_signed(body, private_key, jwt_signing_service)
        subjects.append(claims["subject"])

    assert subjects[0] != subjects[1]


def test_unknown_recipient_type_is_rejected(
    client: TestClient,
    db_session: DbSession,
    mock_personal_id: PersonalId,
    valid_client_common_name: str,
    expected_audiences: list[str],
) -> None:
    _organization(db_session, "ura:12345678")

    status, body = _exchange(
        client,
        "ura:12345678",
        "abc:12345678",
        mock_personal_id,
        valid_client_common_name,
        expected_audiences,
    )

    assert status == 422
    assert "Invalid recipient organization" in body
