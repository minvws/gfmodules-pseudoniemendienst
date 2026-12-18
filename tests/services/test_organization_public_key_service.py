import re
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from gfprsshared.exceptions.access import (
    OrganizationNotRegisteredError,
    RecipientNotFoundError,
)
from gfprsshared.exceptions.registration import (
    DomainAlreadyRegisteredError,
    DomainNotRegisteredError,
    InvalidJwsError,
    PublicKeyNotFoundError,
)
from gfprsshared.models.external_id import ExternalId
from jwcrypto.jwk import JWK
from jwcrypto.jwt import JWT

from app.db.models import OrganizationEntity
from app.db.models.organization_public_key import OrganizationPublicKeyEntity
from app.db.session import DbSession
from app.services.organization_public_key_service import OrganizationPublicKeyService
from tests.conftest import (
    create_organization,
    create_signed_jws,
    generate_rsa_keypair,
    setup_org_and_key,
)


def test_create_should_succeed(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
    db_session: DbSession,
) -> None:
    private_key_pem, _ = generate_rsa_keypair()
    raw_jws = create_signed_jws(private_key_pem, persisted_organization.external_id)

    result = organization_public_key_service.create(
        org_id=persisted_organization.external_id,
        domains=["test_domain"],
        raw_jws=raw_jws,
    )

    assert "id" in result
    assert "jwk" in result
    assert "domains" in result
    assert result["domains"] == ["test_domain"]


def test_create_should_raise_when_org_not_registered(
    organization_public_key_service: OrganizationPublicKeyService,
    valid_organization_id_2: ExternalId,
) -> None:
    private_key_pem, _ = generate_rsa_keypair()
    raw_jws = create_signed_jws(private_key_pem, valid_organization_id_2)

    with pytest.raises(OrganizationNotRegisteredError):
        organization_public_key_service.create(
            org_id=valid_organization_id_2,
            domains=["test_domain"],
            raw_jws=raw_jws,
        )


def test_create_should_raise_when_domain_already_registered(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
    db_session: DbSession,
) -> None:

    setup_org_and_key(
        organization_public_key_service,
        persisted_organization,
        domains=["test_domain"],
    )

    private_key_pem, _ = generate_rsa_keypair()
    raw_jws = create_signed_jws(private_key_pem, persisted_organization.external_id)

    with pytest.raises(DomainAlreadyRegisteredError):
        organization_public_key_service.create(
            org_id=persisted_organization.external_id,
            domains=["test_domain"],
            raw_jws=raw_jws,
        )


def test_create_should_raise_when_jws_invalid(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
) -> None:
    with pytest.raises(InvalidJwsError):
        organization_public_key_service.create(
            org_id=persisted_organization.external_id,
            domains=["test_domain"],
            raw_jws="invalid_jws",
        )


def test_update_should_succeed(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
    db_session: DbSession,
) -> None:

    setup_org_and_key(
        organization_public_key_service,
        persisted_organization,
        domains=["domain1"],
    )

    keys = organization_public_key_service.get_by_org(
        persisted_organization.external_id
    )
    key_id = uuid.UUID(keys[0]["id"])

    new_private_key_pem, _ = generate_rsa_keypair()
    raw_jws = create_signed_jws(new_private_key_pem, persisted_organization.external_id)

    result = organization_public_key_service.update(
        id=key_id,
        org_id=persisted_organization.external_id,
        domains=["domain2"],
        raw_jws=raw_jws,
    )

    assert result["id"] == str(key_id)
    assert result["domains"] == ["domain2"]


def test_update_should_raise_when_org_not_registered(
    organization_public_key_service: OrganizationPublicKeyService,
    valid_organization_id_2: ExternalId,
) -> None:
    private_key_pem, _ = generate_rsa_keypair()
    raw_jws = create_signed_jws(private_key_pem, valid_organization_id_2)

    with pytest.raises(OrganizationNotRegisteredError):
        organization_public_key_service.update(
            id=uuid.uuid4(),
            org_id=valid_organization_id_2,
            domains=["test_domain"],
            raw_jws=raw_jws,
        )


def test_update_should_raise_when_key_not_found(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
) -> None:
    private_key_pem, _ = generate_rsa_keypair()
    raw_jws = create_signed_jws(private_key_pem, persisted_organization.external_id)

    with pytest.raises(PublicKeyNotFoundError):
        organization_public_key_service.update(
            id=uuid.uuid4(),
            org_id=persisted_organization.external_id,
            domains=["test_domain"],
            raw_jws=raw_jws,
        )


def test_update_should_raise_when_domain_already_registered(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
) -> None:
    setup_org_and_key(
        organization_public_key_service,
        persisted_organization,
        domains=["domain1"],
    )
    setup_org_and_key(
        organization_public_key_service,
        persisted_organization,
        domains=["domain2"],
    )

    keys = organization_public_key_service.get_by_org(
        persisted_organization.external_id
    )
    key_id = uuid.UUID(keys[0]["id"])

    new_private_key_pem, _ = generate_rsa_keypair()
    raw_jws = create_signed_jws(new_private_key_pem, persisted_organization.external_id)

    with pytest.raises(DomainAlreadyRegisteredError):
        organization_public_key_service.update(
            id=key_id,
            org_id=persisted_organization.external_id,
            domains=["domain2"],
            raw_jws=raw_jws,
        )


def test_update_should_raise_when_jws_invalid(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
) -> None:
    setup_org_and_key(
        organization_public_key_service,
        persisted_organization,
        domains=["domain1"],
    )

    keys = organization_public_key_service.get_by_org(
        persisted_organization.external_id
    )
    key_id = uuid.UUID(keys[0]["id"])

    with pytest.raises(InvalidJwsError):
        organization_public_key_service.update(
            id=key_id,
            org_id=persisted_organization.external_id,
            domains=["domain2"],
            raw_jws="invalid_jws",
        )


def test_get_by_id_should_return_key_when_exists(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
) -> None:
    setup_org_and_key(
        organization_public_key_service,
        persisted_organization,
        domains=["test_domain"],
    )

    keys = organization_public_key_service.get_by_org(
        persisted_organization.external_id
    )
    key_id = uuid.UUID(keys[0]["id"])

    result = organization_public_key_service.get_by_id(key_id)

    assert result is not None
    assert result.id == key_id


def test_get_by_id_should_return_none_when_not_exists(
    organization_public_key_service: OrganizationPublicKeyService,
) -> None:
    result = organization_public_key_service.get_by_id(uuid.uuid4())
    assert result is None


def test_get_by_org_should_return_keys(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
) -> None:
    setup_org_and_key(
        organization_public_key_service,
        persisted_organization,
        domains=["domain1"],
    )
    setup_org_and_key(
        organization_public_key_service,
        persisted_organization,
        domains=["domain2"],
    )

    result = organization_public_key_service.get_by_org(
        persisted_organization.external_id
    )

    assert len(result) == 2
    assert result[0]["domains"] == ["domain1"]
    assert result[1]["domains"] == ["domain2"]


def test_get_by_org_should_raise_when_org_not_registered(
    organization_public_key_service: OrganizationPublicKeyService,
    valid_organization_id_2: ExternalId,
) -> None:
    with pytest.raises(OrganizationNotRegisteredError):
        organization_public_key_service.get_by_org(valid_organization_id_2)


def test_get_by_org_should_return_empty_list(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
) -> None:
    result = organization_public_key_service.get_by_org(
        persisted_organization.external_id
    )
    assert result == []


def test_get_by_org_and_domain_should_return_key_when_domain_matches(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
) -> None:
    setup_org_and_key(
        organization_public_key_service,
        persisted_organization,
        domains=["test_domain"],
    )

    result = organization_public_key_service.get_by_org_and_domain(
        persisted_organization.external_id, "test_domain"
    )

    assert isinstance(result, OrganizationPublicKeyEntity)
    assert "test_domain" in result.domains


def test_get_by_org_and_domain_should_return_key_when_wildcard_matches(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
) -> None:
    setup_org_and_key(
        organization_public_key_service,
        persisted_organization,
        domains=["*"],
    )

    result = organization_public_key_service.get_by_org_and_domain(
        persisted_organization.external_id, "test_domain"
    )

    assert isinstance(result, OrganizationPublicKeyEntity)
    assert "*" in result.domains


def test_get_by_org_and_domain_should_raise_when_org_not_found(
    organization_public_key_service: OrganizationPublicKeyService,
    valid_organization_id_2: ExternalId,
) -> None:
    with pytest.raises(RecipientNotFoundError):
        organization_public_key_service.get_by_org_and_domain(
            valid_organization_id_2, "test_domain"
        )


def test_get_by_org_and_domain_should_raise_when_domain_not_registered(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
) -> None:
    with pytest.raises(DomainNotRegisteredError):
        organization_public_key_service.get_by_org_and_domain(
            persisted_organization.external_id, "unregistered_domain"
        )


def test_delete_should_succeed(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
) -> None:
    setup_org_and_key(
        organization_public_key_service,
        persisted_organization,
        domains=["test_domain"],
    )

    keys = organization_public_key_service.get_by_org(
        persisted_organization.external_id
    )
    key_id = uuid.UUID(keys[0]["id"])

    organization_public_key_service.delete(key_id, persisted_organization.external_id)

    result = organization_public_key_service.get_by_id(key_id)
    assert result is None


def test_delete_should_raise_when_org_not_registered(
    organization_public_key_service: OrganizationPublicKeyService,
    valid_organization_id_2: ExternalId,
) -> None:
    with pytest.raises(OrganizationNotRegisteredError):
        organization_public_key_service.delete(uuid.uuid4(), valid_organization_id_2)


def test_delete_should_raise_when_key_not_found(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
) -> None:
    with pytest.raises(PublicKeyNotFoundError):
        organization_public_key_service.delete(
            uuid.uuid4(), persisted_organization.external_id
        )


def _create_with_claim(
    service: OrganizationPublicKeyService,
    org_id: ExternalId,
    claims: dict[str, Any],
) -> dict[str, Any]:
    private_key_pem, _ = generate_rsa_keypair()
    key = JWK.from_pem(private_key_pem.encode())
    token = JWT(
        header={"alg": "RS256", "jwk": key.export_public(as_dict=True)},
        claims={"iat": int(datetime.now(UTC).timestamp()), **claims},
    )
    token.make_signed_token(key)
    return service.create(
        org_id=org_id, domains=["test_domain"], raw_jws=str(token.serialize())
    )


def test_create_should_accept_the_legacy_oin_claim_for_an_oin_organization(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
) -> None:
    result = _create_with_claim(
        organization_public_key_service,
        persisted_organization.external_id,
        {"oin": persisted_organization.external_id.identifier},
    )

    assert result["domains"] == ["test_domain"]


@pytest.mark.parametrize("external_id", ["ura:12345678", "kvk:12345678"])
def test_create_should_accept_the_sub_claim_for_other_types(
    organization_public_key_service: OrganizationPublicKeyService,
    db_session: DbSession,
    external_id: str,
) -> None:
    org = create_organization(db_session, ExternalId(external_id))

    result = _create_with_claim(
        organization_public_key_service, org.external_id, {"sub": external_id}
    )

    assert result["domains"] == ["test_domain"]


@pytest.mark.parametrize(
    "claims, reason",
    [
        ({}, "Missing 'sub' in payload"),
        ({"sub": "12345678"}, "Invalid 'sub' in payload"),
        ({"sub": 12345678}, "Invalid 'sub' in payload"),
        ({"sub": "kvk:12345678"}, "Unauthorized for supplied `sub`"),
        ({"oin": "12345678"}, "Unauthorized for supplied `oin`"),
        # The sub claim decides when both are present
        (
            {"sub": "kvk:12345678", "oin": "00000099000000002000"},
            "Unauthorized for supplied `sub`",
        ),
    ],
)
def test_create_should_reject_a_claim_for_another_organization(
    organization_public_key_service: OrganizationPublicKeyService,
    db_session: DbSession,
    claims: dict[str, Any],
    reason: str,
) -> None:
    org = create_organization(db_session, ExternalId("ura:12345678"))

    with pytest.raises(InvalidJwsError, match=re.escape(reason)):
        _create_with_claim(organization_public_key_service, org.external_id, claims)
