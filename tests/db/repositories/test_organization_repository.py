import pytest
from sqlalchemy import text

from app.db.models.organization import OrganizationEntity
from app.db.repositories.organization_repository import OrganizationRepository
from app.db.session import DbSession
from app.exceptions.access import OrganizationNotRegisteredError
from app.models.external_id import ExternalId
from app.models.oin import Oin, RecipientOrganizationOin
from tests.conftest import create_organization


def test_get_one_by_external_id_should_return_organization_when_exists(
    organization_repository: OrganizationRepository,
    persisted_organization: OrganizationEntity,
) -> None:
    result = organization_repository.get_one_by_external_id(
        persisted_organization.external_id
    )

    assert result is not None
    assert result.id == persisted_organization.id


def test_get_one_by_external_id_should_return_none_when_not_exists(
    organization_repository: OrganizationRepository,
    valid_organization_id: Oin,
) -> None:
    result = organization_repository.get_one_by_external_id(valid_organization_id)

    assert result is None


def test_get_registered_should_return_organization_when_exists(
    organization_repository: OrganizationRepository,
    persisted_organization: OrganizationEntity,
) -> None:
    result = organization_repository.get_registered(persisted_organization.external_id)

    assert result.id == persisted_organization.id


def test_get_registered_should_raise_error_when_not_exists(
    organization_repository: OrganizationRepository,
    valid_organization_id: Oin,
) -> None:
    with pytest.raises(OrganizationNotRegisteredError):
        organization_repository.get_registered(valid_organization_id)


def test_an_oin_is_stored_and_found_as_an_external_id(
    db_session: DbSession,
    organization_repository: OrganizationRepository,
    valid_organization_id: Oin,
) -> None:
    created = create_organization(db_session, valid_organization_id)
    stored = db_session.session.execute(
        text("SELECT external_id FROM admin.organizations WHERE id = :id"),
        {"id": created.id},
    ).scalar_one()

    assert stored == f"oin:{valid_organization_id.value}"
    for lookup in (
        valid_organization_id,
        RecipientOrganizationOin(f"oin:{valid_organization_id.value}"),
        ExternalId(f"oin:{valid_organization_id.value}"),
    ):
        found = organization_repository.get_one_by_external_id(lookup)
        assert found is not None
        assert found.id == created.id
        assert found.external_id == ExternalId(f"oin:{valid_organization_id.value}")


def test_ura_and_kvk_organizations_are_found_by_their_type(
    db_session: DbSession,
    organization_repository: OrganizationRepository,
) -> None:
    ura = create_organization(db_session, ExternalId("ura:12345678"))
    kvk = create_organization(db_session, ExternalId("kvk:12345678"))

    found_ura = organization_repository.get_one_by_external_id(
        ExternalId("ura:12345678")
    )
    found_kvk = organization_repository.get_one_by_external_id(
        ExternalId("kvk:12345678")
    )

    assert found_ura is not None
    assert found_ura.id == ura.id
    assert found_kvk is not None
    assert found_kvk.id == kvk.id
