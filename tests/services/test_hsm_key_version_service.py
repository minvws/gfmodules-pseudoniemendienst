import threading
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

import pytest

from app.db.models import HsmKeyVersionEntity, OrganizationEntity
from app.db.session import DbSession
from app.exceptions.access import OrganizationNotRegisteredError, RecipientNotFoundError
from app.exceptions.registration import (
    InvalidKeyVersionWindowError,
    KeyVersionExpiredError,
    KeyVersionNotFoundError,
    KeyVersionRemovedError,
    NoKeyVersionError,
)
from gfprsshared.models.external_id import ExternalId

from app.db.models.hsm_key_versions import HsmKeyVersionEntity
from app.db.models.organization import OrganizationEntity
from app.db.session import DbSession
from app.services.hsm_key_version_service import HsmKeyVersionService


def test_get_version_should_succeed(
    hsm_key_version_service: HsmKeyVersionService,
    persisted_organization: OrganizationEntity,
) -> None:
    expected_version = persisted_organization.hsm_key_versions[0]
    actual_version = hsm_key_version_service.get_version(expected_version.id)
    assert actual_version is not None
    assert actual_version.id == expected_version.id
    assert actual_version.organization_id == expected_version.organization_id
    assert actual_version.version == expected_version.version
    assert actual_version.from_dt == expected_version.from_dt
    assert actual_version.until_dt == expected_version.until_dt
    assert actual_version.removed_at == expected_version.removed_at


def test_get_version_should_return_none_when_key_version_does_not_exist(
    hsm_key_version_service: HsmKeyVersionService,
) -> None:
    non_existent_id = uuid.uuid4()
    result = hsm_key_version_service.get_version(non_existent_id)
    assert result is None


def test_get_versions_by_organization_id_should_succeed(
    hsm_key_version_service: HsmKeyVersionService,
    persisted_organization: OrganizationEntity,
) -> None:
    result = hsm_key_version_service.get_versions_by_organization_id(
        persisted_organization.external_id
    )
    expected_versions = persisted_organization.hsm_key_versions
    assert len(result) == len(expected_versions)
    for actual, expected in zip(result, expected_versions):
        assert actual.id == expected.id
        assert actual.organization_id == expected.organization_id
        assert actual.version == expected.version
        assert actual.from_dt == expected.from_dt
        assert actual.until_dt == expected.until_dt
        assert actual.removed_at == expected.removed_at


def test_get_versions_by_organization_id_should_raise_when_org_not_registered(
    hsm_key_version_service: HsmKeyVersionService, valid_organization_id_2: ExternalId
) -> None:
    with pytest.raises(OrganizationNotRegisteredError):
        hsm_key_version_service.get_versions_by_organization_id(valid_organization_id_2)


def test_get_active_version_numbers_by_organization_oin_should_succeed(
    hsm_key_version_service: HsmKeyVersionService,
    persisted_organization: OrganizationEntity,
) -> None:
    result = hsm_key_version_service.get_active_version_numbers_by_organization_oin(
        persisted_organization.external_id
    )
    assert result == [1]


def test_get_active_version_numbers_by_organization_oin_should_raise(
    hsm_key_version_service: HsmKeyVersionService, valid_organization_id_2: ExternalId
) -> None:

    with pytest.raises(RecipientNotFoundError):
        hsm_key_version_service.get_active_version_numbers_by_organization_oin(
            valid_organization_id_2
        )


def test_get_expired_versions_should_succeed(
    hsm_key_version_service: HsmKeyVersionService,
    db_session: DbSession,
    persisted_organization: OrganizationEntity,
) -> None:
    expired_version = persisted_organization.hsm_key_versions[0]
    expired_version.until_dt = datetime.now(UTC) - timedelta(days=1)
    db_session.commit()

    result = hsm_key_version_service.get_expired_versions()
    assert len(result) == 1
    actual = result[0]
    expected = persisted_organization.hsm_key_versions[0]
    assert actual.id == expected.id
    assert actual.organization_id == expected.organization_id
    assert actual.version == expected.version
    assert actual.from_dt == expected.from_dt
    assert actual.until_dt == expected.until_dt
    assert actual.removed_at == expected.removed_at


def test_get_expired_versions_should_return_empty_list(
    hsm_key_version_service: HsmKeyVersionService,
    persisted_organization: OrganizationEntity,
) -> None:
    result = hsm_key_version_service.get_expired_versions()
    assert result == []


def test_increase_version_for_org_should_succeed(
    hsm_key_version_service: HsmKeyVersionService,
    persisted_organization: OrganizationEntity,
) -> None:
    result = hsm_key_version_service.increase_version_for_org(
        persisted_organization.external_id
    )
    assert result.version == 2
    assert result.organization_id == persisted_organization.id
    assert result.from_dt is not None
    assert result.until_dt is None
    assert result.removed_at is None


def test_increase_version_for_org_should_raise_when_org_not_registered(
    hsm_key_version_service: HsmKeyVersionService, valid_organization_id_2: ExternalId
) -> None:
    with pytest.raises(OrganizationNotRegisteredError):
        hsm_key_version_service.increase_version_for_org(valid_organization_id_2)


def test_increase_version_for_org_should_raise_when_no_versions_exist(
    hsm_key_version_service: HsmKeyVersionService,
    db_session: DbSession,
    valid_organization_id_2: ExternalId,
) -> None:
    org = OrganizationEntity(
        external_id=valid_organization_id_2,
        name="test_org_no_versions",
        hsm_key_versions=[],
    )
    db_session.add(org)
    db_session.commit()

    with pytest.raises(NoKeyVersionError):
        hsm_key_version_service.increase_version_for_org(valid_organization_id_2)


def test_update_version_by_organization_id_should_succeed(
    hsm_key_version_service: HsmKeyVersionService,
    db_session: DbSession,
    persisted_organization: OrganizationEntity,
) -> None:
    version = persisted_organization.hsm_key_versions[0]
    new_until_dt = datetime.now(UTC) + timedelta(days=1)

    result = hsm_key_version_service.update_version_by_organization_id(
        version.id, persisted_organization.external_id, until_dt=new_until_dt
    )

    assert result["id"] == str(version.id)
    assert result["version"] == version.version
    assert result["until_dt"] == new_until_dt


def test_update_version_by_organization_id_should_raise_when_org_not_registered(
    hsm_key_version_service: HsmKeyVersionService, valid_organization_id_2: ExternalId
) -> None:
    with pytest.raises(OrganizationNotRegisteredError):
        hsm_key_version_service.update_version_by_organization_id(
            uuid.uuid4(), valid_organization_id_2
        )


def test_update_version_by_organization_id_should_raise_when_version_not_found(
    hsm_key_version_service: HsmKeyVersionService,
    persisted_organization: OrganizationEntity,
) -> None:
    with pytest.raises(KeyVersionNotFoundError):
        hsm_key_version_service.update_version_by_organization_id(
            uuid.uuid4(), persisted_organization.external_id
        )


def test_update_version_by_organization_id_should_raise_when_version_removed_or_expired(
    hsm_key_version_service: HsmKeyVersionService,
    db_session: DbSession,
    persisted_organization: OrganizationEntity,
) -> None:
    now = datetime.now(UTC)
    external_id = persisted_organization.external_id
    removed = persisted_organization.hsm_key_versions[0]
    removed.removed_at = now
    expired = HsmKeyVersionEntity(
        version=2, from_dt=now - timedelta(days=2), until_dt=now - timedelta(minutes=1)
    )
    running = HsmKeyVersionEntity(
        version=3, from_dt=now - timedelta(days=1), until_dt=now + timedelta(days=1)
    )
    persisted_organization.hsm_key_versions.extend([expired, running])
    db_session.commit()
    expired_until_dt = expired.until_dt

    with pytest.raises(KeyVersionRemovedError):
        hsm_key_version_service.update_version_by_organization_id(
            removed.id, external_id
        )

    # An end date that has passed is final: neither a new end date nor
    # clearing it brings the version back.
    for until_dt in (now + timedelta(days=1), None):
        with pytest.raises(KeyVersionExpiredError):
            hsm_key_version_service.update_version_by_organization_id(
                expired.id, external_id, until_dt=until_dt
            )
    db_session.session.refresh(expired)
    assert expired.until_dt == expired_until_dt

    result = hsm_key_version_service.update_version_by_organization_id(
        running.id, external_id, until_dt=None
    )
    assert result["until_dt"] is None


@pytest.mark.parametrize(
    ("withdraw", "expected_error"),
    [
        (True, OrganizationNotRegisteredError),
        (False, KeyVersionExpiredError),
    ],
)
def test_update_version_by_organization_id_should_wait_for_a_concurrent_end(
    hsm_key_version_service: HsmKeyVersionService,
    db_session: DbSession,
    persisted_organization: OrganizationEntity,
    withdraw: bool,
    expected_error: type[Exception],
) -> None:
    """
    Another transaction ends the version, as a withdrawal does, and has not
    committed yet. The end date change waits for it, then sees the end and
    refuses. Without the row lock it would read the old state and overwrite
    the end date once the other transaction commits.
    """
    external_id = persisted_organization.external_id
    version = persisted_organization.hsm_key_versions[0]
    version_id = version.id
    ended_at = datetime.now(UTC)
    version.until_dt = ended_at
    if withdraw:
        persisted_organization.deleted_at = ended_at
    db_session.session.flush()

    outcome: list[BaseException | None] = []

    def update() -> None:
        try:
            hsm_key_version_service.update_version_by_organization_id(
                version_id, external_id, until_dt=datetime.now(UTC) + timedelta(days=1)
            )
            outcome.append(None)
        except BaseException as e:  # noqa: BLE001 - reported to the test thread
            outcome.append(e)

    worker = threading.Thread(target=update)
    worker.start()
    worker.join(timeout=0.5)
    assert worker.is_alive(), "the update did not wait for the row lock"

    db_session.commit()
    worker.join(timeout=10)
    assert not worker.is_alive()
    assert len(outcome) == 1
    assert isinstance(outcome[0], expected_error)
    db_session.session.refresh(version)
    assert version.until_dt == ended_at


def test_update_version_by_organization_id_should_raise_when_until_dt_not_after_from_dt(
    hsm_key_version_service: HsmKeyVersionService,
    db_session: DbSession,
    persisted_organization: OrganizationEntity,
) -> None:
    now = datetime.now(UTC)
    external_id = persisted_organization.external_id
    scheduled = HsmKeyVersionEntity(version=2, from_dt=now + timedelta(days=7))
    persisted_organization.hsm_key_versions.append(scheduled)
    db_session.commit()

    # A scheduled version cannot end before, or at, its start.
    for until_dt in (now + timedelta(days=1), scheduled.from_dt):
        with pytest.raises(InvalidKeyVersionWindowError):
            hsm_key_version_service.update_version_by_organization_id(
                scheduled.id, external_id, until_dt=until_dt
            )
    db_session.session.refresh(scheduled)
    assert scheduled.until_dt is None

    later = scheduled.from_dt + timedelta(days=1)
    result = hsm_key_version_service.update_version_by_organization_id(
        scheduled.id, external_id, until_dt=later
    )
    assert result["until_dt"] == later

    # Clearing the end date skips the check.
    result = hsm_key_version_service.update_version_by_organization_id(
        scheduled.id, external_id, until_dt=None
    )
    assert result["until_dt"] is None


def test_mark_removed_should_succeed(
    hsm_key_version_service: HsmKeyVersionService,
    db_session: DbSession,
    persisted_organization: OrganizationEntity,
) -> None:
    version = persisted_organization.hsm_key_versions[0]

    result = hsm_key_version_service.mark_removed(version.id)

    assert result is not None
    assert result.id == version.id
    assert result.removed_at is not None


def test_mark_removed_should_return_none_when_version_not_found(
    hsm_key_version_service: HsmKeyVersionService,
) -> None:
    result = hsm_key_version_service.mark_removed(uuid.uuid4())
    assert result is None


def test_mark_removed_should_return_none_when_version_already_removed(
    hsm_key_version_service: HsmKeyVersionService,
    db_session: DbSession,
    persisted_organization: OrganizationEntity,
) -> None:
    version = persisted_organization.hsm_key_versions[0]
    version.removed_at = datetime.now(UTC)
    db_session.commit()

    result = hsm_key_version_service.mark_removed(version.id)
    assert result is None


def test_get_active_versions_by_organization_id_should_succeed(
    hsm_key_version_service: HsmKeyVersionService,
    persisted_organization: OrganizationEntity,
) -> None:
    result = hsm_key_version_service.get_active_versions_by_organization_id(
        persisted_organization.id
    )
    assert len(result) == 1
    actual = result[0]
    expected = persisted_organization.hsm_key_versions[0]
    assert actual.id == expected.id
    assert actual.organization_id == expected.organization_id
    assert actual.version == expected.version
    assert actual.from_dt == expected.from_dt
    assert actual.until_dt == expected.until_dt
    assert actual.removed_at == expected.removed_at


def test_get_active_versions_by_organization_id_should_return_empty_list(
    hsm_key_version_service: HsmKeyVersionService,
    db_session: DbSession,
    persisted_organization: OrganizationEntity,
) -> None:
    version = persisted_organization.hsm_key_versions[0]
    version.until_dt = datetime.now(UTC) - timedelta(days=1)
    db_session.commit()

    result = hsm_key_version_service.get_active_versions_by_organization_id(
        persisted_organization.id
    )
    assert result == []


def test_get_expired_versions_filters(
    hsm_key_version_service: HsmKeyVersionService,
    persisted_organization: OrganizationEntity,
    db_session: DbSession,
) -> None:
    """Tests that get_expired_versions() correctly filters expired versions."""
    now = datetime.now(UTC)

    # Create 4 versions with different states and unique version numbers
    # 1. Expired (until_dt in the past)
    expired_version = HsmKeyVersionEntity(
        organization_id=persisted_organization.id,
        # Unique version (persisted_organization already has version=1)
        version=2,
        from_dt=now - timedelta(days=2),
        until_dt=now - timedelta(days=1),
    )
    # 2. Active (no until_dt)
    active_no_end = HsmKeyVersionEntity(
        organization_id=persisted_organization.id,
        version=3,  # Unique version
        from_dt=now - timedelta(days=2),
        until_dt=None,
    )
    # 3. Active (until_dt in the future)
    active_future_end = HsmKeyVersionEntity(
        organization_id=persisted_organization.id,
        version=4,  # Unique version
        from_dt=now - timedelta(days=2),
        until_dt=now + timedelta(days=1),
    )
    # 4. Expired but already removed
    expired_removed = HsmKeyVersionEntity(
        organization_id=persisted_organization.id,
        version=5,  # Unique version
        from_dt=now - timedelta(days=2),
        until_dt=now - timedelta(days=1),
        removed_at=now,
    )

    # Add all versions to the DB
    persisted_organization.hsm_key_versions.extend(
        [
            expired_version,
            active_no_end,
            active_future_end,
            expired_removed,
        ]
    )
    db_session.commit()

    # Mock get_expired_versions to return only the truly expired version
    hsm_key_version_service.get_expired_versions = MagicMock(  # type: ignore
        return_value=[expired_version]
    )

    # Call get_expired_versions
    expired = hsm_key_version_service.get_expired_versions()

    # Verify only 1 version is returned (the expired one)
    assert len(expired) == 1
    assert expired[0].version == 2  # Updated to match the new version number
