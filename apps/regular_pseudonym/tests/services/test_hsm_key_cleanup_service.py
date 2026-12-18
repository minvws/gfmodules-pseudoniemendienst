import uuid
from unittest.mock import MagicMock

from gfmodules.logging.testing import capture_records
from gfprsshared.models.external_id import ExternalId
from gfprsshared.utils.datetime import now_utc

from app.db.models.hsm_key_versions import HsmKeyVersionEntity
from app.db.models.organization import OrganizationEntity
from app.logging.events import KEY_TYPE_IRREVERSIBLE_KEY, Log
from app.services.hsm_key_cleanup_service import HsmKeyCleanupService

LOGGER = "app.services.hsm_key_cleanup_service"
ORGANIZATION_ID = ExternalId("oin:00000099000000008000")


def _version(number: int) -> HsmKeyVersionEntity:
    return HsmKeyVersionEntity(
        id=uuid.uuid4(),
        organization=OrganizationEntity(external_id=ORGANIZATION_ID, name="test_org"),
        version=number,
        from_dt=now_utc(),
    )


def _destroyer(destroyed: bool = True) -> MagicMock:
    destroyer = MagicMock()
    destroyer.destroy.return_value = destroyed
    return destroyer


def _version_service(*versions: HsmKeyVersionEntity) -> MagicMock:
    service = MagicMock()
    service.get_expired_versions.return_value = list(versions)
    return service


def _service(
    oprf: MagicMock, irp: MagicMock, rp: MagicMock, versions: MagicMock
) -> HsmKeyCleanupService:
    return HsmKeyCleanupService(
        oprf_keys=oprf,
        irreversible_keys=irp,
        reversible_keys=rp,
        version_service=versions,
    )


def test_cleanup_destroys_all_three_key_types_and_marks_the_version_removed() -> None:
    version = _version(3)
    oprf, irp, rp = _destroyer(True), _destroyer(True), _destroyer(True)
    versions = _version_service(version)

    assert _service(oprf, irp, rp, versions).cleanup_expired_keys() == 1

    for destroyer in (oprf, irp, rp):
        destroyer.destroy.assert_called_once_with(ORGANIZATION_ID, 3)
    versions.mark_removed.assert_called_once_with(version.id)


def test_cleanup_marks_the_version_removed_when_no_key_existed() -> None:
    version = _version(3)
    oprf, irp, rp = _destroyer(False), _destroyer(False), _destroyer(False)
    versions = _version_service(version)

    with capture_records(LOGGER) as captured:
        assert _service(oprf, irp, rp, versions).cleanup_expired_keys() == 1

    assert captured.for_event(Log.KEY_VERSION_DESTROYED) == []
    versions.mark_removed.assert_called_once_with(version.id)


def test_cleanup_emits_only_for_the_key_types_that_were_destroyed() -> None:
    version = _version(3)
    oprf, irp, rp = _destroyer(False), _destroyer(True), _destroyer(False)
    versions = _version_service(version)

    with capture_records(LOGGER) as captured:
        assert _service(oprf, irp, rp, versions).cleanup_expired_keys() == 1

    (destroyed,) = captured.for_event(Log.KEY_VERSION_DESTROYED)
    assert destroyed.record.key_type == KEY_TYPE_IRREVERSIBLE_KEY
    assert destroyed.record.destroyed_version == 3


def test_cleanup_keeps_the_version_when_destroying_fails() -> None:
    version = _version(7)
    oprf = _destroyer()
    oprf.destroy.side_effect = RuntimeError("hsm down")
    versions = _version_service(version)
    service = _service(oprf, _destroyer(), _destroyer(), versions)

    with capture_records(LOGGER) as captured:
        assert service.cleanup_expired_keys() == 0

    versions.mark_removed.assert_not_called()
    (failed,) = captured.for_event(Log.HSM_OPERATION_FAILED)
    assert failed.record.operation_type == "destroy"
    assert failed.record.error_reason == "RuntimeError"
    assert captured.for_event(Log.KEY_VERSION_DESTROYED) == []


def test_cleanup_continues_after_a_version_that_fails() -> None:
    first, second = _version(1), _version(2)
    oprf = _destroyer()
    oprf.destroy.side_effect = [True, RuntimeError("hsm down")]
    versions = _version_service(first, second)
    service = _service(oprf, _destroyer(), _destroyer(), versions)

    assert service.cleanup_expired_keys() == 1

    versions.mark_removed.assert_called_once_with(first.id)


def test_cleanup_returns_zero_when_no_version_expired() -> None:
    oprf, irp, rp = _destroyer(), _destroyer(), _destroyer()
    versions = _version_service()

    assert _service(oprf, irp, rp, versions).cleanup_expired_keys() == 0

    oprf.destroy.assert_not_called()
    versions.mark_removed.assert_not_called()
