import logging

import gfmodules.logging as gflog

from app.db.models.hsm_key_versions import HsmKeyVersionEntity
from app.logging.events import (
    KEY_TYPE_IRREVERSIBLE_KEY,
    KEY_TYPE_OPRF_SECRET,
    KEY_TYPE_REVERSIBLE_KEY,
    Log,
)
from app.models.identifier_type import key_identifier
from app.services.hsm_key_version_service import HsmKeyVersionService
from app.services.key_destroyer import KeyDestroyer

logger = logging.getLogger(__name__)


class HsmKeyCleanupService:
    """
    Destroys the keys of expired key versions and marks the version as removed.
    """

    def __init__(
        self,
        oprf_keys: KeyDestroyer,
        irreversible_keys: KeyDestroyer,
        reversible_keys: KeyDestroyer,
        version_service: HsmKeyVersionService,
    ) -> None:
        self.__keys_by_key_type = (
            (oprf_keys, KEY_TYPE_OPRF_SECRET),
            (irreversible_keys, KEY_TYPE_IRREVERSIBLE_KEY),
            (reversible_keys, KEY_TYPE_REVERSIBLE_KEY),
        )
        self.__version_service = version_service

    def cleanup_expired_keys(self) -> int:
        cleaned = 0
        failed = 0
        for version in self.__version_service.get_expired_versions():
            if self._cleanup_version(version):
                cleaned += 1
            else:
                failed += 1

        if cleaned:
            logger.info("cleaned up %d expired HSM key version(s)", cleaned)
        if failed:
            logger.warning("failed to clean up %d expired HSM key version(s)", failed)
        return cleaned

    def _cleanup_version(self, version: HsmKeyVersionEntity) -> bool:
        try:
            self._destroy_keys(version)
        except Exception as e:  # noqa: BLE001 - any HSM failure must not stop the run
            # Leave the version untouched so the next run retries it.
            gflog.emit(
                logger,
                Log.HSM_OPERATION_FAILED,
                "failed to destroy expired HSM keys",
                fields={
                    "operation_type": "destroy",
                    "error_reason": type(e).__name__,
                },
                exc_info=e,
            )
            return False

        self.__version_service.mark_removed(version.id)
        return True

    def _destroy_keys(self, version: HsmKeyVersionEntity) -> None:
        oin = version.organization.external_id
        for keys, key_type in self.__keys_by_key_type:
            if keys.destroy(oin, version.version):
                gflog.emit(
                    logger,
                    Log.KEY_VERSION_DESTROYED,
                    "expired HSM key version destroyed",
                    fields={
                        "key_type": key_type,
                        "organization_identifier": key_identifier(oin),
                        "destroyed_version": version.version,
                    },
                )
