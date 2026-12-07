import logging
from dataclasses import dataclass
from typing import Protocol

import gfmodules.logging as gflog
import pyoprf

from app.logging.events import KEY_TYPE_OPRF_SECRET, Log
from app.models.identifier_type import OrganizationIdentifier, key_identifier
from app.models.oin import Oin
from app.services.hsm.client import HsmClient, HsmKeyNotFound
from app.services.hsm_key_version_service import HsmKeyVersionService
from app.services.key_destroyer import KeyDestroyer

logger = logging.getLogger(__name__)


class OprfEvaluator(KeyDestroyer, Protocol):
    def evaluate(
        self, recipient_org_oin: Oin, blinded_bytes: bytes
    ) -> dict[int, bytes]: ...


@dataclass(frozen=True)
class OprfHsmKeyLabel:
    oin: OrganizationIdentifier
    version: int

    def __str__(self) -> str:
        # <type>-<identifier>, from the bare identifier: also for a RecipientOrganizationOin whose str() carries the
        # "oin:" prefix, so that the label matches the one the cleanup derives from the stored organization. For an
        # OIN this is the oin-<OIN> label of the keys that exist already.
        return f"{self.oin.type}-{self.oin.identifier}-oprf-v{self.version}"


class LocalOprfEvaluator(OprfEvaluator):
    def __init__(self, server_key: bytes):
        self._server_key = server_key

    def evaluate(
        self, recipient_org_oin: Oin, blinded_bytes: bytes
    ) -> dict[int, bytes]:
        return {1: pyoprf.evaluate(self._server_key, blinded_bytes)}

    def destroy(self, oin: OrganizationIdentifier, version: int) -> bool:
        return False


class HsmOprfEvaluator(OprfEvaluator):
    def __init__(
        self,
        client: HsmClient,
        hsm_key_version_service: HsmKeyVersionService,
    ):
        self._client = client
        self._hsm_key_version_service = hsm_key_version_service

    def evaluate(
        self,
        recipient_org_oin: Oin,
        blinded_bytes: bytes,
    ) -> dict[int, bytes]:
        active_versions = self._hsm_key_version_service.get_active_version_numbers_by_organization_oin(
            recipient_org_oin
        )

        ret: dict[int, bytes] = {}
        for version in active_versions:
            label = OprfHsmKeyLabel(recipient_org_oin, version)
            try:
                ret[version] = self._client.oprf_evaluate(str(label), blinded_bytes)
            except HsmKeyNotFound:
                # First use of this key version: create the secret and retry.
                self._generate_key(label)
                ret[version] = self._client.oprf_evaluate(str(label), blinded_bytes)

        return ret

    def destroy(self, oin: OrganizationIdentifier, version: int) -> bool:
        return self._client.destroy_if_present(str(OprfHsmKeyLabel(oin, version)))

    def _generate_key(self, label: OprfHsmKeyLabel) -> None:
        if not self._client.generate_oprf_key(str(label)):
            # Another instance won the race; its key is the one we use.
            return
        # PRS-KEY-001: OPRF secrets are generated lazily on first use.
        gflog.emit(
            logger,
            Log.KEY_GENERATED,
            "OPRF secret generated in HSM",
            fields={
                "key_type": KEY_TYPE_OPRF_SECRET,
                "organization_identifier": key_identifier(label.oin),
                "secret_id": str(label),
                "key_version": label.version,
            },
        )
