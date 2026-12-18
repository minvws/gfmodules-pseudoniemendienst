from dataclasses import dataclass

from gfprsshared.models.external_id import ExternalId
from gfprsshared.protocols.key_destroyer import KeyDestroyer

from app.services.hsm.client import HsmClient


@dataclass(frozen=True)
class OprfHsmKeyLabel:
    organization: ExternalId
    version: int

    def __str__(self) -> str:
        # <type>-<identifier>, so that the label matches the one the cleanup derives from the stored organization. For
        # an OIN this is the oin-<OIN> label of the keys that existed before external ids.
        return f"{self.organization.type}-{self.organization.identifier}-oprf-v{self.version}"


class HsmOprfKeyDestroyer(KeyDestroyer):
    def __init__(self, client: HsmClient) -> None:
        self._client = client

    def destroy(self, organization: ExternalId, version: int) -> bool:
        return self._client.destroy_if_present(
            str(OprfHsmKeyLabel(organization, version))
        )


class LocalOprfKeyDestroyer(KeyDestroyer):
    def destroy(self, organization: ExternalId, version: int) -> bool:
        return False
