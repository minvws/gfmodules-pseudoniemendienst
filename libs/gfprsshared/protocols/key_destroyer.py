from typing import Protocol

from gfprsshared.models.external_id import ExternalId


class KeyDestroyer(Protocol):
    def destroy(self, organization: ExternalId, version: int) -> bool: ...
