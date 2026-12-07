from typing import Protocol

from app.models.external_id import ExternalId


class KeyDestroyer(Protocol):
    def destroy(self, organization: ExternalId, version: int) -> bool: ...
