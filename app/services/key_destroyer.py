from typing import Protocol

from app.models.identifier_type import OrganizationIdentifier


class KeyDestroyer(Protocol):
    def destroy(self, oin: OrganizationIdentifier, version: int) -> bool: ...
