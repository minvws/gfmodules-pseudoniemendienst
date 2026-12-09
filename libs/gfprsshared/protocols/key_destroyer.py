from typing import Protocol

from gfprsshared.models.oin import Oin


class KeyDestroyer(Protocol):
    def destroy(self, organization: ExternalId, version: int) -> bool: ...
