from typing import Protocol

from gfprsshared.models.oin import Oin


class KeyDestroyer(Protocol):
    def destroy(self, oin: Oin, version: int) -> bool: ...
