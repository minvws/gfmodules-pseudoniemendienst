import base64
import logging
from dataclasses import dataclass
from typing import Self

from gfprsshared.protocols.key_destroyer import KeyDestroyer

from app.config import Config, ConfigHsm, ConfigLocalKeys
from app.services.hsm.client import HsmClient
from app.services.hsm_key_version_service import HsmKeyVersionService
from app.services.http_service import HttpService
from app.services.irreversible.keys import (
    HsmIrreversibleKeyOperations,
    IrreversibleKeyOperations,
    LocalIrreversibleKeyOperations,
)
from app.services.oprf.keys import HsmOprfKeyDestroyer, LocalOprfKeyDestroyer
from app.services.reversible.keys import (
    HsmReversibleKeyOperations,
    LocalReversibleKeyOperations,
    ReversibleKeyOperations,
)

logger = logging.getLogger(__name__)

_MIN_MASTER_KEY_BYTES = 32


def _load_master_key(raw: str) -> bytes:
    if not raw:
        raise ValueError(
            "local_keys.master_key is not configured. Set a base64-encoded key of "
            "at least 32 bytes, e.g. `openssl rand -base64 32`."
        )

    key = base64.urlsafe_b64decode(raw)
    if len(key) < _MIN_MASTER_KEY_BYTES:
        raise ValueError(
            f"local_keys.master_key is too short ({len(key)} bytes decoded); "
            f"at least {_MIN_MASTER_KEY_BYTES} bytes are required."
        )

    return key


@dataclass(frozen=True)
class KeyOperations:
    reversible_keys: ReversibleKeyOperations
    irreversible_keys: IrreversibleKeyOperations
    oprf_keys: KeyDestroyer
    hsm_client: HsmClient | None = None

    @classmethod
    def from_config(cls, config: Config, version_service: HsmKeyVersionService) -> Self:
        if config.hsm.url:
            return cls._hsm(config.hsm, version_service)
        if not config.local_keys.enabled:
            raise ValueError(
                "No key backend configured: set hsm.url, or set local_keys.enabled=True "
                "to use keys derived from the master key (development and testing only)."
            )
        return cls._local(config.local_keys)

    @classmethod
    def _hsm(cls, config: ConfigHsm, version_service: HsmKeyVersionService) -> Self:
        hsm_client = HsmClient(
            HttpService(
                endpoint=f"{config.url}/hsm/{config.module}/{config.slot}",
                timeout=config.timeout,
                mtls_cert=config.cert_file,
                mtls_key=config.key_file,
                verify_ca=config.ca_cert_file or True,
            )
        )
        return cls(
            reversible_keys=HsmReversibleKeyOperations(hsm_client),
            irreversible_keys=HsmIrreversibleKeyOperations(hsm_client),
            oprf_keys=HsmOprfKeyDestroyer(hsm_client),
            hsm_client=hsm_client,
        )

    @classmethod
    def _local(cls, config: ConfigLocalKeys) -> Self:
        logger.warning(
            "HSM not configured, using keys derived from the master key (development and testing only)"
        )
        master_key = _load_master_key(config.master_key.get_secret_value())
        return cls(
            reversible_keys=LocalReversibleKeyOperations(master_key),
            irreversible_keys=LocalIrreversibleKeyOperations(master_key),
            oprf_keys=LocalOprfKeyDestroyer(),
        )
