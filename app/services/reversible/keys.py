import hashlib
import hmac
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal, Protocol

import gfmodules.logging as gflog
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from gfprsshared.crypto.hkdf import hkdf_derive
from gfprsshared.models.oin import Oin
from gfprsshared.protocols.key_destroyer import KeyDestroyer

from app.logging.events import KEY_TYPE_REVERSIBLE_KEY, Log
from app.models.external_id import ExternalId
from app.services.hkdf import hkdf_derive
from app.services.hsm.client import HsmClient, HsmKeyNotFound

logger = logging.getLogger(__name__)

KeyKind = Literal["aes", "hmac"]


# PKCS#11 can't use a generic secret as an AES key, so every version has two
# objects: <type>-<identifier>-rp-v<version>-hmac and <type>-<identifier>-rp-v<version>-aes.
@dataclass(frozen=True)
class ReversibleKeyLabel:
    organization: ExternalId
    version: int
    kind: KeyKind

    def __str__(self) -> str:
        # <type>-<identifier>, so that the label matches the one the cleanup derives from the stored organization. For
        # an OIN this is the oin-<OIN> label of the keys that existed before external ids.
        return f"{self.organization.type}-{self.organization.identifier}-rp-v{self.version}-{self.kind}"


def reversible_key_labels(
    organization: ExternalId, version: int
) -> tuple[ReversibleKeyLabel, ...]:
    return (
        ReversibleKeyLabel(organization, version, "aes"),
        ReversibleKeyLabel(organization, version, "hmac"),
    )


class ReversibleKeyOperations(KeyDestroyer, Protocol):
    """Keys are created on first use by hmac/encrypt; decrypt never creates
    them, since a missing key there means the pseudonym cannot be genuine."""

    def hmac(self, organization: ExternalId, version: int, data: bytes) -> bytes:
        """HMAC-SHA256 with the organization/version HMAC key."""
        ...

    def encrypt(
        self, organization: ExternalId, version: int, iv: bytes, data: bytes
    ) -> bytes:
        """AES-256-CBC with PKCS#7 padding under the organization/version AES key."""
        ...

    def decrypt(
        self, organization: ExternalId, version: int, iv: bytes, data: bytes
    ) -> bytes: ...


class LocalReversibleKeyOperations(ReversibleKeyOperations):
    """HKDF from the master key. Development and tests only."""

    def __init__(self, master_key: bytes) -> None:
        self._master_key = master_key

    def _key(self, organization: ExternalId, version: int, kind: KeyKind) -> bytes:
        info = f"prs:rp:{kind}:{organization.key_identifier}:v{version}".encode()
        return hkdf_derive(self._master_key, info, 32)

    def hmac(self, organization: ExternalId, version: int, data: bytes) -> bytes:
        return hmac.new(
            self._key(organization, version, "hmac"), data, hashlib.sha256
        ).digest()

    def encrypt(
        self, organization: ExternalId, version: int, iv: bytes, data: bytes
    ) -> bytes:
        padder = padding.PKCS7(128).padder()
        padded = padder.update(data) + padder.finalize()
        aes = algorithms.AES(self._key(organization, version, "aes"))
        # CBC is intended (Sonar S5542): the IV is a deterministic HMAC over the subject
        # (Double-HMAC-IV, PRS-AK-F0XF) and is verified on reversal, and the HSM
        # uses the same AES_CBC_PAD mechanism.
        encryptor = Cipher(aes, modes.CBC(iv)).encryptor()  # NOSONAR
        return encryptor.update(padded) + encryptor.finalize()

    def decrypt(
        self, organization: ExternalId, version: int, iv: bytes, data: bytes
    ) -> bytes:
        aes = algorithms.AES(self._key(organization, version, "aes"))
        # CBC is intended (Sonar S5542): the IV is a deterministic HMAC over the subject
        # (Double-HMAC-IV, PRS-AK-F0XF) and is verified on reversal, and the HSM
        # uses the same AES_CBC_PAD mechanism.
        decryptor = Cipher(aes, modes.CBC(iv)).decryptor()  # NOSONAR
        padded = decryptor.update(data) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()

    def destroy(self, organization: ExternalId, version: int) -> bool:
        return False


class HsmReversibleKeyOperations(ReversibleKeyOperations):
    def __init__(self, client: HsmClient) -> None:
        self._client = client

    def _with_keys(
        self, organization: ExternalId, version: int, operation: Callable[[], bytes]
    ) -> bytes:
        """Run the operation; on the first use of a key version create the keys
        and run it once more. Saves a lookup round trip on every other call."""
        try:
            return operation()
        except HsmKeyNotFound:
            self._create_keys(organization, version)
            return operation()

    def destroy(self, organization: ExternalId, version: int) -> bool:
        destroyed = False
        for label in reversible_key_labels(organization, version):
            destroyed |= self._client.destroy_if_present(str(label))
        return destroyed

    def _create_keys(self, organization: ExternalId, version: int) -> None:
        for label in reversible_key_labels(organization, version):
            if label.kind == "aes":
                created = self._client.generate_aes_key(str(label))
            else:
                created = self._client.generate_secret_key(str(label))
            if not created:
                # Another instance won the race; its key is the one we use.
                continue
            # PRS-KEY-001: reversible pseudonym keys are generated lazily on first use.
            gflog.emit(
                logger,
                Log.KEY_GENERATED,
                "reversible pseudonym key generated in HSM",
                fields={
                    "key_type": KEY_TYPE_REVERSIBLE_KEY,
                    "organization_identifier": str(organization),
                    "secret_id": str(label),
                    "key_version": version,
                },
            )

    def hmac(self, organization: ExternalId, version: int, data: bytes) -> bytes:
        label = str(ReversibleKeyLabel(organization, version, "hmac"))
        return self._with_keys(
            organization, version, lambda: self._client.hmac(label, data)
        )

    def encrypt(
        self, organization: ExternalId, version: int, iv: bytes, data: bytes
    ) -> bytes:
        label = str(ReversibleKeyLabel(organization, version, "aes"))
        return self._with_keys(
            organization, version, lambda: self._client.encrypt(label, iv, data)
        )

    def decrypt(
        self, organization: ExternalId, version: int, iv: bytes, data: bytes
    ) -> bytes:
        return self._client.decrypt(
            str(ReversibleKeyLabel(organization, version, "aes")), iv, data
        )
