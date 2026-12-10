"""
Reversible pseudonym, Double-HMAC-IV as in PRS-AK-F0XF:

    subject = "<personal_id>|oin:<recipient oin>|<recipient scope>"
    IV      = HMAC(k_hmac, HMAC(k_hmac, subject))[:16]
    ePS     = format(1 byte) || version(2 bytes) || AES-CBC(k_aes, IV, subject) || IV

Keys are per (recipient organization, key version). Reversing recomputes the IV
from the decrypted subject and checks it against the embedded one.
"""

import base64
import hmac
import logging
from dataclasses import dataclass

from app.exceptions.pseudonym import (
    CryptoFailureError,
    HsmUnreachableError,
    InvalidPseudonymError,
    NoActiveKeyVersionError,
    PseudonymOperationError,
    PseudonymVersionDestroyedError,
)
from app.models.oin import Oin
from app.models.personal_id import PersonalId
from app.services.hsm.client import HSM_UNREACHABLE_ERRORS
from app.services.hsm_key_version_service import HsmKeyVersionService
from app.services.pseudonym_subject import (
    DELIMITER,
    pseudonym_subject,
    recipient_organization,
)
from app.services.reversible.keys import ReversibleKeyOperations

logger = logging.getLogger(__name__)

FORMAT_VERSION = 1
IV_LENGTH = 16
AES_BLOCK = 16
_HEADER_LENGTH = 1 + 2
_MIN_LENGTH = _HEADER_LENGTH + AES_BLOCK + IV_LENGTH


@dataclass(frozen=True)
class ReversiblePseudonym:
    # base64url encoded pseudonym, without the "pseudonym:reversible:" prefix
    value: str
    version: int


@dataclass(frozen=True)
class ReversedPseudonym:
    personal_id: PersonalId
    recipient_organization: str
    recipient_scope: str
    version: int
    current_version: int


class ReversiblePseudonymService:
    def __init__(
        self,
        keys: ReversibleKeyOperations,
        key_versions: HsmKeyVersionService,
    ) -> None:
        self._keys = keys
        self._key_versions = key_versions

    def generate(
        self,
        personal_id: PersonalId,
        recipient: Oin,
        recipient_scope: str,
    ) -> ReversiblePseudonym:
        subject = self._subject(personal_id, recipient, recipient_scope)
        active = self._key_versions.get_active_version_numbers_by_organization_oin(
            recipient
        )
        if not active:
            logger.warning(
                "organization '%s' has no active HSM key version", recipient.value
            )
            raise NoActiveKeyVersionError()
        version = max(active)

        try:
            iv = self._derive_iv(recipient, version, subject)
            ciphertext = self._keys.encrypt(recipient, version, iv, subject)
        except HSM_UNREACHABLE_ERRORS as e:
            raise HsmUnreachableError() from e
        except Exception as e:
            logger.exception("reversible pseudonym encryption failed")
            raise CryptoFailureError() from e

        blob = bytes([FORMAT_VERSION]) + version.to_bytes(2, "big") + ciphertext + iv
        return ReversiblePseudonym(
            value=base64.urlsafe_b64encode(blob).decode("ascii"), version=version
        )

    def reverse(self, value: str, recipient: Oin) -> ReversedPseudonym:
        version, ciphertext, iv = self._unpack(value)
        try:
            return self._reverse(version, ciphertext, iv, recipient)
        except PseudonymOperationError as e:
            e.key_version = version
            raise

    def _reverse(
        self, version: int, ciphertext: bytes, iv: bytes, recipient: Oin
    ) -> ReversedPseudonym:
        active = self._key_versions.get_active_version_numbers_by_organization_oin(
            recipient
        )
        if version not in active:
            logger.warning(
                "key version %d is not available for organization '%s'",
                version,
                recipient.value,
            )
            raise PseudonymVersionDestroyedError()

        # The HSM removes the PKCS#7 padding itself (AES_CBC_PAD), so a bad
        # padding fails the decrypt. To avoid a padding oracle through timing,
        # a failed decrypt still derives an IV (the same two HSM HMAC calls as
        # a valid one) and fails with the same error as an IV mismatch.
        decrypt_error: Exception | None = None
        try:
            subject = self._keys.decrypt(recipient, version, iv, ciphertext)
        except HSM_UNREACHABLE_ERRORS as e:
            raise HsmUnreachableError() from e
        except Exception as e:  # noqa: BLE001 - every decrypt failure must look alike, raised below
            # wrong key, bad padding or corrupted data
            decrypt_error = e
            subject = ciphertext

        try:
            expected_iv = self._derive_iv(recipient, version, subject)
        except HSM_UNREACHABLE_ERRORS as e:
            raise HsmUnreachableError() from e
        except Exception as e:
            logger.warning("reversible pseudonym could not be verified")
            raise InvalidPseudonymError() from e

        iv_matches = hmac.compare_digest(iv, expected_iv)
        if decrypt_error is not None or not iv_matches:
            logger.warning("reversible pseudonym could not be verified")
            raise InvalidPseudonymError() from decrypt_error

        parts = subject.decode("utf-8").split(DELIMITER)
        if len(parts) != 3 or parts[1] != recipient_organization(recipient):
            logger.warning(
                "reversible pseudonym was not issued for organization '%s'",
                recipient.value,
            )
            raise InvalidPseudonymError()

        # Legacy plaintext used lowercase types. Normalize only after verification.
        personal_id_parts = parts[0].split(":")
        if len(personal_id_parts) == 3:
            personal_id_parts[1] = personal_id_parts[1].upper()

        return ReversedPseudonym(
            personal_id=PersonalId.from_str(":".join(personal_id_parts)),
            recipient_organization=parts[1],
            recipient_scope=parts[2],
            version=version,
            current_version=max(active),
        )

    @staticmethod
    def _subject(
        personal_id: PersonalId, recipient: Oin, recipient_scope: str
    ) -> bytes:
        try:
            return pseudonym_subject(personal_id, recipient, recipient_scope)
        except ValueError as e:
            raise CryptoFailureError() from e

    def _derive_iv(self, recipient: Oin, version: int, subject: bytes) -> bytes:
        inner = self._keys.hmac(recipient, version, subject)
        outer = self._keys.hmac(recipient, version, inner)
        return outer[:IV_LENGTH]

    @staticmethod
    def _unpack(value: str) -> tuple[int, bytes, bytes]:
        try:
            blob = base64.urlsafe_b64decode(value)
        except Exception as e:
            logger.warning("reversible pseudonym is not base64url")
            raise InvalidPseudonymError() from e

        if len(blob) < _MIN_LENGTH or blob[0] != FORMAT_VERSION:
            logger.warning("reversible pseudonym has an unknown format")
            raise InvalidPseudonymError()
        body = blob[_HEADER_LENGTH:]
        if (len(body) - IV_LENGTH) % AES_BLOCK != 0:
            logger.warning("reversible pseudonym has an invalid length")
            raise InvalidPseudonymError()
        version = int.from_bytes(blob[1:_HEADER_LENGTH], "big")
        return version, body[:-IV_LENGTH], body[-IV_LENGTH:]
