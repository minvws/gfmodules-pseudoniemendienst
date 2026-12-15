import logging

import gfmodules.logging as gflog
from gfmodules.logging import LogEvent
from gfprsshared.enums.personal_id_type import PersonalIdType
from gfprsshared.exceptions.access import (
    AccessError,
    NotAllowedToRequestError,
    RecipientNotFoundError,
)
from gfprsshared.exceptions.pseudonym import PseudonymOperationError
from gfprsshared.models.auth.context import AuthContext
from gfprsshared.models.external_id import ExternalId

from app.logging.events import Log
from app.logging.exchange_audit import ExchangeAudit
from app.services.authorization_service import AuthorizationService


def authorize_exchange(
    logger: logging.Logger,
    authorization_service: AuthorizationService,
    auth: AuthContext,
    recipient: ExternalId,
    personal_id_type: PersonalIdType,
    operation: str,
) -> None:
    audit = ExchangeAudit.from_auth(auth, recipient).fields()

    def deny(reason: str, missing_flag: str, error: AccessError) -> None:
        if personal_id_type is PersonalIdType.PERSONAL_ID and isinstance(
            error, (NotAllowedToRequestError, RecipientNotFoundError)
        ):
            gflog.emit(
                logger,
                Log.PERSONAL_ID_EXCHANGE_REFUSED,
                f"Personal ID exchange refused ({reason}): {error.message}",
                fields={**audit, "missing_flag": missing_flag},
            )
            return
        gflog.emit(
            logger,
            Log.AUTHORIZATION_DENIED,
            f"Authorization denied ({reason}): {error.message}",
            fields={**audit, "requested_operation": operation, "error_reason": reason},
        )

    try:
        authorization_service.validate_allowed_to_request(
            auth.claims.organization_id, personal_id_type
        )
    except AccessError as e:
        deny(f"sender_may_not_request_{personal_id_type}", "request_personal_id", e)
        raise

    try:
        authorization_service.validate_allowed_to_receive(recipient, personal_id_type)
    except AccessError as e:
        deny(f"recipient_may_not_receive_{personal_id_type}", "receive_personal_id", e)
        raise


def log_pseudonym_failure(
    logger: logging.Logger,
    audit: ExchangeAudit,
    error: PseudonymOperationError,
    event: LogEvent,
    message: str,
) -> None:
    gflog.emit(
        logger,
        event,
        message,
        exc_info=error,
        fields={**audit.fields(), "error_type": error.error_type},
    )
