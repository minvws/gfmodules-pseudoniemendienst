import logging
from typing import Annotated

import gfmodules.logging as gflog
from fastapi import APIRouter, Depends, Security
from gfprsshared.enums.personal_id_type import PersonalIdType
from gfprsshared.exceptions.pseudonym import PseudonymOperationError
from gfprsshared.models.auth.context import AuthContext
from gfprsshared.models.auth.data import AuthorizationScope
from gfprsshared.models.requests.exchange import (
    REVERSIBLE_PSEUDONYM_PREFIX,
    ExchangeInputRequest,
)
from jwcrypto.jwk import JWK
from starlette.responses import Response

from app import container
from app.auth import require_scopes
from app.logging.events import Log
from app.logging.exchange_audit import ExchangeAudit
from app.routers.exchange.support import (
    authorize_exchange,
    get_recipient_public_key,
    log_pseudonym_failure,
    resolve_personal_id,
)
from app.services.authorization_service import AuthorizationService
from app.services.jwe_token import JweTokenService
from app.services.organization_public_key_service import OrganizationPublicKeyService
from app.services.reversible.service import ReversiblePseudonymService

logger = logging.getLogger(__name__)
router = APIRouter()

_OPERATION = "exchange:reversible-pseudonym"
_FAILED = "Reversible pseudonym creation failed"


@router.post(
    "/reversible-pseudonym",
    summary="Exchange a personal ID or reversible pseudonym for a reversible pseudonym",
    status_code=201,
    response_class=Response,
    responses={
        201: {
            "description": (
                "A JWE encrypted to the recipient's public key for the scope. Its "
                "decrypted `subject` claim is `pseudonym:reversible:<...>`."
            ),
            "content": {"application/jwe": {}},
        },
        400: {
            "description": (
                "The personal ID is malformed, or the reversible pseudonym cannot "
                "be reversed for the calling organization."
            )
        },
        403: {
            "description": (
                "Insufficient scope (the token requires `prs:pseudonym`), the "
                "calling organization is not registered, or it is not allowed to "
                "request reversible pseudonyms."
            )
        },
        404: {
            "description": (
                "The recipient organization is unknown, is not allowed to receive "
                "reversible pseudonyms, has no public key registered for the "
                "scope, or has no active HSM key version."
            )
        },
        410: {
            "description": (
                "The reversible pseudonym was issued under a key version of the "
                "calling organization that has since been destroyed, so it can "
                "no longer be reversed."
            )
        },
        500: {"description": "The pseudonym could not be produced."},
        503: {"description": "The HSM could not be reached; retry later."},
    },
    description="""
Exchange a personal ID for a reversible pseudonym bound to the recipient
organization and scope. The pseudonym is deterministic for the same input and
can only be reversed to the personal ID by the PRS itself.

Instead of `personalId`, `reversiblePseudonym` may hold a reversible pseudonym
that was issued to the calling organization, as the bare value or as received
(`pseudonym:reversible:<...>`); the PRS reverses it first and never returns the
personal ID.

Requires the `prs:pseudonym` OAuth scope. Before the input is processed, two
administrator-managed authorizations are checked: the calling organization
must be allowed to request reversible pseudonyms, and the recipient
organization must be allowed to receive them. The sender is checked first, so
an unauthorized caller cannot probe which recipient organizations exist.
""",
)
def exchange_reversible_pseudonym(
    req: ExchangeInputRequest,
    auth: Annotated[
        AuthContext,
        Security(
            require_scopes,
            scopes=[AuthorizationScope.PSEUDONYM.value],
        ),
    ],
    authorization_service: Annotated[
        AuthorizationService, Depends(container.get_authorization_service)
    ],
    organization_public_key_service: Annotated[
        OrganizationPublicKeyService,
        Depends(container.get_organization_public_key_service),
    ],
    pseudonym_service: Annotated[
        ReversiblePseudonymService,
        Depends(container.get_reversible_pseudonym_service),
    ],
    jwe_token_service: Annotated[
        JweTokenService, Depends(container.get_jwe_token_service)
    ],
) -> Response:
    authorize_exchange(
        logger,
        authorization_service,
        auth,
        req.recipientOrganization,
        PersonalIdType.REVERSIBLE_PSEUDONYM,
        _OPERATION,
    )
    audit = ExchangeAudit.from_auth(auth, req.recipientOrganization)

    personal_id = resolve_personal_id(
        logger,
        pseudonym_service,
        audit,
        req,
        auth.claims.organization_id,
        _FAILED,
    )

    public_key = get_recipient_public_key(
        logger,
        organization_public_key_service,
        audit,
        req.recipientOrganization,
        req.recipientScope,
    )

    try:
        pseudonym = pseudonym_service.generate(
            personal_id=personal_id,
            recipient=req.recipientOrganization,
            recipient_scope=req.recipientScope,
        )
    except PseudonymOperationError as e:
        log_pseudonym_failure(logger, audit, e, Log.PSEUDONYM_CREATE_FAILED, _FAILED)
        raise

    token = jwe_token_service.build(
        audience=str(req.recipientOrganization),
        scope=req.recipientScope,
        subject=REVERSIBLE_PSEUDONYM_PREFIX + pseudonym.value,
        pub_key=JWK(**public_key.jwk),
        extra_claims={"keyVersion": pseudonym.version},
    )

    gflog.emit(
        logger,
        Log.PSEUDONYM_REVERSIBLE_CREATED,
        "Reversible pseudonym created",
        fields={
            **audit.fields(),
            "domain": req.recipientScope,
            "key_version": pseudonym.version,
        },
    )
    return Response(status_code=201, content=token, media_type="application/jwe")
