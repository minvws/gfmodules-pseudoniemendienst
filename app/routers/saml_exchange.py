import logging
from typing import Annotated, Any

import gfmodules.logging as gflog
from fastapi import APIRouter, Body, Depends, HTTPException, Security
from fastapi.encoders import jsonable_encoder
from gfprsshared.models.auth.context import AuthContext
from gfprsshared.models.auth.data import AuthorizationScope
from starlette.responses import JSONResponse

from app import container
from app.auth import require_scopes
from app.logging.events import Log
from app.services.saml.client import SamlServiceClient, SamlServiceError

logger = logging.getLogger(__name__)
router = APIRouter()

FAIL_TEXT = "SAML exchange failed"


@router.post(
    "/saml-exchange/reversible-pseudonym",
    summary="MOCK: exchange a DigiD SAML response for a reversible pseudonym",
    tags=["SAML Exchange Services"],
    description="""
**This endpoint is a mock.** The payload is forwarded to the internal PRS-SAML
service (the SAML-ontvanger), which currently echoes it back unchanged; no SAML
decryption or validation is performed, and no pseudonym is derived.

Requires the `prs:saml-pseudonym` OAuth scope; the token itself is
validated upstream by the OIN-verifier proxy, which forwards its scopes in the
`x-gf-scope` header.
""",
    responses={502: {"description": FAIL_TEXT}},
)
def post_reversible_pseudonym(
    payload: Annotated[Any, Body(...)],
    auth: Annotated[
        AuthContext,
        Security(
            require_scopes,
            scopes=[AuthorizationScope.SAML_PSEUDONYM.value],
        ),
    ],
    saml_client: Annotated[
        SamlServiceClient, Depends(container.get_saml_service_client)
    ],
) -> JSONResponse:
    acting_organization_identifier = str(auth.claims.client_organization_id)

    try:
        result = saml_client.decrypt(payload)
    except SamlServiceError as e:
        gflog.emit(
            logger,
            Log.SAML_EXCHANGE_FAILED,
            "SAML exchange failed: PRS-SAML service error",
            fields={
                "acting_organization_identifier": acting_organization_identifier,
                "error_type": e.error_type,
            },
        )
        raise HTTPException(status_code=502, detail=FAIL_TEXT) from e

    gflog.emit(
        logger,
        Log.SAML_EXCHANGE_OK,
        "SAML exchange succeeded (mock: request echoed via PRS-SAML)",
        fields={"acting_organization_identifier": acting_organization_identifier},
    )
    return JSONResponse(jsonable_encoder(result))
