import base64
import json
from typing import Annotated, Any

import rfc8785
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from fastapi import APIRouter, Depends, HTTPException
from jwcrypto import jwe, jwk, jws
from pydantic import BaseModel, ConfigDict, Field, PlainSerializer, ValidateAs
from starlette.responses import JSONResponse

from app import container
from app.services.jwt_signer import JwtSigningService
from app.services.oprf.oprf_service import OprfService

router = APIRouter()


class ParsedPrivateKey:
    def __init__(self, pem: str) -> None:
        self.pem = pem
        self.key = jwk.JWK.from_pyca(load_pem_private_key(pem.encode(), password=None))


class JweReceiverRequest(BaseModel):
    model_config = ConfigDict(serialize_by_alias=True, extra="forbid")

    jwe: str = Field(pattern=r"^[^.]*(\.[^.]*){4}$")
    private_key: Annotated[
        ParsedPrivateKey,
        ValidateAs(str, ParsedPrivateKey),
        PlainSerializer(lambda value: value.pem, return_type=str),
        Field(alias="priv_key_pem"),
    ]


class ReceiverRequest(JweReceiverRequest):
    blind_factor: str


class InputRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    personalId: dict[str, Any] = Field(
        description="Any JSON object, canonicalized with RFC 8785 before OPRF blinding.",
        examples=[{"landCode": "NL", "type": "BSN", "value": "950000012"}],
    )


def _b64url_json(part: str) -> Any:
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _verify_signature(token: str, kid: str, signing: JwtSigningService | None) -> str:
    """Checks the inner JWS against this PRS's own signing keys."""
    if signing is None:
        return "not checked: JWT signing is disabled"
    for public in signing.public_jwks():
        if public["kid"] == kid:
            parsed = jws.JWS()
            parsed.deserialize(token)
            try:
                parsed.verify(jwk.JWK(**public), alg=public["alg"])
            except jws.InvalidJWSSignature:
                return "invalid"
            return "valid"
    return "unknown kid"


def _jwe_report(
    req: JweReceiverRequest, signing: JwtSigningService | None
) -> dict[str, Any]:
    """
    The JWE headers and claims, and for a nested JWT the inner JWS header and
    signature check.
    """
    priv_key = req.private_key.key
    token = jwe.JWE.from_jose_token(req.jwe)
    inner: dict[str, Any] | None = None
    try:
        token.decrypt(priv_key)
        plaintext = token.payload.decode("utf-8")
        if token.jose_header.get("cty") == "JWT":
            header_part, payload_part, _ = plaintext.split(".")
            inner_headers = _b64url_json(header_part)
            decrypted = _b64url_json(payload_part)
            inner = {
                "headers": inner_headers,
                "signature": _verify_signature(
                    plaintext, inner_headers.get("kid", ""), signing
                ),
            }
        else:
            decrypted = json.loads(plaintext)
    except Exception as e:  # noqa: BLE001
        decrypted = f"Could not decrypt JWE: {e}"

    return {
        "jwe_data": req.jwe,
        "priv_key_pem": req.private_key.pem,
        "priv_key_kid": priv_key.thumbprint(),
        "jwe": {
            "headers": token.jose_header,
            "decrypted": decrypted,
        },
        "jws": inner,
    }


@router.post(
    "/test/oprf/client",
    summary="Create a blinded input and factor for JSON input",
    tags=["OPRF Testing Services"],
    responses={
        422: {
            "description": (
                "The request body is invalid or personalId cannot be canonicalized "
                "as RFC 8785 JSON."
            )
        }
    },
    description="""
This endpoint is for testing purposes only. It simulates the client-side OPRF
blinding process. The request must contain only personalId, whose value is a JSON
object. Its contents are not validated as an identifier. The object is canonicalized
using RFC 8785 before blinding.

The example identifier follows the
[Identifier data model](https://minvws.github.io/generiekefuncties-docs/en/pseudonymisation.html#identifier)
in the Pseudonymisation implementation guide. It is not a required schema or a
default. This helper does not perform HKDF. The Pseudoniemendienst
receives only the blinded input.
""",
)
def post_test_client(
    req: InputRequest,
    oprf_service: Annotated[OprfService, Depends(container.get_oprf_service)],
) -> JSONResponse:
    try:
        personal_id = rfc8785.dumps(req.personalId).decode("utf-8")
    except (rfc8785.CanonicalizationError, UnicodeError) as e:
        raise HTTPException(
            status_code=422, detail="personalId must be valid RFC 8785 JSON"
        ) from e
    return JSONResponse(oprf_service.blind_input(personal_id))


@router.post(
    "/test/oprf/receiver",
    summary="Test receiver decryption of JWE with blind factor",
    tags=["OPRF Testing Services"],
    description="""
This endpoint is for testing purposes only. It simulates the server-side OPRF
finalization process. Given a JWE and a blind factor, it decrypts the JWE
using the provided private key and finalizes the pseudonym using the blind factor.

Note that the private key provided should starts with -----BEGIN PRIVATE KEY-----
and should be all on a single line.
""",
)
def post_test_receiver(
    req: ReceiverRequest,
    oprf_service: Annotated[OprfService, Depends(container.get_oprf_service)],
    signing: Annotated[
        JwtSigningService | None, Depends(container.get_jwt_signing_service)
    ],
) -> JSONResponse:
    report = _jwe_report(req, signing)
    decrypted = report["jwe"]["decrypted"]

    subject = "unknown"
    pseudonym = "unknown"
    if isinstance(decrypted, dict):
        subject = decrypted.get("subject", "").split(":")[-1]
        try:
            pseudonym = oprf_service.finalize(req.blind_factor, subject)
        except Exception as e:  # noqa: BLE001
            pseudonym = f"Could not finalize pseudonym: {e}"

    return JSONResponse(
        {
            **report,
            "blind_factor": req.blind_factor,
            "eval_subject": subject,
            "final_pseudonym": pseudonym,
        }
    )


@router.post(
    "/test/jwe/decode",
    summary="Decode a JWE with a specific private key",
    tags=["OPRF Testing Services"],
    description="""
This endpoint is for testing purposes only. It decodes a given JWE using the provided private key. It does not
check any mtls or organizational permissions.
""",
)
def post_test_jwe_decode(
    req: JweReceiverRequest,
    signing: Annotated[
        JwtSigningService | None, Depends(container.get_jwt_signing_service)
    ],
) -> JSONResponse:
    return JSONResponse(_jwe_report(req, signing))
