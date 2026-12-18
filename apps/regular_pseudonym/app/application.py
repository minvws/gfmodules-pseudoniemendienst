import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import gfmodules.logging as gflog
import uvicorn
from fastapi import Depends, FastAPI, Security
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader
from gfmodules.logging.exceptions import log_unhandled_exception
from gfmodules.logging.middleware import (
    RequestContextMiddleware,
    restore_request_context,
)
from gfprsshared.models.auth.data import SCOPE_DESCRIPTIONS, AuthorizationScope
from starlette.requests import Request

from app import container
from app.auth import get_auth_ctx, require_scopes
from app.config import _ENVIRONMENT_CONFIG_PATH_NAME, _PATH, get_config
from app.logging.events import Log
from app.routers.administration.hsm_key_version import router as hsm_key_version_router
from app.routers.administration.key import router as key_router
from app.routers.default import router as default_router
from app.routers.errors import (
    install_app_error_handler,
    install_validation_error_handler,
)
from app.routers.exchange.router import router as exchange_router
from app.routers.health import router as health_router
from app.utils.version import load_version_json

logger = logging.getLogger(__name__)


API_DESCRIPTION = """
The Pseudoniemendienst (PRS) lets parties exchange data about a person without
sharing their BSN. Instead of a BSN, parties exchange **reversible pseudonyms** and **pseudonyms**
that are scoped to a recipient organization and scope.

A recipient organization is identified by an external id that carries its type:
`oin:<20-character OIN>`, `ura:<URA number>` or `kvk:<8-digit KVK number>`
(e.g. `oin:00000099000000001000`, `ura:12345678`).

This service exposes the exchange endpoints and the administration endpoints for
registering public keys and managing HSM key versions. The exchange and
administration endpoints are protected by mutual TLS (mTLS); the service
information endpoints are public.
"""

# OpenAPI extension to describe the possible authorization scopes. See https://swagger.io/docs/specification/v3_0/openapi-extensions/
SCOPES_EXTENSION = "x-authorization-scopes"


GF_HEADER_SECURITY_SCHEMES: dict[str, dict[str, str]] = {
    "AudienceHeader": {
        "type": "apiKey",
        "in": "header",
        "name": "x-gf-audience",
        "description": "The accepted audience, e.g.: `https://localhost:6504`",
    },
    "SubjectHeader": {
        "type": "apiKey",
        "in": "header",
        "name": "x-gf-sub",
        "description": "The organization name (should be an OIN), e.g.: `00000003123456780000`",
    },
    "ActorCnHeader": {
        "type": "apiKey",
        "in": "header",
        "name": "x-gf-act-cn",
        "description": "The client's (actor) CN, e.g.: `www.example.com`",
    },
    "ActorSubjectHeader": {
        "type": "apiKey",
        "in": "header",
        "name": "x-gf-act-sub",
        "description": "The client's (actor) subject (should be an OIN), e.g.: `00000003123456780000`",
    },
}

BEARER_SECURITY_SCHEME: dict[str, dict[str, str]] = {
    "BearerAuth": {
        "type": "http",
        "scheme": "bearer",
        "bearerFormat": "JWT",  # Optional, helps UI display context
    }
}


def install_openapi_extensions(fastapi: FastAPI, document_gf_headers: bool) -> None:
    """
    Extend the generated OpenAPI schema with the authorization scope catalogue
    and the security schemes. Wraps FastAPI's own schema builder so the title,
    description, tags and root path configured on the app are preserved.
    """
    build_schema = fastapi.openapi

    def openapi() -> dict[str, Any]:
        if fastapi.openapi_schema:
            return fastapi.openapi_schema

        schema = build_schema()

        schema[SCOPES_EXTENSION] = {
            scope.value: SCOPE_DESCRIPTIONS[scope] for scope in AuthorizationScope
        }

        security_schemes = schema.setdefault("components", {}).setdefault(
            "securitySchemes", {}
        )
        security_schemes.update(
            GF_HEADER_SECURITY_SCHEMES
            if document_gf_headers
            else BEARER_SECURITY_SCHEME
        )

        # Apply the security schemes globally in the schema (UI only) so the
        # "lock" icon appears on all endpoints, WITHOUT enforcing it in the code.
        schema["security"] = [{name: [] for name in security_schemes}]

        fastapi.openapi_schema = schema
        return schema

    fastapi.openapi = openapi  # type: ignore[method-assign]


GF_HEADERS = [
    "x-gf-sub",
    "x-gf-act-sub",
    "x-gf-act-cn",
    "x-gf-audience",
    "x-gf-scope",
]


def gf_header_params(document_gf_headers: bool) -> list[Any]:
    if not document_gf_headers:
        return []

    return [
        Security(APIKeyHeader(name=header, scheme_name=header, auto_error=False))
        for header in GF_HEADERS
    ]


TAGS_METADATA = [
    {
        "name": "Service Information",
        "description": (
            "Public, unauthenticated endpoints reporting the service version and "
            "health status, and the keys for verifying signed pseudonyms. Useful "
            "for load balancers, monitoring, smoke tests, and receivers."
        ),
    },
    {
        "name": "Key Registration Services",
        "description": (
            "Register and manage the public keys that pseudonyms and reversible "
            "pseudonyms are encrypted to. To register a public key, the request "
            "must include a JWS signed by the corresponding private key, proving "
            "ownership of that private key."
        ),
    },
    {
        "name": "Key Version Services",
        "description": (
            "Manage the HSM key versions used to derive pseudonyms. Multiple "
            "versions can be active at once to support key rotation, where older "
            "versions remain available alongside the latest one."
        ),
    },
    {
        "name": "Exchange Services",
        "description": (
            "Exchange a personal ID for a reversible or irreversible pseudonym "
            "targeted at a recipient organization/scope. Instead of a personal "
            "ID, the irreversible exchange also takes a previously issued "
            "reversible pseudonym, which is reversed first. The personal ID "
            "exchange turns a reversible pseudonym back into its personal ID. "
            "Every exchange requires both the calling and the recipient "
            "organization to be authorized for that personal ID type by a PRS "
            "administrator."
        ),
    },
]


def get_uvicorn_params() -> dict[str, Any]:
    config = get_config()

    kwargs: dict[str, Any] = {
        "host": config.uvicorn.host,
        "port": config.uvicorn.port,
        "factory": True,
    }
    if (
        config.uvicorn.use_ssl
        and config.uvicorn.ssl_base_dir is not None
        and config.uvicorn.ssl_cert_file is not None
        and config.uvicorn.ssl_key_file is not None
    ):
        kwargs["ssl_keyfile"] = (
            config.uvicorn.ssl_base_dir + "/" + config.uvicorn.ssl_key_file
        )
        kwargs["ssl_certfile"] = (
            config.uvicorn.ssl_base_dir + "/" + config.uvicorn.ssl_cert_file
        )
    return kwargs


def run() -> None:
    uvicorn.run("app.application:create_fastapi_app", **get_uvicorn_params())


def application_init() -> None:
    setup_logging()
    gflog.install_excepthook(logger)


def setup_logging() -> None:
    config = get_config()
    gflog.configure(config=config.logging, loglevel=config.app.loglevel, catalogue=Log)


def _read_version() -> str:
    data = load_version_json()
    if data is None:
        return "unknown"
    return str(data.get("version", "unknown"))


@asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
    async with gflog.lifespan_logging(
        logger,
        version=_read_version(),
        config_path=os.environ.get(_ENVIRONMENT_CONFIG_PATH_NAME, _PATH),
    ):
        yield


@restore_request_context
def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    log_unhandled_exception(logger, request, exc)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


def setup_fastapi() -> FastAPI:
    config = get_config()

    swagger = config.uvicorn.swagger_enabled
    fastapi = FastAPI(
        docs_url=config.uvicorn.docs_url if swagger else None,
        redoc_url=config.uvicorn.redoc_url if swagger else None,
        title="Pseudoniemendienst regular pseudonym API",
        summary="Pseudonym exchange endpoints of the Pseudoniemendienst",
        description=API_DESCRIPTION,
        openapi_tags=TAGS_METADATA,
        root_path=config.uvicorn.root_path,
        lifespan=_lifespan,
        dependencies=gf_header_params(config.uvicorn.document_gf_headers),
    )

    container.configure()

    fastapi.add_exception_handler(Exception, _unhandled_exception_handler)
    install_app_error_handler(fastapi)
    install_validation_error_handler(fastapi)

    for router in (default_router, health_router):
        fastapi.include_router(router)

    fastapi.include_router(exchange_router, dependencies=[Depends(get_auth_ctx)])

    # OAuth protected administration routes
    administration_routers = [
        key_router,
        hsm_key_version_router,
    ]
    for router in administration_routers:
        fastapi.include_router(
            router,
            prefix="/administration",
            dependencies=[
                Depends(get_auth_ctx),
                Security(
                    require_scopes, scopes=[AuthorizationScope.ADMINISTRATION.value]
                ),
            ],
        )

    install_openapi_extensions(fastapi, config.uvicorn.document_gf_headers)
    fastapi.add_middleware(RequestContextMiddleware)

    return fastapi


def create_fastapi_app() -> FastAPI:
    application_init()
    return setup_fastapi()
