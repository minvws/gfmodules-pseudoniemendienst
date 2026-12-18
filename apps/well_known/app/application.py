import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import gfmodules.logging as gflog
import uvicorn
from fastapi import FastAPI, Security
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
from app.config import _ENVIRONMENT_CONFIG_PATH_NAME, _PATH, get_config
from app.logging.events import Log
from app.routers.default import router as default_router
from app.routers.health import router as health_router
from app.routers.jwks import router as jwks_router

logger = logging.getLogger(__name__)


API_DESCRIPTION = """
The Pseudoniemendienst (PRS) publishes the public keys receivers need to verify
the pseudonym JWTs it signs, together with the service version and health status.

This service exposes only public, unauthenticated endpoints. Every configured
signing key is listed, including keys no longer active, so tokens signed before a
rotation stay verifiable; receivers select the key by the `kid` in the JWT header.
"""

# OpenAPI extension to describe the possible authorization scopes. See https://swagger.io/docs/specification/v3_0/openapi-extensions/
SCOPES_EXTENSION = "x-authorization-scopes"


GF_HEADER_SECURITY_SCHEMES: dict[str, dict[str, str]] = {
    "AudienceHeader": {
        "type": "apiKey",
        "in": "header",
        "name": "x-gf-audience",
        "description": "The accepted audience, e.g.: `https://localhost:6503`",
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


@asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
    async with gflog.lifespan_logging(
        logger,
        version="unknown",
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
        title="Pseudoniemendienst well-known API",
        summary="Well-known endpoints of the Pseudoniemendienst",
        description=API_DESCRIPTION,
        openapi_tags=TAGS_METADATA,
        root_path=config.uvicorn.root_path,
        lifespan=_lifespan,
        dependencies=gf_header_params(config.uvicorn.document_gf_headers),
    )

    container.configure()

    fastapi.add_exception_handler(Exception, _unhandled_exception_handler)
    fastapi.add_middleware(RequestContextMiddleware)

    for router in (default_router, health_router, jwks_router):
        fastapi.include_router(router)

    install_openapi_extensions(fastapi, config.uvicorn.document_gf_headers)
    return fastapi


def create_fastapi_app() -> FastAPI:
    application_init()
    return setup_fastapi()
