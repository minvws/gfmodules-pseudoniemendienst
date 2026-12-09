import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import gfmodules.logging as gflog
import uvicorn
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from gfmodules.logging.exceptions import log_unhandled_exception
from gfmodules.logging.middleware import (
    RequestContextMiddleware,
    restore_request_context,
)
from starlette.requests import Request

from app import container
from app.config import _ENVIRONMENT_CONFIG_PATH_NAME, _PATH, get_config
from app.logging.events import Log
from app.routers.default import router as default_router
from app.routers.health import router as health_router
from app.routers.jwks import router as jwks_router

logger = logging.getLogger(__name__)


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
    config = get_config()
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

    fastapi = FastAPI(
        docs_url=config.uvicorn.docs_url,
        redoc_url=config.uvicorn.redoc_url,
        title="Pseudoniemendienst well-known API",
        summary="Well-known endpoints of the Pseudoniemendienst",
        root_path=config.uvicorn.root_path,
        lifespan=_lifespan,
    )

    container.configure()

    fastapi.add_exception_handler(Exception, _unhandled_exception_handler)
    fastapi.add_middleware(RequestContextMiddleware)

    for router in (default_router, health_router, jwks_router):
        fastapi.include_router(router)

    return fastapi


def create_fastapi_app() -> FastAPI:
    application_init()
    return setup_fastapi()
