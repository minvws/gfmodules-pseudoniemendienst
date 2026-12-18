import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import gfmodules.logging as gflog
import uvicorn
from fastapi import Depends, FastAPI, Security
from fastapi.responses import JSONResponse
from gfmodules.logging.exceptions import log_unhandled_exception
from gfmodules.logging.middleware import (
    RequestContextMiddleware,
    restore_request_context,
)
from gfprsshared.models.auth.data import AuthorizationScope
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

    fastapi = FastAPI(
        docs_url=config.uvicorn.docs_url,
        redoc_url=config.uvicorn.redoc_url,
        title="Pseudoniemendienst regular pseudonym API",
        summary="Pseudonym exchange endpoints of the Pseudoniemendienst",
        root_path=config.uvicorn.root_path,
        lifespan=_lifespan,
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

    fastapi.add_middleware(RequestContextMiddleware)

    return fastapi


def create_fastapi_app() -> FastAPI:
    application_init()
    return setup_fastapi()
