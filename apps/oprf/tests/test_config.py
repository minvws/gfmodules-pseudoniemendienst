import base64
import secrets

from pydantic import SecretStr

from app.config import (
    Config,
    ConfigApp,
    ConfigAuthorizationHeaders,
    ConfigDatabase,
    ConfigHsm,
    ConfigJwtSigning,
    ConfigLocalKeys,
    ConfigUvicorn,
    LogLevel,
)


def genkey(len: int) -> str:
    key_bytes = secrets.token_bytes(len)
    return base64.urlsafe_b64encode(key_bytes).decode("ascii")


def get_test_config() -> Config:
    return Config(
        app=ConfigApp(
            loglevel=LogLevel.debug,
            enable_test_routes=True,
        ),
        database=ConfigDatabase(
            dsn=SecretStr(
                # "postgresql+psycopg://postgres:postgres@localhost/testing"
                "postgresql+psycopg://postgres:postgres@postgres:5432/postgres"
            ),
            retry_backoff=[],
        ),
        uvicorn=ConfigUvicorn(
            swagger_enabled=False,
            docs_url="/docs",
            redoc_url="/redocs",
        ),
        authorization_headers=ConfigAuthorizationHeaders(
            expected_audiences=["prs.service"]
        ),
        hsm=ConfigHsm(url="http://example.org"),
        local_keys=ConfigLocalKeys(oprf_server_key_file="/path/to/oprf_key"),
        jwt_signing=ConfigJwtSigning(
            enabled=False,
            issuer="https://prs.test",
            key_files=[],
            hsm_key_labels=[],
            active_key_file="",
            active_key_label="",
        ),
    )
