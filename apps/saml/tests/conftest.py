from collections.abc import Callable, Generator

import gfmodules.logging as gflog
import pytest
from fastapi import FastAPI
from gfmodules.logging import ConfigLogging
from gfmodules.logging.testing import reset_for_tests
from gfprsshared.models.auth.data import AuthorizationScope
from gfprsshared.models.auth.headers import AuthHeaders
from gfprsshared.models.external_id import ExternalId
from starlette.testclient import TestClient

from app.application import setup_fastapi
from app.config import set_config
from app.container import get_auth_headers_service, get_saml_service_client
from app.logging.events import Log
from app.services.auth.header import AuthHeaderService
from app.services.http_service import HttpService
from app.services.saml.client import SamlServiceClient
from tests.test_config import get_test_config


@pytest.fixture(autouse=True)
def logging_catalogue() -> Generator[None, None, None]:
    gflog.configure(
        config=ConfigLogging(console_streams=["debug"], access_logs=True),
        loglevel="DEBUG",
        catalogue=Log,
        strict_fields=True,
    )
    try:
        yield
    finally:
        reset_for_tests()


@pytest.fixture(scope="session")
def expected_audiences() -> list[str]:
    config = get_test_config()
    return config.authorization_headers.expected_audiences


@pytest.fixture(scope="session")
def auth_headers_service(expected_audiences: list[str]) -> AuthHeaderService:
    return AuthHeaderService(expected_audiences=expected_audiences)


@pytest.fixture(scope="session")
def saml_service_client() -> SamlServiceClient:
    config = get_test_config()
    assert config.saml_service.url is not None
    http_service = HttpService(
        endpoint=config.saml_service.url, timeout=config.saml_service.timeout
    )
    return SamlServiceClient(http_service)


@pytest.fixture
def http_service() -> HttpService:
    return HttpService(endpoint="http://example.org", timeout=1)


@pytest.fixture(scope="session")
def app(
    auth_headers_service: AuthHeaderService,
    saml_service_client: SamlServiceClient,
) -> FastAPI:
    set_config(get_test_config())
    app = setup_fastapi()

    app.dependency_overrides[get_auth_headers_service] = lambda: auth_headers_service
    app.dependency_overrides[get_saml_service_client] = lambda: saml_service_client

    return app


@pytest.fixture
def client(app: FastAPI) -> TestClient:
    return TestClient(app)


@pytest.fixture(scope="session")
def valid_organization_id() -> ExternalId:
    return ExternalId("oin:00000099000000002000")


@pytest.fixture(scope="session")
def valid_organization_id_2() -> ExternalId:
    return ExternalId("oin:00000099000000003000")


@pytest.fixture(scope="session")
def valid_client_organization_id() -> ExternalId:
    return ExternalId("oin:00000099000000001000")


@pytest.fixture(scope="session")
def valid_client_common_name() -> str:
    return "client_common_name"


ALL_SCOPES = " ".join(scope.value for scope in AuthorizationScope)


@pytest.fixture
def valid_headers(
    valid_organization_id: ExternalId,
    valid_client_organization_id: ExternalId,
    valid_client_common_name: str,
) -> dict[str, str]:
    return {
        "x-gf-sub": valid_organization_id.identifier,
        "x-gf-act-sub": valid_client_organization_id.identifier,
        "x-gf-act-cn": valid_client_common_name,
        "x-gf-audience": "prs.service",
        "x-gf-scope": ALL_SCOPES,
    }


@pytest.fixture
def headers_with_scopes(
    valid_headers: dict[str, str],
) -> Callable[..., dict[str, str]]:
    def _build(*scopes: AuthorizationScope) -> dict[str, str]:
        return {
            **valid_headers,
            "x-gf-scope": " ".join(scope.value for scope in scopes),
        }

    return _build


@pytest.fixture(scope="session")
def auth_headers(
    valid_organization_id: ExternalId,
    valid_client_organization_id: ExternalId,
    valid_client_common_name: str,
    expected_audiences: list[str],
) -> AuthHeaders:
    return AuthHeaders(
        organization_id=valid_client_organization_id,
        client_organization_id=valid_organization_id,
        client_organization_common_name=valid_client_common_name,
        audience="".join(expected_audiences),
        scope=AuthorizationScope.SAML_PSEUDONYM.value,  # type: ignore
    )
