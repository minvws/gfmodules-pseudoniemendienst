import inject

from app.config import get_config
from app.services.auth.header import AuthHeaderService
from app.services.http_service import HttpService
from app.services.saml.client import SamlServiceClient


def container_config(binder: inject.Binder) -> None:
    config = get_config()

    auth_header_service = AuthHeaderService(
        expected_audiences=config.authorization_headers.expected_audiences
    )
    binder.bind(AuthHeaderService, auth_header_service)

    if not config.saml_service.url:
        raise ValueError("saml_service.url is not configured.")
    saml_service_client = SamlServiceClient(
        HttpService(
            endpoint=config.saml_service.url,
            timeout=config.saml_service.timeout,
            mtls_cert=config.saml_service.cert_file,
            mtls_key=config.saml_service.key_file,
            verify_ca=config.saml_service.ca_cert_file or True,
        )
    )
    binder.bind(SamlServiceClient, saml_service_client)


def get_auth_headers_service() -> AuthHeaderService:
    return inject.instance(AuthHeaderService)


def get_saml_service_client() -> SamlServiceClient:
    return inject.instance(SamlServiceClient)


def configure() -> None:
    if not inject.is_configured():
        inject.configure(container_config, once=True)
