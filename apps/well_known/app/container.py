import inject

from app.config import ConfigHsm, get_config
from app.services.hsm.client import HsmClient
from app.services.http_service import HttpService
from app.services.jwt_signer import JwtSigningService


def _hsm_client(config: ConfigHsm) -> HsmClient | None:
    if not config.url:
        return None
    return HsmClient(
        HttpService(
            endpoint=f"{config.url}/hsm/{config.module}/{config.slot}",
            timeout=config.timeout,
            mtls_cert=config.cert_file,
            mtls_key=config.key_file,
            verify_ca=config.ca_cert_file or True,
        )
    )


def container_config(binder: inject.Binder) -> None:
    config = get_config()
    jwt_service = JwtSigningService.from_config(
        config.jwt_signing, _hsm_client(config.hsm)
    )
    binder.bind(JwtSigningService, jwt_service)


def get_jwt_signing_service() -> JwtSigningService:
    return inject.instance(JwtSigningService)


def configure() -> None:
    if not inject.is_configured():
        inject.configure(container_config, once=True)
