import inject

from app.config import get_config
from app.db.db import Database
from app.services.auth.header import AuthHeaderService
from app.services.authorization_service import AuthorizationService
from app.services.hsm_key_cleanup_service import HsmKeyCleanupService
from app.services.hsm_key_version_service import HsmKeyVersionService
from app.services.irreversible.service import IrreversiblePseudonymService
from app.services.jwe_token import JweTokenService
from app.services.jwt_signer import JwtSigningService
from app.services.key_operations import KeyOperations
from app.services.organization_public_key_service import OrganizationPublicKeyService
from app.services.reversible.service import ReversiblePseudonymService


def container_config(binder: inject.Binder) -> None:
    config = get_config()

    db = Database(config_database=config.database)
    binder.bind(Database, db)

    organization_public_key_service = OrganizationPublicKeyService(db)
    binder.bind(OrganizationPublicKeyService, organization_public_key_service)

    authorization_service = AuthorizationService(db)
    binder.bind(AuthorizationService, authorization_service)

    hsm_key_version_service = HsmKeyVersionService(db)
    binder.bind(HsmKeyVersionService, hsm_key_version_service)

    auth_header_service = AuthHeaderService(
        expected_audiences=config.authorization_headers.expected_audiences
    )
    binder.bind(AuthHeaderService, auth_header_service)

    key_operations = KeyOperations.from_config(config, hsm_key_version_service)

    # Bound as None when signing is disabled
    jwt_signing_service = (
        JwtSigningService.from_config(config.jwt_signing, key_operations.hsm_client)
        if config.jwt_signing.enabled
        else None
    )
    binder.bind(JwtSigningService, jwt_signing_service)

    jwe_token_service = JweTokenService(jwt_signing_service)
    binder.bind(JweTokenService, jwe_token_service)

    reversible_pseudonym_service = ReversiblePseudonymService(
        key_operations.reversible_keys, hsm_key_version_service
    )
    binder.bind(ReversiblePseudonymService, reversible_pseudonym_service)

    irreversible_pseudonym_service = IrreversiblePseudonymService(
        key_operations.irreversible_keys, hsm_key_version_service
    )
    binder.bind(IrreversiblePseudonymService, irreversible_pseudonym_service)

    hsm_key_cleanup_service = HsmKeyCleanupService(
        oprf_keys=key_operations.oprf_keys,
        irreversible_keys=key_operations.irreversible_keys,
        reversible_keys=key_operations.reversible_keys,
        version_service=hsm_key_version_service,
    )
    binder.bind(HsmKeyCleanupService, hsm_key_cleanup_service)


def get_organization_public_key_service() -> OrganizationPublicKeyService:
    return inject.instance(OrganizationPublicKeyService)


def get_authorization_service() -> AuthorizationService:
    return inject.instance(AuthorizationService)


def get_reversible_pseudonym_service() -> ReversiblePseudonymService:
    return inject.instance(ReversiblePseudonymService)


def get_irreversible_pseudonym_service() -> IrreversiblePseudonymService:
    return inject.instance(IrreversiblePseudonymService)


def get_hsm_key_cleanup_service() -> HsmKeyCleanupService:
    return inject.instance(HsmKeyCleanupService)


def get_database() -> Database:
    return inject.instance(Database)


def get_hsm_key_version_service() -> HsmKeyVersionService:
    return inject.instance(HsmKeyVersionService)


def get_auth_headers_service() -> AuthHeaderService:
    return inject.instance(AuthHeaderService)


def get_jwe_token_service() -> JweTokenService:
    return inject.instance(JweTokenService)


def get_jwt_signing_service() -> JwtSigningService | None:
    return inject.instance(JwtSigningService)


def configure() -> None:
    if not inject.is_configured():
        inject.configure(container_config, once=True)
