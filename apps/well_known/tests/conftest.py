from collections.abc import Generator
from pathlib import Path
from unittest.mock import MagicMock

import gfmodules.logging as gflog
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from gfmodules.logging import ConfigLogging
from gfmodules.logging.testing import reset_for_tests
from starlette.testclient import TestClient

from app.application import setup_fastapi
from app.config import set_config
from app.container import get_jwt_signing_service
from app.logging.events import Log
from app.services.hsm.client import HsmClient
from app.services.http_service import HttpService
from app.services.jwt_signer import HsmJwtSigner, JwtSigningService, LocalJwtSigner
from tests.test_config import JWT_ISSUER, get_test_config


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


def generate_rsa_keypair() -> tuple[str, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    public_key = private_key.public_key()

    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    public_key_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    return private_key_pem, public_key_pem


@pytest.fixture
def jwt_signing_service() -> JwtSigningService:
    private_key_pem, _ = generate_rsa_keypair()
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode("ascii"), password=None
    )
    assert isinstance(private_key, rsa.RSAPrivateKey), "Expected RSA private key"
    signer = LocalJwtSigner(private_key, "test-key")
    return JwtSigningService(issuer=JWT_ISSUER, active=signer, signers=(signer,))


@pytest.fixture(scope="session")
def local_jwt_signer() -> LocalJwtSigner:
    private_key_pem, _ = generate_rsa_keypair()
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode("ascii"), password=None
    )
    assert isinstance(private_key, rsa.RSAPrivateKey), "Expected RSA private key"
    return LocalJwtSigner(private_key, "test-key")


@pytest.fixture(scope="session")
def hsm_jwt_signer() -> HsmJwtSigner:
    mock_hsm = MagicMock(spec=HsmClient)
    _, public_key_pem = generate_rsa_keypair()
    mock_hsm.public_key_pem.return_value = public_key_pem
    mock_hsm.sign_rsa_pss_sha256.return_value = b"dummy-signature"

    return HsmJwtSigner(mock_hsm, "test-label")


@pytest.fixture(scope="session")
def http_service() -> HttpService:
    return HttpService(endpoint="http://example.org", timeout=1)


@pytest.fixture(scope="session")
def hsm_client(http_service: HttpService) -> HsmClient:
    return HsmClient(http_service)


@pytest.fixture
def app(
    tmp_path: Path, jwt_signing_service: JwtSigningService
) -> FastAPI:
    private_key_pem, _ = generate_rsa_keypair()
    key_file = tmp_path / "jwt-signing-test.pem"
    key_file.write_text(private_key_pem)

    set_config(get_test_config(str(key_file)))
    fastapi = setup_fastapi()

    fastapi.dependency_overrides[get_jwt_signing_service] = lambda: jwt_signing_service

    return fastapi


@pytest.fixture
def client(app: FastAPI) -> TestClient:
    return TestClient(app)
