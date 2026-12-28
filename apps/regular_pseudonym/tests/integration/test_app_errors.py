import sys

import gfprsshared.exceptions as shared_exceptions
import pytest
from fastapi import FastAPI
from gfprsshared.enums.personal_id_type import PersonalIdType
from gfprsshared.enums.pseudonym_error_type import PseudonymErrorType
from gfprsshared.exceptions.access import (
    AccessError,
    NotAllowedToRequestError,
    RecipientNotFoundError,
)
from gfprsshared.exceptions.base import AppError
from gfprsshared.exceptions.pseudonym import (
    HsmUnreachableError,
    InvalidPseudonymError,
    NoActiveKeyVersionError,
    PseudonymError,
    PseudonymOperationError,
)
from gfprsshared.exceptions.registration import InvalidJwsError, RegistrationError
from starlette.testclient import TestClient

from app.routers.errors import (
    STATUS_CODES,
    install_app_error_handler,
    status_code_for,
)

_LAYERS: tuple[type[AppError], ...] = (AccessError, RegistrationError, PseudonymError)
_GROUPS = (*_LAYERS, PseudonymOperationError)


def _descendants(*roots: type[AppError]) -> list[type[AppError]]:
    """Every subclass below the given roots, recursively, regardless of module."""
    found: list[type[AppError]] = []
    for root in roots:
        for sub in root.__subclasses__():
            found += [sub, *_descendants(sub)]
    return found


def _app_errors() -> list[type[AppError]]:
    """All errors in the catalogue: the layers and everything below them."""
    return [*_LAYERS, *_descendants(*_LAYERS)]


def _is_shared_class(cls: type[AppError]) -> bool:
    """Whether the class is defined inside the shared exceptions package.

    Based on the imported package object (not a hard-coded module-name prefix),
    so it survives a package rename.
    """
    module = sys.modules.get(cls.__module__)
    if module is None:
        return False
    package = getattr(module, "__package__", None) or ""
    return package == shared_exceptions.__name__ or package.startswith(
        shared_exceptions.__name__ + "."
    )


def test_top_level_app_errors_are_the_layers() -> None:
    # No top-level AppError subclass beyond the known layers may live in the
    # shared exceptions package.
    ours = {cls for cls in AppError.__subclasses__() if _is_shared_class(cls)}
    assert ours == set(_LAYERS)


def test_every_app_error_has_a_status_code() -> None:
    unmapped = [
        cls.__name__
        for cls in _app_errors()
        if cls not in _GROUPS and cls not in STATUS_CODES
    ]
    assert unmapped == []


def test_only_pseudonym_operation_failures_are_server_errors() -> None:
    server_errors = [cls for cls, code in STATUS_CODES.items() if code >= 500]
    assert all(issubclass(cls, PseudonymOperationError) for cls in server_errors)


def test_every_pseudonym_error_type_has_its_own_exception() -> None:
    error_types = [
        cls.error_type
        for cls in _app_errors()
        if issubclass(cls, PseudonymOperationError)
        and cls is not PseudonymOperationError
    ]
    assert sorted(error_types) == sorted(PseudonymErrorType)


def test_subclasses_inherit_the_mapping_of_their_parent() -> None:
    class MoreSpecificRecipientError(RecipientNotFoundError):
        pass

    assert status_code_for(MoreSpecificRecipientError()) == 404


def test_unmapped_app_error_is_an_internal_error() -> None:
    class Unmapped(AppError):
        pass

    assert status_code_for(Unmapped()) == 500


@pytest.fixture
def client() -> TestClient:
    app = FastAPI()
    install_app_error_handler(app)

    @app.get("/refuse")
    def refuse() -> None:
        raise NotAllowedToRequestError(PersonalIdType.OPRF)

    @app.get("/custom-message")
    def custom_message() -> None:
        raise InvalidJwsError("JWS expired")

    @app.get("/unknown-recipient")
    def unknown_recipient() -> None:
        raise RecipientNotFoundError()

    @app.get("/no-active-key-version")
    def no_active_key_version() -> None:
        raise NoActiveKeyVersionError()

    @app.get("/hsm-unreachable")
    def hsm_unreachable() -> None:
        raise HsmUnreachableError()

    @app.get("/invalid-pseudonym")
    def invalid_pseudonym() -> None:
        raise InvalidPseudonymError()

    return TestClient(app)


def test_handler_answers_with_the_mapped_code_and_the_message(
    client: TestClient,
) -> None:
    response = client.get("/refuse")

    assert response.status_code == 403
    assert response.json() == {
        "detail": "Not allowed to request personal_id_type: oprf"
    }


def test_handler_uses_the_message_given_at_raise_time(client: TestClient) -> None:
    response = client.get("/custom-message")

    assert response.status_code == 422
    assert response.json() == {"detail": "JWS expired"}


def test_no_active_key_version_answers_like_an_unknown_recipient(
    client: TestClient,
) -> None:
    no_active_key = client.get("/no-active-key-version")
    unknown_recipient = client.get("/unknown-recipient")

    assert no_active_key.status_code == unknown_recipient.status_code == 404
    assert no_active_key.json() == unknown_recipient.json()


def test_unreachable_hsm_answers_service_unavailable(client: TestClient) -> None:
    response = client.get("/hsm-unreachable")

    assert response.status_code == 503
    assert response.json() == {"detail": "Service temporarily unavailable"}


def test_invalid_pseudonym_answers_bad_request(client: TestClient) -> None:
    response = client.get("/invalid-pseudonym")

    assert response.status_code == 400
    assert response.json() == {"detail": "Invalid pseudonym"}
