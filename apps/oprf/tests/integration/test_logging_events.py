"""Component tests for the PRS event catalogue and OPRF emission paths.

Trimmed copy of ``tests/integration/test_logging_events.py`` from the monolith.

Excluded: ``test_the_event_overview_is_current``. It calls
``assert_event_overview_current(Log, "docs/log-events.md")``, which resolves the
path relative to the current working directory. Inside the app that file does not
exist, so the test belongs with the repo-level tooling rather than with a single
app. It is tracked as a repo-level test alongside ``test_example_config``.
"""

import base64
import logging
from unittest.mock import MagicMock, patch

import gfmodules.logging as gflog
import pytest
import requests
from gfmodules.logging import DefaultEventCatalogue, LogEvent, LoggingStreams
from gfmodules.logging.testing import assert_catalogue_complete, capture_records
from gfprsshared.exceptions.pseudonym import PseudonymOperationError
from gfprsshared.models.external_id import RecipientOrganization
from gfprsshared.models.requests.oprf import BlindRequest
from jwcrypto import jwk

from app.logging.events import Log
from app.services.hsm.client import HsmClient
from app.services.oprf.evaluators import HsmOprfEvaluator, LocalOprfEvaluator
from app.services.oprf.oprf_service import OprfService
from tests.conftest import blinded_input


def test_catalogue_defines_every_required_event() -> None:
    assert_catalogue_complete(Log)


def test_emit_attaches_event_id_and_streams() -> None:
    logger = logging.getLogger("app.test_events")
    with capture_records("app.test_events") as records:
        gflog.emit(
            logger,
            Log.OPRF_EVAL_OK,
            "evaluated",
            fields={"recipient_organization_identifier": "oin:x"},
        )

    record = records.entries[-1].record
    assert record.event_id == Log.OPRF_EVAL_OK.event_id  # type: ignore
    assert LoggingStreams.APP in record.stream  # type: ignore[attr-defined]
    assert LoggingStreams.SIEM in record.stream  # type: ignore[attr-defined]
    assert record.recipient_organization_identifier == "oin:x"  # type: ignore[attr-defined]
    assert record.levelno == logging.INFO


@pytest.mark.parametrize(
    "event,expected_id,expected_level",
    [
        (Log.AUTHORIZATION_DENIED, "200402", logging.WARNING),
        (Log.PSEUDONYM_REVERSIBLE_CREATED, "220400", logging.INFO),
        (Log.PSEUDONYM_IRREVERSIBLE_CREATED, "220401", logging.INFO),
        (Log.PSEUDONYM_IRREVERSIBLE_DUAL_CREATED, "220402", logging.INFO),
        (Log.PSEUDONYM_CREATE_FAILED, "220403", logging.ERROR),
        (Log.PERSONAL_ID_VALIDATION_FAILED, "220404", logging.WARNING),
        (Log.PERSONAL_ID_EXCHANGED, "240400", logging.INFO),
        (Log.PERSONAL_ID_EXCHANGE_REFUSED, "240401", logging.WARNING),
        (Log.PERSONAL_ID_EXCHANGE_FAILED, "240402", logging.ERROR),
        (Log.PERSONAL_ID_EXCHANGED_FROM_GRACE_VERSION, "240403", logging.INFO),
        (Log.EXCHANGE_REFUSED_NO_ACTIVE_PUBKEY, "220407", logging.WARNING),
        (Log.OPRF_EVAL_OK, "210400", logging.INFO),
        (Log.OPRF_EVAL_FAILED, "210402", logging.ERROR),
        (Log.OPRF_REFUSED_NO_ACTIVE_PUBKEY, "210403", logging.WARNING),
        (Log.HEALTH_UNHEALTHY, "270400", logging.ERROR),
        (Log.SYS_APP_STOPPED, "270402", logging.INFO),
        (Log.SYS_APP_CRASHED, "270402", logging.CRITICAL),
        (Log.SYS_DB_CONNECTION_FAILED, "270403", logging.ERROR),
        (Log.SYS_UNHANDLED_EXCEPTION, "270404", logging.ERROR),
        (Log.SYS_HSM_UNREACHABLE, "270406", logging.CRITICAL),
    ],
)
def test_events_match_logging_spec(
    event: LogEvent, expected_id: str, expected_level: int
) -> None:
    assert event.event_id == expected_id
    assert LoggingStreams.APP in event.streams
    assert LoggingStreams.SIEM in event.streams

    logger = logging.getLogger("app.test_events_levels")
    with capture_records("app.test_events_levels") as records:
        gflog.emit(logger, event, "msg")

    assert records.entries[-1].record.levelno == expected_level


def test_sys_app_started_has_app_stream_only() -> None:
    # PRS-SYS-001: "stroom 3" is "-" in the spec, so no SIEM stream.
    assert Log.SYS_APP_STARTED.event_id == "270401"
    assert Log.SYS_APP_STARTED.streams == (LoggingStreams.APP,)


def test_the_started_event_keeps_the_shared_allow_list_and_adds_this_services_own() -> (
    None
):
    allowed = Log.SYS_APP_STARTED.fields[LoggingStreams.APP]

    assert set(DefaultEventCatalogue.SYS_APP_STARTED.fields[LoggingStreams.APP]) <= set(
        allowed
    )
    assert "pseudonym_api_enabled" in allowed


def test_emit_includes_exc_info() -> None:
    logger = logging.getLogger("app.test_events_exc")
    try:
        raise ValueError("boom")
    except ValueError as e:
        with capture_records("app.test_events_exc") as records:
            gflog.emit(logger, Log.OPRF_EVAL_FAILED, "fail", exc_info=e)

    assert records.entries[-1].record.exc_info is not None


@pytest.fixture(scope="module")
def pub_key() -> jwk.JWK:
    key = jwk.JWK.generate(kty="RSA", size=2048)
    return jwk.JWK.from_json(key.export_public())


def _blind_request(encrypted_personal_id: str) -> BlindRequest:
    return BlindRequest(
        encryptedPersonalId=encrypted_personal_id,
        recipientOrganization=RecipientOrganization("oin:00000099000000001000"),
        recipientScope="nvi",
    )


def test_eval_blind_invalid_input_raises_invalid_blinded_input(
    pub_key: jwk.JWK,
) -> None:
    service = OprfService(
        evaluator=LocalOprfEvaluator(
            base64.urlsafe_b64decode(OprfService.generate_server_key())
        ),
    )
    request = _blind_request(base64.urlsafe_b64encode(b"not-a-valid-point").decode())

    with pytest.raises(PseudonymOperationError) as exc:
        service.eval_blind(request, pub_key)

    assert exc.value.error_type == "invalid_blinded_input"


def test_eval_blind_hsm_refusal_raises_hsm_operation_failed(
    pub_key: jwk.JWK, hsm_client: HsmClient
) -> None:
    refusal = requests.Response()
    refusal.status_code = 500
    hsm_key_version_service = MagicMock()
    hsm_key_version_service.get_active_version_numbers_by_organization_oin.return_value = [
        1
    ]
    service = OprfService(
        evaluator=HsmOprfEvaluator(
            client=hsm_client,
            hsm_key_version_service=hsm_key_version_service,
        )
    )
    request = _blind_request(blinded_input())

    with (
        patch(
            "requests.Session.request",
            return_value=refusal,
        ),
        pytest.raises(PseudonymOperationError) as exc,
    ):
        service.eval_blind(request, pub_key)

    assert exc.value.error_type == "hsm_operation_failed"
