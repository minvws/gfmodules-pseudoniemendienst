"""Component tests for HSM key event logging (PRS-KEY events, issue 1039).

Trimmed copy of ``tests/integration/test_key_events.py`` from the monolith, split
by owner after the app split:

- the public key registration/update/delete and key version rotation/grace cases
  live here, because ``/administration/*`` is served by this app;
- the OPRF evaluator and client cases live in ``apps/oprf``;
- the three cleanup cases are parked until the ``key_cleanup`` app exists, because
  they need all three ``KeyDestroyer`` implementations at once;
- ``test_key_events_match_logging_spec`` is a shared-catalogue test and belongs
  with ``gfprsshared`` logging, not with any single app.
"""

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from gfprsshared.models.external_id import ExternalId
from jwcrypto.jwk import JWK
from starlette.testclient import TestClient

from app.db.models.organization import OrganizationEntity
from app.logging.events import Log
from tests.conftest import create_signed_jws, generate_rsa_keypair

# Constants for logger names
KEY_CLEANUP_SERVICE_LOGGER = "app.services.hsm_key_cleanup_service"
ORG_PUBKEY_SERVICE_LOGGER = "app.services.organization_public_key_service"


# Helper to filter log records by event_id
def _events(records: list[logging.LogRecord], event_id: str) -> list[logging.LogRecord]:
    """Filters log records to only those matching the given event_id."""
    return [r for r in records if getattr(r, "event_id", None) == event_id]


def _auth_headers(valid_headers: dict[str, str], org_oin: ExternalId) -> dict[str, str]:
    """Helper to create headers with the given organization OIN as the subject."""
    return {**valid_headers, "x-gf-sub": org_oin.value}


def test_register_public_key_emits_registered(
    record_logs: Callable[[str], list[logging.LogRecord]],
    client: TestClient,
    persisted_organization: OrganizationEntity,
    valid_headers: dict[str, str],
) -> None:
    """Tests that registering a public key emits DECRYPT_PUBKEY_REGISTERED (250404)."""
    records = record_logs(ORG_PUBKEY_SERVICE_LOGGER)
    oin = persisted_organization.external_id
    private_key, _ = generate_rsa_keypair()

    response = client.post(
        "/administration/keys",
        json={"domains": ["nvi"], "jws": create_signed_jws(private_key, oin)},
        headers=_auth_headers(valid_headers, oin),
    )

    assert response.status_code == 201
    events = _events(records, Log.DECRYPT_PUBKEY_REGISTERED.event_id)
    assert len(events) == 1
    record = events[0]
    assert record.levelno == logging.INFO
    assert record.organization_identifier == str(oin)  # type: ignore[attr-defined]
    assert record.key_algorithm == "RSA"  # type: ignore[attr-defined]
    assert record.key_length == 3072  # type: ignore[attr-defined]
    assert (
        record.key_version  # type: ignore[attr-defined]
        == response.json()["jwk"]["kid"]
    )
    assert not _events(records, Log.DECRYPT_PUBKEY_REJECTED.event_id)


def test_delete_public_key_emits_deleted_once(
    record_logs: Callable[[str], list[logging.LogRecord]],
    client: TestClient,
    persisted_organization: OrganizationEntity,
    valid_headers: dict[str, str],
) -> None:
    records = record_logs("app.services.organization_public_key_service")
    oin = persisted_organization.external_id
    headers = _auth_headers(valid_headers, oin)
    private_key, _ = generate_rsa_keypair()
    created = client.post(
        "/administration/keys",
        json={"domains": ["nvi"], "jws": create_signed_jws(private_key, oin)},
        headers=headers,
    ).json()

    first = client.delete(f"/administration/keys/{created['id']}", headers=headers)
    again = client.delete(f"/administration/keys/{created['id']}", headers=headers)

    assert (first.status_code, again.status_code) == (200, 404)
    events = _events(records, "250407")
    assert len(events) == 1
    record = events[0]
    assert record.levelno == logging.WARNING
    assert record.organization_identifier == str(oin)  # type: ignore[attr-defined]
    assert record.key_version == created["jwk"]["kid"]  # type: ignore[attr-defined]


def test_update_public_key_emits_registered(
    record_logs: Callable[[str], list[logging.LogRecord]],
    client: TestClient,
    persisted_organization: OrganizationEntity,
    valid_headers: dict[str, str],
) -> None:
    """Tests that updating a public key emits DECRYPT_PUBKEY_REGISTERED (250404)."""
    records = record_logs(ORG_PUBKEY_SERVICE_LOGGER)
    oin = persisted_organization.external_id
    headers = _auth_headers(valid_headers, oin)
    private_key, _ = generate_rsa_keypair()
    created = client.post(
        "/administration/keys",
        json={"domains": ["nvi"], "jws": create_signed_jws(private_key, oin)},
        headers=headers,
    ).json()
    new_private_key, _ = generate_rsa_keypair()

    response = client.put(
        f"/administration/keys/{created['id']}",
        json={"domains": ["nvi"], "jws": create_signed_jws(new_private_key, oin)},
        headers=headers,
    )

    assert response.status_code == 200
    events = _events(records, Log.DECRYPT_PUBKEY_REGISTERED.event_id)
    assert len(events) == 2
    assert (
        events[1].key_version  # type: ignore[attr-defined]
        == response.json()["jwk"]["kid"]
    )
    assert events[1].key_version != events[0].key_version  # type: ignore[attr-defined]


def test_register_public_key_for_other_oin_emits_rejected(
    record_logs: Callable[[str], list[logging.LogRecord]],
    client: TestClient,
    persisted_organization: OrganizationEntity,
    valid_headers: dict[str, str],
    valid_organization_id_2: ExternalId,
) -> None:
    """Tests that registering a public key for a different OIN emits DECRYPT_PUBKEY_REJECTED (250405)."""
    records = record_logs(ORG_PUBKEY_SERVICE_LOGGER)
    oin = persisted_organization.external_id
    private_key, _ = generate_rsa_keypair()
    # Proof of possession is bound to the wrong organization (valid_organization_id_2).
    jws = create_signed_jws(private_key, valid_organization_id_2)

    response = client.post(
        "/administration/keys",
        json={"domains": ["nvi"], "jws": jws},
        headers=_auth_headers(valid_headers, oin),
    )

    assert response.status_code == 422
    events = _events(records, Log.DECRYPT_PUBKEY_REJECTED.event_id)
    assert len(events) == 1
    record = events[0]
    assert record.levelno == logging.WARNING
    assert record.organization_identifier == str(oin)  # type: ignore[attr-defined]
    assert record.key_algorithm == "RSA"  # type: ignore[attr-defined]
    assert record.rejection_reason == "Unauthorized for supplied `sub`"  # type: ignore[attr-defined]
    assert not _events(records, Log.DECRYPT_PUBKEY_REGISTERED.event_id)


def test_register_non_rsa_public_key_emits_rejected(
    record_logs: Callable[[str], list[logging.LogRecord]],
    client: TestClient,
    persisted_organization: OrganizationEntity,
    valid_headers: dict[str, str],
) -> None:
    """Tests that registering a non-RSA public key emits DECRYPT_PUBKEY_REJECTED (250405)."""
    records = record_logs(ORG_PUBKEY_SERVICE_LOGGER)
    oin = persisted_organization.external_id
    # Generate an EC key (not RSA)
    private_key = (
        JWK.generate(kty="EC", crv="P-256")
        .export_to_pem(private_key=True, password=None)
        .decode()
    )

    response = client.post(
        "/administration/keys",
        json={"domains": ["nvi"], "jws": create_signed_jws(private_key, oin, "ES256")},
        headers=_auth_headers(valid_headers, oin),
    )

    assert response.status_code == 422
    events = _events(records, Log.DECRYPT_PUBKEY_REJECTED.event_id)
    assert len(events) == 1
    assert events[0].key_algorithm == "EC/P-256"  # type: ignore
    assert events[0].rejection_reason == "'jwk' must be an RSA key"  # type: ignore
    assert not _events(records, Log.DECRYPT_PUBKEY_REGISTERED.event_id)


def test_register_malformed_jws_emits_rejected_without_algorithm(
    record_logs: Callable[[str], list[logging.LogRecord]],
    client: TestClient,
    persisted_organization: OrganizationEntity,
    valid_headers: dict[str, str],
) -> None:
    """Tests that registering a malformed JWS emits DECRYPT_PUBKEY_REJECTED (250405)."""
    records = record_logs(ORG_PUBKEY_SERVICE_LOGGER)
    oin = persisted_organization.external_id

    response = client.post(
        "/administration/keys",
        json={"domains": ["nvi"], "jws": "not-a-jws" * 8},
        headers=_auth_headers(valid_headers, oin),
    )

    assert response.status_code == 422
    events = _events(records, Log.DECRYPT_PUBKEY_REJECTED.event_id)
    assert len(events) == 1
    assert events[0].key_algorithm is None  # type: ignore[attr-defined]
    assert events[0].rejection_reason == "JWS invalid"  # type: ignore


def test_register_public_key_duplicate_domain_emits_rejected(
    record_logs: Callable[[str], list[logging.LogRecord]],
    client: TestClient,
    persisted_organization: OrganizationEntity,
    valid_headers: dict[str, str],
) -> None:
    """Tests that registering a public key for a duplicate domain emits DECRYPT_PUBKEY_REJECTED (250405)."""
    records = record_logs(ORG_PUBKEY_SERVICE_LOGGER)
    oin = persisted_organization.external_id
    headers = _auth_headers(valid_headers, oin)
    # Register two keys for the same domain
    for _ in range(2):
        private_key, _ = generate_rsa_keypair()
        response = client.post(
            "/administration/keys",
            json={"domains": ["nvi"], "jws": create_signed_jws(private_key, oin)},
            headers=headers,
        )

    assert response.status_code == 409
    assert len(_events(records, Log.DECRYPT_PUBKEY_REGISTERED.event_id)) == 1
    rejected = _events(records, Log.DECRYPT_PUBKEY_REJECTED.event_id)
    assert len(rejected) == 1
    assert rejected[0].key_algorithm == "RSA"  # type: ignore[attr-defined]
    assert rejected[0].rejection_reason == "domain already registered"  # type: ignore


def test_create_key_version_emits_rotation_started(
    record_logs: Callable[[str], list[logging.LogRecord]],
    client: TestClient,
    persisted_organization: OrganizationEntity,
    valid_headers: dict[str, str],
) -> None:
    """Tests that creating a new key version emits KEY_ROTATION_STARTED (250401)."""
    records = record_logs("app.services.hsm_key_version_service")

    response = client.post("/administration/key-versions", headers=valid_headers)

    assert response.status_code == 201
    events = _events(records, Log.KEY_ROTATION_STARTED.event_id)
    assert len(events) == 1
    record = events[0]
    assert record.levelno == logging.WARNING
    assert record.key_type == "oprf_secret"  # type: ignore[attr-defined]
    assert (
        record.organization_identifier  # type: ignore[attr-defined]
        == str(persisted_organization.external_id)
    )
    assert record.previous_version == 1  # type: ignore[attr-defined]
    assert record.new_version == 2  # type: ignore[attr-defined]


def test_update_key_version_with_until_dt_emits_grace_started(
    record_logs: Callable[[str], list[logging.LogRecord]],
    client: TestClient,
    persisted_organization: OrganizationEntity,
    valid_headers: dict[str, str],
) -> None:
    """Tests that updating a key version with an until_dt emits KEY_GRACE_STARTED (250402)."""
    records = record_logs("app.services.hsm_key_version_service")
    # Create a new key version first
    created = client.post("/administration/key-versions", headers=valid_headers).json()
    until_dt = datetime.now(UTC) + timedelta(days=30)

    response = client.put(
        f"/administration/key-versions/{created['id']}",
        json={"until_dt": until_dt.isoformat()},
        headers=valid_headers,
    )

    assert response.status_code == 200
    events = _events(records, Log.KEY_GRACE_STARTED.event_id)
    assert len(events) == 1
    record = events[0]
    assert record.levelno == logging.INFO
    assert record.key_type == "oprf_secret"  # type: ignore[attr-defined]
    assert (
        record.organization_identifier  # type: ignore[attr-defined]
        == str(persisted_organization.external_id)
    )
    assert record.previous_version == created["version"]  # type: ignore
    assert record.grace_end == until_dt.isoformat()  # type: ignore
    grace_start = datetime.fromisoformat(record.grace_start)  # type: ignore[attr-defined]
    assert grace_start <= datetime.now(UTC)


def test_update_key_version_clearing_until_dt_emits_nothing(
    record_logs: Callable[[str], list[logging.LogRecord]],
    client: TestClient,
    persisted_organization: OrganizationEntity,
    valid_headers: dict[str, str],
) -> None:
    """Tests that clearing the until_dt of a key version does not emit KEY_GRACE_STARTED."""
    records = record_logs(KEY_CLEANUP_SERVICE_LOGGER)
    # Create a new key version first
    created = client.post("/administration/key-versions", headers=valid_headers).json()

    response = client.put(
        f"/administration/key-versions/{created['id']}",
        json={"until_dt": None},
        headers=valid_headers,
    )

    assert response.status_code == 200
    assert not _events(records, Log.KEY_GRACE_STARTED.event_id)
