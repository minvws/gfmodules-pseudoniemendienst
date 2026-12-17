import base64
import json
from dataclasses import dataclass
from typing import Any

import pyoprf
import pytest
from jwcrypto import jwk
from pytest_mock import MockerFixture
from starlette.testclient import TestClient

from app.db.models import OrganizationEntity
from app.routers import test_oprf
from app.services.jwt_signer import JwtSigningService
from app.services.organization_public_key_service import OrganizationPublicKeyService
from tests.conftest import (
    JWT_ISSUER,
    decrypt_signed,
    generate_rsa_keypair,
    setup_org_and_key,
)

# ==================== FIXTURES ====================


@dataclass(frozen=True)
class OprfTestRouterContext:
    oprf_input: dict[str, str]
    recipient_organization: str
    recipient_scope: str
    private_key_pem: str


@pytest.fixture
def oprf_test_router_context(
    organization_public_key_service: OrganizationPublicKeyService,
    persisted_organization: OrganizationEntity,
) -> OprfTestRouterContext:
    """Sets up a test organization with a public key for the OPRF test scope."""
    recipient_domain = "nvi"
    private_key_pem = setup_org_and_key(
        organization_public_key_service=organization_public_key_service,
        organization=persisted_organization,
        domains=[recipient_domain],
    )
    return OprfTestRouterContext(
        oprf_input={"landCode": "NL", "type": "BSN", "value": "950000012"},
        recipient_organization=str(persisted_organization.external_id),
        recipient_scope=recipient_domain,
        private_key_pem=private_key_pem,
    )


# ==================== HELPER FUNCTION ====================


def _blind_and_evaluate(
    client: TestClient,
    context: OprfTestRouterContext,
    headers: dict[str, str],
) -> tuple[str, str]:
    """Blinds a personal ID and evaluates it via OPRF, returning (blind_factor, jwe_token)."""
    client_response = client.post(
        "/test/oprf/client",
        json={"personalId": context.oprf_input},
        headers=headers,
    )
    assert client_response.status_code == 200

    eval_response = client.post(
        "/oprf/eval",
        json={
            "encryptedPersonalId": client_response.json()["blinded_input"],
            "recipientOrganization": context.recipient_organization,
            "recipientScope": context.recipient_scope,
        },
        headers=headers,
    )
    assert eval_response.status_code == 200
    return client_response.json()["blind_factor"], eval_response.json()["jwe"]


# ==================== TESTS ====================


def test_test_oprf_client_blinds_documented_bsn_object(
    client: TestClient,
    valid_headers: dict[str, str],
) -> None:
    schema = test_oprf.InputRequest.model_json_schema()
    field_schema = schema["properties"]["personalId"]
    assert schema.get("additionalProperties") is False
    assert schema["required"] == ["personalId"]
    assert field_schema["type"] == "object"
    assert field_schema["additionalProperties"] is True
    assert "default" not in field_schema
    assert field_schema["examples"] == [
        {"landCode": "NL", "type": "BSN", "value": "950000012"}
    ]

    response = client.post(
        "/test/oprf/client",
        json={"personalId": field_schema["examples"][0]},
        headers=valid_headers,
    )

    assert response.status_code == 200
    assert set(response.json()) == {"blind_factor", "blinded_input"}


@pytest.mark.parametrize(
    "personal_id,expected_input",
    [
        (
            {"landCode": "NL", "type": "BSN", "value": "950000012"},
            b'{"landCode":"NL","type":"BSN","value":"950000012"}',
        ),
        (
            {"value": "950000012", "type": "BSN", "landCode": "NL"},
            b'{"landCode":"NL","type":"BSN","value":"950000012"}',
        ),
        (
            {"label": "patiënt"},
            '{"label":"patiënt"}'.encode(),
        ),
        (
            {"type": "bsn", "value": " value \n"},
            b'{"type":"bsn","value":" value \\n"}',
        ),
        (
            {"label": "e\u0301"},
            b'{"label":"e\xcc\x81"}',
        ),
        ({}, b"{}"),
        (
            {"landCode": "BE", "type": "passport", "value": 42, "extra": True},
            b'{"extra":true,"landCode":"BE","type":"passport","value":42}',
        ),
        (
            {"items": [{"x": 1}, True, None], "count": 3, "fraction": 1.5},
            b'{"count":3,"fraction":1.5,"items":[{"x":1},true,null]}',
        ),
        ({"value": 1.0}, b'{"value":1}'),
        (
            {"\ue000": "private", "\U00010000": "supplementary"},
            '{"\U00010000":"supplementary","\ue000":"private"}'.encode(),
        ),
    ],
    ids=[
        "identifier-object",
        "reordered-object",
        "unicode-value",
        "no-value-normalization",
        "no-unicode-normalization",
        "empty-object",
        "arbitrary-fields-and-values",
        "nested-json",
        "canonical-number",
        "utf16-key-order",
    ],
)
def test_test_oprf_client_blinds_jcs_objects(
    personal_id: dict[str, Any],
    expected_input: bytes,
    client: TestClient,
    valid_headers: dict[str, str],
) -> None:
    response = client.post(
        "/test/oprf/client",
        json={"personalId": personal_id},
        headers=valid_headers,
    )

    assert response.status_code == 200
    body = response.json()
    server_key = pyoprf.keygen()
    actual = pyoprf.unblind(
        base64.urlsafe_b64decode(body["blind_factor"]),
        pyoprf.evaluate(server_key, base64.urlsafe_b64decode(body["blinded_input"])),
    )
    expected_factor, expected_blind = pyoprf.blind(expected_input)
    expected = pyoprf.unblind(
        expected_factor, pyoprf.evaluate(server_key, expected_blind)
    )
    assert actual == expected


@pytest.mark.parametrize(
    "personal_id,recipient_organization,recipient_scope,expected_input_hex",
    [
        (
            {"value": "999990007", "type": "BSN", "landCode": "NL"},
            "oin:00000099000000001000",
            "requested-domain",
            "31b3bbe01543051b0df2fdc82c44455303578c00dfbdeb71abacc509bb2fdf96",
        ),
        (
            {"landCode": "NL", "type": "BSN", "value": "000000012"},
            "oin:00000099000000001000",
            "requested-domain",
            "f00590aab81e8daf0d4659623be73113532e850e35c60d9a3354e684be248da2",
        ),
        (
            {"landCode": "NL", "type": "BSN", "value": "950000012"},
            "oin:00000099000000003000",
            "prs-test-recipient",
            "47cb965da670459eba2a534e8a1175c3e7597fe99b906151b5f2c951b7e63caa",
        ),
        (
            {"landCode": "NL", "type": "BSN", "value": "950000012"},
            "oin:00000099000000002000",
            "prs-test-recipient",
            "a36b6e4350f44de7eafe1eaadfcbec7b31c4c12309f38d79a547845df3751fd5",
        ),
        (
            {"landCode": "NL", "type": "BSN", "value": "950000012"},
            "oin:00000099000000003000",
            "other-scope",
            "4814f5b5b1f0d6e8ef302387664c6b6239c40370518ac1d762e7052197686ba5",
        ),
        (
            {"items": [True, None, 1]},
            "oin:00000099000000003000",
            "prs-test-recipient",
            "b9bb5368204163914a0d4d7db783727d3ee4d1022ae79c91a220c6a2e53bc26c",
        ),
        (
            {"landCode": "NL", "type": "BSN", "value": "950000012"},
            " receiver-é ",
            "scope-e\u0301",
            "c5d1eea1f8bf0471404c576340c075b1b95ca81f24c17176ef82284d010bad78",
        ),
    ],
    ids=[
        "demo-bsn",
        "demo-leading-zeros",
        "recipient",
        "other-organization",
        "other-scope",
        "arbitrary-object",
        "exact-unicode-context",
    ],
)
def test_test_oprf_client_hkdf_matches_reference_vectors(
    personal_id: dict[str, Any],
    recipient_organization: str,
    recipient_scope: str,
    expected_input_hex: str,
    client: TestClient,
    valid_headers: dict[str, str],
) -> None:
    """Use independent HKDF vectors, including the demo web's BSN examples."""
    response = client.post(
        "/test/oprf/client",
        json={
            "personalId": personal_id,
            "hkdf": {
                "recipientOrganization": recipient_organization,
                "recipientScope": recipient_scope,
            },
        },
        headers=valid_headers,
    )

    assert response.status_code == 200
    assert set(response.json()) == {"blind_factor", "blinded_input"}
    body = response.json()
    server_key = pyoprf.keygen()
    actual = pyoprf.unblind(
        base64.urlsafe_b64decode(body["blind_factor"]),
        pyoprf.evaluate(server_key, base64.urlsafe_b64decode(body["blinded_input"])),
    )
    expected_factor, expected_blind = pyoprf.blind(bytes.fromhex(expected_input_hex))
    expected = pyoprf.unblind(
        expected_factor, pyoprf.evaluate(server_key, expected_blind)
    )
    assert actual == expected


def test_test_oprf_client_null_hkdf_preserves_direct_blinding(
    client: TestClient,
    valid_headers: dict[str, str],
) -> None:
    response = client.post(
        "/test/oprf/client",
        json={"personalId": {"items": [True, None, 1]}, "hkdf": None},
        headers=valid_headers,
    )

    assert response.status_code == 200
    body = response.json()
    server_key = pyoprf.keygen()
    actual = pyoprf.unblind(
        base64.urlsafe_b64decode(body["blind_factor"]),
        pyoprf.evaluate(server_key, base64.urlsafe_b64decode(body["blinded_input"])),
    )
    expected_factor, expected_blind = pyoprf.blind(b'{"items":[true,null,1]}')
    expected = pyoprf.unblind(
        expected_factor, pyoprf.evaluate(server_key, expected_blind)
    )
    assert actual == expected


@pytest.mark.parametrize(
    "hkdf",
    [
        {},
        {"recipientOrganization": "recipient"},
        {"recipientScope": "scope"},
        {"recipientOrganization": "", "recipientScope": "scope"},
        {"recipientOrganization": "recipient", "recipientScope": ""},
        {"recipientOrganization": 42, "recipientScope": "scope"},
        {"recipientOrganization": "recipient", "recipientScope": None},
        {
            "recipientOrganization": "recipient",
            "recipientScope": "scope",
            "unexpected": True,
        },
        "invalid",
        [],
        True,
        0,
    ],
    ids=[
        "empty-context",
        "missing-scope",
        "missing-organization",
        "empty-organization",
        "empty-scope",
        "non-string-organization",
        "null-scope",
        "extra-context-field",
        "string-context",
        "array-context",
        "boolean-context",
        "numeric-context",
    ],
)
def test_test_oprf_client_rejects_invalid_hkdf_context(
    hkdf: object,
    client: TestClient,
    valid_headers: dict[str, str],
) -> None:
    response = client.post(
        "/test/oprf/client",
        json={"personalId": {"value": "950000012"}, "hkdf": hkdf},
        headers=valid_headers,
    )

    assert response.status_code == 422


@pytest.mark.parametrize("field", ["recipientOrganization", "recipientScope"])
def test_test_oprf_client_rejects_non_utf8_hkdf_context(
    field: str,
    client: TestClient,
    valid_headers: dict[str, str],
) -> None:
    context = {"recipientOrganization": "recipient", "recipientScope": "scope"}
    context[field] = "\ud800"
    response = client.post(
        "/test/oprf/client",
        content=json.dumps(
            {"personalId": {"value": "private-identifier"}, "hkdf": context}
        ),
        headers={**valid_headers, "Content-Type": "application/json"},
    )

    assert response.status_code == 422
    assert "private-identifier" not in response.text


def test_test_oprf_client_requires_personal_id(
    client: TestClient,
    valid_headers: dict[str, str],
) -> None:
    response = client.post(
        "/test/oprf/client",
        json={},
        headers=valid_headers,
    )

    assert response.status_code == 422


def test_test_oprf_client_rejects_extra_wrapper_fields(
    client: TestClient,
    valid_headers: dict[str, str],
) -> None:
    response = client.post(
        "/test/oprf/client",
        json={
            "personalId": {"landCode": "NL", "type": "BSN", "value": "950000012"},
            "extra": "value",
        },
        headers=valid_headers,
    )

    assert response.status_code == 422


@pytest.mark.parametrize(
    "personal_id",
    [
        "NL:BSN:950000012",
        " arbitrary input \n",
        '{"landCode":"NL","type":"BSN","value":"950000012"}',
        "",
        None,
        42,
        True,
        [],
    ],
    ids=[
        "personal-id-string",
        "arbitrary-string",
        "json-string",
        "empty-string",
        "null",
        "integer",
        "boolean",
        "array",
    ],
)
def test_test_oprf_client_rejects_unsupported_input_types(
    personal_id: object,
    client: TestClient,
    valid_headers: dict[str, str],
) -> None:
    response = client.post(
        "/test/oprf/client",
        json={"personalId": personal_id},
        headers=valid_headers,
    )

    assert response.status_code == 422


@pytest.mark.parametrize(
    "request_body",
    [
        b'{"personalId":{"landCode":"NL","type":"BSN","value":"\\ud800"}}',
        b'{"personalId":{"landCode":"NL","type":"BSN","value":"950000012","\\ud800":"value"}}',
    ],
    ids=["lone-surrogate-value", "lone-surrogate-key"],
)
def test_test_oprf_client_rejects_non_utf8_unicode(
    request_body: bytes,
    client: TestClient,
    valid_headers: dict[str, str],
) -> None:
    response = client.post(
        "/test/oprf/client",
        content=request_body,
        headers={**valid_headers, "Content-Type": "application/json"},
    )

    assert response.status_code == 422


def test_test_oprf_client_and_receiver_roundtrip(
    client: TestClient,
    oprf_test_router_context: OprfTestRouterContext,
    valid_headers: dict[str, str],
) -> None:
    """Tests the full roundtrip: client → eval → receiver."""
    blind_factor, jwe_token = _blind_and_evaluate(
        client, oprf_test_router_context, valid_headers
    )

    receiver_response = client.post(
        "/test/oprf/receiver",
        json={
            "blind_factor": blind_factor,
            "jwe": jwe_token,
            "priv_key_pem": oprf_test_router_context.private_key_pem,
        },
        headers=valid_headers,
    )
    assert receiver_response.status_code == 200

    body = receiver_response.json()
    assert (
        body["jwe"]["decrypted"]["aud"]
        == oprf_test_router_context.recipient_organization
    )
    assert body["jwe"]["decrypted"]["scope"] == oprf_test_router_context.recipient_scope
    assert body["eval_subject"]
    assert body["final_pseudonym"]
    assert body["jwe"]["headers"]["cty"] == "JWT"
    assert body["jws"] is not None
    assert body["jws"]["signature"] == "valid"


def test_with_jwt_signing_oprf_eval_is_signed_and_test_routes_verify_it(
    client: TestClient,
    oprf_test_router_context: OprfTestRouterContext,
    valid_headers: dict[str, str],
    jwt_signing_service: JwtSigningService,
) -> None:
    """Tests that OPRF eval returns a signed JWE when JWT signing is enabled."""
    ctx = oprf_test_router_context
    blinded = client.post(
        "/test/oprf/client", json={"personalId": ctx.oprf_input}, headers=valid_headers
    ).json()

    eval_response = client.post(
        "/oprf/eval",
        json={
            "encryptedPersonalId": blinded["blinded_input"],
            "recipientOrganization": ctx.recipient_organization,
            "recipientScope": ctx.recipient_scope,
        },
        headers=valid_headers,
    )
    assert eval_response.status_code == 200
    jwe_token = eval_response.json()["jwe"]

    # Decrypt and verify JWE/JWS
    _, _, claims = decrypt_signed(jwe_token, ctx.private_key_pem, jwt_signing_service)
    assert claims["iss"] == JWT_ISSUER
    assert claims["subject"].startswith("pseudonym:eval:")

    # Verify receiver can decrypt and finalize
    receiver = client.post(
        "/test/oprf/receiver",
        json={
            "blind_factor": blinded["blind_factor"],
            "jwe": jwe_token,
            "priv_key_pem": ctx.private_key_pem,
        },
        headers=valid_headers,
    ).json()
    assert receiver["jwe"]["headers"]["cty"] == "JWT"
    assert receiver["jws"]["headers"]["kid"] == jwt_signing_service.active.kid
    assert receiver["jws"]["signature"] == "valid"
    assert receiver["jwe"]["decrypted"]["iss"] == JWT_ISSUER
    assert receiver["final_pseudonym"]

    # Verify JWE decode
    decoded = client.post(
        "/test/jwe/decode",
        json={"jwe": jwe_token, "priv_key_pem": ctx.private_key_pem},
        headers=valid_headers,
    ).json()
    assert decoded["jws"]["signature"] == "valid"
    assert decoded["jwe"]["decrypted"]["subject"] == claims["subject"]


def test_test_oprf_receiver_incorrect_private_key(
    client: TestClient,
    oprf_test_router_context: OprfTestRouterContext,
    valid_headers: dict[str, str],
) -> None:
    """Tests that using the wrong private key fails to decrypt the JWE."""
    blind_factor, jwe_token = _blind_and_evaluate(
        client, oprf_test_router_context, valid_headers
    )
    other_private_key_pem, _ = generate_rsa_keypair()

    receiver_response = client.post(
        "/test/oprf/receiver",
        json={
            "blind_factor": blind_factor,
            "jwe": jwe_token,
            "priv_key_pem": other_private_key_pem,
        },
        headers=valid_headers,
    )
    assert receiver_response.status_code == 200

    body = receiver_response.json()
    assert body["jwe"]["decrypted"].startswith("Could not decrypt JWE:")
    assert body["eval_subject"] == "unknown"
    assert body["final_pseudonym"] == "unknown"


def test_test_oprf_receiver_invalid_private_key(
    client: TestClient,
    valid_headers: dict[str, str],
) -> None:
    """Tests that an invalid private key is rejected with 422."""
    receiver_response = client.post(
        "/test/oprf/receiver",
        json={
            "blind_factor": "ZmFrZS1mYWN0b3I=",
            "jwe": "a.b.c.d.e",
            "priv_key_pem": "-----BEGIN PRIVATE KEY-----invalid",
        },
        headers=valid_headers,
    )
    assert receiver_response.status_code == 422


@pytest.mark.parametrize("path", ["/test/oprf/receiver", "/test/jwe/decode"])
def test_test_endpoints_parse_private_key_once(
    path: str,
    client: TestClient,
    oprf_test_router_context: OprfTestRouterContext,
    valid_headers: dict[str, str],
    mocker: MockerFixture,
) -> None:
    """Tests that the private key is parsed only once per request."""
    ctx = oprf_test_router_context
    blind_factor, jwe_token = _blind_and_evaluate(client, ctx, valid_headers)
    load_key = mocker.spy(test_oprf, "load_pem_private_key")
    payload = {"jwe": jwe_token, "priv_key_pem": ctx.private_key_pem}
    if path == "/test/oprf/receiver":
        payload["blind_factor"] = blind_factor

    response = client.post(path, json=payload, headers=valid_headers)

    assert response.status_code == 200
    assert response.json()["priv_key_pem"] == ctx.private_key_pem
    assert response.json()["jwe"]["decrypted"]["aud"] == ctx.recipient_organization
    assert load_key.call_count == 1


@pytest.mark.parametrize("path", ["/test/oprf/receiver", "/test/jwe/decode"])
def test_test_endpoints_reject_unexpected_fields(
    path: str,
    client: TestClient,
    oprf_test_router_context: OprfTestRouterContext,
    valid_headers: dict[str, str],
) -> None:
    ctx = oprf_test_router_context
    blind_factor, jwe_token = _blind_and_evaluate(client, ctx, valid_headers)
    payload = {
        "jwe": jwe_token,
        "priv_key_pem": ctx.private_key_pem,
        "unexpected": "value",
    }
    if path == "/test/oprf/receiver":
        payload["blind_factor"] = blind_factor

    response = client.post(path, json=payload, headers=valid_headers)

    assert response.status_code == 422
    assert response.json()["detail"] == [
        {
            "type": "extra_forbidden",
            "loc": ["body", "unexpected"],
            "msg": "Extra inputs are not permitted",
        }
    ]


@pytest.mark.parametrize(
    "request_type", [test_oprf.JweReceiverRequest, test_oprf.ReceiverRequest]
)
def test_jwe_request_schema_forbids_extra_fields(
    request_type: type[test_oprf.JweReceiverRequest],
) -> None:
    assert request_type.model_json_schema().get("additionalProperties") is False


def test_jwe_receiver_request_retains_and_serializes_private_key() -> None:
    pem, _ = generate_rsa_keypair()
    request = test_oprf.JweReceiverRequest.model_validate(
        {"jwe": "a.b.c.d.e", "priv_key_pem": pem}
    )

    assert request.private_key.pem == pem
    assert isinstance(request.private_key.key, jwk.JWK)
    assert pem not in repr(request.private_key)
    assert request.model_dump()["priv_key_pem"] == pem
    assert request.model_dump(by_alias=False)["private_key"] == pem
    assert request.model_dump(by_alias=True)["priv_key_pem"] == pem
    assert json.loads(request.model_dump_json())["priv_key_pem"] == pem
    schema = request.model_json_schema(mode="validation")
    assert schema["properties"]["priv_key_pem"]["type"] == "string"
    schema = request.model_json_schema(mode="serialization")
    assert schema["properties"]["priv_key_pem"]["type"] == "string"


def test_test_oprf_receiver_rejects_public_key(
    client: TestClient, valid_headers: dict[str, str]
) -> None:
    _, public_pem = generate_rsa_keypair()
    response = client.post(
        "/test/oprf/receiver",
        json={
            "jwe": "a.b.c.d.e",
            "blind_factor": "ZmFrZS1mYWN0b3I=",
            "priv_key_pem": public_pem,
        },
        headers=valid_headers,
    )

    assert response.status_code == 422
    assert public_pem not in response.text
