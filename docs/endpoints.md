# PRS Endpoints

Previously when working with applications within gfmodules, the actual BSN number of a person was required to gain data. Now this data is pseudonymized by this service: instead of sharing a BSN, parties exchange pseudonyms that are scoped to a recipient organization.

This document lists the main service endpoints. The testing/helper endpoints (`/test/...`) are documented in [tests.md](tests.md), and the end-to-end OPRF evaluation flow is described in [oprf-eval-flow.md](oprf-eval-flow.md).

A recipient organization is always identified by a OIN in the form `oin:<20 digits>` (e.g. `oin:00000099000000001000`).

## Authentication and scopes

Every endpoint except the service information endpoints expects the `x-gf-*` headers set by the OIN-verifier proxy (see [trust-model.md](trust-model.md)). Requests without valid headers, or with an audience that is not in `authorization_headers.expected_audiences`, are rejected with `403`.

The `x-gf-scope` header carries the OAuth scopes of the caller's token. Each group of endpoints requires one scope:

| Endpoints          | Required scope        |
|--------------------|-----------------------|
| `/administration/*` | `prs:administration`  |
| `/oprf/eval`       | `prs:oprf-pseudonym`  |
| `/exchange/*`      | `prs:pseudonym`       |
| `/saml-exchange/*` | `prs:saml-pseudonym`  |
| `/test/*`          | none (headers still required) |

A request whose token lacks the required scope is rejected with `403`.

The calling organization (`x-gf-sub`) must also be registered in the PRS database. When it is not, the endpoint answers `403` with `Organization does not exist`. A registered organization that is not allowed to request the personal ID type an endpoint produces is refused with `403` as well, with `Not allowed to request personal_id_type: <type>`. The PRS never answers `401`: the OIN-verifier already authenticated the caller, so every refusal is an authorization decision.

## Service Information

Public, unauthenticated endpoints.

#### `GET /`
Service banner with the version and git reference from `version.json`, as plain text.

#### `GET /version.json`
The contents of `version.json`, or `404` when the file is absent. A `features` list is added with the features enabled by the configuration of this environment (see `app/features.py`), for the status page:

```json
{
  "version": "v0.2.0",
  "git_ref": "0fe1369...",
  "features": [
    {"id": "oprf", "title": "OPRF", "description": "Pseudonyms via a blinded OPRF evaluation"},
    {"id": "reversible_pseudonym", "title": "Reversible pseudonym", "description": "..."}
  ]
}
```

#### `GET /health`
Health of the service and its components. Returns `200` when everything is healthy, `503` when a component is not:

```json
{
  "status": "ok",
  "components": {"database": "ok"}
}
```

#### `GET /.well-known/jwks.json`
The JSON Web Key Set with the public keys the PRS signs pseudonym JWTs with, including keys that no longer sign but may
have signed a token that is still valid. Sent with `Cache-Control: public, max-age=3600`. Also served without mTLS on
the well-known domain (e.g. `https://well-known.pseudoniemendienst.test.gf.irealisatie.nl/.well-known/jwks.json`).
Only available when `jwt_signing.enabled` is set; `404` otherwise. See [signed-pseudonyms.md](signed-pseudonyms.md).

## Signed pseudonyms

The pseudonym endpoints below answer with a JWE encrypted to the recipient. When `jwt_signing.enabled` is set, the JWE
does not contain the claims as JSON (`cty: application/json`) but a JWT with those claims plus `iss`, signed by the
PRS with PS256 (`cty: JWT`). See [signed-pseudonyms.md](signed-pseudonyms.md) for the structure and how recipients
verify it.

## Administration Services

These endpoints are under `/administration` and require the `prs:administration` scope. They act on the calling organization only; the organization is taken from the verified headers, not from the request.

#### `POST /administration/keys`
Register a public key for one or more scopes (`domains`) of the calling organization. The PRS encrypts its OPRF responses for this organization to this key.

The key is supplied as a self-signed JWS in compact serialization. Its protected header carries the public key as a `jwk` with a `kid`; this must be an RSA key of at least 3072 bits, because tokens for the organization are encrypted with `RSA-OAEP`, and its payload carries the calling organization's `oin` and an `iat`. The JWS must verify with the key in its own header, which proves possession of the private key.

```json
{
  "domains": ["bar"],
  "jws": "eyJhbGciOiJSUzI1NiIsImp3ayI6ey...."
}
```

`domains` is the list of recipient scopes the key applies to. A `*` entry is a wildcard and matches any scope that has no key of its own.

The JWS is rejected with `422` when it does not parse, the `jwk` is missing, contains private components, has no `kid` or is not an RSA key of at least 3072 bits, the signature does not verify, `iat` or `oin` is missing, `iat` is more than one hour old, or `oin` differs from the calling organization.

Returns `201` with the stored key, `409` if one of the domains is already registered to another key of the organization.

```json
{
  "id": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "domains": ["bar"],
  "jwk": {"kty": "RSA", "kid": "k1", "n": "...", "e": "AQAB"}
}
```

#### `GET /administration/keys`
List the registered public keys of the calling organization, in the same shape as above.

#### `PUT /administration/keys/{id}`
Replace the domains and the key of one registered key. The body is the same as for registration and the JWS is validated the same way.

```json
{
  "domains": ["bar", "baz"],
  "jws": "eyJhbGciOiJSUzI1NiIsImp3ayI6ey...."
}
```

Returns `200` with the updated key, `404` when the id does not exist for the calling organization, `409` when a domain is already registered to another key, `422` when the JWS is invalid.

#### `DELETE /administration/keys/{id}`
Delete one registered key. Returns `200` with `{"message": "key deleted"}`, or `404` when the id does not exist for the calling organization.

#### `POST /administration/key-versions`
Create a new HSM key version for the calling organization. Version numbers are assigned by the PRS, one higher than the organization's highest version. The OPRF secret for a version is generated in the HSM on first use.

```json
{
  "from_dt": "2026-01-01T00:00:00+00:00",
  "until_dt": "2027-01-01T00:00:00+01:00"
}
```

The body is optional. `from_dt` defaults to now and may lie in the past. `until_dt` must be later than now and later than `from_dt`. Both must include a timezone offset.

Returns `201`, or `409` when the organization has no key version yet to rotate from:

```json
{
  "id": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "organization_id": "0d7a3d0e-1c9b-4d1e-9a6b-3e2f1c0d9b8a",
  "version": 2,
  "from_dt": "2026-01-01T00:00:00+00:00",
  "until_dt": "2027-01-01T00:00:00+01:00",
  "removed_at": null
}
```

#### `GET /administration/key-versions`
List all HSM key versions of the calling organization, including expired and removed ones, in the same shape as above.

#### `PUT /administration/key-versions/{id}`
Set or clear the end date of one key version. Once `until_dt` has passed, the version is no longer used for evaluation or reversal, and the periodic cleanup (`python -m app.cleanup`) destroys its secret in the HSM and sets `removed_at`.

```json
{
  "until_dt": "2027-01-01T00:00:00+03:00"
}
```

`until_dt` must be later than now and include a timezone offset, or be `null` to clear the end date.

Returns `200` with the updated version, `404` when the id does not exist for the calling organization, `409` when the version has already been removed.

## OPRF Services

#### `POST /oprf/eval`
Evaluate a blinded personal identifier and return a JWE (encrypted to the recipient's public key) containing the OPRF evaluation. Requires the `prs:oprf-pseudonym` scope. See [oprf-eval-flow.md](oprf-eval-flow.md) for the full flow.

```json
{
  "encryptedPersonalId": "co1ZgSqfsiB8iEzmKWl3xgxlc0erstUNyBAC3tdjxzg=",
  "recipientOrganization": "oin:00000099000000001000",
  "recipientScope": "bar"
}
```

The calling organization must be allowed to request OPRF pseudonyms and the recipient organization must be allowed to receive them; both are administrative flags on the organization. The blind is evaluated against every HSM key version of the recipient that is active at that moment.

Response:

```json
{
  "jwe": "eyJraWQiOiAi...rest of JWE..."
}
```

The JWE is encrypted with `RSA-OAEP` and `A256GCM` to the recipient key registered for `recipientScope` (or the `*` wildcard key), and its `kid` header names that key. The decrypted payload carries the evaluation for the latest key version as `subject` in the form `pseudonym:eval:<base64>`, plus `aud` (the recipient), `scope`, `iat` and `exp` (five minutes). When multiple key versions are active (e.g. during key rotation), the older versions are included in an `extraVersions` claim (`{"<version>": "<base64 eval>"}`).

Errors: `403` when the calling organization may not request OPRF pseudonyms, `404` when the recipient organization is unknown, may not receive OPRF pseudonyms, has no key registered for the scope, or has no active HSM key version, `400` when the blinded input is invalid, `502` when the HSM refuses the evaluation, `503` when the HSM cannot be reached, `504` when the HSM does not answer in time.

## Exchange Services

Personal IDs require the exact identifier type `BSN`. The exchange endpoints reject lowercase and mixed-case
type values; returned personal IDs use `NL:BSN:<value>`. The identifier enum `IdentifierType.BSN`
is separate from the unchanged authorization category `personal_id`.
In Python, `PersonalId` takes an `IdentifierType` directly; `from_str` and `from_dict` convert incoming string values.

**Compatibility:** the change from canonical `bsn` to `BSN` changes newly generated reversible and irreversible
pseudonyms. Existing stored references are not migrated automatically. Previously issued reversible pseudonyms
remain readable while their key version is active; their recovered personal IDs are returned with uppercase `BSN`.

#### `POST /exchange/reversible-pseudonym`
Exchange a personal ID, or a reversible pseudonym issued to the calling organization, for a reversible pseudonym bound to a recipient organization/scope. Requires the `prs:pseudonym` OAuth scope. The response is a JWE encrypted to the recipient's registered public key for that scope (content type `application/jwe`, status `201`); its decrypted `subject` claim is `pseudonym:reversible:<...>` and its `keyVersion` claim the recipient's HSM key version the pseudonym was made with. The pseudonym is deterministic for the same personal ID, organization, scope and key version, is computed with keys held in the HSM (see [component-crypto.md](component-crypto.md)), and can only be reversed to the personal ID by the PRS. When the HSM cannot be reached the endpoint returns `503`.

```json
{
  "personalId": "NL:BSN:950000012",
  "recipientOrganization": "oin:00000099000000001000",
  "recipientScope": "bar"
}
```

```json
{
  "reversiblePseudonym": "AQAB...",
  "recipientOrganization": "oin:00000099000000001000",
  "recipientScope": "bar"
}
```

`personalId` is either `"<landCode>:<type>:<value>"` or an object `{"landCode": "NL", "type": "BSN", "value": "950000012"}`. Instead of `personalId`, `reversiblePseudonym` may hold a reversible pseudonym that was issued to the calling organization, either as the bare value or exactly as received in the JWE `subject` (`pseudonym:reversible:<...>`); the PRS reverses it for the caller first and never returns the personal ID. Exactly one of the two must be given.

Before the input is processed, two administrator-managed authorizations are checked (the "dubbele bevoegdheidscontrole" from the technical design, PRS-AK-DBAC):

- the calling organization (the verified `x-gf-sub` identity) must be allowed to *request* the `reversible_pseudonym` personal ID type;
- the recipient organization must be allowed to *receive* the `reversible_pseudonym` personal ID type, since the pseudonym can be reversed to the personal ID by the PRS.

Neither authorization can be set by the organizations themselves. Responses: `403` when the scope is missing, the calling organization is not registered, or it is not allowed to request reversible pseudonyms (the sender is checked first, so an unauthorized caller cannot probe which organizations exist), `404` when the recipient organization is unknown, not allowed to receive reversible pseudonyms, has no public key for the scope, or has no active HSM key version, `400` when `personalId` is malformed, has the wrong length, or fails the elfproef (the audit event records which, never the value), or when `reversiblePseudonym` cannot be reversed for the caller, `410` when `reversiblePseudonym` was issued under a key version of the caller that is no longer active.

#### `POST /exchange/irreversible-pseudonym`
Exchange a personal ID, or a reversible pseudonym issued to the calling organization, for an irreversible pseudonym bound to a recipient organization/scope. Requires the `prs:pseudonym` OAuth scope. The pseudonym is a keyed one-way function (HMAC-SHA256 under the recipient's HSM key version, its own key hierarchy separate from the reversible keys) of the personal ID: deterministic for the same personal ID, organization, scope and key version, and reversible by nobody, the PRS included. The response is a JWE encrypted to the recipient's registered public key for that scope (content type `application/jwe`, status `201`); its decrypted `subject` claim is `pseudonym:irreversible:<...>` for the recipient's latest key version and `keyVersion` names that version. During a key rotation, while an older version is still active, the `extraVersions` claim holds the pseudonym per older version (`{"<version>": "<pseudonym>"}`) so a receiver can migrate its records. When the HSM cannot be reached the endpoint returns `503`.

```json
{
  "personalId": "NL:BSN:950000012",
  "recipientOrganization": "oin:00000099000000001000",
  "recipientScope": "bar"
}
```

```json
{
  "reversiblePseudonym": "AQAB...",
  "recipientOrganization": "oin:00000099000000001000",
  "recipientScope": "bar"
}
```

`personalId` is a personal ID as for the reversible exchange. Instead of `personalId`, `reversiblePseudonym` may hold a reversible pseudonym that was issued to the calling organization, either as the bare value or exactly as received in the JWE `subject` (`pseudonym:reversible:<...>`); the PRS reverses it for the caller first and never returns the personal ID.

The same two administrator-managed authorizations apply, for the `irreversible_pseudonym` personal ID type: the calling organization must be allowed to *request* it and the recipient must be allowed to *receive* it. Responses: `403` when the scope is missing, the calling organization is not registered, or it is not allowed to request irreversible pseudonyms, `404` when the recipient organization is unknown, not allowed to receive irreversible pseudonyms, has no public key for the scope, or has no active HSM key version, `400` when `personalId` is malformed or `reversiblePseudonym` cannot be reversed for the caller, `410` when `reversiblePseudonym` was issued under a key version of the caller that is no longer active.

`POST /oprf/eval` also returns a pseudonym without the PRS seeing the personal ID. It uses a different key, so its pseudonyms do not match the ones from this endpoint.

#### `POST /exchange/personal-id`
Exchange a reversible pseudonym issued to the calling organization for the personal ID it was made from. Requires the `prs:pseudonym` OAuth scope. The PRS reverses the pseudonym for the caller and returns a JWE encrypted to the recipient's registered public key for that scope (content type `application/jwe`, status `201`); its decrypted `subject` claim is the personal ID (`<landCode>:<type>:<value>`). When the HSM cannot be reached the endpoint returns `503`.

```json
{
  "reversiblePseudonym": "pseudonym:reversible:AQAB...",
  "recipientOrganization": "oin:00000099000000001000",
  "recipientScope": "bar"
}
```

`reversiblePseudonym` is the bare value or exactly as received in the JWE `subject` (`pseudonym:reversible:<...>`). The `recipientScope` only selects the recipient's public key and may differ from the scope the pseudonym was issued for.

Two administrator-managed authorizations apply, for the `personal_id` personal ID type: the calling organization must be allowed to *request* it and the recipient must be allowed to *receive* it. Responses: `403` when the scope is missing, the calling organization is not registered, or it is not allowed to request personal IDs, `404` when the recipient organization is unknown, not allowed to receive personal IDs, or has no public key for the scope, `400` when `reversiblePseudonym` cannot be reversed for the caller, `410` when it was issued under a key version of the caller that is no longer active.

## SAML Exchange Services

These routes are only mounted when `enable_saml_exchange_routes` is set

#### `POST /saml-exchange/reversible-pseudonym`
**Mock** of the [DigiD SAML exchange API](https://github.com/minvws/generiekefuncties-architectuur/blob/main/docs/prs/concepts/to/PRS-DOC-DRFT.md#digid-saml-exchange-api-prs-int-saml), available so the VAD/MGO can start integrating before the real implementation lands. It accepts any JSON body and forwards it to the internal [PRS-SAML service](https://github.com/minvws/gfmodules-prs-saml) (the SAML-ontvanger, configured via `saml_service.url`), which currently echoes it back unchanged; no SAML decryption or validation is performed and no pseudonym is derived. If the PRS-SAML service is unreachable the endpoint returns 502.

Requires the `prs:saml-pseudonym` OAuth scope: the OIN-verifier proxy validates the token and forwards its scopes in the `x-gf-scope` header, and the endpoint rejects requests without this scope (403).
