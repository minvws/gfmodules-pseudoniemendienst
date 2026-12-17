# Testing the Pseudoniemendienst API

Choose a flow to test on a local instance of the Pseudoniemendienst (PRS):

- [OPRF testing](#oprf-testing): create a deterministic pseudonym from a blinded input.
- [Reversible pseudonyms and personal IDs](#reversible-pseudonyms-and-personal-ids):
  issue a pseudonym to one organization and recover the original personal ID for another.

## Local setup

> [!WARNING]
> Use synthetic identifiers and disposable keys only. The test client sees the original input.
> Both decryption helpers receive and return the private key. Keep their requests and responses
> out of logs, screenshots and issue reports.

These steps require a running [local development instance](../README.md#development-setup)
with the test organizations for your flow already registered. Set `enable_test_routes=True`
in the `[app]` section of `app.conf`. Check that `GET /health` returns `200 OK`.
Open [Swagger UI](http://localhost:6502/docs) or send JSON requests to `http://localhost:6502`.
Replace the `<...>` placeholders with values from your run.

### Request headers

Send these [development headers](../README.md#authentication-in-development) with every OPRF request,
including key registration and calls to `/test/*`:

```http
x-gf-sub: 00000003123456780000
x-gf-act-sub: 00000003123456780000
x-gf-act-cn: prs.local
x-gf-audience: https://localhost:6502
x-gf-scope: prs:administration prs:oprf-pseudonym
```

The audience must match `authorization_headers.expected_audiences` in `app.conf`. The example
uses the HTTPS audience from `app.conf.example` even though the local API uses HTTP.

`x-gf-scope` lists the caller's OAuth permissions. Key registration requires `prs:administration`,
OPRF evaluation requires `prs:oprf-pseudonym`, and exchanges require `prs:pseudonym`.
The test helpers accept any recognized scope. The **recipient scope** (`nvi` here) selects the
recipient's encryption key.

### Register a recipient key

The OPRF example uses `oin:00000003123456780000` as both caller and recipient. This organization
must be registered and allowed to request and receive `oprf`. Call `GET /administration/keys`
as the recipient. If you get `403` with `Organization does not exist`, have an administrator
register the organization and grant the required permissions.

If you already have a disposable test key pair registered for `nvi`, keep the private key for
the receiver and skip registration. To register a new key, run this code with `docker compose exec app python`
or `poetry run python`. It creates a 3072-bit RSA key pair and a self-signed JSON Web Signature
(JWS). The `sub` claim must identify the organization in `x-gf-sub`.

```python
import json
import time

from jwcrypto.jwk import JWK
from jwcrypto.jwt import JWT

recipient = "oin:00000003123456780000"
key = JWK.generate(kty="RSA", size=3072)
key["kid"] = key.thumbprint()
token = JWT(
    header={"alg": "RS256", "jwk": key.export_public(as_dict=True)},
    claims={"sub": recipient, "iat": int(time.time())},
)
token.make_signed_token(key)
print(json.dumps({"domains": ["nvi"], "jws": token.serialize()}))
print(json.dumps(key.export_to_pem(private_key=True, password=None).decode("ascii")))
```

1. Send the **first line** as the JSON body of `POST /administration/keys` within one hour.
   Expect `201 Created`. Check that `domains` contains `nvi` and save `jwk.kid`.
2. Keep the **second line** for the receiver. It is the PKCS#8 private key encoded as a JSON
   string. Replace the entire `"<private_key>"` value, including its quotes, with this line.
   Preserve the `\n` escapes.

`409 Conflict` means the organization already has a key for that domain. If you do not have
the matching private key, choose an unused domain and replace `nvi` throughout the example.
An explicit domain takes precedence over a wildcard (`*`) key.
See [key registration](endpoints.md#administration-services) for the full contract.

## OPRF testing

Complete the [local setup](#local-setup) first. An oblivious pseudorandom function (OPRF)
lets the PRS evaluate a blinded input. The receiver decrypts the result and removes the blind
to obtain the pseudonym.

### 1. Blind the input

`POST /test/oprf/client`

```json
{
  "personalId": {"landCode": "NL", "type": "BSN", "value": "950000012"}
}
```

The request requires `personalId`. Its value can be any JSON object, including nested values.
The example follows the
[Identifier data model](https://minvws.github.io/generiekefuncties-docs/en/pseudonymisation.html#identifier).
The helper supplies no default and does not validate the identifier fields or the BSN.

The helper canonicalizes the object with RFC 8785 (JCS). If you omit `hkdf` or set it to `null`,
the helper blinds the canonical bytes directly.

To match the [client-side HKDF preparation](#client-side-hkdf-preparation), send this body
to the same endpoint instead:

```json
{
  "personalId": {"landCode": "NL", "type": "BSN", "value": "950000012"},
  "hkdf": {
    "recipientOrganization": "oin:00000003123456780000",
    "recipientScope": "nvi"
  }
}
```

The helper applies HKDF-SHA256 with no salt and the UTF-8 string
`{recipientOrganization}|{recipientScope}|v1` as `info`. It blinds the 32 derived bytes.
Use exactly the same recipient organization and scope in step 2.

Expect `200 OK`. Save both response fields:

- `blinded_input` goes to the PRS as `encryptedPersonalId` in step 2.
- `blind_factor` goes to the receiver in step 3.

Expect HTTP `422` if `personalId` is missing, is not an object or cannot be canonicalized.
An `hkdf` object must contain both fields as non-empty strings. Invalid context or unknown
fields at the top level or inside `hkdf` also return `422`.

### 2. Evaluate the blinded input

`POST /oprf/eval`

```json
{
  "encryptedPersonalId": "<blinded_input>",
  "recipientOrganization": "oin:00000003123456780000",
  "recipientScope": "nvi"
}
```

Expect `200 OK` with a JSON object containing `jwe`. This JSON Web Encryption (JWE) token
contains the evaluation encrypted with the recipient's registered public key. Forward the
`jwe` string to the receiver together with the blind factor from step 1.

### 3. Decrypt and unblind the result

`POST /test/oprf/receiver`

```json
{
  "jwe": "<jwe>",
  "blind_factor": "<blind_factor>",
  "priv_key_pem": "<private_key>"
}
```

Expect `200 OK` and check the [receiver diagnostics](#receiver-diagnostics). The decrypted
`subject` starts with `pseudonym:eval:`. The receiver unblinds this evaluation and returns
the pseudonym in `final_pseudonym`.

**Check determinism:** repeat steps 1–3 with the same input, preparation method, recipient,
scope and OPRF server key. The blinded input and JWE change. `final_pseudonym` must stay the same.
Changing the order of object keys has no effect. Changing `"BSN"` to `"bsn"` changes the
input because JCS preserves string values.

During [OPRF key rotation](oprf-eval-flow.md), `subject` carries the evaluation for the
latest active key version. `jwe.decrypted.extraVersions` maps each older active version to
its Base64url-encoded evaluation. It is `{}` when only one version is active. The test
receiver finalizes only the evaluation in `subject`.

### Client-side HKDF preparation

To reproduce the recipient-scoped input from the [integration client](../tests/integration/test_oprf.py),
run this code **instead of step 1**. It applies HKDF-SHA256 to the canonical JSON
with no salt, then blinds the 32 derived bytes. Use the same organization and scope in step 2.

```python
import base64
import json

import pyoprf
import rfc8785
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

personal_id = {"landCode": "NL", "type": "BSN", "value": "950000012"}
recipient = "oin:00000003123456780000"
scope = "nvi"
info = f"{recipient}|{scope}|v1".encode("utf-8")
hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info)
factor, blinded = pyoprf.blind(hkdf.derive(rfc8785.dumps(personal_id)))
result = {
    "blinded_input": base64.urlsafe_b64encode(blinded).decode("ascii"),
    "blind_factor": base64.urlsafe_b64encode(factor).decode("ascii"),
}
print(json.dumps(result))
```

Continue with steps 2 and 3 using the two printed values. The result should match
`final_pseudonym` from the helper with `hkdf` enabled and the same inputs and server key.
Direct blinding and HKDF produce different pseudonyms for the same identifier. Both can
return `200 OK` because `/oprf/eval` receives only the blinded input and the recipient context.

## Reversible pseudonyms and personal IDs

This flow requires `enable_exchange_services_routes=True` in `[app]` and additional
[organization permissions](../README.md#personal-id-type-authorizations). An OPRF pseudonym
cannot be used in this exchange.

### Configure the organizations

Have an administrator configure these example organizations. The PRS checks the caller's
request permission first, then the recipient's receive permission.

| Organization | External ID | May request | May receive |
| --- | --- | --- | --- |
| Org 1 | `oin:00000099000000001000` | `oprf` | `oprf` |
| Org 2 | `oin:00000098000000001000` | `reversible_pseudonym`, `personal_id` | `reversible_pseudonym` |
| Org 3 | `oin:00000097000000001000` | `reversible_pseudonym` | `oprf`, `reversible_pseudonym`, `personal_id` |

For each call, set `x-gf-sub` and `x-gf-act-sub` to the calling organization's OIN without
`oin:`. Use `prs:administration` for key registration and `prs:pseudonym` for the exchanges
and test decoder. Keep the other [request headers](#request-headers) unchanged.

Org 2 needs an active key version for reversible pseudonyms. [Register a recipient key](#register-a-recipient-key)
for `nvi` separately as Org 2 and Org 3. Set `recipient` in the Python snippet to that
organization's external ID. Keep the two private keys separate.

### 1. Issue a reversible pseudonym to Org 2

As **Org 3**, call `POST /exchange/reversible-pseudonym`:

```json
{
  "personalId": "NL:bsn:950000012",
  "recipientOrganization": "oin:00000098000000001000",
  "recipientScope": "nvi"
}
```

This endpoint accepts a personal ID string or a structured identifier and validates the BSN.
Expect `201 Created` with content type `application/jwe`. The entire response body is the
compact JWE. Copy it into the next request.

### 2. Read the pseudonym as Org 2

As **Org 2**, call `POST /test/jwe/decode` with Org 2's private key:

```json
{
  "jwe": "<response_body>",
  "priv_key_pem": "<private_key>"
}
```

Check the [receiver diagnostics](#receiver-diagnostics). Save `jwe.decrypted.subject`,
including the `pseudonym:reversible:` prefix. `jwe.decrypted.keyVersion` identifies the
key version the PRS used to create the pseudonym.

### 3. Recover the personal ID for Org 3

As **Org 2**, call `POST /exchange/personal-id`. The pseudonym must have been issued to the
caller. Supply the `subject` from step 2 or its value without the prefix.

```json
{
  "reversiblePseudonym": "<subject>",
  "recipientOrganization": "oin:00000097000000001000",
  "recipientScope": "nvi"
}
```

Expect `201 Created` with content type `application/jwe`. Repeat step 2 as **Org 3**, using
the new response body and Org 3's private key. `jwe.decrypted.subject` must equal
`NL:bsn:950000012`.

### Check authorization

First call `GET /administration/keys` as Org 1 with `prs:administration`. Expect `200 OK`,
even if the list is empty. This confirms that Org 1 exists. Switch back to `prs:pseudonym`
and repeat the reversible pseudonym request from step 1 with these callers and recipients:

| Caller | Recipient | Expected result |
| --- | --- | --- |
| Org 3 | Org 2 | `201` — Org 3 may request and Org 2 may receive a reversible pseudonym. |
| Org 1 | Org 2 | `403` — `detail` starts with `Not allowed to request`. |
| Org 3 | Org 1 | `404` — `detail` is `Unable to find requested recipient organization`. |

A `404` alone cannot distinguish a denied recipient from a missing organization or key.
For the registered Org 1, check [log event `200402`](log-events.md#stream-app) for
`error_reason=recipient_may_not_receive_reversible_pseudonym` to confirm the permission check.

## Receiver diagnostics

`POST /test/oprf/receiver` and `POST /test/jwe/decode` can return `200 OK` even if decryption
fails. Check the response before using the result:

- `jwe.headers.kid` must match the registered recipient key. If `jwe.decrypted` contains
  `Could not decrypt JWE`, check the private key and the token from this run.
- `jwe.decrypted.aud` must match `recipientOrganization`, and `jwe.decrypted.scope` must
  match `recipientScope`. Check the expiry time in `exp`.
- With `jwt_signing.enabled=True`, expect `jwe.headers.cty` to be `JWT` and `jws.signature`
  to be `valid`. Treat `invalid` and `unknown kid` as failures. For unsigned claims, `jws`
  is `null`. See [signed pseudonyms](signed-pseudonyms.md) for signature verification.
- For OPRF, `unknown` or `Could not finalize pseudonym` in `final_pseudonym` indicates failure.
  Always pair the JWE with the blind factor from the same run. A valid factor from another
  run can produce a different pseudonym without an error.
