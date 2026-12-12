# Steps To Create A Deterministic Pseudonym Using OPRF

Cryptographic response values below are illustrative, not matching test vectors: use the fresh blinded input,
blind factor, JWE and pseudonym returned by your own run. The test client accepts `personalId` only as a JSON object
with string values and blinds its RFC8785/JCS canonical UTF-8 bytes. It does not validate identifier values or
perform HKDF. For client-side HKDF derivation, see the
[README](../README.md).

### Create a oprf input as a client

Request:
```
POST /test/oprf/client
{
  "personalId": {"landCode": "NL", "type": "BSN", "value": "950000012"}
}
```

Response:
```
{
  "blinded_input": "co1ZgSqfsiB8iEzmKWl3xgxlc0erstUNyBAC3tdjxzg=",
  "blind_factor": "vFNWIVPKey18sMi81ZnO68aExoxVe_ruaStee9If1QI="
}
```

#### Evaluate the input by the pseudoniemendienst

Request:
```
POST /oprf/eval
{
  "encryptedPersonalId": "co1ZgSqfsiB8iEzmKWl3xgxlc0erstUNyBAC3tdjxzg=",
  "recipientOrganization": "oin:00000099000000001000",
  "recipientScope": "bar"
}
```

Response:
```
{
  "jwe": "eyJraWQiOiAi...rest of JWE... "
}
```


### Send the JWE plus blind factor to the receiver

Request:
```
POST /test/oprf/receiver
{
  "blind_factor": "vFNWIVPKey18sMi81ZnO68aExoxVe_ruaStee9If1QI=",
  "jwe": "eyJraWQiOiAi...rest of JWE... ",
  "priv_key_pem": "-----BEGIN PRIVATE KEY-----MIIG/....-----END PRIVATE KEY-----"
}
```

Response:
```
{
  "jwe_data": "eyJraWQiOi...rest of JWE... ",
  "priv_key_pem": "-----BEGIN PRIVATE KEY-----MIIG/gI....-----END PRIVATE KEY-----",
  "priv_key_kid": "apcsz4HE6UYny5RiSh6aEIp7N_Cb2EGStknChLJTuug",
  "blind_factor": "vFNWIVPKey18sMi81ZnO68aExoxVe_ruaStee9If1QI=",
  "jwe": {
    "headers": {
      "kid": "apcsz4HE6UYny5RiSh6aEIp7N_Cb2EGStknChLJTuug",
      "alg": "RSA-OAEP",
      "enc": "A256GCM",
      "cty": "application/json"
    },
    "decrypted": {
      "subject": "pseudonym:eval:Ngb5jRWtUc_EtfPud1uPnjhHwvww1pt51wx_DBao_Uc=",
      "aud": "oin:00000099000000001000",
      "scope": "bar",
      "version": "1.1",
      "iat": 1762769767,
      "exp": 1762770067,
      "extraVersions": {}
    }
  },
  "eval_subject": "Ngb5jRWtUc_EtfPud1uPnjhHwvww1pt51wx_DBao_Uc=",
  "final_pseudonym": "NN4uUzMPvmY7m7Mt8g5cLs_5G5ePCe_kgX1I16-ZJkA="
}
```

The `final_pseudonym` returned by your run is the pseudonym for the input.

The `subject` always holds the evaluation for the latest key version. The `extraVersions` claim is empty when only one key version is active; during key rotation it holds the older versions as `{"<version>": "<base64 eval>"}`, so a receiver can also finalize against an older key version.



# Steps to create reversible pseudonyms

The calling organization (the `x-gf-sub` identity) must be allowed to request the `reversible_pseudonym` personal ID type, and the recipient organization must be allowed to receive it; see the scenarios below.

### Create a JWE

Request:
```
POST /exchange/reversible-pseudonym
{
  "personalId": "NL:bsn:950000012",
  "recipientOrganization": "oin:00000099000000001000",
  "recipientScope": "bar"
}
```

Response:
```
eyJraWQiOiAiYXBjc3o....
```

Note: this is not an `application/json` content type, but an `Multipart/Encrypted`.

Basically, this is all you need. You can send this JWE to the receiver, who can decrypt it using their private key to obtain the pseudonym.

To test:

Request:
```
POST /test/jwe/decode
{
  "jwe": "eyJ....",
  "priv_key_pem": "-----BEGIN PRIVATE KEY-----MI....."
}
```

Response:
```
{
  "jwe_data": "eyJraWQi....",
  "priv_key_pem": "-----BEGIN PRIVATE KEY-----MIIG....-----END PRIVATE KEY-----",
  "priv_key_kid": "apcsz4HE6UYny5RiSh6aEIp7N_Cb2EGStknChLJTuug",
  "jwe": {
    "headers": {
      "kid": "apcsz4HE6UYny5RiSh6aEIp7N_Cb2EGStknChLJTuug",
      "alg": "RSA-OAEP",
      "enc": "A256GCM",
      "cty": "application/json"
    },
    "decrypted": {
      "subject": "pseudonym:reversible:gOm6ILU3e0jjB9TJIUUHo0O0CCCgbhmpDmnvauyGP2w=",
      "aud": "90000036",
      "scope": "bar",
      "version": "1.1",
      "iat": 1762770476,
      "exp": 1762770776
    }
  },
  "jws": null
}

```

With `jwt_signing.enabled` the JWE header `cty` is `JWT`, `decrypted` holds the claims of the signed JWT inside, and
`jws` shows its header and whether the signature verifies against this PRS's signing keys (`valid`, `invalid` or
`unknown kid`):

```
  "jws": {
    "headers": {"alg": "PS256", "kid": "8XnMgBBynigdp-ThfbpM_hIyitWL61KhaiZD_W5ib5w", "typ": "JWT"},
    "signature": "valid"
  }
```

`POST /test/oprf/receiver` returns the same `jws` block. See [signed-pseudonyms.md](signed-pseudonyms.md).




# Steps to exchange a reversible pseudonym for a personal ID

The calling organization hands in a reversible pseudonym that was issued to it, either as received in the JWE `subject` or as the bare value. It must be allowed to request the `personal_id` personal ID type, and the recipient organization must be allowed to receive it. The scenarios below grant `personal_id` to nobody, so add it to Org 2's request list and Org 3's receive list to send the personal ID behind a pseudonym of Org 2 to Org 3.

Request, as Org 2:
```
POST /exchange/personal-id
{
  "reversiblePseudonym": "pseudonym:reversible:AQAB...",
  "recipientOrganization": "oin:00000097000000001000",
  "recipientScope": "bar"
}
```

The response is a JWE for Org 3. Decoding it with `POST /test/jwe/decode` and Org 3's private key shows the personal ID in the `subject` claim:
```
"decrypted": {
  "subject": "NL:bsn:950000012",
  "aud": "oin:00000097000000001000",
  "scope": "bar",
  "version": "1.1",
  "iat": 1762770476,
  "exp": 1762770776
}
```



# Scenarios:

 org   | oin                      | may request           | may receive
-------|--------------------------|-----------------------|-----------------------------
 Org 1 | oin:00000099000000001000 | oprf                  | oprf
 Org 2 | oin:00000098000000001000 | reversible_pseudonym  | reversible_pseudonym
 Org 3 | oin:00000097000000001000 | reversible_pseudonym  | oprf, reversible_pseudonym

* Org 1 may not hand a personal ID to the PRS and can only receive irreversible pseudonyms (through the OPRF). Those cannot be decoded back to the personal ID by anyone.
* Org 2 can hand a personal ID to the PRS and receive reversible pseudonyms.
* Org 3 can hand a personal ID to the PRS and receive both OPRF evaluations and reversible pseudonyms.

An exchange of a personal ID for a reversible pseudonym therefore succeeds from Org 2 or Org 3 towards Org 2 or Org 3, and is refused when Org 1 is the sender (401) or the recipient (404).
