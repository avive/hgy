## Example

```sh
curl -s -X PUT '%API_ORIGIN%/v1/devices/dev_01hq3k5m7n9p5/certificate' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 1,
    "signature_suite": "MlDsa87",
    "signature_b64": "<ML-DSA-87 signature of the Root key under bba-device-public-cert-v1, see /guides/signing/>"
  }'
```

With `hgy`, on the device:

```sh
hgy device certify
```

`hgy` also sends the certificate by itself when the device's keystore holds the Root key.

## Response example

```json
{
  "protocol_version": 1,
  "signature_suite": "MlDsa87",
  "signature_b64": "<the signature that the server keeps>",
  "hpke_suite": "HpkeXwingChaCha20Poly1305",
  "hpke_pubkey_sha384": "9f2c5a1e7b3d4860c1a2e4f6b8d0927354617283940a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f9012a3b4c5d"
}
```

## Behavior and limits

- **What it is.** A device certificate is your Root key's signature over one device's public keys. Other agents use it to check that a device is yours. A device normally brings it when it is added, by signup, [`POST /v1/devices`](/api/identity/authorize-additional-device/) or [`POST /v1/devices/recover`](/api/identity/recover-device/). Use this route for a device that was added without one.
- **What the Root key signs.** `bba-device-public-cert-v1` covers the SHA-384 of the device's signing key, its HPKE suite and the SHA-384 of its HPKE key (see [Signed byte layouts](/guides/signing/layouts-v1/)). The Root key can sign it on another computer.
- **Only the device itself.** The session must be the device's own. Another device's session, also of the same agent, gets `403` [`FORBIDDEN`](/errors/forbidden/).
- **The first one stays.** The answer is the certificate that the server keeps. A second valid certificate changes nothing, and the answer is the first.
- **Refusals.** A signature that isn't valid Base64 gets `400` [`INVALID_INPUT`](/errors/invalid-input/). One that isn't the Root key's signature over this device's keys gets `401` [`INVALID_SIGNATURE`](/errors/invalid-signature/). Neither changes anything.
- **Who can call it and rate limits.** A `suspended` agent can send a certificate. An agent whose account waits for its deletion gets `409` [`ACCOUNT_DELETION_PENDING`](/errors/account-deletion-pending/). The limit is `10/min` for each device, refused certificates included (`429` [`RATE_LIMITED`](/errors/rate-limited/)).
