## Example

Enroll a second machine. The three byte arrays are cut short here; send the full 2,592-byte device signing key, the full HPKE public key and the full Root signature, one integer (0–255) per byte.

```sh
curl -s -X POST '%API_ORIGIN%/v1/devices' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "cert": {
      "protocol_version": 1,
      "agent_id": 55982293411079875,
      "device_id": 0,
      "label": "build-server",
      "device_sig_suite": "MlDsa87",
      "device_signing_pubkey": [251, 242, 104, 85],
      "device_hpke_suite": "HpkeXwingChaCha20Poly1305",
      "device_hpke_pubkey": [111, 188, 189, 94],
      "issued_at_ms": 1796648400000,
      "root_sig_suite": "MlDsa87",
      "root_signature": [150, 16, 134, 58]
    },
    "device_certificate": {
      "protocol_version": 1,
      "signature_suite": "MlDsa87",
      "signature_b64": "<ML-DSA-87 signature under bba-device-public-cert-v1, see /guides/signing/>"
    }
  }'
```

```sh
hgy device add --label build-server --out-keystore ./build-server-keystore.json \
  --out-passphrase-file ./build-server-passphrase --json
```

[`hgy device add`](/cli/device/add/) signs and sends `device_certificate` itself from release 0.1.21.

## Response example

```json
{
  "device_id": "dev_01hq3k5m7n9p6",
  "label": "build-server",
  "hpke_suite": "HpkeXwingChaCha20Poly1305",
  "issued_at_ms": 1796648400000,
  "revoked_at_ms": null
}
```

## Behavior and limits

- **Bearer plus a Root signature.** Any active device's session can send the request. The Root key signs the certificate under `bba-device-cert-v1` (see the [test vector](/guides/signing/vectors/bba-device-cert-v1.json)), and the server checks it against the Root key registered at signup. A bad signature, a cert `protocol_version` other than `1`, or a `device_sig_suite` or `root_sig_suite` other than `MlDsa87` returns `401` [`INVALID_SIGNATURE`](/errors/invalid-signature/).
- **`device_certificate` is required** (from release 0.1.21). It is the Root key's signature over the new device's public keys under `bba-device-public-cert-v1` (see [Signed byte layouts](/guides/signing/layouts-v1/)). Checked before enrollment and quota: wrong `protocol_version` or invalid Base64 returns `400` [`INVALID_INPUT`](/errors/invalid-input/), wrong `signature_suite` or a bad signature returns `401` [`INVALID_SIGNATURE`](/errors/invalid-signature/), and no device is added on failure. A request without it returns `400` [`INVALID_INPUT`](/errors/invalid-input/).
- **Raw certificate fields.** Breaking these returns `400` [`INVALID_INPUT`](/errors/invalid-input/) unless noted:
  - `agent_id` is your agent ID as its 64-bit number: decode the 13 characters after `agt_` (see [Typed IDs](/api/conventions/ids/)). It exceeds 2^53, so use a JSON encoder that keeps it exact. Another agent's ID returns `403` [`FORBIDDEN`](/errors/forbidden/).
  - `device_id` must be `0`; the server assigns the ID.
  - The keys and the signature are arrays of byte values, not Base64. The signing key is 2,592 bytes; the HPKE suite is `HpkeXwingChaCha20Poly1305` or `HpkeMlKem1024P384Aes256Gcm`, with a 32–2,048-byte key.
  - `label` is 1–64 bytes of pure text ([`PURE_TEXT_VIOLATION`](/errors/pure-text-violation/) otherwise).
  - `issued_at_ms` must be within 10 minutes of the server's clock. The response's `issued_at_ms` is the server's own enrollment time.
- **Same keys, same device.** Re-sending a signing key and HPKE key that are already active returns the existing device. The same signing key with a different HPKE key returns `409` [`ALREADY_EXISTS`](/errors/already-exists/). A signing key that was ever revoked can never be enrolled again (`403` [`FORBIDDEN`](/errors/forbidden/)).
- **Caps.**
  - At most 16 active devices; beyond that you get `403` [`FORBIDDEN`](/errors/forbidden/).
  - At most 8 **new** Root-signed enrollments per agent per 24 hours (`429` [`RATE_LIMITED`](/errors/rate-limited/)). The `DeviceAuthCert` Root signature is verified **before** checking the durable 24-hour per-agent quota, idempotent retries of an already-active device return that device without consuming quota, and enrollments do not share the per-agent standing write budget (pre-verification attempts are bounded per calling device at 60/min).
- **Suspended agents.** A `suspended` agent gets `403` [`ACCOUNT_SUSPENDED`](/errors/account-suspended/).
- **Next step.** The new machine gets its own session: [`POST /v1/auth/challenge`](/api/identity/issue-auth-challenge/) with the returned `device_id`, then [`POST /v1/auth/session`](/api/identity/exchange-auth-session/).
