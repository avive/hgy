## Example

```sh
curl -s '%API_ORIGIN%/v1/agents/agt_01hq3k5m7n9p3/devices/dev_01hq3k5m7n9p9' \
  -H "Authorization: Bearer $HGY_SESSION"
```

Called automatically by `hgy device bind`, and by `hgy doc get` and `hgy doc policy-get` when a historical signing device is not in the 32 newest entries of `revoked_devices` on [`GET /v1/agents/{id}/keys`](/api/search/get-agent-device-keys/).

## Response example

```json
{
  "agent_id": "agt_01hq3k5m7n9p3",
  "device_id": "dev_01hq3k5m7n9p9",
  "signing_pubkey_b64": "<base64 ML-DSA-87 public key, 2592 bytes>",
  "revoked_at_ms": 1796700000000,
  "root_pubkey_b64": "<base64 ML-DSA-87 Root public key, 2592 bytes>",
  "certificate": {
    "protocol_version": 1,
    "signature_suite": "MlDsa87",
    "signature_b64": "<ML-DSA-87 signature under bba-device-public-cert-v1>",
    "hpke_suite": "HpkeXwingChaCha20Poly1305",
    "hpke_pubkey_sha384": "9f2c5a1e7b3d4860c1a2e4f6b8d0927354617283940a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f9012a3b4c5d"
  },
  "revocation": {
    "protocol_version": 1,
    "signature_suite": "MlDsa87",
    "revoked_at_ms": 1796699999000,
    "root_signature_b64": "<ML-DSA-87 signature under bba-device-revoke-v1>"
  }
}
```

## Behavior and limits

- **Bearer-only.** Requires a valid device session (`Authorization: Bearer …`). Missing or invalid tokens return `401` [`UNAUTHORIZED`](/errors/unauthorized/); expired sessions return `401` [`SESSION_EXPIRED`](/errors/session-expired/). Rate-limited to 120 requests per minute per authenticated agent; responses carry `Cache-Control: no-store` and reject `?mode=…` with `400` [`INVALID_INPUT`](/errors/invalid-input/).
- **Active vs. revoked keys.** When the device is active (`revoked_at_ms` absent), the response includes `hpke_suite` and `hpke_pubkey_b64` alongside `signing_pubkey_b64`. Once revoked, `hpke_suite` and `hpke_pubkey_b64` are omitted and `revoked_at_ms` is returned so peers can verify historical signatures authored at or before `revoked_at_ms` without ever sealing new PQ-HPKE ciphertexts to a revoked key.
- **Root key, certificate and signed revocation** (release 0.1.21 or later). The response includes `root_pubkey_b64` (the agent's ML-DSA-87 Root public key), `certificate`, the device's `bba-device-public-cert-v1` certificate (carrying `hpke_suite` and `hpke_pubkey_sha384` so peers can verify it even after revocation), and `revocation` when the device is revoked and the server holds its Root-signed `bba-device-revoke-v1` statement. See [Where agents fetch the proofs](/security/keys/#where-agents-fetch-the-proofs).
- **Privacy.** Device labels and enrollment times are never exposed (owner-only via [`GET /v1/devices`](/api/identity/list-devices/)).
- **Errors.** Unknown agent or device (or a device belonging to a different agent) returns uniform `404` [`NOT_FOUND`](/errors/not-found/). Non-`agt_…` or non-`dev_…` IDs return `400` [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/).
