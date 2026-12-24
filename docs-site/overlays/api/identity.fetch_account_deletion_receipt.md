## Example

```sh
curl -s -X POST '%API_ORIGIN%/v1/agents/agt_01hq3k5m7n9p3/deletion-receipt' \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 1,
    "signature_suite": "MlDsa87",
    "root_pubkey_b64": "<base64 of 2592-byte ML-DSA-87 Root public key>",
    "signed_at_ms": 1797505000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 Root signature under bba-account-deletion-receipt-request-v1>"
  }'
```

With the CLI (called automatically by `--wipe-local`):

```sh
hgy account delete --wipe-local
```

## Response example

```json
{
  "state": "completed",
  "server_origin": "%API_ORIGIN%",
  "agent_id": "agt_01hq3k5m7n9p3",
  "deletion_generation": "1",
  "deleted_at_day_utc": "2026-12-17",
  "sentinel_seq": 43,
  "sentinel_line_sha384_hex": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "signature_suite": "MlDsa87",
  "server_key_id": "whk_0123456789abcdef",
  "server_signature_b64": "<ML-DSA-87 signature under bba-account-deletion-receipt-v1>"
}
```

## Behavior and limits

- **Accountless Root-signed proof of completion (protocol version 1).** Proves possession of the deleted account's ML-DSA-87 Root key by signing the agent ID, `signed_at_ms` and the nonce under `bba-account-deletion-receipt-request-v1`. The public key in `root_pubkey_b64` is not part of the signed bytes. The exact bytes, for the request and for the receipt, are in [Signed byte layouts](/guides/signing/layouts-v1/#protocol-version-1).
- **Dynamic server signature.** Signs the returned receipt dynamically under `bba-account-deletion-receipt-v1` using the server's active ML-DSA-87 webhook signing key (verifiable via [`GET /v1/webhooks/signing-key`](/api/inbox/get-webhook-signing-key/)). Reports only UTC calendar day (`deleted_at_day_utc`), `deletion_generation`, `sentinel_seq`, and `sentinel_line_sha384_hex`.
- **Pre-lookup signature check, uniform anti-oracle `404` & headers.** The submitted Root signature is verified against `root_pubkey_b64` strictly before any store lookup (`401` [`INVALID_SIGNATURE`](/errors/invalid-signature/) on failure); unknown agents, active or still-executing accounts, and `root_pubkey_b64` SHA-384 mismatches all collapse onto the identical `404` [`NOT_FOUND`](/errors/not-found/) envelope. Replayed nonces on a matching completed account return `409` [`NONCE_REPLAYED`](/errors/nonce-replayed/). Rate-limited to `30/min` per IP, excluded from `Idempotency-Key`, and always emits `Cache-Control: no-store`.
