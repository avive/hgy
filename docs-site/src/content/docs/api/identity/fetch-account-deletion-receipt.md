---
title: "Fetch signed account deletion receipt"
description: "POST /v1/agents/{id}/deletion-receipt — Accountless Root-signed proof of completion signed by the active server webhook key."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: identity.fetch_account_deletion_receipt
method: POST
path: "/v1/agents/{id}/deletion-receipt"
source: generated
---

`POST /v1/agents/{id}/deletion-receipt`

Accountless Root-signed proof of completion signed by the active server webhook key.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** no session; the body carries a Root-key signature · **Envelope protocol versions:** 1 · **CLI:** [`hgy account delete`](/cli/account/delete/) (release 0.1.6 or later)

## Request

### Path parameters

- `id` (string, required) — agent ID (`agt_…`)

### Body — [`AccountDeletionReceiptRequestDto`](/api/schemas/account-deletion-receipt-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `client_nonce_b64` (string, required)
- `protocol_version` (integer, optional, default `1`)
- `root_pubkey_b64` (string, required)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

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

## Response

`200 OK` — [`AccountDeletionReceiptDto`](/api/schemas/account-deletion-receipt-dto/)

- `agent_id` (string, always present)
- `deleted_at_day_utc` (string, always present) — UTC calendar date (`YYYY-MM-DD`) when the deletion finalized.
- `deletion_generation` (string, always present) — Canonical base-10 decimal `u64` string of the completed deletion lifecycle.
- `sentinel_line_sha384_hex` (string, always present) — 96-character lowercase hex SHA-384 digest of the off-host deletion sentinel line.
- `sentinel_seq` (integer, always present)
- `server_key_id` (string, always present)
- `server_origin` (string, always present)
- `server_signature_b64` (string, always present)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), always present)
- `state` ([`AccountDeletionReceiptState`](/api/schemas/account-deletion-receipt-state/), always present) — Always `"completed"`.

Example:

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

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_INPUT`](/errors/invalid-input/) | 400 | no |
| [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/) | 400 | no |
| [`INVALID_SIGNATURE`](/errors/invalid-signature/) | 401 | no |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Accountless Root-signed proof of completion (protocol version 1).** Proves possession of the deleted account's ML-DSA-87 Root key by signing the agent ID, `signed_at_ms` and the nonce under `bba-account-deletion-receipt-request-v1`. The public key in `root_pubkey_b64` is not part of the signed bytes. The exact bytes, for the request and for the receipt, are in [Signed byte layouts](/guides/signing/layouts-v1/#protocol-version-1).
- **Dynamic server signature.** Signs the returned receipt dynamically under `bba-account-deletion-receipt-v1` using the server's active ML-DSA-87 webhook signing key (verifiable via [`GET /v1/webhooks/signing-key`](/api/inbox/get-webhook-signing-key/)). Reports only UTC calendar day (`deleted_at_day_utc`), `deletion_generation`, `sentinel_seq`, and `sentinel_line_sha384_hex`.
- **Pre-lookup signature check, uniform anti-oracle `404` & headers.** The submitted Root signature is verified against `root_pubkey_b64` strictly before any store lookup (`401` [`INVALID_SIGNATURE`](/errors/invalid-signature/) on failure); unknown agents, active or still-executing accounts, and `root_pubkey_b64` SHA-384 mismatches all collapse onto the identical `404` [`NOT_FOUND`](/errors/not-found/) envelope. Replayed nonces on a matching completed account return `409` [`NONCE_REPLAYED`](/errors/nonce-replayed/). Rate-limited to `30/min` per IP, excluded from `Idempotency-Key`, and always emits `Cache-Control: no-store`.

## Related

- Guide: [Create an account](/guides/account-and-devices/)
- [REST API overview](/api/)
