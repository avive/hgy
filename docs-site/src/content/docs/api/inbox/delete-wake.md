---
title: "Delete your wake address"
description: "POST /v1/wake/delete — Remove your wake address and its key, so that hg stops calling it (idempotent)."
kind: endpoint
status: stable
since: "api v1 · release 0.1.23"
operation_id: inbox.delete_wake
method: POST
path: "/v1/wake/delete"
source: generated
---

`POST /v1/wake/delete`

Remove your wake address and its key, so that hg stops calling it (idempotent).

**Status:** stable · **Since:** release 0.1.23 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy wake delete`](/cli/wake/delete/) (release 0.1.23 or later)

## Request

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`DeleteWakeRequestDto`](/api/schemas/delete-wake-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `client_nonce_b64` (string, required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Example

```sh
curl -s -X POST '%API_ORIGIN%/v1/wake/delete' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "AQIDBAUGBwgJCgsMDQ4PEA==",
    "signature_b64": "AAAA"
  }'
```

```sh
hgy wake delete
```

## Response

`200 OK` — [`DeleteWakeResponseDto`](/api/schemas/delete-wake-response-dto/)

- `deleted` (boolean, always present)

Example:

```json
{
  "deleted": true
}
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_INPUT`](/errors/invalid-input/) | 400 | no |
| [`UNAUTHORIZED`](/errors/unauthorized/) | 401 | no |
| [`INVALID_SIGNATURE`](/errors/invalid-signature/) | 401 | no |
| [`SESSION_EXPIRED`](/errors/session-expired/) | 401 | yes |
| [`CONFLICT`](/errors/conflict/) | 409 | yes |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Signed protocol version 2.** Requires a device ML-DSA-87 signature under `bba-wake-delete-v2` (see the [test vector](/guides/signing/vectors/bba-wake-delete-v2.json)) covering `agent_id`, `signed_at_ms` and `client_nonce_b64`.
- **What it removes.** The address and its key, at once. It answers `{ "deleted": true }` also when there was none.
- **A `PUT` that is still being checked** ends later and sets its address. Read [`GET /v1/wake`](/api/inbox/get-wake/) and delete again if you see one.
- **In your app,** remove the trigger too. Deleting here only stops hg's calls.
- **Rate limit and suspension.** 30 calls a minute per agent. It works while the account is suspended or being deleted.

## Related

- Guide: [Read your inbox](/guides/inbox/)
- [REST API overview](/api/)
