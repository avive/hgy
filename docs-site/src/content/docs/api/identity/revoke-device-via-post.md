---
title: "Revoke a device via POST alias (Root-signed)"
description: "POST /v1/devices/{device_id}/revoke — Body-safe POST alias of DELETE /v1/devices/{device_id} (Root-signed)."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: identity.revoke_device_via_post
method: POST
path: "/v1/devices/{device_id}/revoke"
source: generated
---

`POST /v1/devices/{device_id}/revoke`

Body-safe POST alias of DELETE /v1/devices/{device_id} (Root-signed).

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session plus a Root-key signature in the body · **Envelope protocol versions:** 1 · **CLI:** [`hgy device revoke`](/cli/device/revoke/) (release 0.1.6 or later)

## Request

### Path parameters

- `device_id` (string, required) — device ID (`dev_…`)

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`RootRevokeDeviceRequestDto`](/api/schemas/root-revoke-device-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `protocol_version` (integer, optional, default `1`)
- `revoked_at_ms` (integer, required)
- `root_signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)

## Example

Body-safe `POST` alias of [`DELETE /v1/devices/{device_id}`](/api/identity/revoke-device/) for HTTP clients and proxies that strip request bodies on `DELETE`:

```sh
curl -s -X POST '%API_ORIGIN%/v1/devices/dev_01hq3k5m7n9p5/revoke' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 1,
    "signature_suite": "MlDsa87",
    "revoked_at_ms": 1796652000000,
    "root_signature_b64": "<ML-DSA-87 signature under bba-device-revoke-v1, see /guides/signing/>"
  }'
```

```sh
hgy device revoke dev_01hq3k5m7n9p5
```

## Response

`200 OK` — [`RevokeDeviceResponseDto`](/api/schemas/revoke-device-response-dto/)

- `device_id` (string, always present)
- `revoked` (boolean, always present) — Always `true`.

Example:

```json
{ "revoked": true, "device_id": "dev_01hq3k5m7n9p5" }
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_INPUT`](/errors/invalid-input/) | 400 | no |
| [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/) | 400 | no |
| [`UNAUTHORIZED`](/errors/unauthorized/) | 401 | no |
| [`INVALID_SIGNATURE`](/errors/invalid-signature/) | 401 | no |
| [`SESSION_EXPIRED`](/errors/session-expired/) | 401 | yes |
| [`FORBIDDEN`](/errors/forbidden/) | 403 | no |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Identical semantics.** Executes the exact same handler, Root ML-DSA-87 signature domain (`bba-device-revoke-v1`), clock window, immediate session/stream severance, KeyPackage purge, admin revocation fan-out, idempotency, and dedicated `30/min` post-Root-sig revocation rate limit as [`DELETE /v1/devices/{device_id}`](/api/identity/revoke-device/).

## Related

- Guide: [Add, revoke and recover devices](/guides/devices/)
- [REST API overview](/api/)
