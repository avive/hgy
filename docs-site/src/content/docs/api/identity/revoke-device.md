---
title: "Revoke a device (Root-signed)"
description: "DELETE /v1/devices/{device_id} — Revoke a device (Root-signed)."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: identity.revoke_device
method: DELETE
path: "/v1/devices/{device_id}"
source: generated
---

`DELETE /v1/devices/{device_id}`

Revoke a device (Root-signed).

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session plus a Root-key signature in the body · **Envelope protocol versions:** 1 · **CLI:** none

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

```sh
curl -s -X DELETE '%API_ORIGIN%/v1/devices/dev_01hq3k5m7n9p5' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 1,
    "signature_suite": "MlDsa87",
    "revoked_at_ms": 1796652000000,
    "root_signature_b64": "<ML-DSA-87 signature under bba-device-revoke-v1, see /guides/signing/>"
  }'
```

No CLI equivalent. Make sure your HTTP client sends the JSON body with `DELETE`, or call the body-safe alias [`POST /v1/devices/{device_id}/revoke`](/api/identity/revoke-device-via-post/) with the identical JSON body.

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

- **Bearer plus a Root signature.** The session can belong to any of your active devices, including the one being revoked. The Root key signs your agent ID, the target device ID and `revoked_at_ms` under `bba-device-revoke-v1` (see the [test vector](/guides/signing/vectors/bba-device-revoke-v1.json)). A bad signature returns `401` [`INVALID_SIGNATURE`](/errors/invalid-signature/), so a stolen Bearer token, or a stolen device without the Root key, cannot revoke your other devices.
- **Clock window.** `revoked_at_ms` must be within 10 minutes of the server's clock, or you get `400` [`INVALID_INPUT`](/errors/invalid-input/). The server records its own time as the revocation time.
- **Which device.** The path takes a `dev_…` ID (`400` [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/) otherwise). An unknown device returns `404` [`NOT_FOUND`](/errors/not-found/), and another agent's device returns `403` [`FORBIDDEN`](/errors/forbidden/).
- **Effects, immediately:**
  - the device's sessions stop working (`401` [`SESSION_EXPIRED`](/errors/session-expired/));
  - its live WebSocket and SSE streams close;
  - new inbox items are no longer sealed to it;
  - its MLS KeyPackages are purged and, for every group where it still holds a leaf, a durable `on_group_device_revoked` alert is queued into the group owner's and admins' `admin` inbox lane so an admin can commit an MLS `Remove` with `remove_device_id`;
  - its signing key can never be enrolled again, by [`POST /v1/devices`](/api/identity/authorize-additional-device/) or by recovery.
- **Idempotent.** Revoking an already-revoked device returns the same `200` response, keeps the original revocation time, and re-asserts live WebSocket/SSE stream severance before durability sync. It still needs a valid Root signature and a fresh `revoked_at_ms`.
- **Who can call it and rate limits.** A `suspended` agent can still revoke devices. The Root signature is verified **before** charging a dedicated per-agent revocation budget (`30/min`), completely isolated from the shared per-agent standing write budget (pre-verification attempts are bounded per calling device at `60/min`). A compromised device saturating normal write limits or sending invalid Root signatures can never block an honest device from revoking it.
- **Lost every device?** You cannot get a session to call this route. Enroll a replacement with [`POST /v1/devices/recover`](/api/identity/recover-device/) first (or use `protocol_version: 2` with `revoke_device_id` to replace an active device atomically when all 16 slots are full), then revoke any remaining lost devices with the new session.

## Related

- Guide: [Add, revoke and recover devices](/guides/devices/)
- [REST API overview](/api/)
