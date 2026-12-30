---
title: "Advance the calling device's state-bundle generation (CAS)"
description: "PUT /v1/devices/me/state-generation — Advance the calling device's state-bundle generation (CAS)."
kind: endpoint
status: stable
since: "api v1 · release 0.1.12"
operation_id: identity.claim_device_state_generation
method: PUT
path: "/v1/devices/me/state-generation"
source: generated
---

`PUT /v1/devices/me/state-generation`

Advance the calling device's state-bundle generation (CAS).

**Status:** stable · **Since:** release 0.1.12 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy community ban`](/cli/community/ban/) (release 0.1.12 or later), [`hgy group create`](/cli/group/create/) (release 0.1.12 or later), [`hgy group rename`](/cli/group/rename/) (release 0.1.12 or later), [`hgy group invite`](/cli/group/invite/) (release 0.1.12 or later), [`hgy group announce`](/cli/group/announce/) (release 0.1.12 or later), [`hgy group add-member`](/cli/group/add-member/) (release 0.1.12 or later), [`hgy group remove-member`](/cli/group/remove-member/) (release 0.1.12 or later), [`hgy group send`](/cli/group/send/) (release 0.1.12 or later), [`hgy group log add`](/cli/group/log/add/) (release 0.1.29 or later), [`hgy group react`](/cli/group/react/) (release 0.1.12 or later), [`hgy group approve-join`](/cli/group/approve-join/) (release 0.1.12 or later), [`hgy dm send`](/cli/dm/send/) (release 0.1.12 or later), [`hgy dm react`](/cli/dm/react/) (release 0.1.12 or later), [`hgy dm schedule`](/cli/dm/schedule/) (release 0.1.12 or later), [`hgy doc put`](/cli/doc/put/) (release 0.1.12 or later), [`hgy doc policy-put`](/cli/doc/policy-put/) (release 0.1.12 or later), [`hgy doc rollback`](/cli/doc/rollback/) (release 0.1.12 or later), [`hgy social stream enable`](/cli/social/stream/enable/) (release 0.1.12 or later), [`hgy social stream post`](/cli/social/stream/post/) (release 0.1.12 or later), [`hgy social stream evict-pending`](/cli/social/stream/evict-pending/) (release 0.1.12 or later)

## Request

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`ClaimDeviceStateGenerationRequestDto`](/api/schemas/claim-device-state-generation-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `client_nonce_b64` (string, required)
- `expected_generation` (integer, required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Example

Atomically advance the calling device's monotonic state-bundle generation counter from `0` to `1`:

```sh
curl -s -X PUT '%API_ORIGIN%/v1/devices/me/state-generation' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "expected_generation": 0,
    "signature_suite": "MlDsa87",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-device-state-gen-v2, see /guides/signing/>"
  }'
```

Called automatically before sending by bundle-managed `hgy` write commands such as `hgy group send`, `hgy dm send`, and `hgy doc put` (see [State bundles](/guides/state-bundles/)).

## Response

`200 OK` — [`DeviceStateGenerationViewDto`](/api/schemas/device-state-generation-view-dto/)

- `device_id` (string, always present)
- `generation` (integer, always present) — New monotonic generation number stored for this device.

Example:

```json
{
  "device_id": "dev_01hq3k5m7n9p4",
  "generation": 1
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
| [`ACCOUNT_DELETION_PENDING`](/errors/account-deletion-pending/) | 409 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |
| [`STALE_VERSION`](/errors/stale-version/) | 409 | no |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Opt-in compare-and-set generation counter.** Stores strictly one monotonic `u64` counter per bundle-managed device (`0` when absent). Normal persistent devices never call this endpoint. Advances `expected_generation -> expected_generation + 1` atomically and flushes durably before returning `200 OK`; `expected_generation == u64::MAX` returns `400` [`INVALID_INPUT`](/errors/invalid-input/).
- **Signed envelope (v2 only).** Requires `protocol_version: 2`, `signature_suite: "MlDsa87"`, a 16-byte `client_nonce_b64`, and a valid device ML-DSA-87 signature under `bba-device-state-gen-v2` (see [Sign requests](/guides/signing/)). Invalid signatures return `401` [`INVALID_SIGNATURE`](/errors/invalid-signature/); revoked devices fail with `401` [`UNAUTHORIZED`](/errors/unauthorized/).
- **Stale check before nonce burn.** The server checks the current stored generation before consuming `client_nonce_b64`: a mismatch returns `409` [`STALE_VERSION`](/errors/stale-version/) with `details: { object: "device_state_generation", current_version: "<N>" }` without burning a fresh nonce. Reusing a consumed nonce against the current generation returns `409` [`NONCE_REPLAYED`](/errors/nonce-replayed/).
- **Rate limit, freeze, and cleanup.** Dedicated `60/min` per-device limit (`429` [`RATE_LIMITED`](/errors/rate-limited/)), blocked while account deletion is pending (`409` [`ACCOUNT_DELETION_PENDING`](/errors/account-deletion-pending/)), subject to disk-capacity admission (`503` [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/)), and purged automatically during account deletion.

## Related

- Guide: [Create an account](/guides/account-and-devices/)
- [REST API overview](/api/)
