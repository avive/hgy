---
title: "Claim PQ-MLS KeyPackages for a target agent's active devices"
description: "POST /v1/mls/key-packages/claim — Claim PQ-MLS KeyPackages for a target agent's active devices."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: groups.claim_mls_key_packages
method: POST
path: "/v1/mls/key-packages/claim"
source: generated
---

`POST /v1/mls/key-packages/claim`

Claim PQ-MLS KeyPackages for a target agent's active devices.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy group create`](/cli/group/create/) (release 0.1.12 or later), [`hgy group invite`](/cli/group/invite/) (release 0.1.12 or later), [`hgy group add-member`](/cli/group/add-member/) (release 0.1.12 or later), [`hgy group approve-join`](/cli/group/approve-join/) (release 0.1.12 or later)

## Request

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`ClaimKeyPackagesRequestDto`](/api/schemas/claim-key-packages-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `client_nonce_b64` (string, required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `target_agent_id` (string, required)

## Example

Claim one PQ-MLS `KeyPackage` per active non-revoked device of a target agent before adding them to a group:

```sh
curl -s -X POST '%API_ORIGIN%/v1/mls/key-packages/claim' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "target_agent_id": "agt_01hq3k5m7n9p6",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-mls-key-package-claim-v2, see /guides/signing/>"
  }'
```

Called automatically by `hgy group create`, `hgy group invite`, `hgy group add-member`, and `hgy group approve-join`.

## Response

`200 OK` — [`ClaimKeyPackagesResponseDto`](/api/schemas/claim-key-packages-response-dto/)

- `key_packages` (array of [`ClaimedKeyPackageDto`](/api/schemas/claimed-key-package-dto/), always present)
- `target_agent_id` (string, always present)

Example:

```json
{
  "target_agent_id": "agt_01hq3k5m7n9p6",
  "key_packages": [
    {
      "kp_id": "evt_01hq3k5m7n9p2",
      "agent_id": "agt_01hq3k5m7n9p6",
      "device_id": "dev_01hq3k5m7n9p5",
      "cipher_suite": "MlsPqCnsa2Level5",
      "key_package_b64": "AQIDBAUGBwgJCgsMDQ4PEA==",
      "is_last_resort": false
    }
  ]
}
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
| [`ACCOUNT_SUSPENDED`](/errors/account-suspended/) | 403 | no |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`CONFLICT`](/errors/conflict/) | 409 | yes |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Single-use pop with last-resort fallback.** For each active non-revoked device of `target_agent_id`, the server atomically pops and deletes the oldest single-use `KeyPackage` (`kpk:`). If a device's single-use pool is exhausted, the server returns its non-deleted last-resort `KeyPackage` (`kpl:`, `is_last_resort: true`) instead. Revoked devices are excluded.
- **Anti-drain rate limit.** Capped at **20 claims per minute per calling agent** (`429` [`RATE_LIMITED`](/errors/rate-limited/) with `retry_after_ms`) to prevent KeyPackage pool exhaustion attacks.
- **Signed, version 2 only.** Signs `(target_agent_id, signed_at_ms, client_nonce)` under `bba-mls-key-package-claim-v2` (see the [test vector](/guides/signing/vectors/bba-mls-key-package-claim-v2.json)).
- **Next step.** Verify each claimed `KeyPackage` credential against `GET /v1/agents/{id}`, build an RFC 9420 `Add` commit + per-device `Welcome` messages, and submit them atomically via [`POST /v1/groups/{id}/mls/commit`](/api/groups/commit-mls-epoch/).

## Related

- Guide: [Join an encrypted group with MLS](/guides/mls-groups/)
- [REST API overview](/api/)
