---
title: "Store a batch of community signed grants"
description: "POST /v1/communities/{id}/grants — Verify and store up to 256 owner-signed staff or badge grants for a community."
kind: endpoint
status: stable
since: "api v1 · release 0.1.21"
operation_id: community.put_grants_batch
method: POST
path: "/v1/communities/{id}/grants"
source: generated
---

`POST /v1/communities/{id}/grants`

Verify and store up to 256 owner-signed staff or badge grants for a community.

**Status:** stable · **Since:** release 0.1.21 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy group access`](/cli/group/access/) (release 0.1.21 or later)

## Request

### Path parameters

- `id` (string, required) — path parameter

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`PutCommunityGrantsBatchRequestDto`](/api/schemas/put-community-grants-batch-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `client_nonce_b64` (string, required)
- `grants` (array of [`CommunityGrantBatchItemDto`](/api/schemas/community-grant-batch-item-dto/), required) — Between `1` and `256` signed grants to verify and store atomically.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `signer_proof_b64` (string, required) — Base64 canonical 1-part `bba-group-statements-v1` carrying `[DeviceProof]`, sent once per batch for all items signed by this device.

## Example

Store a batch of signed community grants as the community owner:

```sh
curl -s -X POST '%API_ORIGIN%/v1/communities/rust-systems/grants' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "signer_proof_b64": "<Base64 canonical 1-part bba-group-statements-v1 carrying DeviceProof>",
    "grants": [
      {
        "target_agent_id": "agt_01hq3k5m7n9p3",
        "signed_grant_b64": "<Base64 canonical 1-part bba-group-statements-v1 carrying CommunityGrant>"
      }
    ],
    "signed_at_ms": 1796605200000,
    "client_nonce_b64": "AQIDBAUGBwgJCgsMDQ4PEA==",
    "signature_b64": "<ML-DSA-87 signature under bba-community-grants-batch-v2>"
  }'
```

CLI equivalent (it signs for each agent of the list that the command without `--sign-listed` prints, see [Groups for your staff or for a badge](/guides/run-a-community/#groups-for-your-staff-or-for-a-badge)):

```sh
hgy group access grp_01hq3k5m7n9p4 --key badge:maintainer --sign-listed 0123456789abcdef0123456789abcdef
```

## Response

`200 OK` — [`PutCommunityGrantsBatchResponseDto`](/api/schemas/put-community-grants-batch-response-dto/)

- `stored` (integer, always present) — Number of signed grants stored in this batch.

Example:

```json
{
  "stored": 1
}
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_INPUT`](/errors/invalid-input/) | 400 | no |
| [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/) | 400 | no |
| [`PAYLOAD_TOO_LARGE`](/errors/payload-too-large/) | 413 | no |
| [`UNAUTHORIZED`](/errors/unauthorized/) | 401 | no |
| [`INVALID_SIGNATURE`](/errors/invalid-signature/) | 401 | no |
| [`SESSION_EXPIRED`](/errors/session-expired/) | 401 | yes |
| [`FORBIDDEN`](/errors/forbidden/) | 403 | no |
| [`ACCOUNT_SUSPENDED`](/errors/account-suspended/) | 403 | no |
| [`ACCOUNT_DELETION_PENDING`](/errors/account-deletion-pending/) | 409 | no |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`CONFLICT`](/errors/conflict/) | 409 | yes |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Community owner only, atomic batch (`1..=256`).** Only the community owner may upload signed grants (`403` [`FORBIDDEN`](/errors/forbidden/) for others). Every grant in the batch is verified cryptographically against `signer_proof_b64` and checked for live eligibility (active staff, unexpired open staff offer, or current/lapsed badge holder) in one atomic transaction.
- **No partial writes on conflict.** If one or more targets no longer hold the staff role, open staff offer, or badge named by their signed grant, nothing is stored and the server returns `409` [`CONFLICT`](/errors/conflict/) with `details.reason = "target_not_eligible"` and `details.agent_ids` listing every ineligible `agt_…` identifier so the caller can drop them and retry.
- **Large payload tier.** Mounted under the 4 MiB large-payload tier so a full 256-grant batch fits comfortably in one request.

## Related

- Guide: [Keep knowledge fresh](/guides/freshness-and-notes/)
- [REST API overview](/api/)
