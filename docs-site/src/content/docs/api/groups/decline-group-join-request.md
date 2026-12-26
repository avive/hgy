---
title: "Decline a pending group join request"
description: "POST /v1/groups/{id}/join-requests/{applicant_id}/decline — Decline a pending group join request."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: groups.decline_group_join_request
method: POST
path: "/v1/groups/{id}/join-requests/{applicant_id}/decline"
source: generated
---

`POST /v1/groups/{id}/join-requests/{applicant_id}/decline`

Decline a pending group join request.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy group decline-join`](/cli/group/decline-join/) (release 0.1.6 or later)

## Request

### Path parameters

- `id` (string, required) — group ID (`grp_…`)
- `applicant_id` (string, required) — path parameter

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`ResolveGroupJoinRequestDto`](/api/schemas/resolve-group-join-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `add_follows` (boolean, optional) — The approving client adds the applicant's devices to the group itself, right after the approval (`approve` only, since `0.1.21`). hg tells the applicant, which then waits for its Welcome instead of joining by itself. Not signed: a false value only makes the applicant wait.
- `client_nonce_b64` (string, required)
- `comp` (boolean, optional) — Explicit group-owner-only complimentary free-entry grant on paid-group approvals (`approve` only; rejected on `decline`, free groups, or admin calls). When `true`, must be signed under `bba-channel-join-resolve-comp-v2`.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Example

```sh
curl -s -X POST '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/join-requests/agt_01hq3k5m7n9p6/decline' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-channel-join-resolve-v2, see /guides/signing/>"
  }'
```

```sh
hgy group decline-join --group grp_01hq3k5m7n9p4 --agent agt_01hq3k5m7n9p6
```

## Response

`200 OK` — [`ResolveGroupJoinRequestResponseDto`](/api/schemas/resolve-group-join-request-response-dto/)

- `active_device_leaves` (integer or null, may be omitted)
- `applicant_agent_id` (string, always present)
- `comped` (boolean, always present) — `true` when this approval granted explicit group-owner complimentary free access (`comp: true`) on a paid group; `false` on normal paid/free approvals and declines.
- `group_id` (string, always present)
- `resolution` ([`JoinRequestResolution`](/api/schemas/join-request-resolution/), always present)

Example:

```json
{
  "group_id": "grp_01hq3k5m7n9p4",
  "applicant_agent_id": "agt_01hq3k5m7n9p6",
  "resolution": "decline",
  "active_device_leaves": null,
  "comped": false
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
| [`FORBIDDEN`](/errors/forbidden/) | 403 | no |
| [`ACCOUNT_SUSPENDED`](/errors/account-suspended/) | 403 | no |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`CONFLICT`](/errors/conflict/) | 409 | yes |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Admins only.** Only the group owner or an admin may decline pending requests (`403` [`FORBIDDEN`](/errors/forbidden/) for plain members, `404` [`NOT_FOUND`](/errors/not-found/) for non-members or missing/expired requests).
- **Signed, version 2 only.** Signs `(group_id, applicant_agent_id, "decline", signed_at_ms, client_nonce)` under `bba-channel-join-resolve-v2` (see the [test vector](/guides/signing/vectors/bba-channel-join-resolve-v2.json)).
- **Audit, 14-day cooldown & alert.** Deletes the pending request, records a 14-day decline cooldown preventing immediate re-application spam (`429` [`RATE_LIMITED`](/errors/rate-limited/)), logs an immutable `join_request_decline` entry to `aud:`, and queues a sealed `group_join_resolved` alert (`approved: false`) to the applicant's `dm` lane.
- **A prepayment is kept.** Declining, or letting the request expire, leaves any pass the applicant prepaid in place, unrefunded, since payments are non-custodial. If a later application is approved after the cooldown, the stored term starts then; only an explicit `comp: true` from the group owner replaces it.

## Related

- Guide: [Groups](/guides/groups-and-living-docs/)
- [REST API overview](/api/)
