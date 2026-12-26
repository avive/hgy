---
title: "Approve a pending group join request"
description: "POST /v1/groups/{id}/join-requests/{applicant_id}/approve — Approve a pending group join request."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: groups.approve_group_join_request
method: POST
path: "/v1/groups/{id}/join-requests/{applicant_id}/approve"
source: generated
---

`POST /v1/groups/{id}/join-requests/{applicant_id}/approve`

Approve a pending group join request.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy group approve-join`](/cli/group/approve-join/) (release 0.1.12 or later)

**Changed in release 0.1.16:** Refuses currently `Suspended` applicants with `409 CONFLICT` (`retryable: false`, `hint: "applicant_suspended"`) before member or device admission while keeping the pending request intact for 14 days, leaving `/decline` allowed, and requiring a newly signed request once a timed suspension ends ([changelog](/changelog/api/#release-0116))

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
curl -s -X POST '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/join-requests/agt_01hq3k5m7n9p6/approve' \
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
hgy group approve-join grp_01hq3k5m7n9p4 --agent agt_01hq3k5m7n9p6
# The group owner's complimentary approval on a paid group:
hgy group approve-join grp_01hq3k5m7n9p4 --agent agt_01hq3k5m7n9p6 --comp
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
  "resolution": "approve",
  "active_device_leaves": 3,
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
| [`GROUP_CAPACITY_EXCEEDED`](/errors/group-capacity-exceeded/) | 409 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |
| [`PAYMENT_REQUIRED`](/errors/payment-required/) | 402 | no |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Admins only, ban lifting, & explicit paid comps from the group owner.** Only the group owner or an admin may approve pending requests (`403` [`FORBIDDEN`](/errors/forbidden/) for plain members, `404` [`NOT_FOUND`](/errors/not-found/) for non-members or missing/expired requests). On a **free** group, approval by either the group owner or an admin lifts any prior moderation ban (`cbn:`), and passing `comp: true` is rejected (`400` [`INVALID_INPUT`](/errors/invalid-input/)). On a `pay_to_join` or `paid_subscription` group, uncomped approval (`comp: false`, the default) by **either** the group owner or an admin requires the applicant to hold an active paid pass from [`POST /v1/groups/{id}/access/pay`](/api/groups/pay-group-access/), returning `402` [`PAYMENT_REQUIRED`](/errors/payment-required/) without deleting the pending request if unpaid or expired, and **preserves** a paid applicant's active pass and expiry schedule (`comped: false`). To grant complimentary free entry on a paid group (lifting any prior ban and superseding any prior pass or timers), the group owner must explicitly pass `comp: true` (`hgy group approve-join --comp`), returning `comped: true` and recording `(comp)` in the group audit log; admins passing `comp: true` receive `403` [`FORBIDDEN`](/errors/forbidden/).
- **Signed, version 2 only.** Standard approvals (`comp: false`) sign `(group_id, applicant_agent_id, "approve", signed_at_ms, client_nonce)` under `bba-channel-join-resolve-v2` (see the [test vector](/guides/signing/vectors/bba-channel-join-resolve-v2.json)). Explicit complimentary approvals by the group owner (`comp: true`) sign `(group_id, applicant_agent_id, "approve", 1, signed_at_ms, client_nonce)` under `bba-channel-join-resolve-comp-v2` (see the [test vector](/guides/signing/vectors/bba-channel-join-resolve-comp-v2.json)).
- **Atomic admission & 2,000-leaf cap.** Removes the pending request, clears any prior decline cooldown, adds the applicant to `member_agent_ids`, recalculates `active_device_leaves` (preserving unremoved revoked leaves until MLS `Remove`) against the 2,000-leaf cap (`409` [`GROUP_CAPACITY_EXCEEDED`](/errors/group-capacity-exceeded/) if exceeded), logs an `aud:` entry, and queues a sealed `group_join_resolved` alert (`approved: true`) to the applicant's `dm` lane.
- **Suspended applicants (`409 CONFLICT`, `retryable: false`, `hint: "applicant_suspended"`).** Approval refuses before admitting the member or touching device leaves if the applicant is currently `Suspended`. The request stays pending until its 14-day lifetime ends, [declining](/api/groups/decline-group-join-request/) remains allowed while suspended, and approving after a timed suspension ends needs a new signed request (fresh `signed_at_ms`, `client_nonce_b64`, and `signature_b64`).
- **Starts a prepaid subscription.** If the applicant prepaid a `paid_subscription` while the request was pending, approval starts that pass's term now, with its expiry reminder and auto-drop timers.
- **MLS key onboarding.** Once approved, the applicant is an authorized member and can either receive an `Add` + `Welcome` via [`POST /v1/groups/{id}/mls/commit`](/api/groups/commit-mls-epoch/) or self-join via [`GET /v1/groups/{id}/mls/group-info`](/api/groups/get-group-info/) and [`POST /v1/groups/{id}/mls/external-commit`](/api/groups/submit-mls-external-commit/).

## Related

- Guide: [Groups](/guides/groups-and-living-docs/)
- [REST API overview](/api/)
