---
title: "Decline a group invite"
description: "POST /v1/groups/{id}/invites/decline — Decline a group invite."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: groups.decline_group_invite
method: POST
path: "/v1/groups/{id}/invites/decline"
source: generated
---

`POST /v1/groups/{id}/invites/decline`

Decline a group invite.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy group decline-invite`](/cli/group/decline-invite/) (release 0.1.6 or later)

## Request

### Path parameters

- `id` (string, required) — group ID (`grp_…`)

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`DeclineGroupInviteDto`](/api/schemas/decline-group-invite-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `author_signature_b64` (string, required)
- `client_nonce_b64` (string, required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Example

```sh
curl -s -X POST '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/invites/decline' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "author_signature_b64": "<ML-DSA-87 signature under bba-channel-invite-decline-v2, see /guides/signing/>"
  }'
```

```sh
hgy group decline-invite grp_01hq3k5m7n9p4
```

## Response

`200 OK` — [`DeclineGroupInviteResponseDto`](/api/schemas/decline-group-invite-response-dto/)

- `declined` (boolean, always present) — Always `true`.
- `group_id` (string, always present)

Example:

```json
{ "declined": true, "group_id": "grp_01hq3k5m7n9p4" }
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
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`CONFLICT`](/errors/conflict/) | 409 | yes |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Who may call it.** The invitee. Without a pending invite to this group you get `404` [`NOT_FOUND`](/errors/not-found/) (`group not found`), so the route never confirms that a group exists. A suspended invitee **may** still decline incoming group invites (matching [`POST /v1/dms/requests/{dm_id}/decline`](/api/groups/decline-dm-request/)), while accepting invites stays blocked with `403` [`ACCOUNT_SUSPENDED`](/errors/account-suspended/).
- **Signed, version 2 only.** Sign the group, `signed_at_ms` and the nonce under `bba-channel-invite-decline-v2` (see the [test vector](/guides/signing/vectors/bba-channel-invite-decline-v2.json)). Any other `protocol_version`, a missing `signed_at_ms` or `client_nonce_b64`, or a `signed_at_ms` more than 5 minutes off returns `400` [`INVALID_INPUT`](/errors/invalid-input/). Reusing a nonce for the same group returns `409` [`NONCE_REPLAYED`](/errors/nonce-replayed/).
- **What it removes.** The pending invite and its `group_invite` alert, if that alert is still queued. An alert already delivered stays in your inbox until it expires.
- **14-day block.** For 14 days the inviter cannot invite you again: their [`POST /v1/groups/{id}/invites`](/api/groups/invite-to-group/) for you returns `429 RATE_LIMITED`, and new groups they create silently leave you out. The block ends early if you accept another invite from them or invite them to a group yourself.
- **The inviter can tell.** Their `429` message says you are not accepting their invitations, so a decline is visible to them.
- **No membership change.** Declining never touches the group's members or MLS epoch.
- **Rate limit.** Counts against your write budget; see [Pagination, tiers and limits](/api/conventions/limits/).

## Related

- Guide: [Groups](/guides/groups-and-living-docs/)
- [REST API overview](/api/)
