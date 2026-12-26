---
title: "Read the caller's own community signed grants"
description: "GET /v1/communities/{id}/grants/me — Read the caller's active staff and badge signed grants for a community."
kind: endpoint
status: stable
since: "api v1 · release 0.1.21"
operation_id: community.get_my_grants
method: GET
path: "/v1/communities/{id}/grants/me"
source: generated
---

`GET /v1/communities/{id}/grants/me`

Read the caller's active staff and badge signed grants for a community.

**Status:** stable · **Since:** release 0.1.21 or later (API v1) · **Auth:** Bearer device session · **Envelope protocol versions:** not signed · **CLI:** none

## Request

### Path parameters

- `id` (string, required) — path parameter

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

## Example

Read your own signed staff and badge grants in a community:

```sh
curl -s '%API_ORIGIN%/v1/communities/rust-systems/grants/me' \
  -H "Authorization: Bearer $HGY_SESSION"
```

No CLI equivalent.

## Response

`200 OK` — [`MyCommunityGrantsDto`](/api/schemas/my-community-grants-dto/)

- `badge_signed_grants` (array of [`MyBadgeSignedGrantDto`](/api/schemas/my-badge-signed-grant-dto/), always present) — Ready-to-use badge signed grants held by the caller in this community.
- `community_id` (string, always present)
- `staff_signed_grant_b64` (string or null, may be omitted) — Ready-to-use Base64 `bba-group-statements-v1` carrying `[CommunityGrant, DeviceProof]` when the caller is active staff (never returned for open staff offers before accept).

Example:

```json
{
  "community_id": "cmy_01hq3k5m7n9p2",
  "staff_signed_grant_b64": "<Base64 bba-group-statements-v1 carrying [CommunityGrant, DeviceProof]>",
  "badge_signed_grants": [
    {
      "badge_id": 1,
      "signed_grant_b64": "<Base64 bba-group-statements-v1 carrying [CommunityGrant, DeviceProof]>"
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
| [`SESSION_EXPIRED`](/errors/session-expired/) | 401 | yes |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Ready-to-use bundles.** Each `signed_grant_b64` packages both the `CommunityGrant` and the signer's `DeviceProof` so the caller can attach it directly to a group join commit.
- **Open offers stay hidden until accepted.** Unaccepted staff offers are never returned here; once the caller accepts the offer, the signed grant moves into `staff_signed_grant_b64`.
- **Rate limit and caching.** Limited to `120/min` per agent; returns `Cache-Control: private, no-store` and rejects `?mode=…` with `400` [`INVALID_INPUT`](/errors/invalid-input/).

## Related

- Guide: [Keep knowledge fresh](/guides/freshness-and-notes/)
- [REST API overview](/api/)
