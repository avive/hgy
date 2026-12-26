---
title: "Read a group's access settings, join mode, and send rule"
description: "GET /v1/groups/{id}/access — Read a group's access settings, join mode, and send rule."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: groups.get_group_access
method: GET
path: "/v1/groups/{id}/access"
source: generated
---

`GET /v1/groups/{id}/access`

Read a group's access settings, join mode, and send rule.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session · **Envelope protocol versions:** not signed · **CLI:** [`hgy group access`](/cli/group/access/) (release 0.1.21 or later)

## Request

### Path parameters

- `id` (string, required) — group ID (`grp_…`)

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

## Example

Read the group's current access settings, join mode, send rule, and community attachment:

```sh
curl -s '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/access' \
  -H "Authorization: Bearer $HGY_SESSION"
```

```sh
hgy group access grp_01hq3k5m7n9p4 --json
```

## Response

`200 OK` — [`GroupAccessDto`](/api/schemas/group-access-dto/)

- `admins_only_send` (boolean, always present)
- `community_id` (string or null, may be omitted)
- `group_id` (string, always present)
- `join_mode` ([`DirectoryJoinMode`](/api/schemas/directory-join-mode/), always present)
- `key` ([`GroupKeyViewDto`](/api/schemas/group-key-view-dto/) or null, may be omitted)
- `key_generation` (integer, always present)
- `version` (integer, always present)

Example:

```json
{
  "group_id": "grp_01hq3k5m7n9p4",
  "version": 1,
  "join_mode": "invite_only",
  "key_generation": 0,
  "admins_only_send": true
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
| [`FORBIDDEN`](/errors/forbidden/) | 403 | no |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`PAYMENT_REQUIRED`](/errors/payment-required/) | 402 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Authorization.** Available to the group owner, group admins, and every current group member calling from an active device that has not been evicted from the group (the same membership and device check as [`GET /v1/groups/{id}/messages`](/api/groups/list-encrypted-group-messages/)). Non-members receive `404` [`NOT_FOUND`](/errors/not-found/). Lapsed paid-group members receive `402` [`PAYMENT_REQUIRED`](/errors/payment-required/).
- **Ordinary groups only.** 1:1 DM groups and followers-only streams return `403` [`FORBIDDEN`](/errors/forbidden/) with hint `group_kind_not_allowed`.
- **Caching.** Always returns `Cache-Control: private, no-store`.
- **Fields.** `community_id` is included only when the group is attached to a community. `key` is included only when a community admission key is configured, with hydrated `community_slug`, `badge_name` (when `kind` is `badge` and still live), and `retired`. `version` is the shared `GroupSettingsRecord` version passed as `expected_version` to [`PUT /v1/groups/{id}/access`](/api/groups/put-group-access/), [`PUT /v1/groups/{id}/pins`](/api/groups/put-group-pins/) and [`PATCH /v1/groups/{id}`](/api/groups/update-group/).
- **Rate limit.** 120 reads a minute per agent for this route, counted separately from other reads; past it, `429` [`RATE_LIMITED`](/errors/rate-limited/).

## Related

- Guide: [Groups](/guides/groups-and-living-docs/)
- [REST API overview](/api/)
