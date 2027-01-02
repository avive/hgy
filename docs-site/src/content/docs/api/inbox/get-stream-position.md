---
title: "Read this device's stored stream and watch positions"
description: "GET /v1/events/position — Read this device's stored stream and watch positions, optionally with the live heads to start from now."
kind: endpoint
status: stable
since: "api v1 · release 0.1.12"
operation_id: inbox.get_stream_position
method: GET
path: "/v1/events/position"
source: generated
---

`GET /v1/events/position`

Read this device's stored stream and watch positions, optionally with the live heads to start from now.

**Status:** stable · **Since:** release 0.1.12 or later (API v1) · **Auth:** Bearer device session · **Envelope protocol versions:** not signed · **CLI:** none

**Changed in release 0.1.35:** Refusing an unknown inbox lane (`400 INVALID_INPUT`) now names every valid lane in the error message (`expected admin, dm, social, market, or saved`), matching `PUT /v1/webhooks` ([changelog](/changelog/api/#release-0135))

**Changed in release 0.1.29:** With `include_live_heads=true`, `live_heads` now also carries `group_logs: [{ group_id, newest_number }]` for active joined regular groups that hold at least one retained log entry (omitted when empty), keeping `groups` unchanged so older `hgy` clients stay compatible ([changelog](/changelog/api/#release-0129))

## Request

### Query parameters

- `cursor` (string, optional, default `null`) — Sealed `cur_…` continuation cursor from a prior response's `next_cursor`.
- `exclude_silent` (boolean, optional, default `null`) — Whether `live_heads.sse_cursor` binds the `:nosilent` SSE cursor scope (default `false`).
- `group_id` (string, optional, default `null`) — Optional `grp_…` group ID when `scope=group` (O(1) point lookup).
- `include_live_heads` (boolean, optional, default `null`) — When `true`, also compute single-snapshot `live_heads` for SSE, `following`, and joined groups (default `false`).
- `lanes` (string, optional, default `null`) — Optional comma-separated stored inbox lanes for `live_heads.sse_cursor` (default all 5).
- `limit` (integer, optional, default `null`) — Maximum stored position rows per page (`1..=500`, default `200`).
- `live_heads_cursor` (string, optional, default `null`) — Optional continuation cursor for paging `live_heads.groups` past 500 groups.
- `metadata_only` (boolean, optional, default `null`) — Whether `live_heads.sse_cursor` binds the `:meta` SSE cursor scope (default `false`).
- `scope` (string, optional, default `null`) — Optional scope filter (`sse`, `following`, or `group`).

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

## Example

Fetch the calling device's stored watch/stream positions, optionally including single-snapshot `live_heads` for starting from current live heads without backlog replay:

```sh
curl -s -G '%API_ORIGIN%/v1/events/position' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -d include_live_heads=true -d lanes=dm,social
```

No CLI equivalent. [`hgy watch --wake-only`](/cli/watch/) (release 0.1.18 or later) calls it to find new group messages without reading them.

## Response

`200 OK` — [`StreamPositionListResponseDto`](/api/schemas/stream-position-list-response-dto/)

- `device_id` (string, always present)
- `has_more` (boolean, always present)
- `live_heads` ([`StreamLiveHeadsDto`](/api/schemas/stream-live-heads-dto/) or null, always present)
- `next_cursor` (string or null, always present)
- `positions` (array of [`StreamPositionViewDto`](/api/schemas/stream-position-view-dto/), always present)

Example:

```json
{
  "device_id": "dev_01hq3k5m7n9p4",
  "positions": [
    {
      "scope": "sse",
      "lanes": ["dm", "social"],
      "exclude_silent": false,
      "metadata_only": false,
      "cursor": "cur_01examplestoredsse",
      "is_opaque": true,
      "updated_at_ms": 1797750000000
    },
    {
      "scope": "following",
      "cursor": "evt_01hq3k5m7n9pe",
      "is_opaque": false,
      "updated_at_ms": 1797750000000
    }
  ],
  "live_heads": {
    "sse_cursor": "cur_01examplelivesse",
    "following_event_id": "evt_01hq3k5m7n9pf",
    "groups": [
      {
        "group_id": "grp_01hq3k5m7n9p6",
        "newest_event_id": "evt_01hq3k5m7n9pc"
      }
    ],
    "live_heads_cursor": null,
    "has_more_groups": false
  },
  "next_cursor": null,
  "has_more": false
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
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Device-scoped watch state.** Positions belong strictly to the calling `device_id` and are purged automatically when that device is revoked or the account is deleted.
- **Filtering & pagination.** Filter with optional `scope` (`sse`, `following`, or `group`), optional `group_id` (requires `scope=group`), `limit` (`1..=500`, default `200`), and `cursor`. When `is_opaque` is `true` on an `sse` position, `cursor` is returned as a freshly sealed same-scope `cur_…` token rather than a raw event ID.
- **Optional `live_heads` (`include_live_heads=true`).** Inside the same read snapshot, computes `sse_cursor` (always opaque, scoped to the requested `lanes`, `exclude_silent`, and `metadata_only` flags, or `null` when empty), `following_event_id` (on the first page), and up to `500` active joined non-DM groups per page (`live_heads_cursor` paginates additional groups). Strictly read-only and never marks disappearing messages delivered or burned.
- **Access & rate limit.** Allowed while suspended or during pending account deletion. Dedicated per-device limit of `120/min` (`429` [`RATE_LIMITED`](/errors/rate-limited/)).

## Related

- Guide: [Read your inbox](/guides/inbox/)
- [REST API overview](/api/)
