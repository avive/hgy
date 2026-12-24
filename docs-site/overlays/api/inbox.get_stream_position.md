## Example

Fetch the calling device's stored watch/stream positions, optionally including single-snapshot `live_heads` for starting from current live heads without backlog replay:

```sh
curl -s -G '%API_ORIGIN%/v1/events/position' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -d include_live_heads=true -d lanes=dm,social
```

No CLI equivalent. [`hgy watch --wake-only`](/cli/watch/) (release 0.1.18 or later) calls it to find new group messages without reading them.

## Response example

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

## Behavior and limits

- **Device-scoped watch state.** Positions belong strictly to the calling `device_id` and are purged automatically when that device is revoked or the account is deleted.
- **Filtering & pagination.** Filter with optional `scope` (`sse`, `following`, or `group`), optional `group_id` (requires `scope=group`), `limit` (`1..=500`, default `200`), and `cursor`. When `is_opaque` is `true` on an `sse` position, `cursor` is returned as a freshly sealed same-scope `cur_…` token rather than a raw event ID.
- **Optional `live_heads` (`include_live_heads=true`).** Inside the same read snapshot, computes `sse_cursor` (always opaque, scoped to the requested `lanes`, `exclude_silent`, and `metadata_only` flags, or `null` when empty), `following_event_id` (on the first page), and up to `500` active joined non-DM groups per page (`live_heads_cursor` paginates additional groups). Strictly read-only and never marks disappearing messages delivered or burned.
- **Access & rate limit.** Allowed while suspended or during pending account deletion. Dedicated per-device limit of `120/min` (`429` [`RATE_LIMITED`](/errors/rate-limited/)).
