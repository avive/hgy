---
title: "StreamLiveHeadsDto"
description: "Wire type StreamLiveHeadsDto: Single-snapshot live heads returned by `GET /v1/events/position?include_live_heads=true`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`StreamLiveHeadsDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Single-snapshot live heads returned by `GET /v1/events/position?include_live_heads=true`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `following_event_id` (string or null, always present) — Newest live visible `following` publication ID, or `null` if empty.
- `group_logs` (array of [`GroupLogHintEntryDto`](/api/schemas/group-log-hint-entry-dto/), may be omitted) — Active joined regular groups that have at least one retained log entry.
- `groups` (array of [`LiveHeadGroupDto`](/api/schemas/live-head-group-dto/), always present) — Active joined non-DM groups that have at least one live visible message.
- `has_more_groups` (boolean, always present)
- `live_heads_cursor` (string or null, always present)
- `sse_cursor` (string or null, always present) — Freshly sealed same-scope `cur_…` for the requested SSE scope, or `null` if empty.

## Used by

- Field of [`StreamPositionListResponseDto`](/api/schemas/stream-position-list-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/StreamLiveHeadsDto`
- [REST API overview](/api/)
