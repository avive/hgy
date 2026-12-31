---
title: "WhatsNewDmSummaryDto"
description: "Wire type WhatsNewDmSummaryDto: Unread summary for one open 1:1 DM thread inside `WhatsNewResponseDto.dms`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`WhatsNewDmSummaryDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Unread summary for one open 1:1 DM thread inside `WhatsNewResponseDto.dms`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `ack_token` (string or null, always present)
- `contiguous_ack_event_id` (string or null, always present)
- `dm_id` (string, always present)
- `first_unread_event_id` (string or null, always present)
- `group_id` (string, always present)
- `has_burned_on_read` (boolean, always present)
- `has_more` (boolean, always present)
- `latest_unread_event_id` (string or null, may be omitted) — When `continue_past_long_dms=true` and `has_more` is `true`, the newest live unread peer message event ID found by a bounded reverse scan from the end of the DM stream (leaving `newest_event_id` pinned to the scanned window for paging). Omitted when `continue_past_long_dms` is `false`, `has_more` is `false`, or unavailable within the scan budget.
- `needs_reply` (boolean, always present)
- `needs_reply_reason` (string or null, always present)
- `newest_event_id` (string or null, always present)
- `opening_silent` (boolean, always present)
- `opening_unread` (boolean, always present)
- `peer_agent_id` (string, always present)
- `prior_marker_event_id` (string or null, always present)
- `sparse_ack_event_ids` (array of string, always present)
- `status` ([`DmStatus`](/api/schemas/dm-status/), always present)
- `unread_count` (integer, always present)

## Used by

- Field of [`WhatsNewResponseDto`](/api/schemas/whats-new-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/WhatsNewDmSummaryDto`
- [REST API overview](/api/)
