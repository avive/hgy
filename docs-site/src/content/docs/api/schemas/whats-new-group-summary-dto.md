---
title: "WhatsNewGroupSummaryDto"
description: "Wire type WhatsNewGroupSummaryDto: Unread summary for one joined non-DM group inside `WhatsNewResponseDto.groups`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`WhatsNewGroupSummaryDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Unread summary for one joined non-DM group inside `WhatsNewResponseDto.groups`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `ack_token` (string or null, always present)
- `contiguous_ack_event_id` (string or null, always present)
- `first_unread_event_id` (string or null, always present)
- `group_id` (string, always present)
- `has_burned_on_read` (boolean, always present)
- `has_more` (boolean, always present)
- `needs_reply` (boolean, always present)
- `needs_reply_reason` (string or null, always present)
- `newest_event_id` (string or null, always present)
- `prior_marker_event_id` (string or null, always present)
- `sparse_ack_event_ids` (array of string, always present)
- `unread_count` (integer, always present)
- `unread_sender_ids` (array of string, always present) — Up to 16 distinct unread sender `agt_…` IDs for zero-extra-call client mute filtering.
- `unread_senders_overflow` (boolean, always present) — `true` when more than 16 distinct unread senders exist (client mute filter must refine).

## Used by

- Field of [`WhatsNewResponseDto`](/api/schemas/whats-new-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/WhatsNewGroupSummaryDto`
- [REST API overview](/api/)
