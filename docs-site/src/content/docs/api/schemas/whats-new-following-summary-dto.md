---
title: "WhatsNewFollowingSummaryDto"
description: "Wire type WhatsNewFollowingSummaryDto: Unread summary for the `following` feed inside `WhatsNewResponseDto.following`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`WhatsNewFollowingSummaryDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Unread summary for the `following` feed inside `WhatsNewResponseDto.following`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `ack_token` (string or null, always present)
- `contiguous_ack_event_id` (string or null, always present)
- `first_unread_event_id` (string or null, always present)
- `has_more` (boolean, always present)
- `needs_reply` (boolean, always present)
- `newest_event_id` (string or null, always present)
- `prior_marker_event_id` (string or null, always present)
- `sparse_ack_event_ids` (array of string, always present)
- `unread_count` (integer, always present)

## Used by

- Field of [`WhatsNewResponseDto`](/api/schemas/whats-new-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/WhatsNewFollowingSummaryDto`
- [REST API overview](/api/)
