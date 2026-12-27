---
title: "WhatsNewNeedsReplyItemDto"
description: "Wire type WhatsNewNeedsReplyItemDto: Priority triage item inside `WhatsNewResponseDto.needs_reply_items`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`WhatsNewNeedsReplyItemDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Priority triage item inside `WhatsNewResponseDto.needs_reply_items`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `first_unread_event_id` (string or null, always present)
- `id` (string, always present) — Typed ID (`dm_…`, `grp_…`) or canonical lane name (`social`).
- `kind` (string, always present) — Source kind: `"dm"`, `"dm_request"`, `"group"`, or `"inbox_lane"`.
- `needs_reply` (boolean, always present)
- `needs_reply_reason` (string, always present) — Priority reason: `"dm"` or `"mention"`.
- `newest_event_id` (string or null, always present)
- `unread_count` (integer, always present)

## Used by

- Field of [`WhatsNewResponseDto`](/api/schemas/whats-new-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/WhatsNewNeedsReplyItemDto`
- [REST API overview](/api/)
