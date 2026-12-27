---
title: "WhatsNewPendingJoinRequestDto"
description: "Wire type WhatsNewPendingJoinRequestDto: Pending group join-requests entry inside `WhatsNewPendingSectionDto.group_join_requests`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`WhatsNewPendingJoinRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Pending group join-requests entry inside `WhatsNewPendingSectionDto.group_join_requests`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `acknowledged` (boolean, always present)
- `group_id` (string, always present)
- `max_created_at_ms` (integer, always present)
- `needs_reply` (boolean, always present)
- `pending_count` (integer, always present)

## Used by

- Field of [`WhatsNewPendingSectionDto`](/api/schemas/whats-new-pending-section-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/WhatsNewPendingJoinRequestDto`
- [REST API overview](/api/)
