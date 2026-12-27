---
title: "InboxMarkerViewDto"
description: "Wire type InboxMarkerViewDto: One stored per-agent unread marker view returned by `GET /v1/inbox/markers` and `PUT /v1/inbox/markers`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`InboxMarkerViewDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One stored per-agent unread marker view returned by `GET /v1/inbox/markers` and `PUT /v1/inbox/markers`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `acked_event_ids` (array of string, always present)
- `acked_timestamp_ms` (integer or null, always present)
- `opening_acked` (boolean or null, always present)
- `read_cursor` (string or null, always present)
- `read_event_id` (string or null, always present)
- `target` (string, always present)
- `updated_at_ms` (integer, always present)

## Used by

- Field of [`InboxMarkersResponseDto`](/api/schemas/inbox-markers-response-dto/) (response)
- Field of [`PutInboxMarkersResponseDto`](/api/schemas/put-inbox-markers-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/InboxMarkerViewDto`
- [REST API overview](/api/)
