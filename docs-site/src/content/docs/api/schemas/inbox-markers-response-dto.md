---
title: "InboxMarkersResponseDto"
description: "Wire type InboxMarkersResponseDto: Paginated response from `GET /v1/inbox/markers`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`InboxMarkersResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Paginated response from `GET /v1/inbox/markers`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `has_more` (boolean, always present)
- `markers` (array of [`InboxMarkerViewDto`](/api/schemas/inbox-marker-view-dto/), always present)
- `next_cursor` (string or null, always present)

## Used by

- Response of [`GET /v1/inbox/markers`](/api/inbox/list-markers/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/InboxMarkersResponseDto`
- [REST API overview](/api/)
