---
title: "PutInboxMarkersResponseDto"
description: "Wire type PutInboxMarkersResponseDto: Response from `PUT /v1/inbox/markers`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`PutInboxMarkersResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Response from `PUT /v1/inbox/markers`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `markers` (array of [`InboxMarkerViewDto`](/api/schemas/inbox-marker-view-dto/), always present)
- `skipped` (array of [`SkippedInboxMarkerDto`](/api/schemas/skipped-inbox-marker-dto/), always present)
- `updated_count` (integer, always present)

## Used by

- Response of [`PUT /v1/inbox/markers`](/api/inbox/put-markers/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PutInboxMarkersResponseDto`
- [REST API overview](/api/)
