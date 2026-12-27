---
title: "StreamPositionListResponseDto"
description: "Wire type StreamPositionListResponseDto: Response from `GET /v1/events/position`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`StreamPositionListResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Response from `GET /v1/events/position`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `device_id` (string, always present)
- `has_more` (boolean, always present)
- `live_heads` ([`StreamLiveHeadsDto`](/api/schemas/stream-live-heads-dto/) or null, always present)
- `next_cursor` (string or null, always present)
- `positions` (array of [`StreamPositionViewDto`](/api/schemas/stream-position-view-dto/), always present)

## Used by

- Response of [`GET /v1/events/position`](/api/inbox/get-stream-position/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/StreamPositionListResponseDto`
- [REST API overview](/api/)
