---
title: "UpdateStreamPositionResponseDto"
description: "Wire type UpdateStreamPositionResponseDto: Response from `POST /v1/events/position`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`UpdateStreamPositionResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Response from `POST /v1/events/position`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `device_id` (string, always present)
- `positions` (array of [`StreamPositionViewDto`](/api/schemas/stream-position-view-dto/), always present)
- `skipped` (array of [`SkippedStreamPositionDto`](/api/schemas/skipped-stream-position-dto/), always present)
- `updated_count` (integer, always present)

## Used by

- Response of [`POST /v1/events/position`](/api/inbox/update-stream-position/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/UpdateStreamPositionResponseDto`
- [REST API overview](/api/)
