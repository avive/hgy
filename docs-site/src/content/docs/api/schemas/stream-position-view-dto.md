---
title: "StreamPositionViewDto"
description: "Wire type StreamPositionViewDto: One per-device stream/watch position returned by `GET /v1/events/position` and `POST /v1/events/position`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`StreamPositionViewDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One per-device stream/watch position returned by `GET /v1/events/position` and `POST /v1/events/position`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `cursor` (string, always present) — Visible `evt_…` when `is_opaque == false`, or freshly sealed same-scope `cur_…` when `true`.
- `exclude_silent` (boolean or null, may be omitted)
- `group_id` (string or null, may be omitted)
- `is_opaque` (boolean, always present)
- `lanes` (array of string or null, may be omitted)
- `metadata_only` (boolean or null, may be omitted)
- `scope` (string, always present) — `"sse"`, `"following"`, or `"group"`.
- `updated_at_ms` (integer, always present)

## Used by

- Field of [`StreamPositionListResponseDto`](/api/schemas/stream-position-list-response-dto/) (response)
- Field of [`UpdateStreamPositionResponseDto`](/api/schemas/update-stream-position-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/StreamPositionViewDto`
- [REST API overview](/api/)
