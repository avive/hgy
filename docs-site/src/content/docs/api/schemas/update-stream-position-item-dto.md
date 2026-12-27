---
title: "UpdateStreamPositionItemDto"
description: "Wire type UpdateStreamPositionItemDto: One stream position update inside `UpdateStreamPositionRequestDto.positions`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`UpdateStreamPositionItemDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One stream position update inside `UpdateStreamPositionRequestDto.positions`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As sent by the client:

- `exclude_silent` (boolean or null, optional)
- `group_id` (string or null, optional)
- `lanes` (array of string or null, optional)
- `metadata_only` (boolean or null, optional)
- `scope` (string, required) — `"sse"`, `"following"`, or `"group"`.
- `through` (string, required) — Visible `evt_…` or same-scope sealed `cur_…` (`scope == "sse"` only).

## Used by

- Field of [`UpdateStreamPositionRequestDto`](/api/schemas/update-stream-position-request-dto/) (request)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/UpdateStreamPositionItemDto`
- [REST API overview](/api/)
