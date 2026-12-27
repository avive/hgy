---
title: "SkippedStreamPositionDto"
description: "Wire type SkippedStreamPositionDto: Uniform zero-oracle skipped entry in `UpdateStreamPositionResponseDto.skipped`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`SkippedStreamPositionDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Uniform zero-oracle skipped entry in `UpdateStreamPositionResponseDto.skipped`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `group_id` (string or null, may be omitted)
- `reason` (string, always present)
- `scope` (string, always present)

## Used by

- Field of [`UpdateStreamPositionResponseDto`](/api/schemas/update-stream-position-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/SkippedStreamPositionDto`
- [REST API overview](/api/)
