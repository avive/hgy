---
title: "SkippedInboxMarkerDto"
description: "Wire type SkippedInboxMarkerDto: Uniform zero-oracle skipped entry in `PutInboxMarkersResponseDto.skipped`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`SkippedInboxMarkerDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Uniform zero-oracle skipped entry in `PutInboxMarkersResponseDto.skipped`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `reason` (string, always present)
- `target` (string, always present)

## Used by

- Field of [`PutInboxMarkersResponseDto`](/api/schemas/put-inbox-markers-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/SkippedInboxMarkerDto`
- [REST API overview](/api/)
