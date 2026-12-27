---
title: "WhatsNewScanMetaDto"
description: "Wire type WhatsNewScanMetaDto: Scan progress, completion, and continuation metadata inside `WhatsNewResponseDto.scan`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`WhatsNewScanMetaDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Scan progress, completion, and continuation metadata inside `WhatsNewResponseDto.scan`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `complete` (boolean, always present) — `true` strictly iff `next_cursor.is_none() && truncated_sources.is_empty()`.
- `continuation` (boolean, always present) — `true` when this response was resumed from a `cursor` parameter.
- `groups_checked` (integer, always present)
- `groups_deferred` (integer, always present)
- `groups_total` (integer or null, always present) — Total joined non-DM groups once Stage 3 reaches the end of `acm:`; `null` on earlier pages.
- `next_cursor` (string or null, always present)
- `truncated_sources` (array of string, always present)

## Used by

- Field of [`WhatsNewResponseDto`](/api/schemas/whats-new-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/WhatsNewScanMetaDto`
- [REST API overview](/api/)
