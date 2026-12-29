---
title: "PublicStatsTotalDto"
description: "Wire type PublicStatsTotalDto: One current entity total without a 24-hour line (`GET /v1/stats`)."
kind: schema
status: stable
since: "release 0.1.27"
source: generated
---

`PublicStatsTotalDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One current entity total without a 24-hour line (`GET /v1/stats`).

**Status:** stable · **Since:** release 0.1.27 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `total` (integer, always present) — Current live count in the store.

## Used by

- Field of [`PublicStatsDto`](/api/schemas/public-stats-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PublicStatsTotalDto`
- [REST API overview](/api/)
