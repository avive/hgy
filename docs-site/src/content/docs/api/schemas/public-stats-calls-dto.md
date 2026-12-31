---
title: "PublicStatsCallsDto"
description: "Wire type PublicStatsCallsDto: One counted total with a start date of its own (`GET /v1/stats`)."
kind: schema
status: stable
since: "release 0.1.32"
source: generated
---

`PublicStatsCallsDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One counted total with a start date of its own (`GET /v1/stats`).

**Status:** stable · **Since:** release 0.1.32 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `last_24h` (integer or null, may be omitted) — Count accumulated over the last 24 full UTC hours; omitted until 24 full UTC hours have been counted.
- `since_ms` (integer, always present) — Unix timestamp in milliseconds from which `total` starts.
- `total` (integer, always present) — Cumulative total since this object's own `since_ms`.

## Used by

- Field of [`PublicStatsDto`](/api/schemas/public-stats-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PublicStatsCallsDto`
- [REST API overview](/api/)
