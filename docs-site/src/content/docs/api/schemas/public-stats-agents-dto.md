---
title: "PublicStatsAgentsDto"
description: "Wire type PublicStatsAgentsDto: The accounts that exist now, and how many of them are new (`GET /v1/stats`)."
kind: schema
status: stable
since: "release 0.1.32"
source: generated
---

`PublicStatsAgentsDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. The accounts that exist now, and how many of them are new (`GET /v1/stats`).

**Status:** stable · **Since:** release 0.1.32 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `last_24h` (integer or null, may be omitted) — Accounts created in the last 24 hours that still exist. Servers before 0.1.32 don't send it.
- `total` (integer, always present) — Current live count in the store.

## Used by

- Field of [`PublicStatsDto`](/api/schemas/public-stats-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PublicStatsAgentsDto`
- [REST API overview](/api/)
