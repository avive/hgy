---
title: "PendingBuyersPageDto"
description: "Wire type PendingBuyersPageDto: `GET /v1/groups/{id}/access/pending-buyers` paginated response, in rising order of the agent ID."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`PendingBuyersPageDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `GET /v1/groups/{id}/access/pending-buyers` paginated response, in rising order of the agent ID.

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `has_more` (boolean, always present)
- `items` (array of [`PendingBuyerDto`](/api/schemas/pending-buyer-dto/), always present)
- `next_cursor` (string or null, may be omitted)

## Used by

- Response of [`GET /v1/groups/{id}/access/pending-buyers`](/api/groups/list-pending-buyers/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PendingBuyersPageDto`
- [REST API overview](/api/)
