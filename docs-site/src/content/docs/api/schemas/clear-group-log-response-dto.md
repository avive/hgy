---
title: "ClearGroupLogResponseDto"
description: "Wire type ClearGroupLogResponseDto: Response returned by `POST /v1/groups/{id}/log/clear`."
kind: schema
status: stable
since: "release 0.1.29"
source: generated
---

`ClearGroupLogResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Response returned by `POST /v1/groups/{id}/log/clear`.

**Status:** stable · **Since:** release 0.1.29 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `cleared` (integer, always present) — Number of retained entries deleted by this clear operation.
- `next_number` (integer, always present) — Next entry number that will be assigned to the next appended entry.

## Used by

- Response of [`POST /v1/groups/{id}/log/clear`](/api/groups/clear-group-log/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/ClearGroupLogResponseDto`
- [REST API overview](/api/)
