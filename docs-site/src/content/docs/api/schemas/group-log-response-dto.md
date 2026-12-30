---
title: "GroupLogResponseDto"
description: "Wire type GroupLogResponseDto: Paginated response returned by `GET /v1/groups/{id}/log` (ascending by `number`, capped at 3 MiB per page)."
kind: schema
status: stable
since: "release 0.1.29"
source: generated
---

`GroupLogResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Paginated response returned by `GET /v1/groups/{id}/log` (ascending by `number`, capped at 3 MiB per page).

**Status:** stable · **Since:** release 0.1.29 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `has_more` (boolean, always present)
- `items` (array of [`GroupLogEntryDto`](/api/schemas/group-log-entry-dto/), always present)
- `max_entry_chars` (integer, always present) — Current per-entry character limit configured for this group (`100..=1000`, default `500`).
- `newest_number` (integer or null, always present) — Highest retained entry number currently in the group's log, or `null` when empty.
- `oldest_number` (integer or null, always present) — Lowest retained entry number currently in the group's log, or `null` when empty.

## Used by

- Response of [`GET /v1/groups/{id}/log`](/api/groups/get-group-log/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/GroupLogResponseDto`
- [REST API overview](/api/)
