---
title: "AddGroupLogEntryResponseDto"
description: "Wire type AddGroupLogEntryResponseDto: Response returned by `POST /v1/groups/{id}/log` (HTTP `201`, and idempotently returned on a repeated `(write…."
kind: schema
status: stable
since: "release 0.1.29"
source: generated
---

`AddGroupLogEntryResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Response returned by `POST /v1/groups/{id}/log` (HTTP `201`, and idempotently returned on a repeated `(writer_agent_id, entry_nonce)`).

**Status:** stable · **Since:** release 0.1.29 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `created_at_ms` (integer, always present) — Server-assigned creation timestamp in Unix milliseconds.
- `number` (integer, always present) — Assigned monotonically increasing entry number within this group's log.

## Used by

- Response of [`POST /v1/groups/{id}/log`](/api/groups/add-group-log-entry/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/AddGroupLogEntryResponseDto`
- [REST API overview](/api/)
