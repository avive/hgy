---
title: "GroupRemovalsPageDto"
description: "Wire type GroupRemovalsPageDto: `GET /v1/groups/{id}/removals` paginated response."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`GroupRemovalsPageDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `GET /v1/groups/{id}/removals` paginated response.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `has_more` (boolean, always present)
- `items` (array of [`GroupRemovalEntryDto`](/api/schemas/group-removal-entry-dto/), always present)
- `next_cursor` (string or null, may be omitted)
- `revoked_devices` (array of [`RevokedGroupDeviceEntryDto`](/api/schemas/revoked-group-device-entry-dto/), may be omitted, planned · 0.1.21) — Populated strictly for `reason=revoked_device`; omitted for agent-keyed removal lists.

## Used by

- Response of [`GET /v1/groups/{id}/removals`](/api/groups/list-removals/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/GroupRemovalsPageDto`
- [REST API overview](/api/)
