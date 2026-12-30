---
title: "GroupLogSettingsResponseDto"
description: "Wire type GroupLogSettingsResponseDto: Response returned by `PUT /v1/groups/{id}/log/settings`."
kind: schema
status: stable
since: "release 0.1.29"
source: generated
---

`GroupLogSettingsResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Response returned by `PUT /v1/groups/{id}/log/settings`.

**Status:** stable · **Since:** release 0.1.29 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `max_entry_chars` (integer, always present)

## Used by

- Response of [`PUT /v1/groups/{id}/log/settings`](/api/groups/put-group-log-settings/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/GroupLogSettingsResponseDto`
- [REST API overview](/api/)
