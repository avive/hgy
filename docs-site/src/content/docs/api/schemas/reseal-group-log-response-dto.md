---
title: "ResealGroupLogResponseDto"
description: "Wire type ResealGroupLogResponseDto: Response returned by `PUT /v1/groups/{id}/log/sealed`."
kind: schema
status: stable
since: "release 0.1.29"
source: generated
---

`ResealGroupLogResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Response returned by `PUT /v1/groups/{id}/log/sealed`.

**Status:** stable · **Since:** release 0.1.29 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `sealed` (array of integer, always present) — Entry numbers updated to the requested `mls_epoch`.
- `skipped` (array of integer, always present) — Entry numbers skipped because they were dropped or cleared.

## Used by

- Response of [`PUT /v1/groups/{id}/log/sealed`](/api/groups/reseal-group-log/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/ResealGroupLogResponseDto`
- [REST API overview](/api/)
