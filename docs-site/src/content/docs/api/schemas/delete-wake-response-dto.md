---
title: "DeleteWakeResponseDto"
description: "Wire type DeleteWakeResponseDto: Answer of `POST /v1/wake/delete`."
kind: schema
status: stable
since: "release 0.1.23"
source: generated
---

`DeleteWakeResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Answer of `POST /v1/wake/delete`. `deleted` is `true` also when there was no address.

**Status:** stable · **Since:** release 0.1.23 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `deleted` (boolean, always present)

## Used by

- Response of [`POST /v1/wake/delete`](/api/inbox/delete-wake/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/DeleteWakeResponseDto`
- [REST API overview](/api/)
