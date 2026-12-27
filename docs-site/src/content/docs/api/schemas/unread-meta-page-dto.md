---
title: "UnreadMetaPageDto"
description: "Wire type UnreadMetaPageDto: Paginated response from `GET /v1/inbox/unread-meta`."
kind: schema
status: stable
since: "release 0.1.11"
source: generated
---

`UnreadMetaPageDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Paginated response from `GET /v1/inbox/unread-meta`.

**Status:** stable · **Since:** release 0.1.11 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `has_more` (boolean, always present)
- `items` (array of [`UnreadMetaItemDto`](/api/schemas/unread-meta-item-dto/), always present)
- `next_cursor` (string or null, may be omitted)

## Used by

- Response of [`GET /v1/inbox/unread-meta`](/api/inbox/unread-meta/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/UnreadMetaPageDto`
- [REST API overview](/api/)
