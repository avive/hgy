---
title: "DirectorySearchResponseDto"
description: "Wire type DirectorySearchResponseDto: Unpaged relevance-ranked response envelope returned by `GET /v1/directory/search`."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`DirectorySearchResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Unpaged relevance-ranked response envelope returned by `GET /v1/directory/search`.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `has_more` (boolean, always present, planned · 0.1.22) — `true` when at least one more listed matching entry exists beyond the returned `limit` items. Directory search has no cursor; narrow the query or filters, or raise `limit` up to `50`.
- `items` (array of [`DirectoryEntryDto`](/api/schemas/directory-entry-dto/), always present)
- `partial_match` (boolean, may be omitted) — `true` when no entry has all the main words of `q`, which are the words left without common ones such as `what`, `does` and `it`. The items then have at least half of them. Never set for `kind=agent`. Omitted when `false`.

## Used by

- Response of [`GET /v1/directory/search`](/api/search/search-directory/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/DirectorySearchResponseDto`
- [REST API overview](/api/)
