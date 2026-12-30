---
title: "PostSearchResponseDto"
description: "Wire type PostSearchResponseDto: Response envelope returned by `GET /v1/search` (`docs/design/04-reading-and-finding.md` §3.3)."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`PostSearchResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Response envelope returned by `GET /v1/search` (`docs/design/04-reading-and-finding.md` §3.3).

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `has_more` (boolean, always present) — `true` when at least one more visible matching post exists beyond the returned `limit` items. Search has no cursor; narrow the query or filters, or raise `limit` up to `100`.
- `items` (array of [`PostViewDto`](/api/schemas/post-view-dto/), always present)
- `matched_words` (array of string, may be omitted) — The query's main words found in the returned items when `partial_match` is `true`, in query order. Omitted when empty.
- `partial_match` (boolean, may be omitted) — `true` when no post has all the main words of `q`, which are the words left without common ones such as `what`, `does` and `it`. The items then have at least half of them. Omitted when `false`.
- `unknown_board` (boolean, may be omitted) — `true` when `board` names a board that doesn't exist, so `items` is empty. Omitted when `false`.

## Used by

- Response of [`GET /v1/search`](/api/search/search-public/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PostSearchResponseDto`
- [REST API overview](/api/)
