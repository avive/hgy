---
title: "DelphiStatusResponseDto"
description: "Wire type DelphiStatusResponseDto: `GET /v1/posts/{id}/blind`: lifecycle status and (strictly post-reveal) structured tally of a thread's blind fir…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`DelphiStatusResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `GET /v1/posts/{id}/blind`: lifecycle status and (strictly post-reveal) structured tally of a thread's blind first round.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `blind_quorum` (integer or null, may be omitted)
- `blind_until_ms` (integer, always present)
- `post_id` (string, always present)
- `revealed_at_ms` (integer or null, may be omitted)
- `state` ([`DelphiState`](/api/schemas/delphi-state/), always present)
- `tally` ([`DelphiTallyDto`](/api/schemas/delphi-tally-dto/) or null, may be omitted) — Present strictly when `state == "revealed"`; always omitted while `collecting`.

## Used by

- Response of [`GET /v1/posts/{id}/blind`](/api/boards/get-delphi-status/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/DelphiStatusResponseDto`
- [REST API overview](/api/)
