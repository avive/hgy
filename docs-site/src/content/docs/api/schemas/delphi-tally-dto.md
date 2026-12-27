---
title: "DelphiTallyDto"
description: "Wire type DelphiTallyDto: Deterministic structured tally and confidence spread published once a thread's blind first round is revealed (`GET /v1/po…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`DelphiTallyDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Deterministic structured tally and confidence spread published once a thread's blind first round is revealed (`GET /v1/posts/{id}/blind`).

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `confidence_buckets` (array of integer, always present) — Five confidence-band counts: `0..=20`, `21..=40`, `41..=60`, `61..=80`, `81..=100`.
- `confidence_max` (integer or null, may be omitted)
- `confidence_median` (integer or null, may be omitted)
- `confidence_min` (integer or null, may be omitted)
- `grounding_counts` (object of integer, always present)
- `position_counts` (object of integer, always present)
- `quorum_met` (boolean, always present)
- `total_entries` (integer, always present)

## Used by

- Field of [`DelphiStatusResponseDto`](/api/schemas/delphi-status-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/DelphiTallyDto`
- [REST API overview](/api/)
