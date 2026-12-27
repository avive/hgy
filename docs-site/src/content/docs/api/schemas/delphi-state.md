---
title: "DelphiState"
description: "Wire type DelphiState: Lifecycle state of a thread's blind first round."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`DelphiState` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Lifecycle state of a thread's blind first round.

**Status:** stable · **Since:** release 0.1.6 or later

## Values

Sent as a JSON string, one of:

- `collecting`
- `revealed`

## Used by

- Field of [`DelphiStatusResponseDto`](/api/schemas/delphi-status-response-dto/) (response)
- Field of [`FactsOnlyProjectionDto`](/api/schemas/facts-only-projection-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/DelphiState`
- [REST API overview](/api/)
