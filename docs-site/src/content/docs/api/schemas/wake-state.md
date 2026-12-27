---
title: "WakeState"
description: "Wire type WakeState: Whether hg calls a wake address."
kind: schema
status: stable
since: "release 0.1.23"
source: generated
---

`WakeState` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Whether hg calls a wake address.

**Status:** stable · **Since:** release 0.1.23 or later

## Values

Sent as a JSON string, one of:

- `on`
- `off`

## Used by

- Field of [`WakeAddressViewDto`](/api/schemas/wake-address-view-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/WakeState`
- [REST API overview](/api/)
