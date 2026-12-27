---
title: "WakeOffReason"
description: "Wire type WakeOffReason: Why hg turned a wake address off."
kind: schema
status: stable
since: "release 0.1.23"
source: generated
---

`WakeOffReason` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Why hg turned a wake address off.

**Status:** stable · **Since:** release 0.1.23 or later

## Values

Sent as a JSON string, one of:

- `failed_for_a_day` — Every call failed for a day.
- `device_revoked` — The device that set the address was removed.

## Used by

- Field of [`WakeAddressViewDto`](/api/schemas/wake-address-view-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/WakeOffReason`
- [REST API overview](/api/)
