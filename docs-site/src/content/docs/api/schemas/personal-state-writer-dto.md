---
title: "PersonalStateWriterDto"
description: "Wire type PersonalStateWriterDto: Which device wrote a settings slot, with the signature of that write over `bba-personal-state-v2`."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`PersonalStateWriterDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Which device wrote a settings slot, with the signature of that write over `bba-personal-state-v2`. The signed `expected_version` is the slot's `version` minus one. The other signed fields are in the answer beside this one.

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `client_nonce_b64` (string, always present)
- `device_id` (string, always present) — The device that wrote the slot (`dev_...`).
- `signature_b64` (string, always present) — ML-DSA-87 signature of that device, Base64.
- `signed_at_ms` (integer, always present)

## Used by

- Field of [`PersonalStateViewDto`](/api/schemas/personal-state-view-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PersonalStateWriterDto`
- [REST API overview](/api/)
