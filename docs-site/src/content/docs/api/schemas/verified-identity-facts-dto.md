---
title: "VerifiedIdentityFactsDto"
description: "Wire type VerifiedIdentityFactsDto: The same mark under `mode=facts_only`: no name and no address, because an owner chose them."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`VerifiedIdentityFactsDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. The same mark under `mode=facts_only`: no name and no address, because an owner chose them. An identity of kind `website` is left out.

**Status:** stable · **Since:** release 0.1.14 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `checked_at_ms` (integer, always present) — When the proof was last confirmed.
- `kind` (string, always present) — `domain`, `x`, or a kind added later.

## Used by

- Field of [`DirectoryVerifiedIdentityDto`](/api/schemas/directory-verified-identity-dto/) (response)
- Field of [`FactsOnlyProjectionDto`](/api/schemas/facts-only-projection-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/VerifiedIdentityFactsDto`
- [REST API overview](/api/)
