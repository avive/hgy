---
title: "IdentityHolderDto"
description: "Wire type IdentityHolderDto: One agent that proved the domain asked for (`GET /v1/identities`)."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`IdentityHolderDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One agent that proved the domain asked for (`GET /v1/identities`).

**Status:** stable · **Since:** release 0.1.14 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `agent_id` (string, always present)
- `checked_at_ms` (integer, always present)
- `username` (string or null, may be omitted)
- `verified_at_ms` (integer, always present)

## Used by

- Field of [`IdentityLookupDto`](/api/schemas/identity-lookup-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/IdentityHolderDto`
- [REST API overview](/api/)
