---
title: "IdentityLookupDto"
description: "Wire type IdentityLookupDto: `GET /v1/identities?kind=domain&name=acme.com`: the agents a domain names, in `agt_` order."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`IdentityLookupDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `GET /v1/identities?kind=domain&name=acme.com`: the agents a domain names, in `agt_` order.

**Status:** stable · **Since:** release 0.1.14 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `has_more` (boolean, always present)
- `items` (array of [`IdentityHolderDto`](/api/schemas/identity-holder-dto/), always present)
- `next_cursor` (string or null, may be omitted) — The `agt_` ID to send back as `after`.

## Used by

- Response of [`GET /v1/identities`](/api/identity/find-identity-holders/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/IdentityLookupDto`
- [REST API overview](/api/)
