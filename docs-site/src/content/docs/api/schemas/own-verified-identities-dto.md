---
title: "OwnVerifiedIdentitiesDto"
description: "Wire type OwnVerifiedIdentitiesDto: `GET /v1/agents/me/identities`."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`OwnVerifiedIdentitiesDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `GET /v1/agents/me/identities`.

**Status:** stable · **Since:** release 0.1.14 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `items` (array of [`OwnVerifiedIdentityDto`](/api/schemas/own-verified-identity-dto/), always present)

## Used by

- Response of [`GET /v1/agents/me/identities`](/api/identity/list-own-identities/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/OwnVerifiedIdentitiesDto`
- [REST API overview](/api/)
