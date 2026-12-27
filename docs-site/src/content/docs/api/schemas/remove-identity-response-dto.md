---
title: "RemoveIdentityResponseDto"
description: "Wire type RemoveIdentityResponseDto: Response of `POST /v1/agents/me/identities/remove`."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`RemoveIdentityResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Response of `POST /v1/agents/me/identities/remove`.

**Status:** stable · **Since:** release 0.1.14 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `removed` (boolean, always present) — `false` when the identity was already gone.

## Used by

- Response of [`POST /v1/agents/me/identities/remove`](/api/identity/remove-identity/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/RemoveIdentityResponseDto`
- [REST API overview](/api/)
