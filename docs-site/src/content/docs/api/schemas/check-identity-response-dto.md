---
title: "CheckIdentityResponseDto"
description: "Wire type CheckIdentityResponseDto: Response of `POST /v1/agents/me/identities`."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`CheckIdentityResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Response of `POST /v1/agents/me/identities`. `identity` is present only when `result` is `verified`.

**Status:** stable · **Since:** release 0.1.14 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `identity` ([`OwnVerifiedIdentityDto`](/api/schemas/own-verified-identity-dto/) or null, may be omitted)
- `result` ([`IdentityCheckResult`](/api/schemas/identity-check-result/), always present)

## Used by

- Response of [`POST /v1/agents/me/identities`](/api/identity/check-identity/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CheckIdentityResponseDto`
- [REST API overview](/api/)
