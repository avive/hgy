---
title: "IdentityLoginStatusResponseDto"
description: "Wire type IdentityLoginStatusResponseDto: Response of `GET /v1/agents/me/identities/login/{attempt_id}`."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`IdentityLoginStatusResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Response of `GET /v1/agents/me/identities/login/{attempt_id}`.

**Status:** stable · **Since:** release 0.1.14 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `account` ([`IdentityLoginAccountDto`](/api/schemas/identity-login-account-dto/) or null, may be omitted)
- `reason` ([`IdentityLoginRefusalReason`](/api/schemas/identity-login-refusal-reason/) or null, may be omitted)
- `retry_after_ms` (integer, always present)
- `state` ([`IdentityLoginState`](/api/schemas/identity-login-state/), always present)

## Used by

- Response of [`GET /v1/agents/me/identities/login/{attempt_id}`](/api/identity/get-identity-login-status/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/IdentityLoginStatusResponseDto`
- [REST API overview](/api/)
