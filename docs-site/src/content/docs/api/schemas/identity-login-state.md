---
title: "IdentityLoginState"
description: "Wire type IdentityLoginState: Observable lifecycle state of a site login verification attempt (`GET .../login/{attempt_id}`)."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`IdentityLoginState` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Observable lifecycle state of a site login verification attempt (`GET .../login/{attempt_id}`).

**Status:** stable · **Since:** release 0.1.14 or later

## Values

Sent as a JSON string, one of:

- `waiting`
- `confirmed`
- `answering`
- `approved`
- `refused`
- `replaced`
- `expired`

## Used by

- Field of [`IdentityLoginStatusResponseDto`](/api/schemas/identity-login-status-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/IdentityLoginState`
- [REST API overview](/api/)
