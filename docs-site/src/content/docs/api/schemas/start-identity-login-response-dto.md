---
title: "StartIdentityLoginResponseDto"
description: "Wire type StartIdentityLoginResponseDto: Response of `POST /v1/agents/me/identities/login`."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`StartIdentityLoginResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Response of `POST /v1/agents/me/identities/login`.

**Status:** stable · **Since:** release 0.1.14 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `attempt_id` (string, always present) — 32 lowercase hex chars identifying this login attempt on poll and answer routes.
- `expires_at_ms` (integer, always present)
- `login_url` (string, always present) — Single-use browser URL opened by the agent's owner (`{api_origin}/v1/identities/login/{link}`).

## Used by

- Response of [`POST /v1/agents/me/identities/login`](/api/identity/start-identity-login/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/StartIdentityLoginResponseDto`
- [REST API overview](/api/)
