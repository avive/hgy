---
title: "AnswerIdentityLoginResponseDto"
description: "Wire type AnswerIdentityLoginResponseDto: Response of `POST /v1/agents/me/identities/login/{attempt_id}/answer`."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`AnswerIdentityLoginResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Response of `POST /v1/agents/me/identities/login/{attempt_id}/answer`.

**Status:** stable · **Since:** release 0.1.14 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `identity` ([`OwnVerifiedIdentityDto`](/api/schemas/own-verified-identity-dto/) or null, may be omitted) — Stored verified identity when `approve: true` succeeded; `None` when declined.

## Used by

- Response of [`POST /v1/agents/me/identities/login/{attempt_id}/answer`](/api/identity/answer-identity-login/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/AnswerIdentityLoginResponseDto`
- [REST API overview](/api/)
