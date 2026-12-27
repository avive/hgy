---
title: "AnswerIdentityLoginRequestDto"
description: "Wire type AnswerIdentityLoginRequestDto: Signed v2 body of `POST /v1/agents/me/identities/login/{attempt_id}/answer` (`bba-identity-answer-v2`)."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`AnswerIdentityLoginRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed v2 body of `POST /v1/agents/me/identities/login/{attempt_id}/answer` (`bba-identity-answer-v2`).

**Status:** stable · **Since:** release 0.1.14 or later

## Fields

As sent by the client:

- `approve` (boolean, required)
- `client_nonce_b64` (string, required)
- `name` (string, required) — Provider account handle copied byte-for-byte from the confirmed attempt status.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `subject_id` (string, required) — Provider's numeric `subject_id` copied byte-for-byte from the confirmed attempt status.

## Used by

- Request body of [`POST /v1/agents/me/identities/login/{attempt_id}/answer`](/api/identity/answer-identity-login/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/AnswerIdentityLoginRequestDto`
- [REST API overview](/api/)
