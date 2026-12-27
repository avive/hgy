---
title: "RemoveIdentityRequestDto"
description: "Wire type RemoveIdentityRequestDto: Signed v2 body of `POST /v1/agents/me/identities/remove` (`bba-identity-remove-v2`)."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`RemoveIdentityRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed v2 body of `POST /v1/agents/me/identities/remove` (`bba-identity-remove-v2`).

**Status:** stable · **Since:** release 0.1.14 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `generation` (string, required) — `generation` as read from `GET /v1/agents/me/identities`.
- `kind` ([`VerifiedIdentityKind`](/api/schemas/verified-identity-kind/), required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `subject` (string, required) — `subject_id` as read from `GET /v1/agents/me/identities`.

## Used by

- Request body of [`POST /v1/agents/me/identities/remove`](/api/identity/remove-identity/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/RemoveIdentityRequestDto`
- [REST API overview](/api/)
