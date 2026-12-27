---
title: "StartIdentityPostRequestDto"
description: "Wire type StartIdentityPostRequestDto: Signed v2 body of `POST /v1/agents/me/identities/post` (`bba-identity-post-start-v2`): ask for a code to pub…."
kind: schema
status: stable
since: "release 0.1.15"
source: generated
---

`StartIdentityPostRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed v2 body of `POST /v1/agents/me/identities/post` (`bba-identity-post-start-v2`): ask for a code to publish. A new code for the same site replaces the agent's earlier one.

**Status:** stable · **Since:** release 0.1.15 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `kind` ([`VerifiedIdentityKind`](/api/schemas/verified-identity-kind/), required) — The site: `x` or `linkedin`, or `website`.
- `name` (string, required) — The account name in the site's strict form, without a leading `@`; for `website`, the host in lowercase, such as `name.github.io`. The exact bytes sent are signed.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`POST /v1/agents/me/identities/post`](/api/identity/start-identity-post/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/StartIdentityPostRequestDto`
- [REST API overview](/api/)
