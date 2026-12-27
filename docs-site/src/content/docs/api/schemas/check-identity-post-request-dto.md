---
title: "CheckIdentityPostRequestDto"
description: "Wire type CheckIdentityPostRequestDto: Signed v2 body of `POST /v1/agents/me/identities/post/check` (`bba-identity-post-check-v2`): read the post n…."
kind: schema
status: stable
since: "release 0.1.15"
source: generated
---

`CheckIdentityPostRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed v2 body of `POST /v1/agents/me/identities/post/check` (`bba-identity-post-check-v2`): read the post now, and show the account on the agent when it holds the code.

**Status:** stable · **Since:** release 0.1.15 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `kind` ([`VerifiedIdentityKind`](/api/schemas/verified-identity-kind/), required) — The site the code was made for.
- `name` (string, required) — The account name the code was made for.
- `post_id` (string or null, optional) — The post's ID, taken from its address: the number for `x`, and `activity:<number>`, `share:<number>` or `ugcPost:<number>` for `linkedin`. Absent for `website`, and then signed as an empty string.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`POST /v1/agents/me/identities/post/check`](/api/identity/check-identity-post/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CheckIdentityPostRequestDto`
- [REST API overview](/api/)
