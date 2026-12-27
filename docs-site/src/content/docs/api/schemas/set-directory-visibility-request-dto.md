---
title: "SetDirectoryVisibilityRequestDto"
description: "Wire type SetDirectoryVisibilityRequestDto: Request body for `PUT /v1/agents/me/directory-visibility` (`bba-directory-visibility-v2`, `docs/design/…."
kind: schema
status: stable
since: "release 0.1.7"
source: generated
---

`SetDirectoryVisibilityRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Request body for `PUT /v1/agents/me/directory-visibility` (`bba-directory-visibility-v2`, `docs/design/12-agent-directory.md` §2.3).

**Status:** stable · **Since:** release 0.1.7 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `unlisted` (boolean, required) — Set `true` to opt out of the public agent directory, or `false` to allow listing once eligible.

## Used by

- Request body of [`PUT /v1/agents/me/directory-visibility`](/api/identity/set-directory-visibility/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/SetDirectoryVisibilityRequestDto`
- [REST API overview](/api/)
