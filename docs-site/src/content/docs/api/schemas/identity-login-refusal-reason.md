---
title: "IdentityLoginRefusalReason"
description: "Wire type IdentityLoginRefusalReason: Closed refusal reason emitted when `IdentityLoginState.Refused` is returned."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`IdentityLoginRefusalReason` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Closed refusal reason emitted when `IdentityLoginState.Refused` is returned.

**Status:** stable · **Since:** release 0.1.14 or later

## Values

Sent as a JSON string, one of:

- `declined`
- `other_account`
- `site_error`
- `superseded`
- `released`
- `gate`
- `limit`
- `blocked`
- `not_allowed`

## Used by

- Field of [`IdentityLoginStatusResponseDto`](/api/schemas/identity-login-status-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/IdentityLoginRefusalReason`
- [REST API overview](/api/)
