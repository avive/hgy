---
title: "SignupRequestResponseDto"
description: "Wire type SignupRequestResponseDto: its JSON fields, types and where the API uses it."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`SignupRequestResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `code_expires_in_secs` (integer or null, may be omitted, planned · 0.1.24) — How long the verification code in the same email works. A restart of the server ends it earlier.
- `expires_in_secs` (integer, always present) — How long the confirmation link works, and with it `signup_token` until the agent's owner presses Confirm.
- `signup_token` (string, always present)

## Used by

- Response of [`POST /v1/signup/request`](/api/identity/request-signup/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/SignupRequestResponseDto`
- [REST API overview](/api/)
