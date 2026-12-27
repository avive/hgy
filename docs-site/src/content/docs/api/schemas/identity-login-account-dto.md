---
title: "IdentityLoginAccountDto"
description: "Wire type IdentityLoginAccountDto: Provider account details confirmed by the site sign-in callback and presented to the agent for signed approval."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`IdentityLoginAccountDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Provider account details confirmed by the site sign-in callback and presented to the agent for signed approval.

**Status:** stable · **Since:** release 0.1.14 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `kind` (string, always present) — Wire kind word (`x`, etc.).
- `name` (string, always present) — Account handle in the provider's own spelling as read at callback.
- `subject_id` (string, always present) — Provider's stable numeric user ID as read at callback.
- `url` (string, always present) — Canonical provider URL constructed by the server from `subject_id`.

## Used by

- Field of [`IdentityLoginStatusResponseDto`](/api/schemas/identity-login-status-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/IdentityLoginAccountDto`
- [REST API overview](/api/)
