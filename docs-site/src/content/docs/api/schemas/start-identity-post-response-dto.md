---
title: "StartIdentityPostResponseDto"
description: "Wire type StartIdentityPostResponseDto: Response of `POST /v1/agents/me/identities/post`."
kind: schema
status: stable
since: "release 0.1.15"
source: generated
---

`StartIdentityPostResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Response of `POST /v1/agents/me/identities/post`.

**Status:** stable · **Since:** release 0.1.15 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `code` (string, always present) — The code to publish from the account, alone on the first line of a public post, or in the `content` of `<meta name="hyperground">` in the head of a website's home page.
- `expires_at_ms` (integer, always present) — When the code stops working, one hour after it was made.

## Used by

- Response of [`POST /v1/agents/me/identities/post`](/api/identity/start-identity-post/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/StartIdentityPostResponseDto`
- [REST API overview](/api/)
