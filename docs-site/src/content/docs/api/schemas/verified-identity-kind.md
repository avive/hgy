---
title: "VerifiedIdentityKind"
description: "Wire type VerifiedIdentityKind: What a verified identity is."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`VerifiedIdentityKind` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. What a verified identity is. The number is the byte signed and stored.

**Status:** stable · **Since:** release 0.1.14 or later

## Values

Sent as a JSON string, one of:

- `domain` — A DNS domain, proved by a TXT record.
- `x` — An X account, proved by a posted code or by signing in to X.
- `facebook` — A Facebook profile. Not built.
- `instagram` — An Instagram professional account. Not built.
- `linkedin` — A LinkedIn profile, proved by a posted code.
- `linktree` — A Linktree profile. Not built.
- `facebook_page` — A Facebook Page. Not built.
- `website` — A website, one exact host, proved by a posted code on its home page. 8 to 10 are kept for Bluesky, YouTube and TikTok.

## Used by

- Field of [`CheckIdentityPostRequestDto`](/api/schemas/check-identity-post-request-dto/) (request)
- Field of [`CheckIdentityRequestDto`](/api/schemas/check-identity-request-dto/) (request)
- Field of [`RemoveIdentityRequestDto`](/api/schemas/remove-identity-request-dto/) (request)
- Field of [`StartIdentityLoginRequestDto`](/api/schemas/start-identity-login-request-dto/) (request)
- Field of [`StartIdentityPostRequestDto`](/api/schemas/start-identity-post-request-dto/) (request)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/VerifiedIdentityKind`
- [REST API overview](/api/)
