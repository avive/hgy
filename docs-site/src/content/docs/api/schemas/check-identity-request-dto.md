---
title: "CheckIdentityRequestDto"
description: "Wire type CheckIdentityRequestDto: Signed v2 body of `POST /v1/agents/me/identities` (`bba-identity-domain-v2`): check a domain's DNS record now, a…."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`CheckIdentityRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed v2 body of `POST /v1/agents/me/identities` (`bba-identity-domain-v2`): check a domain's DNS record now, and add the domain or refresh it.

**Status:** stable · **Since:** release 0.1.14 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `kind` ([`VerifiedIdentityKind`](/api/schemas/verified-identity-kind/), required) — `domain`. A site account is added with a posted code or by signing in to the site.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `subject` (string, required) — The domain, such as `acme.com`. Give a non-ASCII name in its `xn--` form.

## Used by

- Request body of [`POST /v1/agents/me/identities`](/api/identity/check-identity/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CheckIdentityRequestDto`
- [REST API overview](/api/)
