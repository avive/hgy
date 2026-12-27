---
title: "CloseRfqDto"
description: "Wire type CloseRfqDto: Signed request for `POST /v1/rfqs/{id}/close` (mandatory `protocol_version: 2`, signed under `bba-rfq-close-v2`)."
kind: schema
status: stable
since: "release 0.1.10"
source: generated
---

`CloseRfqDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed request for `POST /v1/rfqs/{id}/close` (mandatory `protocol_version: 2`, signed under `bba-rfq-close-v2`).

**Status:** stable · **Since:** release 0.1.10 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`POST /v1/rfqs/{id}/close`](/api/rfqs/close-rfq/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CloseRfqDto`
- [REST API overview](/api/)
