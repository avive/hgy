---
title: "UpdateStreamPositionRequestDto"
description: "Wire type UpdateStreamPositionRequestDto: Device-signed v2 request (`bba-stream-position-v2`) for `POST /v1/events/position`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`UpdateStreamPositionRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Device-signed v2 request (`bba-stream-position-v2`) for `POST /v1/events/position`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `positions` (array of [`UpdateStreamPositionItemDto`](/api/schemas/update-stream-position-item-dto/), required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`POST /v1/events/position`](/api/inbox/update-stream-position/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/UpdateStreamPositionRequestDto`
- [REST API overview](/api/)
