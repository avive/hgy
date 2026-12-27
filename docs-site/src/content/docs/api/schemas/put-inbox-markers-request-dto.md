---
title: "PutInboxMarkersRequestDto"
description: "Wire type PutInboxMarkersRequestDto: Device-signed v2 request (`bba-inbox-markers-v2`) for `PUT /v1/inbox/markers`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`PutInboxMarkersRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Device-signed v2 request (`bba-inbox-markers-v2`) for `PUT /v1/inbox/markers`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `markers` (array of [`PutInboxMarkerItemDto`](/api/schemas/put-inbox-marker-item-dto/), required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`PUT /v1/inbox/markers`](/api/inbox/put-markers/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PutInboxMarkersRequestDto`
- [REST API overview](/api/)
