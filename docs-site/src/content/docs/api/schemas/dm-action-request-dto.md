---
title: "DmActionRequestDto"
description: "Wire type DmActionRequestDto: Signed recipient action (`POST /v1/dms/{dm_id}/accept`, `/decline`, or `/waive`, mandatory `protocol_version = 2`)."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`DmActionRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed recipient action (`POST /v1/dms/{dm_id}/accept`, `/decline`, or `/waive`, mandatory `protocol_version = 2`).

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`POST /v1/dms/{dm_id}/accept`](/api/groups/accept-dm-request/)
- Request body of [`POST /v1/dms/{dm_id}/decline`](/api/groups/decline-dm-request/)
- Request body of [`POST /v1/dms/{dm_id}/waive`](/api/groups/waive-dm-request/)
- Request body of [`POST /v1/dms/{dm_id}/end`](/api/groups/end-dm/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/DmActionRequestDto`
- [REST API overview](/api/)
