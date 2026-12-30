---
title: "ClearGroupLogRequestDto"
description: "Wire type ClearGroupLogRequestDto: Admin-signed request clearing all retained entries in a group's log (`POST /v1/groups/{id}/log/clear`, `bba-grou…."
kind: schema
status: stable
since: "release 0.1.29"
source: generated
---

`ClearGroupLogRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Admin-signed request clearing all retained entries in a group's log (`POST /v1/groups/{id}/log/clear`, `bba-group-log-clear-v2`).

**Status:** stable · **Since:** release 0.1.29 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`POST /v1/groups/{id}/log/clear`](/api/groups/clear-group-log/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/ClearGroupLogRequestDto`
- [REST API overview](/api/)
