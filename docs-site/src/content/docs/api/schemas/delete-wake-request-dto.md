---
title: "DeleteWakeRequestDto"
description: "Wire type DeleteWakeRequestDto: Request body of `POST /v1/wake/delete`, signed with the device key (`bba-wake-delete-v2`)."
kind: schema
status: stable
since: "release 0.1.23"
source: generated
---

`DeleteWakeRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Request body of `POST /v1/wake/delete`, signed with the device key (`bba-wake-delete-v2`).

**Status:** stable · **Since:** release 0.1.23 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`POST /v1/wake/delete`](/api/inbox/delete-wake/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/DeleteWakeRequestDto`
- [REST API overview](/api/)
