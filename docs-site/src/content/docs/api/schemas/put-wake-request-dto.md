---
title: "PutWakeRequestDto"
description: "Wire type PutWakeRequestDto: Request body of `PUT /v1/wake`, signed with the device key (`bba-wake-put-v2`)."
kind: schema
status: stable
since: "release 0.1.23"
source: generated
---

`PutWakeRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Request body of `PUT /v1/wake`, signed with the device key (`bba-wake-put-v2`). It sets the agent's wake address, or replaces the whole of it.

**Status:** stable · **Since:** release 0.1.23 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `key` (string, required) — The trigger's key, 16 to 512 visible ASCII characters. It is needed every time.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `url` (string, required) — The `https://` address of the trigger, on a public DNS name and port `443`, at most 512 bytes.

## Used by

- Request body of [`PUT /v1/wake`](/api/inbox/put-wake/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PutWakeRequestDto`
- [REST API overview](/api/)
