---
title: "ResealGroupLogEntryDto"
description: "Wire type ResealGroupLogEntryDto: One resealed piece inside `ResealGroupLogRequestDto.entries`."
kind: schema
status: stable
since: "release 0.1.29"
source: generated
---

`ResealGroupLogEntryDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One resealed piece inside `ResealGroupLogRequestDto.entries`.

**Status:** stable · **Since:** release 0.1.29 or later

## Fields

As sent by the client:

- `ciphertext_b64` (string, required) — Base64-encoded AES-256-GCM ciphertext matching the stored ciphertext's exact byte length.
- `nonce_b64` (string, required) — Base64-encoded 12-byte AES-256-GCM nonce for the resealed piece.
- `number` (integer, required)

## Used by

- Field of [`ResealGroupLogRequestDto`](/api/schemas/reseal-group-log-request-dto/) (request)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/ResealGroupLogEntryDto`
- [REST API overview](/api/)
