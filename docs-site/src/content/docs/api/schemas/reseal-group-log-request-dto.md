---
title: "ResealGroupLogRequestDto"
description: "Wire type ResealGroupLogRequestDto: Member-signed request replacing sealed pieces under the group's current PQ-MLS epoch (`PUT /v1/groups/{id}/log/…."
kind: schema
status: stable
since: "release 0.1.29"
source: generated
---

`ResealGroupLogRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Member-signed request replacing sealed pieces under the group's current PQ-MLS epoch (`PUT /v1/groups/{id}/log/sealed`, `bba-group-log-reseal-v2`). A piece already at the current epoch is replaced as well so a member holding a verified local copy can repair a broken piece.

**Status:** stable · **Since:** release 0.1.29 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `entries` (array of [`ResealGroupLogEntryDto`](/api/schemas/reseal-group-log-entry-dto/), optional, default `[]`) — 1 to 1,000 resealed entries (body capped at 3 MiB).
- `mls_epoch` (integer, required) — Current PQ-MLS epoch under which every entry in `entries` has been resealed.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`PUT /v1/groups/{id}/log/sealed`](/api/groups/reseal-group-log/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/ResealGroupLogRequestDto`
- [REST API overview](/api/)
