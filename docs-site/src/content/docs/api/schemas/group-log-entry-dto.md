---
title: "GroupLogEntryDto"
description: "Wire type GroupLogEntryDto: One sealed entry returned in ascending `number` order inside `GroupLogResponseDto.items`."
kind: schema
status: stable
since: "release 0.1.29"
source: generated
---

`GroupLogEntryDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One sealed entry returned in ascending `number` order inside `GroupLogResponseDto.items`.

**Status:** stable · **Since:** release 0.1.29 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `ciphertext_b64` (string, always present) — Base64-encoded AES-256-GCM ciphertext of the current sealed piece.
- `created_at_ms` (integer, always present) — Server-assigned creation timestamp in Unix milliseconds.
- `entry_nonce_b64` (string, always present) — Base64-encoded 16-byte entry nonce bound into the AEAD AAD and the device signature.
- `mls_epoch` (integer, always present) — PQ-MLS epoch of the current sealed piece (`nonce_b64` / `ciphertext_b64`).
- `nonce_b64` (string, always present) — Base64-encoded 12-byte AES-256-GCM nonce of the current sealed piece.
- `number` (integer, always present)
- `sealed_by_device_id` (string, always present) — Typed `dev_…` identifier of the device that last sealed this piece (the writer's device on initial add, updated on reseal or repair).
- `signed` ([`GroupLogSignedEnvelopeDto`](/api/schemas/group-log-signed-envelope-dto/), always present) — Original signed fields kept unchanged across epoch reseals.
- `text_digest_b64` (string, always present) — Base64-encoded 48-byte `SHA-384(salt || text)` digest verified against the decrypted text.
- `writer_agent_id` (string, always present) — Typed `agt_…` identifier of the entry's writer.
- `writer_device_id` (string, always present) — Typed `dev_…` identifier of the device whose signature is stored in `signed`.

## Used by

- Field of [`GroupLogResponseDto`](/api/schemas/group-log-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/GroupLogEntryDto`
- [REST API overview](/api/)
