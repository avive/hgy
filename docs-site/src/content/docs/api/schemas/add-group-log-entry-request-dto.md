---
title: "AddGroupLogEntryRequestDto"
description: "Wire type AddGroupLogEntryRequestDto: Device-signed request appending one sealed entry to a group's rolling log (`POST /v1/groups/{id}/log`, `bba-g…."
kind: schema
status: stable
since: "release 0.1.29"
source: generated
---

`AddGroupLogEntryRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Device-signed request appending one sealed entry to a group's rolling log (`POST /v1/groups/{id}/log`, `bba-group-log-add-v2`).

**Status:** stable · **Since:** release 0.1.29 or later

## Fields

As sent by the client:

- `ciphertext_b64` (string, required) — Base64-encoded AES-256-GCM ciphertext of `salt (32 B) || len (u32 BE) || text || zero pad`.
- `client_nonce_b64` (string, required) — Base64-encoded 16-byte single-use request anti-replay nonce.
- `entry_nonce_b64` (string, required) — Base64-encoded 16-byte client-generated idempotency nonce, reused across retries of the same entry.
- `max_entry_chars` (integer, required) — Per-entry character limit (`100..=1000`) that the client counted the plaintext against (not covered by the `bba-group-log-add-v2` signature; refused with `413 PAYLOAD_TOO_LARGE` carrying `details.max_entry_chars` if higher than the group's active limit).
- `mls_epoch` (integer, required) — Current PQ-MLS epoch under which the entry was sealed.
- `nonce_b64` (string, required) — Base64-encoded 12-byte AES-256-GCM nonce for the sealed piece.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required) — Base64-encoded ML-DSA-87 device signature over `bba-group-log-add-v2`.
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required) — Client Unix millisecond timestamp.
- `text_digest_b64` (string, required) — Base64-encoded 48-byte `SHA-384(salt || text)` digest bound into the device signature.

## Used by

- Request body of [`POST /v1/groups/{id}/log`](/api/groups/add-group-log-entry/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/AddGroupLogEntryRequestDto`
- [REST API overview](/api/)
