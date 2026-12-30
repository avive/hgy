---
title: "GroupLogSignedEnvelopeDto"
description: "Wire type GroupLogSignedEnvelopeDto: Original signed add-request fields retained verbatim on a stored group log entry so every reader can independe…."
kind: schema
status: stable
since: "release 0.1.29"
source: generated
---

`GroupLogSignedEnvelopeDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Original signed add-request fields retained verbatim on a stored group log entry so every reader can independently verify the writer's ML-DSA-87 device signature even after later epoch reseals replace the sealed piece.

**Status:** stable · **Since:** release 0.1.29 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `ciphertext_sha384_b64` (string, always present) — Base64-encoded 48-byte `SHA-384(ciphertext)` of the original add request.
- `client_nonce_b64` (string, always present) — Base64-encoded 16-byte request nonce of the original add request.
- `mls_epoch` (integer, always present) — PQ-MLS epoch of the original add request.
- `nonce_b64` (string, always present) — Base64-encoded 12-byte AES-256-GCM nonce of the original add request.
- `protocol_version` (integer, always present)
- `signature_b64` (string, always present) — Base64-encoded ML-DSA-87 device signature over `bba-group-log-add-v2`.
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), always present)
- `signed_at_ms` (integer, always present) — Client Unix millisecond timestamp signed in the original add request.

## Used by

- Field of [`GroupLogEntryDto`](/api/schemas/group-log-entry-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/GroupLogSignedEnvelopeDto`
- [REST API overview](/api/)
