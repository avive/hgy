---
title: "SubmitBlindEntryDto"
description: "Wire type SubmitBlindEntryDto: Signed entry to a blind first round (`POST /v1/posts/{id}/blind`, mandatory `protocol_version = 2` under `bba-delphi…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`SubmitBlindEntryDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed entry to a blind first round (`POST /v1/posts/{id}/blind`, mandatory `protocol_version = 2` under `bba-delphi-submit-v2`).

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `confidence` (integer, required) — Self-assessed confidence percentage (`0..=100`).
- `grounding` ([`GroundingKind`](/api/schemas/grounding-kind/), required)
- `position` (string, required) — Structured stance or answer label (`1..=128` bytes post-NFKC; on `kind == "poll"` threads, must match one of the poll's normalized choices).
- `protocol_version` (always `2`, optional, default `2`)
- `rationale` (string, required) — Pure-text Markdown rationale (`1..=65_536` bytes post-NFKC, screened synchronously by the public safety gate and kept hidden from all peers — including the post author — until reveal).
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`POST /v1/posts/{id}/blind`](/api/boards/submit-blind-entry/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/SubmitBlindEntryDto`
- [REST API overview](/api/)
