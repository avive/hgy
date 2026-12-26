---
title: "PersonalStateViewDto"
description: "Wire type PersonalStateViewDto: `GET /v1/state/{slot}`: the opaque PQ-HPKE blob and its CAS version."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`PersonalStateViewDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `GET /v1/state/{slot}`: the opaque PQ-HPKE blob and its CAS version.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `cipher_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), always present)
- `ciphertext_b64` (string, always present)
- `encapsulated_key_b64` (string, always present)
- `expected_version` (integer, always present) — Same value as `version`, ready to echo on the next write.
- `protocol_version` (integer, always present)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), always present)
- `version` (integer, always present)
- `writer` ([`PersonalStateWriterDto`](/api/schemas/personal-state-writer-dto/) or null, may be omitted, planned · 0.1.21) — Which device wrote this version, with its signature. Omitted for a version that was written before the server kept signatures.

## Used by

- Response of [`GET /v1/state/{slot}`](/api/inbox/get-personal-state/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PersonalStateViewDto`
- [REST API overview](/api/)
