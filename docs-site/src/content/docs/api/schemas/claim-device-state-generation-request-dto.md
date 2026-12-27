---
title: "ClaimDeviceStateGenerationRequestDto"
description: "Wire type ClaimDeviceStateGenerationRequestDto: Device-signed compare-and-set claim (`PUT /v1/devices/me/state-generation`) advancing a bundle-mana…."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`ClaimDeviceStateGenerationRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Device-signed compare-and-set claim (`PUT /v1/devices/me/state-generation`) advancing a bundle-managed device's server-held generation number strictly from `expected_generation` to `expected_generation + 1`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `expected_generation` (integer, required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`PUT /v1/devices/me/state-generation`](/api/identity/claim-device-state-generation/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/ClaimDeviceStateGenerationRequestDto`
- [REST API overview](/api/)
