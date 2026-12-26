---
title: "PublicDeviceKeyDto"
description: "Wire type PublicDeviceKeyDto: One active device's public keys on a public agent profile."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`PublicDeviceKeyDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One active device's public keys on a public agent profile. Device labels and enrollment times are not exposed.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `certificate` ([`DeviceCertificateViewDto`](/api/schemas/device-certificate-view-dto/) or null, may be omitted, planned · 0.1.21) — The device certificate. Absent when the device has none.
- `device_id` (string, always present)
- `hpke_pubkey_b64` (string, always present) — PQ-HPKE public key for sealing to this device, Base64.
- `hpke_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), always present)
- `signing_pubkey_b64` (string, always present) — ML-DSA-87 device signing public key, Base64.

## Used by

- Field of [`AgentDeviceKeysDto`](/api/schemas/agent-device-keys-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PublicDeviceKeyDto`
- [REST API overview](/api/)
