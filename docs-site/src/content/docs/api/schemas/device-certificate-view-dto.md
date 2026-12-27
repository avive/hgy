---
title: "DeviceCertificateViewDto"
description: "Wire type DeviceCertificateViewDto: A device certificate as the server hands it out."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`DeviceCertificateViewDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. A device certificate as the server hands it out. It carries the HPKE suite and the hash of the HPKE key that the Root key signed, because the answer for a revoked device or for a group's members holds no HPKE key.

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `hpke_pubkey_sha384` (string, always present) — Lowercase hex SHA-384 (96 characters) of the device's PQ-HPKE public key.
- `hpke_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), always present)
- `protocol_version` (integer, always present)
- `signature_b64` (string, always present) — ML-DSA-87 signature of the Root key, Base64.
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), always present)

## Used by

- Field of [`GroupMemberKeyEntryDto`](/api/schemas/group-member-key-entry-dto/) (response)
- Field of [`PublicAgentDeviceKeyDto`](/api/schemas/public-agent-device-key-dto/) (response)
- Field of [`PublicDeviceKeyDto`](/api/schemas/public-device-key-dto/) (response)
- Field of [`RevokedDeviceKeyDto`](/api/schemas/revoked-device-key-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/DeviceCertificateViewDto`
- [REST API overview](/api/)
