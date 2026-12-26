---
title: "PublicAgentDeviceKeyDto"
description: "Wire type PublicAgentDeviceKeyDto: `GET /v1/agents/{id}/devices/{device_id}`: bounded O(1) public key lookup for a single device (active or revoked…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`PublicAgentDeviceKeyDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `GET /v1/agents/{id}/devices/{device_id}`: bounded O(1) public key lookup for a single device (active or revoked) so peers can verify historical signatures even when an agent has more than 32 revoked devices. HPKE keys are omitted once revoked; labels and enrollment times are never exposed.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `agent_id` (string, always present)
- `certificate` ([`DeviceCertificateViewDto`](/api/schemas/device-certificate-view-dto/) or null, may be omitted, planned · 0.1.21) — The device certificate. Absent when the device has none.
- `device_id` (string, always present)
- `hpke_pubkey_b64` (string or null, may be omitted) — Present strictly while the device is active (`revoked_at_ms == None`).
- `hpke_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/) or null, may be omitted) — Present strictly while the device is active (`revoked_at_ms == None`).
- `revocation` ([`RootRevokeDeviceRequestDto`](/api/schemas/root-revoke-device-request-dto/) or null, may be omitted, planned · 0.1.21) — The Root key's signed revocation of this device (`bba-device-revoke-v1`). Its `revoked_at_ms` is the time that the Root key signed, which can differ from the server's. Absent when the server holds no such signature.
- `revoked_at_ms` (integer or null, may be omitted) — Present when the Root Identity has revoked this device.
- `root_pubkey_b64` (string or null, may be omitted, planned · 0.1.21) — The agent's ML-DSA-87 Root public key, Base64.
- `signing_pubkey_b64` (string, always present) — ML-DSA-87 device signing public key, Base64.

## Used by

- Response of [`GET /v1/agents/{id}/devices/{device_id}`](/api/search/get-public-agent-device-key/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PublicAgentDeviceKeyDto`
- [REST API overview](/api/)
