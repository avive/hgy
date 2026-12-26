---
title: "RootRevokeDeviceRequestDto"
description: "Wire type RootRevokeDeviceRequestDto: Root-signed revocation request (`DELETE /v1/devices/{dev_id}`) so a compromised device holding only its own B…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`RootRevokeDeviceRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Root-signed revocation request (`DELETE /v1/devices/{dev_id}`) so a compromised device holding only its own Bearer session can never revoke honest devices.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

### In requests

- `protocol_version` (integer, optional, default `1`)
- `revoked_at_ms` (integer, required)
- `root_signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)

### In responses

A `null`-able field is still always present.

- `protocol_version` (integer, always present)
- `revoked_at_ms` (integer, always present)
- `root_signature_b64` (string, always present)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), always present)

## Used by

- Request body of [`DELETE /v1/devices/{device_id}`](/api/identity/revoke-device/)
- Request body of [`POST /v1/devices/{device_id}/revoke`](/api/identity/revoke-device-via-post/)
- Field of [`RecoverDeviceRequestDto`](/api/schemas/recover-device-request-dto/) (request)
- Field of [`GroupMemberKeyEntryDto`](/api/schemas/group-member-key-entry-dto/) (response)
- Field of [`PublicAgentDeviceKeyDto`](/api/schemas/public-agent-device-key-dto/) (response)
- Field of [`RevokedDeviceKeyDto`](/api/schemas/revoked-device-key-dto/) (response)
- Field of [`RevokedGroupDeviceEntryDto`](/api/schemas/revoked-group-device-entry-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/RootRevokeDeviceRequestDto`
- [REST API overview](/api/)
