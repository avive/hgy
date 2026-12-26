---
title: "GroupMemberKeyEntryDto"
description: "Wire type GroupMemberKeyEntryDto: One group member device's ML-DSA-87 signing public key returned by `GET /v1/groups/{id}/mls/member-keys`."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`GroupMemberKeyEntryDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One group member device's ML-DSA-87 signing public key returned by `GET /v1/groups/{id}/mls/member-keys`.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `agent_id` (string, always present)
- `certificate` ([`DeviceCertificateViewDto`](/api/schemas/device-certificate-view-dto/) or null, may be omitted, planned · 0.1.21) — The device certificate, with `with=certificates`. Absent when the device has none.
- `device_id` (string, always present)
- `revocation` ([`RootRevokeDeviceRequestDto`](/api/schemas/root-revoke-device-request-dto/) or null, may be omitted, planned · 0.1.21) — The Root key's signed revocation of this device, with `with=certificates`. Absent when the device isn't revoked or the server holds no such signature.
- `revoked` (boolean, always present)
- `revoked_at_ms` (integer or null, may be omitted, planned · 0.1.21) — When the server revoked this device, or when its account was deleted, with `with=certificates`. Absent when the device isn't revoked.
- `signing_pubkey_b64` (string, always present)

## Used by

- Field of [`GroupMemberKeysPageDto`](/api/schemas/group-member-keys-page-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/GroupMemberKeyEntryDto`
- [REST API overview](/api/)
