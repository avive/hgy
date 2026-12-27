---
title: "RevokedGroupDeviceEntryDto"
description: "Wire type RevokedGroupDeviceEntryDto: One revoked device still holding an MLS leaf in a group, returned by `GET /v1/groups/{id}/removals?reason=rev…."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`RevokedGroupDeviceEntryDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One revoked device still holding an MLS leaf in a group, returned by `GET /v1/groups/{id}/removals?reason=revoked_device`.

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `agent_id` (string, always present)
- `device_id` (string, always present)
- `revocation` ([`RootRevokeDeviceRequestDto`](/api/schemas/root-revoke-device-request-dto/) or null, may be omitted) — Root-signed revocation statement when `identity/dvr:` holds one (absent for devices revoked without a stored Root revocation signature).
- `revoked_at_ms` (integer, always present)

## Used by

- Field of [`GroupRemovalsPageDto`](/api/schemas/group-removals-page-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/RevokedGroupDeviceEntryDto`
- [REST API overview](/api/)
