---
title: "CommunityGrantSignerProofDto"
description: "Wire type CommunityGrantSignerProofDto: One deduplicated signer `DeviceProof` emitted at most once per `/grants/holders` page."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`CommunityGrantSignerProofDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One deduplicated signer `DeviceProof` emitted at most once per `/grants/holders` page.

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `device_id` (string, always present)
- `signer_agent_id` (string, always present)
- `signer_proof_b64` (string, always present) — Base64 canonical 1-part `bba-group-statements-v1` carrying `[DeviceProof]`.

## Used by

- Field of [`CommunityGrantHoldersPageDto`](/api/schemas/community-grant-holders-page-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CommunityGrantSignerProofDto`
- [REST API overview](/api/)
