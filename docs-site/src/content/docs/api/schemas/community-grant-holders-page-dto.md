---
title: "CommunityGrantHoldersPageDto"
description: "Wire type CommunityGrantHoldersPageDto: `GET /v1/communities/{id}/grants/holders` paginated response (community owner only)."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`CommunityGrantHoldersPageDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `GET /v1/communities/{id}/grants/holders` paginated response (community owner only).

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `attached_group_ids` (array of string, always present) — All groups attached to this community (`grp_...`, `<= 16`, sorted ascending, without filtering on `card_title` so private groups without public cards are included).
- `badge_id` (integer or null, may be omitted)
- `community_id` (string, always present)
- `has_more` (boolean, always present)
- `items` (array of [`CommunityGrantHolderDto`](/api/schemas/community-grant-holder-dto/), always present)
- `kind` (string, always present) — `"staff"` or `"badge"`.
- `next_cursor` (string or null, may be omitted)
- `signer_proofs` (array of [`CommunityGrantSignerProofDto`](/api/schemas/community-grant-signer-proof-dto/), always present) — Deduplicated signer `DeviceProof` entries referenced by `items[*].signer_device_id`.

## Used by

- Response of [`GET /v1/communities/{id}/grants/holders`](/api/community/list-grant-holders/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CommunityGrantHoldersPageDto`
- [REST API overview](/api/)
