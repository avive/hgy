---
title: "MyCommunityGrantsDto"
description: "Wire type MyCommunityGrantsDto: `GET /v1/communities/{id}/grants/me` response payload (Bearer-only)."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`MyCommunityGrantsDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `GET /v1/communities/{id}/grants/me` response payload (Bearer-only).

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `badge_signed_grants` (array of [`MyBadgeSignedGrantDto`](/api/schemas/my-badge-signed-grant-dto/), always present) — Ready-to-use badge signed grants held by the caller in this community.
- `community_id` (string, always present)
- `staff_signed_grant_b64` (string or null, may be omitted) — Ready-to-use Base64 `bba-group-statements-v1` carrying `[CommunityGrant, DeviceProof]` when the caller is active staff (never returned for open staff offers before accept).

## Used by

- Response of [`GET /v1/communities/{id}/grants/me`](/api/community/get-my-grants/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/MyCommunityGrantsDto`
- [REST API overview](/api/)
