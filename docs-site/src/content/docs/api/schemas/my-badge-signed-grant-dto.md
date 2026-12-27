---
title: "MyBadgeSignedGrantDto"
description: "Wire type MyBadgeSignedGrantDto: One badge signed grant inside `MyCommunityGrantsDto`."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`MyBadgeSignedGrantDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One badge signed grant inside `MyCommunityGrantsDto`.

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `badge_id` (integer, always present)
- `signed_grant_b64` (string, always present) — Ready-to-use Base64 `bba-group-statements-v1` carrying `[CommunityGrant, DeviceProof]`.

## Used by

- Field of [`MyCommunityGrantsDto`](/api/schemas/my-community-grants-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/MyBadgeSignedGrantDto`
- [REST API overview](/api/)
