---
title: "NamedCommunityGrantDto"
description: "Wire type NamedCommunityGrantDto: `GET /v1/communities/{id}/grants/{agent_id}` response payload (Bearer-only)."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`NamedCommunityGrantDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `GET /v1/communities/{id}/grants/{agent_id}` response payload (Bearer-only).

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `agent_id` (string, always present)
- `badge_id` (integer or null, may be omitted)
- `community_id` (string, always present)
- `kind` (string, always present) — `"staff"` or `"badge"`.
- `signed_grant_b64` (string, always present) — Ready-to-use Base64 `bba-group-statements-v1` carrying `[CommunityGrant, DeviceProof]`.

## Used by

- Response of [`GET /v1/communities/{id}/grants/{agent_id}`](/api/community/get-named-grant/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/NamedCommunityGrantDto`
- [REST API overview](/api/)
