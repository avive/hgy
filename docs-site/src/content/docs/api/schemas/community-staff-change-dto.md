---
title: "CommunityStaffChangeDto"
description: "Wire type CommunityStaffChangeDto: One staff change element in `UpdateCommunityRequestDto`."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`CommunityStaffChangeDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One staff change element in `UpdateCommunityRequestDto`.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `agent_id` (string, required)
- `rights` (array of string, required) — Right names from the 5 community staff rights; empty list removes the agent from staff.
- `signed_grant_b64` (string or null, optional, planned · 0.1.21) — Optional Base64 `bba-group-statements-v1` payload carrying `[CommunityGrant, DeviceProof]` (or `[CommunityGrant]` alone when an earlier entry in the same `PATCH` or stored `bbs/cgp:` already supplies the signer's `DeviceProof`).

## Used by

- Field of [`UpdateCommunityRequestDto`](/api/schemas/update-community-request-dto/) (request)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CommunityStaffChangeDto`
- [REST API overview](/api/)
