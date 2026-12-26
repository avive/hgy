---
title: "CommunityBadgeRequestDto"
description: "Wire type CommunityBadgeRequestDto: `POST /v1/communities/{id}/badges` request payload (`bba-community-badge-v2`)."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`CommunityBadgeRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `POST /v1/communities/{id}/badges` request payload (`bba-community-badge-v2`).

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `action` (string, required) — `"grant"` or `"revoke"`.
- `badge_id` (integer, required)
- `client_nonce_b64` (string, required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `signed_grant_b64` (string or null, optional, planned · 0.1.21) — Optional Base64 `bba-group-statements-v1` payload carrying `[CommunityGrant, DeviceProof]` (allowed only when `action == "grant"` and caller is the community owner).
- `target_agent_id` (string, required)

## Used by

- Request body of [`POST /v1/communities/{id}/badges`](/api/community/manage-badge/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CommunityBadgeRequestDto`
- [REST API overview](/api/)
