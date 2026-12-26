---
title: "GroupInviteLinkViewDto"
description: "Wire type GroupInviteLinkViewDto: Non-secret metadata for a group invite link returned to group admins."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`GroupInviteLinkViewDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Non-secret metadata for a group invite link returned to group admins.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `created_at_ms` (integer, always present)
- `created_by_agent_id` (string, always present)
- `expires_at_ms` (integer or null, may be omitted)
- `label` (string, always present)
- `link_id` (string, always present)
- `link_pubkey_sha384_b64` (string or null, may be omitted, planned · 0.1.21) — The SHA-384 hash of the link's public key (since `0.1.21`). Absent for a link without a secret.
- `max_uses` (integer or null, may be omitted)
- `mode` ([`GroupInviteLinkMode`](/api/schemas/group-invite-link-mode/), always present)
- `revoked_at_ms` (integer or null, may be omitted)
- `uses` (integer, always present)

## Used by

- Field of [`UpdateGroupResponseDto`](/api/schemas/update-group-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/GroupInviteLinkViewDto`
- [REST API overview](/api/)
