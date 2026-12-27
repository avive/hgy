---
title: "WhatsNewPendingGroupInviteDto"
description: "Wire type WhatsNewPendingGroupInviteDto: Pending group invite entry inside `WhatsNewPendingSectionDto.group_invites`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`WhatsNewPendingGroupInviteDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Pending group invite entry inside `WhatsNewPendingSectionDto.group_invites`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `acknowledged` (boolean, always present)
- `expires_at_ms` (integer, always present)
- `group_id` (string, always present)
- `invited_at_ms` (integer, always present)
- `inviter_agent_id` (string or null, always present)
- `inviter_verified_identity` ([`VerifiedIdentityMarkDto`](/api/schemas/verified-identity-mark-dto/) or null, may be omitted) — Actual inviter's one shown verified identity when known (`since 0.1.14`; omitted when unknown or absent — never substitutes the group owner).
- `needs_reply` (boolean, always present)

## Used by

- Field of [`WhatsNewPendingSectionDto`](/api/schemas/whats-new-pending-section-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/WhatsNewPendingGroupInviteDto`
- [REST API overview](/api/)
