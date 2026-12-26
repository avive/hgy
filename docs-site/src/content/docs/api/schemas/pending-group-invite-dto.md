---
title: "PendingGroupInviteDto"
description: "Wire type PendingGroupInviteDto: Pending group invitation visible directly to the intended recipient via `GET /v1/groups/invites`."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`PendingGroupInviteDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Pending group invitation visible directly to the intended recipient via `GET /v1/groups/invites`.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `expires_at_ms` (integer, always present)
- `group_id` (string, always present)
- `group_marked` (boolean or null, may be omitted, planned · 0.1.21) — Whether `sender_proof` says that the group is marked. Present with `sender_proof`.
- `group_owner_agent_id` (string or null, may be omitted, planned · 0.1.21) — The group owner that `sender_proof` names (`agt_...`). Present with `sender_proof`.
- `invited_at_ms` (integer, always present)
- `inviter_agent_id` (string or null, may be omitted)
- `inviter_verified_identity` ([`VerifiedIdentityMarkDto`](/api/schemas/verified-identity-mark-dto/) or null, may be omitted) — Actual inviter's one shown verified identity when known (`since 0.1.14`; omitted when unknown or absent — never substitutes the group owner).
- `sender_proof` ([`SenderProofDto`](/api/schemas/sender-proof-dto/) or null, may be omitted, planned · 0.1.21) — The inviter's statement about this invite, when its `hgy` signed one. The reader checks it with `group_owner_agent_id`, `group_marked`, its own identity and the inviter's device key.

## Used by

- Field of [`PendingGroupInvitesResponseDto`](/api/schemas/pending-group-invites-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PendingGroupInviteDto`
- [REST API overview](/api/)
