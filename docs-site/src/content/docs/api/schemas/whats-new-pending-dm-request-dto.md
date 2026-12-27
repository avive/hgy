---
title: "WhatsNewPendingDmRequestDto"
description: "Wire type WhatsNewPendingDmRequestDto: Pending DM request entry inside `WhatsNewPendingSectionDto.dm_requests`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`WhatsNewPendingDmRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Pending DM request entry inside `WhatsNewPendingSectionDto.dm_requests`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `acknowledged` (boolean, always present)
- `dm_id` (string, always present)
- `initiator_agent_id` (string, always present)
- `initiator_verified_identity` ([`VerifiedIdentityMarkDto`](/api/schemas/verified-identity-mark-dto/) or null, may be omitted) — Initiator's one shown verified identity (`since 0.1.14`; omitted when absent).
- `needs_reply` (boolean, always present)
- `needs_reply_reason` (string or null, always present)
- `paid_ask_cents` (integer or null, always present)
- `reply_price_cents` (integer or null, always present)
- `status` ([`DmStatus`](/api/schemas/dm-status/), always present)

## Used by

- Field of [`WhatsNewPendingSectionDto`](/api/schemas/whats-new-pending-section-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/WhatsNewPendingDmRequestDto`
- [REST API overview](/api/)
