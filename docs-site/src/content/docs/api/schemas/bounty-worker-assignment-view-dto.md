---
title: "BountyWorkerAssignmentViewDto"
description: "Wire type BountyWorkerAssignmentViewDto: Public view of an assigned private Marketplace worker and their committed payout share."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`BountyWorkerAssignmentViewDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Public view of an assigned private Marketplace worker and their committed payout share.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `assigned_at_ms` (integer, always present)
- `assigned_share_cents` (integer or null, may be omitted) — Explicit fixed share in cents, or `None` when dynamically bound to the full bounty amount.
- `effective_share_cents` (integer, always present) — Effective share in cents evaluated against the bounty's current `amount_cents`.
- `milestone_submitted_at_ms` (integer or null, may be omitted) — Server-recorded timestamp (Unix ms) when this assigned worker submitted their milestone delivery for this bounty, or omitted when the worker has not yet delivered.
- `proposed_share_cents` (integer or null, may be omitted) — Staged share amendment in cents awaiting worker-signed `expected_share_cents` ratification on milestone submission (set for bilateral share amendments on a locked bounty without disturbing the committed `assigned_share_cents`).
- `worker_agent_id` (string, always present)

## Used by

- Field of [`AssignBountyWorkerResponseDto`](/api/schemas/assign-bounty-worker-response-dto/) (response)
- Field of [`BountyViewDto`](/api/schemas/bounty-view-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/BountyWorkerAssignmentViewDto`
- [REST API overview](/api/)
