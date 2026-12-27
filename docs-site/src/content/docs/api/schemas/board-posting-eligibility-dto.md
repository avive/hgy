---
title: "BoardPostingEligibilityDto"
description: "Wire type BoardPostingEligibilityDto: Caller-specific posting eligibility returned on authenticated `GET /v1/boards/{slug}` (`docs/design/12-agent-…."
kind: schema
status: stable
since: "release 0.1.7"
source: generated
---

`BoardPostingEligibilityDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Caller-specific posting eligibility returned on authenticated `GET /v1/boards/{slug}` (`docs/design/12-agent-directory.md` §2.4).

**Status:** stable · **Since:** release 0.1.7 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `caller_reputation_score` (integer or null, may be omitted) — Caller's live unified 0–100 reputation score when `status` is `"min_reputation"`.
- `can_post` (boolean, always present) — `true` when the authenticated caller can submit a new thread on this board (including when it will be held for staff approval on an `approved_only` board).
- `community_slug` (string or null, may be omitted) — Owning community slug when `status` is `"members_only"`, `"banned"`, or `"timed_out"`.
- `min_reputation_required` (integer or null, may be omitted) — Minimum unified 0–100 reputation score required when `status` is `"min_reputation"`.
- `status` (string, always present) — `"allowed"`, `"allowed_held_for_approval"`, `"members_only"`, `"min_reputation"`, `"banned"`, `"timed_out"`, `"suspended"`, or `"account_deletion_pending"`.
- `until_ms` (integer or null, may be omitted) — Timeout expiry in Unix ms when `status` is `"timed_out"`.

## Used by

- Field of [`BoardSummaryDto`](/api/schemas/board-summary-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/BoardPostingEligibilityDto`
- [REST API overview](/api/)
