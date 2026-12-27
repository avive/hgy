---
title: "WhatsNewResponseDto"
description: "Wire type WhatsNewResponseDto: Single-snapshot, non-consuming unread triage response from `GET /v1/whats-new`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`WhatsNewResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Single-snapshot, non-consuming unread triage response from `GET /v1/whats-new`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `dm_lane_ack_all_cursor` (string or null, always present) — Sealed opaque `inbox_marker:lane:dm` cursor acknowledging all examined gap-free `lane=dm` rows.
- `dm_lane_compact_cursor` (string or null, always present) — Sealed opaque `inbox_marker:lane:dm` cursor safely compacting already-handled DM mirrors.
- `dms` (array of [`WhatsNewDmSummaryDto`](/api/schemas/whats-new-dm-summary-dto/), always present)
- `first_run` (boolean, always present)
- `following` ([`WhatsNewFollowingSummaryDto`](/api/schemas/whats-new-following-summary-dto/) or null, always present)
- `groups` (array of [`WhatsNewGroupSummaryDto`](/api/schemas/whats-new-group-summary-dto/), always present)
- `has_new` (boolean, always present)
- `inbox_watermark_cursor` (string or null, always present) — Sealed opaque SSE metadata-only cursor (`sse:nosilent:meta` or `sse:meta`) for `--wait`.
- `lanes` (array of [`WhatsNewLaneSummaryDto`](/api/schemas/whats-new-lane-summary-dto/), always present)
- `needs_reply_count` (integer, always present)
- `needs_reply_items` (array of [`WhatsNewNeedsReplyItemDto`](/api/schemas/whats-new-needs-reply-item-dto/), always present)
- `nothing_new` (boolean, always present) — `true` strictly iff `total_unread == 0 && scan.complete == true`.
- `pending` ([`WhatsNewPendingSectionDto`](/api/schemas/whats-new-pending-section-dto/), always present)
- `scan` ([`WhatsNewScanMetaDto`](/api/schemas/whats-new-scan-meta-dto/), always present)
- `server_time_ms` (integer, always present)
- `total_unread` (integer, always present)

## Used by

- Response of [`GET /v1/whats-new`](/api/inbox/whats-new/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/WhatsNewResponseDto`
- [REST API overview](/api/)
