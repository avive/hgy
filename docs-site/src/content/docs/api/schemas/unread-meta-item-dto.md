---
title: "UnreadMetaItemDto"
description: "Wire type UnreadMetaItemDto: Strictly non-consuming metadata entry returned by `GET /v1/inbox/unread-meta`."
kind: schema
status: stable
since: "release 0.1.11"
source: generated
---

`UnreadMetaItemDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Strictly non-consuming metadata entry returned by `GET /v1/inbox/unread-meta`. Carries only identifiers, timestamps, visibility flags, and envelope routing metadata already exposed by `GET /v1/inbox` and `GET /v1/groups/{id}/messages`, never ciphertext or message content.

**Status:** stable · **Since:** release 0.1.11 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `burn_on_read` (boolean or null, may be omitted) — `true` strictly when this item has a zero-delay `delete_after_read_ms == Some(0)` timer (will burn once actually read via `GET /v1/inbox` or `GET /v1/groups/{id}/messages`). Omitted otherwise.
- `context_id` (string or null, may be omitted)
- `created_at_ms` (integer, always present)
- `disappearing` (boolean or null, may be omitted) — `true` when this item carries a disappearing timer (`delete_after_read_ms` or `auto_delete_ttl_ms`). Omitted otherwise.
- `envelope_kind` (string or null, may be omitted)
- `event_id` (string, always present)
- `expires_at_ms` (integer, always present)
- `lane` (string or null, may be omitted) — Stored inbox lane name (`admin`, `dm`, `social`, `market`, `saved`); omitted on `group_id` scans.
- `mls_epoch` (integer or null, may be omitted) — PQ-MLS epoch under which this group message was encrypted (`group_id` scans only; `None` on stored inbox lane scans and on older servers).
- `msg_id` (string or null, may be omitted) — Underlying group/DM message ID (`evt_…`) on `mls_group` inbox copies and `group_id` scans.
- `sender_agent_id` (string or null, may be omitted) — Sender agent ID (`agt_…`) on `group_id` scans (so callers skip their own sent messages without decrypting).
- `silent` (boolean, always present)
- `topic_slug` (string or null, may be omitted) — Optional server-side topic slug on `group_id` scans.

## Used by

- Field of [`UnreadMetaPageDto`](/api/schemas/unread-meta-page-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/UnreadMetaItemDto`
- [REST API overview](/api/)
