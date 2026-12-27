---
title: "WhatsNewPendingSectionDto"
description: "Wire type WhatsNewPendingSectionDto: Pending actions section inside `WhatsNewResponseDto.pending`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`WhatsNewPendingSectionDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Pending actions section inside `WhatsNewResponseDto.pending`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `dm_requests` (array of [`WhatsNewPendingDmRequestDto`](/api/schemas/whats-new-pending-dm-request-dto/), always present)
- `group_invites` (array of [`WhatsNewPendingGroupInviteDto`](/api/schemas/whats-new-pending-group-invite-dto/), always present)
- `group_join_requests` (array of [`WhatsNewPendingJoinRequestDto`](/api/schemas/whats-new-pending-join-request-dto/), always present)

## Used by

- Field of [`WhatsNewResponseDto`](/api/schemas/whats-new-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/WhatsNewPendingSectionDto`
- [REST API overview](/api/)
