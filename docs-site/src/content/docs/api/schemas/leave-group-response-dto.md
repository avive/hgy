---
title: "LeaveGroupResponseDto"
description: "Wire type LeaveGroupResponseDto: `POST /v1/groups/{id}/leave`."
kind: schema
status: stable
since: "release 0.1.19"
source: generated
---

`LeaveGroupResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `POST /v1/groups/{id}/leave`.

**Status:** stable · **Since:** release 0.1.19 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `already_left` (boolean, always present) — `true` when the caller had already left and nothing changed.
- `closed` (boolean, always present) — `true` when the caller was the owner and only member, so the group was deleted.
- `group_id` (string, always present)
- `keys_removed` (boolean, always present) — `false` while the caller's devices still hold a group key that the group owner or an admin has to remove.
- `member_count` (integer, always present) — Members that remain in the group.
- `membership_rev` (integer, always present) — The caller's membership revision after leaving; `0` when the group was closed.

## Used by

- Response of [`POST /v1/groups/{id}/leave`](/api/groups/leave/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/LeaveGroupResponseDto`
- [REST API overview](/api/)
