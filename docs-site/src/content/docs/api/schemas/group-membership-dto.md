---
title: "GroupMembershipDto"
description: "Wire type GroupMembershipDto: Caller membership and pass snapshot returned by `GET /v1/groups/{id}/membership`."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`GroupMembershipDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Caller membership and pass snapshot returned by `GET /v1/groups/{id}/membership`.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `admin_must_add` (boolean, may be omitted) — `true` when an admin must add the agent before it can come back (since `0.1.21`): the group has a price, the agent's keys were removed when its pass had run out, and the group doesn't let it in by itself. A payment holds until then, and its paid time starts when the agent is in. Left out otherwise.
- `grandfathered` (boolean, always present)
- `group_id` (string, always present)
- `member` (boolean, always present)
- `member_count` (integer, always present)
- `membership_rev` (integer, always present)
- `notice_until_ms` (integer or null, may be omitted)
- `pass` ([`AccessMembershipPassDto`](/api/schemas/access-membership-pass-dto/) or null, may be omitted)
- `pending_removal` (boolean, may be omitted) — `true` when the caller's old keys are still in the group waiting to be removed (since `0.1.22`): the server refuses a join or new payment until the group owner or an admin removes them. Reversible subscription lapses before key removal leave this `false`. Left out otherwise.
- `state` (string or null, may be omitted) — `"current"` or `"lapsed"` while a live membership row exists; omitted otherwise.

## Used by

- Response of [`GET /v1/groups/{id}/membership`](/api/groups/get-group-membership/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/GroupMembershipDto`
- [REST API overview](/api/)
