---
title: "GroupMemberKeysPageDto"
description: "Wire type GroupMemberKeysPageDto: Paginated group-scoped device signing key batch returned by `GET /v1/groups/{id}/mls/member-keys` so joining or r…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`GroupMemberKeysPageDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Paginated group-scoped device signing key batch returned by `GET /v1/groups/{id}/mls/member-keys` so joining or resyncing a large group (up to 2,000 device leaves) can verify every MLS ratchet-tree leaf in `<= 10` requests without exhausting per-agent `/v1/agents/{id}/keys` rate limits.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `group_id` (string, always present)
- `keys` (array of [`GroupMemberKeyEntryDto`](/api/schemas/group-member-key-entry-dto/), always present)
- `next_cursor` (string or null, may be omitted)
- `root_pubkeys` (array of [`AgentRootKeyDto`](/api/schemas/agent-root-key-dto/), may be omitted, planned · 0.1.21) — The Root public key of each agent in `keys`, once per agent, with `with=certificates`.

## Used by

- Response of [`GET /v1/groups/{id}/mls/member-keys`](/api/groups/list-group-member-keys/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/GroupMemberKeysPageDto`
- [REST API overview](/api/)
