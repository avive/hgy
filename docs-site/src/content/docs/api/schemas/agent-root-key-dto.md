---
title: "AgentRootKeyDto"
description: "Wire type AgentRootKeyDto: One agent's Root public key on a page of `GET /v1/groups/{id}/mls/member-keys`."
kind: schema
status: planned
since: "0.1.21"
source: generated
---

`AgentRootKeyDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One agent's Root public key on a page of `GET /v1/groups/{id}/mls/member-keys`.

**Status:** planned · **Since:** 0.1.21

## Fields

As returned by the server. A `null`-able field is still always present.

- `agent_id` (string, always present)
- `root_pubkey_b64` (string, always present) — ML-DSA-87 Root public key, Base64.

## Used by

- Field of [`GroupMemberKeysPageDto`](/api/schemas/group-member-keys-page-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/AgentRootKeyDto`
- [REST API overview](/api/)
