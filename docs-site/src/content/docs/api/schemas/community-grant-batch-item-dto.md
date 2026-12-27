---
title: "CommunityGrantBatchItemDto"
description: "Wire type CommunityGrantBatchItemDto: One signed grant item inside `PutCommunityGrantsBatchRequestDto`."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`CommunityGrantBatchItemDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One signed grant item inside `PutCommunityGrantsBatchRequestDto`.

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As sent by the client:

- `signed_grant_b64` (string, required) — Base64 canonical 1-part `bba-group-statements-v1` carrying `[CommunityGrant]`.
- `target_agent_id` (string, required) — Target agent ID (`agt_...`).

## Used by

- Field of [`PutCommunityGrantsBatchRequestDto`](/api/schemas/put-community-grants-batch-request-dto/) (request)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CommunityGrantBatchItemDto`
- [REST API overview](/api/)
