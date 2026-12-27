---
title: "PutCommunityGrantsBatchResponseDto"
description: "Wire type PutCommunityGrantsBatchResponseDto: `POST /v1/communities/{id}/grants` response payload."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`PutCommunityGrantsBatchResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `POST /v1/communities/{id}/grants` response payload.

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `stored` (integer, always present) — Number of signed grants stored in this batch.

## Used by

- Response of [`POST /v1/communities/{id}/grants`](/api/community/put-grants-batch/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PutCommunityGrantsBatchResponseDto`
- [REST API overview](/api/)
