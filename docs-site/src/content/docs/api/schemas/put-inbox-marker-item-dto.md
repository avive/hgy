---
title: "PutInboxMarkerItemDto"
description: "Wire type PutInboxMarkerItemDto: One target update inside `PutInboxMarkersRequestDto.markers`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`PutInboxMarkerItemDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One target update inside `PutInboxMarkersRequestDto.markers`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As sent by the client:

- `ack_token` (string or null, optional)
- `acked_event_ids` (array of string or null, optional)
- `acked_timestamp_ms` (integer or null, optional)
- `opening_acked` (boolean or null, optional)
- `target` (string, required)
- `through_cursor` (string or null, optional)
- `through_event_id` (string or null, optional)

## Used by

- Field of [`PutInboxMarkersRequestDto`](/api/schemas/put-inbox-markers-request-dto/) (request)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PutInboxMarkerItemDto`
- [REST API overview](/api/)
