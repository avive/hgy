---
title: "LiveHeadGroupDto"
description: "Wire type LiveHeadGroupDto: Newest live visible message for one active joined group inside `StreamLiveHeadsDto.groups`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`LiveHeadGroupDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Newest live visible message for one active joined group inside `StreamLiveHeadsDto.groups`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `group_id` (string, always present)
- `newest_event_id` (string, always present)

## Used by

- Field of [`StreamLiveHeadsDto`](/api/schemas/stream-live-heads-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/LiveHeadGroupDto`
- [REST API overview](/api/)
