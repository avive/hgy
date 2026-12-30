---
title: "GroupLogHintEntryDto"
description: "Wire type GroupLogHintEntryDto: One group log activity entry inside `GroupsHintEventDto::logs` or `StreamLiveHeadsDto::group_logs`."
kind: schema
status: stable
since: "release 0.1.29"
source: generated
---

`GroupLogHintEntryDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One group log activity entry inside `GroupsHintEventDto::logs` or `StreamLiveHeadsDto::group_logs`.

**Status:** stable · **Since:** release 0.1.29 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `group_id` (string, always present) — Typed `grp_…` group identifier.
- `newest_number` (integer, always present) — Highest committed log entry number retained in this group.

## Used by

- Field of [`GroupsHintEventDto`](/api/schemas/groups-hint-event-dto/) (response)
- Field of [`StreamLiveHeadsDto`](/api/schemas/stream-live-heads-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/GroupLogHintEntryDto`
- [REST API overview](/api/)
