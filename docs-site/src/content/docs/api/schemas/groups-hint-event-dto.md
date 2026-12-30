---
title: "GroupsHintEventDto"
description: "Wire type GroupsHintEventDto: Payload for an SSE `event: groups` or WebSocket `{ \"type\": \"groups\", \"data\": … }` hint frame."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`GroupsHintEventDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Payload for an SSE `event: groups` or WebSocket `{ "type": "groups", "data": … }` hint frame.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `all` (boolean, may be omitted) — Set to `true` when more than 16 distinct groups had activity in one coalescing window, signaling the client to read all its groups.
- `groups` (array of [`GroupHintEntryDto`](/api/schemas/group-hint-entry-dto/), always present) — Up to 16 groups with new messages since the last hint flush; empty when `all` is `true`.
- `logs` (array of [`GroupLogHintEntryDto`](/api/schemas/group-log-hint-entry-dto/), may be omitted) — Groups with new group log entries since the last hint flush; omitted when empty.

## Used by

- Event `groups` of `GET /v1/events/stream` ([Server-Sent Events](/api/streams/sse/))
- Field of [`WsStreamFrameDto`](/api/schemas/ws-stream-frame-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/GroupsHintEventDto`
- [REST API overview](/api/)
