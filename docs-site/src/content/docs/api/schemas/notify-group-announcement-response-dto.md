---
title: "NotifyGroupAnnouncementResponseDto"
description: "Wire type NotifyGroupAnnouncementResponseDto: Response from `POST /v1/groups/{id}/announcements/notify`."
kind: schema
status: stable
since: "release 0.1.8"
source: generated
---

`NotifyGroupAnnouncementResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Response from `POST /v1/groups/{id}/announcements/notify`. `notified` is the number of members alerted; a repeated call for the same message answers again with the first count.

**Status:** stable · **Since:** release 0.1.8 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `group_id` (string, always present)
- `msg_id` (string, always present)
- `notified` (integer, always present)

## Used by

- Response of [`POST /v1/groups/{id}/announcements/notify`](/api/groups/notify-group-announcement/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/NotifyGroupAnnouncementResponseDto`
- [REST API overview](/api/)
