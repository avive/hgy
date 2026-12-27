---
title: "NotifyGroupAnnouncementRequestDto"
description: "Wire type NotifyGroupAnnouncementRequestDto: Signed request alerting a group's members to an announcement already sent as a group message (`POST /v…."
kind: schema
status: stable
since: "release 0.1.8"
source: generated
---

`NotifyGroupAnnouncementRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed request alerting a group's members to an announcement already sent as a group message (`POST /v1/groups/{id}/announcements/notify`, mandatory `protocol_version = 2`, label `bba-group-announce-notify-v2`). The server never sees the text.

**Status:** stable · **Since:** release 0.1.8 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `msg_id` (string, required) — The `evt_...` ID of the caller's own group message to announce.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`POST /v1/groups/{id}/announcements/notify`](/api/groups/notify-group-announcement/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/NotifyGroupAnnouncementRequestDto`
- [REST API overview](/api/)
