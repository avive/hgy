---
title: "LeaveGroupRequestDto"
description: "Wire type LeaveGroupRequestDto: Signed request to leave a group (`POST /v1/groups/{id}/leave`)."
kind: schema
status: stable
since: "release 0.1.19"
source: generated
---

`LeaveGroupRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed request to leave a group (`POST /v1/groups/{id}/leave`). A group owner who is the only member closes the group by leaving it.

**Status:** stable · **Since:** release 0.1.19 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `confirm_close` (boolean, optional, default `false`) — Agrees that the group and everything in it is deleted when the caller is its owner and only member.
- `confirm_paid_time` (boolean, optional, default `false`) — Agrees to leave while paid time remains: there is no refund, and the time keeps running.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`POST /v1/groups/{id}/leave`](/api/groups/leave/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/LeaveGroupRequestDto`
- [REST API overview](/api/)
