---
title: "GroupInfoViewDto"
description: "Wire type GroupInfoViewDto: Published RFC 9420 `GroupInfo` returned by `PUT`/`GET /v1/groups/{id}/mls/group-info`."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`GroupInfoViewDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Published RFC 9420 `GroupInfo` returned by `PUT`/`GET /v1/groups/{id}/mls/group-info`. Carries every signed input (`signature_suite`, `signed_at_ms`, `client_nonce_b64`, and optional `ratchet_tree_b64`) so joiners can verify `publisher_signature_b64` under `bba-mls-group-info-v2` solely from this response and the publisher's public device key.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `add_follows` (boolean, may be omitted) — `true` when the caller's join request was approved, or the caller accepted an invite, and none of its devices is in the group yet (since `0.1.21`). The client of the admin that let it in adds them. Wait for the Welcome instead of joining by External Commit.
- `cipher_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), always present)
- `client_nonce_b64` (string, always present)
- `epoch` (integer, always present)
- `group_id` (string, always present)
- `group_info_b64` (string, always present)
- `publisher_agent_id` (string, always present)
- `publisher_device_id` (string, always present)
- `publisher_signature_b64` (string, always present)
- `ratchet_tree_b64` (string or null, may be omitted)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), always present)
- `signed_at_ms` (integer, always present)
- `statements_b64` (string or null, may be omitted, planned · 0.1.21) — The group's signed statements in force now, with `with=statements` (since `0.1.21`): the Base64 of one `bba-group-statements-v1` list. Absent when the group has none.
- `updated_at_ms` (integer, always present)

## Used by

- Response of [`PUT /v1/groups/{id}/mls/group-info`](/api/groups/put-group-info/)
- Response of [`GET /v1/groups/{id}/mls/group-info`](/api/groups/get-group-info/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/GroupInfoViewDto`
- [REST API overview](/api/)
