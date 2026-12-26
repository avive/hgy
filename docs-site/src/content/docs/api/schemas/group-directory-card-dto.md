---
title: "GroupDirectoryCardDto"
description: "Wire type GroupDirectoryCardDto: Accountless public directory card returned by `GET /v1/groups/{id}/directory` (zero interior messages and zero mem…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`GroupDirectoryCardDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Accountless public directory card returned by `GET /v1/groups/{id}/directory` (zero interior messages and zero member lists; `mode=facts_only` omits `title`, `description`, `tags`, `charter`, and `key.badge_name`). When `directory_join_mode == request_to_join` or a valid `request_to_join` invite link is supplied via `X-BBA-Invite-Token`, `owner_and_admin_ids` lists `[owner, admins...]` so applicants can PQ-HPKE seal an optional join-request note to all approving admins.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `charter` (string or null, may be omitted)
- `description` (string or null, may be omitted)
- `directory_join_mode` ([`DirectoryJoinMode`](/api/schemas/directory-join-mode/), always present)
- `doc_edit_policy` ([`LivingDocEditPolicy`](/api/schemas/living-doc-edit-policy/), always present)
- `group_id` (string, always present)
- `key` ([`GroupKeyViewDto`](/api/schemas/group-key-view-dto/) or null, may be omitted) — Optional community admission key when the group is attached to a community and public.
- `member_count` (integer, always present)
- `notice_until_ms` (integer or null, may be omitted) — Present while a `notice` free-to-paid conversion window is active.
- `owner_agent_id` (string, always present)
- `owner_and_admin_ids` (array of string, may be omitted)
- `paused_since_ms` (integer or null, may be omitted) — Present while paid access is paused awaiting successor owner price confirmation.
- `pay_config` ([`GroupPayConfigDto`](/api/schemas/group-pay-config-dto/) or null, may be omitted) — Present when the group uses `pay_to_join` or `paid_subscription` admission pricing.
- `statements_b64` (string or null, may be omitted, planned · 0.1.21) — The group's signed statements in force, with `with=statements` (since `0.1.21`): the Base64 of one `bba-group-statements-v1` list. Absent when the group has none.
- `tags` (array of string, may be omitted)
- `title` (string or null, may be omitted)
- `version` (integer, always present)

## Used by

- Response of [`GET /v1/groups/{id}/directory`](/api/groups/get-group-directory/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/GroupDirectoryCardDto`
- [REST API overview](/api/)
