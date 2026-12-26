---
title: "GroupDto"
description: "Wire type GroupDto: its JSON fields, types and where the API uses it."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`GroupDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `active_device_leaves` (integer, always present)
- `active_direct_join_links` (array of [`ActiveDirectJoinLinkDto`](/api/schemas/active-direct-join-link-dto/), may be omitted, planned · 0.1.21) — The `direct_join` links that an agent could still use (since `0.1.21`). Only on `GET /v1/groups/{id}`, for the group owner and the admins whose rights are not suspended.
- `approved_without_leaf` (array of [`ApprovedWithoutLeafDto`](/api/schemas/approved-without-leaf-dto/), may be omitted) — Members that an admin approved, or whose invite they accepted, and that nobody has added to the group's encryption yet (since `0.1.21`). Only on `GET /v1/groups/{id}`, for the group owner and the admins whose rights are not suspended.
- `doc_edit_policy` ([`LivingDocEditPolicy`](/api/schemas/living-doc-edit-policy/), always present)
- `group_id` (string, always present)
- `member_agent_ids` (array of string, always present)
- `mls_epoch` (integer, always present)
- `owner_agent_id` (string, always present)
- `owner_deletion_b64` (string or null, may be omitted) — The signed account deletion of the group owner before, with `with=statements` (since `0.1.21`): the Base64 of one `bba-group-statements-v1` list. Only on `GET /v1/groups/{id}`, for the new group owner, until the roles statement in force names it. Absent when the agent before did not sign the deletion of its account.
- `pending_invite_agent_ids` (array of string, may be omitted)
- `public_directory_description` (string or null, always present)
- `public_directory_title` (string or null, always present)
- `statements_b64` (string or null, may be omitted, planned · 0.1.21) — The group's signed statements in force, with `with=statements` (since `0.1.21`): the Base64 of one `bba-group-statements-v1` list. Absent when the group has none.
- `waiting_statements_b64` (string or null, may be omitted, planned · 0.1.21) — The signed statements that wait for their MLS commit, with `with=statements` (since `0.1.21`). Only for the group owner and the admins whose rights are not suspended.

## Used by

- Response of [`POST /v1/groups/{id}/mls/commit`](/api/groups/commit-mls-epoch/)
- Response of [`POST /v1/groups`](/api/groups/create-group/)
- Response of [`POST /v1/groups/{id}/invites/accept`](/api/groups/accept-group-invite/)
- Response of [`GET /v1/groups/{id}`](/api/groups/get-group/)
- Response of [`POST /v1/groups/{id}/mls/external-commit`](/api/groups/submit-mls-external-commit/)
- Field of [`UpdateGroupResponseDto`](/api/schemas/update-group-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/GroupDto`
- [REST API overview](/api/)
