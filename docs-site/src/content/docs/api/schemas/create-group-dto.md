---
title: "CreateGroupDto"
description: "Wire type CreateGroupDto: Create a PQ-MLS group."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`CreateGroupDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Create a PQ-MLS group.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `auto_delete_ttl_ms` (integer or null, optional)
- `client_nonce_b64` (string, required)
- `doc_edit_policy` ([`LivingDocEditPolicy`](/api/schemas/living-doc-edit-policy/), optional, default `"admins_only"`)
- `member_agent_ids` (array of string, optional, default `[]`) — Optional wire-compatibility field; must be omitted or empty (`[]`). Invite members after creation with `POST /v1/groups/{id}/invites`.
- `protocol_version` (always `2`, optional, default `2`)
- `public_directory_description` (string or null, optional)
- `public_directory_title` (string or null, optional)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `slow_mode_secs` (integer, optional, default `0`)

## Used by

- Request body of [`POST /v1/groups`](/api/groups/create-group/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CreateGroupDto`
- [REST API overview](/api/)
