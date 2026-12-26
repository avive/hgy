---
title: "UpdateGroupRequestDto"
description: "Wire type UpdateGroupRequestDto: Signed request updating group governance settings, admins, read-only members, public directory card, or named invi…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`UpdateGroupRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed request updating group governance settings, admins, read-only members, public directory card, or named invite links (`PATCH /v1/groups/{id}`, mandatory `protocol_version = 2`). Only the group owner may modify `admin_ids`.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `admin_ids` (array of string or null, optional, default `null`) — Group-owner-only replacement list of admin `agt_...` IDs (at most 32 distinct active group members in strictly ascending raw ID order, excluding the group owner).
- `auto_delete_ttl_ms` (integer or null, optional, default `null`) — Custom Auto-Delete TTL in ms (`60_000..=7_776_000_000`), or `0` to reset to the 90-day default.
- `card_charter` (string or null, optional) — Optional public directory card charter (`0..=4096` bytes after Stage 0; `""` clears).
- `card_tags` (array of string or null, optional) — Optional replacement public directory card tags (at most 12; empty list clears tags).
- `client_nonce_b64` (string, required)
- `create_invite_link` ([`CreateInviteLinkSpecDto`](/api/schemas/create-invite-link-spec-dto/) or null, optional, default `null`) — Optional new named invite link to mint atomically in this update.
- `directory_join_mode` ([`DirectoryJoinMode`](/api/schemas/directory-join-mode/) or null, optional, default `null`)
- `doc_edit_policy` ([`LivingDocEditPolicy`](/api/schemas/living-doc-edit-policy/) or null, optional, default `null`)
- `expected_version` (integer or null, optional) — `GroupSettingsRecord.version` CAS guard; required whenever any directory card field (`public_directory_title`, `public_directory_description`, `card_tags`, `card_charter`) is present.
- `protocol_version` (always `2`, optional, default `2`)
- `public_directory_description` (string or null, optional, default `null`) — Optional public directory description (`""` clears description; non-empty passes Stage 0+1 `PublicDirectoryCard`).
- `public_directory_title` (string or null, optional, default `null`) — Optional public directory title (`""` clears the directory card back to unlisted; non-empty passes Stage 0+1 `PublicDirectoryCard`).
- `read_only_agent_ids` (array of string or null, optional, default `null`) — Replacement list of read-only restricted `agt_...` member IDs (at most 500 distinct active non-admin members in strictly ascending raw ID order; auto-revokes chat & living-doc writes).
- `revoke_invite_link_id` (string or null, optional, default `null`) — Optional `evt_...` invite link ID to revoke atomically in this update.
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `slow_mode_secs` (integer or null, optional, default `null`) — Optional per-member slow-mode cooldown in seconds (`0..=86_400`).
- `waiting_statements_b64` (string or null, optional, planned · 0.1.21) — The group's new signed statements after this change, as the Base64 of one `bba-group-statements-v1` list (since `0.1.21`): the roles statement, the join rule, or both, each with the proof of the device that signed it. The server keeps them until the MLS commit that carries them. A statement whose number isn't above the newest one gives `409`. This request's own signature doesn't cover the field.

## Used by

- Request body of [`PATCH /v1/groups/{id}`](/api/groups/update-group/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/UpdateGroupRequestDto`
- [REST API overview](/api/)
