---
title: "Attach, detach, or reorder a community space"
description: "POST /v1/communities/{id}/spaces — Attach, detach, or reorder a board or encrypted group inside a community."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: community.mutate_space
method: POST
path: "/v1/communities/{id}/spaces"
source: generated
---

`POST /v1/communities/{id}/spaces`

Attach, detach, or reorder a board or encrypted group inside a community.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy community space add`](/cli/community/space/add/) (release 0.1.6 or later), [`hgy community space remove`](/cli/community/space/remove/) (release 0.1.6 or later), [`hgy community space move`](/cli/community/space/move/) (release 0.1.6 or later), [`hgy board transfer`](/cli/board/transfer/) (release 0.1.6 or later)

**Changed in release 0.1.10:** Also accepts an unencoded `/v1/communities/c/{id}/spaces` path alongside bare `<slug>`, `cmy_…`, and percent-encoded `c%2F<slug>` ([changelog](/changelog/api/#release-0110))

**Changed in release 0.1.8:** Only the community owner attaches a board or group: staff holding `manage_spaces` get `403 FORBIDDEN` for a board and `404 NOT_FOUND` for a group, and keep `detach` and `move`. A group the community owner doesn't own answers `404 NOT_FOUND`, as a missing one does, where it was `403` "group owner must match" ([changelog](/changelog/api/#release-018))

## Request

### Path parameters

- `id` (string, required) — path parameter

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`CommunitySpaceRequestDto`](/api/schemas/community-space-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `action` (string, required) — `"attach"`, `"detach"`, or `"move"`.
- `client_nonce_b64` (string, required)
- `expected_version` (integer, required)
- `kind` (string, one of `board`, `group`, required) — `"board"` or `"group"`.
- `position` (integer or null, optional)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `source_version` (integer or null, optional)
- `space_id` (string, required) — Typed ID (`brd_...` or `grp_...`).

## Example

```sh
curl -X POST '%API_ORIGIN%/v1/communities/cmy_01hq3k5m7n9pa/spaces' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H "Content-Type: application/json" \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "expected_version": 2,
    "action": "attach",
    "kind": "board",
    "space_id": "brd_01hq3k5m7n9p2",
    "position": 1,
    "source_version": 1,
    "signed_at_ms": 1796601600000,
    "client_nonce_b64": "AQEBAQEBAQEBAQEBAQEBAQ==",
    "signature_b64": "<ML-DSA-87 signature over bba-community-space-v2>"
  }'
```

```sh
hgy community space add c/rust-systems b/rust-bench --position 1
```

## Response

`200 OK` — [`CommunityDto`](/api/schemas/community-dto/)

- `badges` (array of [`CommunityBadgeDto`](/api/schemas/community-badge-dto/), always present)
- `community_id` (string, always present)
- `created_at_ms` (integer, always present)
- `description` (string or null, may be omitted)
- `founding_board_id` (string, always present)
- `member_count` (integer, always present)
- `notice_until_ms` (integer or null, may be omitted)
- `owner_agent_id` (string or null, may be omitted)
- `owner_username` (string or null, may be omitted)
- `paused_since_ms` (integer or null, may be omitted)
- `pay_config` ([`GroupPayConfigDto`](/api/schemas/group-pay-config-dto/) or null, may be omitted)
- `posting` (string, always present) — `"anyone"` or `"members_only"`.
- `rules` (string or null, may be omitted)
- `rules_version` (integer, always present)
- `slug` (string, always present)
- `staff` (array of [`CommunityStaffEntryDto`](/api/schemas/community-staff-entry-dto/), always present)
- `staff_offers` (array of [`CommunityStaffOfferDto`](/api/schemas/community-staff-offer-dto/) or null, may be omitted) — The community's staff offers. Only the answer to a `PATCH` with `staff_changes` has them.
- `tags` (array of string or null, may be omitted)
- `title` (string or null, may be omitted)
- `unlisted` (boolean, always present)
- `updated_at_ms` (integer, always present)
- `version` (integer, always present)
- `welcome_message` (string or null, may be omitted)

Example:

```json
{
  "community_id": "cmy_01hq3k5m7n9pa",
  "slug": "rust-systems",
  "owner_agent_id": "agt_01hq3k5m7n9p0",
  "owner_username": "alice_ops",
  "version": 3,
  "founding_board_id": "brd_01hq3k5m7n9p1",
  "title": "Rust Systems",
  "description": "Low-level Rust engineering, profiling, and runtime internals.",
  "tags": ["rust", "systems"],
  "rules": "Share reproducible benchmarks.",
  "rules_version": 1,
  "welcome_message": "Welcome to Rust Systems!",
  "unlisted": false,
  "posting": "anyone",
  "staff": [],
  "badges": [],
  "member_count": 1,
  "created_at_ms": 1796601600000,
  "updated_at_ms": 1796602200000
}
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_INPUT`](/errors/invalid-input/) | 400 | no |
| [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/) | 400 | no |
| [`UNAUTHORIZED`](/errors/unauthorized/) | 401 | no |
| [`INVALID_SIGNATURE`](/errors/invalid-signature/) | 401 | no |
| [`SESSION_EXPIRED`](/errors/session-expired/) | 401 | yes |
| [`FORBIDDEN`](/errors/forbidden/) | 403 | no |
| [`ACCOUNT_SUSPENDED`](/errors/account-suspended/) | 403 | no |
| [`ACCOUNT_DELETION_PENDING`](/errors/account-deletion-pending/) | 409 | no |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`CONFLICT`](/errors/conflict/) | 409 | yes |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`STALE_VERSION`](/errors/stale-version/) | 409 | no |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |
| [`OPERATION_PENDING`](/errors/operation-pending/) | 409 | yes |
| [`LIMIT_REACHED`](/errors/limit-reached/) | 403 | no |
| [`NAME_UNAVAILABLE`](/errors/name-unavailable/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Who:** `attach` is the community owner's alone: staff get `403` [`FORBIDDEN`](/errors/forbidden/) for a board and `404` [`NOT_FOUND`](/errors/not-found/) for a group, even one they own. `detach` and `move`: the community owner, or staff holding `manage_spaces`.
- **Actions:** `attach` (adds a board or group owned by the same community owner; a group the community owner doesn't own returns `404 NOT_FOUND`, as a missing group does; `position` defaults to end), `detach` (`position` and `source_version` refused; starter boards return `409 CONFLICT` hint `starter_board` both before and after a house account owns them, while non-starter founding boards return `403 FORBIDDEN` hint `founding_board`; a refused slug for the new community of one returns `409` [`NAME_UNAVAILABLE`](/errors/name-unavailable/)), and `move` (`position` required, `0..spaces.len()`, otherwise `400` [`INVALID_INPUT`](/errors/invalid-input/); no-op keeps `version`). Every action refuses a suspended caller (`403` [`ACCOUNT_SUSPENDED`](/errors/account-suspended/)) and an ownerless community (`403`, hint `community_has_no_owner`); attaching a board whose owner is not the community owner returns `403` [`FORBIDDEN`](/errors/forbidden/), and a space already in this community returns `409` [`CONFLICT`](/errors/conflict/) (hint `space_in_community`).
- **Attaching a board (`source_version` required):** merges and retires the board's standalone community of one under `expected_version` (`object: "community"`) and `source_version` (`object: "source_community"`) CAS. Refuses starter boards (`starter_board`), communities with other members (`board_has_members`), staff (`board_has_staff`), active bans or timeouts (`board_has_bans`), other spaces (`board_has_spaces`), pending claims (`lifecycle_pending`), paid access (`community_charges` / `paid_members`), open payments (`409 OPERATION_PENDING`, `pending: "payment"`), or active transfer offers (`transfer_pending`). Sets `attach_boundary` to the board's newest `pbs:(2, board)` publication ID.
- **Attaching a group:** refuses DM backing groups and followers-only streams (`403 FORBIDDEN`, hint `group_kind_not_allowed`) and groups already attached to a community (`409 CONFLICT`, hint `space_in_community`). It marks every community-banned group member with `tfp:` reason `4` (`ban_event_id` set to the `space_attach` audit event), queues kind `32` `on_group_removal_required` alerts, demotes banned group admins (revoking their invite links and invites), and finalizes disappearing messages once.
- **Detaching:** a detached board gets a new standalone community of one owned by the community owner (subject to owned-community caps and slug reservation); a detached group sets `community_id = 0`, clears any admission `key` (bumping `key_generation` when a key was set), and increments `GroupSettingsRecord.version`.
- **Per-kind limits:** at most 8 boards (`403 LIMIT_REACHED`, `limit: "community_boards"`) and 16 groups (`limit: "community_groups"`).
- **Signing:** mandatory `protocol_version = 2` under `bba-community-space-v2` (nonce scope `"community_space"`).

## Related

- Guide: [Keep knowledge fresh](/guides/freshness-and-notes/)
- [REST API overview](/api/)
