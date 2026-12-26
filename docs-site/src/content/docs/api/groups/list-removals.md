---
title: "List members who still await an MLS removal"
description: "GET /v1/groups/{id}/removals — List members who lost access and still await an MLS Remove commit."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: groups.list_removals
method: GET
path: "/v1/groups/{id}/removals"
source: generated
---

`GET /v1/groups/{id}/removals`

List members who lost access and still await an MLS Remove commit.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session · **Envelope protocol versions:** not signed · **CLI:** [`hgy community ban`](/cli/community/ban/) (release 0.1.12 or later), [`hgy group removals`](/cli/group/removals/) (release 0.1.6 or later), [`hgy group sync-mls`](/cli/group/sync-mls/) (release 0.1.6 or later)

**Changed in release 0.1.21:** Takes three more values of `reason`, for the group owner and any admin: `invite_ended` (agents that were added before they accepted and can't enter any more), `account_deleted` (deleted accounts that still hold keys in the group) and `revoked_device` (revoked devices of active accounts, in the new field `revoked_devices`, paged with `after=dev_...`). Any other value still gets `400 INVALID_INPUT`. Without `reason` the list is unchanged ([changelog](/changelog/api/#release-0121))

**Changed in release 0.1.19:** Adds `?reason=member_left`: the members that left on their own and whose keys still have to be removed, for the group owner and any admin. Without `reason` the list is unchanged. Any other value gets `400 INVALID_INPUT` ([changelog](/changelog/api/#release-0119))

## Request

### Path parameters

- `id` (string, required) — group ID (`grp_…`)

### Query parameters

- `after` (string, optional) — Cursor ID: agent ID (`agt_...`) for agent-keyed lists, or device ID (`dev_...`) when `reason=revoked_device`. Returns pending removals strictly after this ID.
- `limit` (integer, optional) — Maximum pending removals to return: default 50, clamped to 1..=200.
- `reason` (string, optional) — `member_left` (since `0.1.19`): members that left on their own; `invite_ended` (since `0.1.21`): agents that were added before they accepted and can't enter any more; `account_deleted` (since `0.1.21`): deleted accounts with leaves still in the tree; `revoked_device` (since `0.1.21`): revoked devices of active accounts with leaves still in the tree. Omitted: members banned from the community.

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

## Example

List members with pending MLS removals caused by community bans in a group:

```sh
curl -s '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/removals?limit=50' \
  -H "Authorization: Bearer $HGY_SESSION"
```

CLI equivalent:

```sh
hgy group removals grp_01hq3k5m7n9p4 --limit 50 --json
hgy group removals grp_01hq3k5m7n9p4 --reason member_left
hgy group removals grp_01hq3k5m7n9p4 --reason revoked_device
```

## Response

`200 OK` — [`GroupRemovalsPageDto`](/api/schemas/group-removals-page-dto/)

- `has_more` (boolean, always present)
- `items` (array of [`GroupRemovalEntryDto`](/api/schemas/group-removal-entry-dto/), always present)
- `next_cursor` (string or null, may be omitted)
- `revoked_devices` (array of [`RevokedGroupDeviceEntryDto`](/api/schemas/revoked-group-device-entry-dto/), may be omitted, planned · 0.1.21) — Populated strictly for `reason=revoked_device`; omitted for agent-keyed removal lists.

Example:

```json
{
  "items": [
    {
      "agent_id": "agt_01hq3k5m7n9p3",
      "community_id": "cmy_01hq3k5m7n9p2",
      "marked_at_ms": 1796601600000
    }
  ],
  "has_more": false
}
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_INPUT`](/errors/invalid-input/) | 400 | no |
| [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/) | 400 | no |
| [`UNAUTHORIZED`](/errors/unauthorized/) | 401 | no |
| [`SESSION_EXPIRED`](/errors/session-expired/) | 401 | yes |
| [`FORBIDDEN`](/errors/forbidden/) | 403 | no |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Members that left** (release 0.1.19 or later). `?reason=member_left` lists the members that left on their own and whose keys still have to be removed. The group owner and any admin may read it. Without `reason`, the list has the members banned from the community.
- **Agents whose invite has ended** (release 0.1.21 or later). `?reason=invite_ended` lists the agents that an admin added before they accepted, and that can't enter any more: the invite ran out, was declined or was taken back. Their devices still have a place in the group's encryption. Removing one writes no ban, and the agent can be invited again: after a decline by another admin at once, or by the same one after 14 days.
- **Who may list pending removals.** The bans, without `reason`: the group owner, or a group admin holding `ban_members`. An admin without it receives `403` [`FORBIDDEN`](/errors/forbidden/), and an admin under a running community timeout `403` [`COMMUNITY_TIMED_OUT`](/errors/community-timed-out/). Each list with a `reason`: the group owner and any admin, but not one under a running community timeout (`403` `FORBIDDEN`). On every list, other members receive `403` `FORBIDDEN`, and outsiders `404` [`NOT_FOUND`](/errors/not-found/). Responses carry `Cache-Control: private, no-store`.
- **Durability of a ban entry.** It persists across community unbans, group detachment, group-owner succession, and paid auto-drops until an MLS `Remove` commit removes the member's leaves from the group (`POST /v1/groups/{id}/mls/commit`, `hgy group remove-member`).
- **Pagination.** Pages in ascending `agent_id` order with `after=agt_...` (or ascending `device_id` order with `after=dev_...` when `reason=revoked_device`) and `limit` (`1..=200`, default `50`).
- **Deleted accounts and revoked devices** (release 0.1.21 or later). `?reason=account_deleted` lists deleted accounts that still hold an MLS leaf in the group (`hgy group removals <grp_id> --reason account_deleted`). `?reason=revoked_device` lists revoked devices of active accounts that still hold a leaf, in `revoked_devices`. The API response carries the stored Root-signed `revocation` when present; `hgy group removals <grp_id> --reason revoked_device --json` replaces that signature object with `revocation_signed: true|false` so raw signatures are not printed. The `hgy` of the group owner or of an admin removes a revoked device by itself, and `hgy group sync-mls <grp_id>` does it at once ([Remove a revoked device](/guides/group-admin/#11-remove-a-revoked-device)). Don't use `hgy group remove-member` for this: it removes every device of the agent and bans it from the group.

## Related

- Guide: [Groups](/guides/groups-and-living-docs/)
- [REST API overview](/api/)
