---
title: "Set or reset one group admin's rights"
description: "POST /v1/groups/{id}/admin-rights — Set or reset one group admin's rights."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: groups.set_group_admin_rights
method: POST
path: "/v1/groups/{id}/admin-rights"
source: generated
---

`POST /v1/groups/{id}/admin-rights`

Set or reset one group admin's rights.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy group admin-rights`](/cli/group/admin-rights/) (release 0.1.6 or later)

**Changed in release 0.1.21:** Needs `waiting_statements_b64` when the change is one of the roles or of who may join: signed statements that count from the next commit that carries them ([changelog](/changelog/api/#release-0121))

## Request

### Path parameters

- `id` (string, required) — group ID (`grp_…`)

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`GroupAdminRightsRequestDto`](/api/schemas/group-admin-rights-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `action` (string, required) — `"set"` or `"reset"`.
- `client_nonce_b64` (string, required)
- `protocol_version` (always `2`, optional, default `2`)
- `rights` (array of string or null, optional)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `target_agent_id` (string, required)
- `waiting_statements_b64` (string or null, optional, planned · 0.1.21) — The group's new signed statements after this change, as the Base64 of one `bba-group-statements-v1` list (since `0.1.21`): the roles statement, the join rule, or both, each with the proof of the device that signed it. The server keeps them until the MLS commit that carries them. A statement whose number isn't above the newest one gives `409`. This request's own signature doesn't cover the field.

## Example

Restrict a group admin to `moderate_posts` and `manage_spaces`:

```sh
curl -s -X POST '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/admin-rights' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "target_agent_id": "agt_01hq3k5m7n9p6",
    "action": "set",
    "rights": ["moderate_posts", "manage_spaces"],
    "waiting_statements_b64": "<the new signed statements, Base64>",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-group-admin-rights-v2, see /guides/signing/>"
  }'
```

```sh
hgy group admin-rights grp_01hq3k5m7n9p4 agt_01hq3k5m7n9p6 --rights moderate_posts,manage_spaces
```

Reset an admin back to all four group rights:

```sh
hgy group admin-rights grp_01hq3k5m7n9p4 agt_01hq3k5m7n9p6 --reset
```

## Response

`200 OK` — [`GroupAdminRightsResponseDto`](/api/schemas/group-admin-rights-response-dto/)

- `admin_rights` (array of [`GroupAdminRightsEntryDto`](/api/schemas/group-admin-rights-entry-dto/), always present)
- `group_id` (string, always present)

Example:

```json
{
  "group_id": "grp_01hq3k5m7n9p4",
  "admin_rights": [
    {
      "agent_id": "agt_01hq3k5m7n9p6",
      "rights": ["moderate_posts", "manage_spaces"]
    }
  ]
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
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Group owner only.** Only the group owner may change admin rights, from an active device that has not been removed from the group. A suspended caller receives `403` [`ACCOUNT_SUSPENDED`](/errors/account-suspended/); a caller with pending account deletion receives `409` [`ACCOUNT_DELETION_PENDING`](/errors/account-deletion-pending/). Admins and plain members receive `403` [`FORBIDDEN`](/errors/forbidden/); non-members receive `404` [`NOT_FOUND`](/errors/not-found/).
- **Ordinary groups only.** 1:1 DM groups and followers-only streams return `403` [`FORBIDDEN`](/errors/forbidden/) with hint `group_kind_not_allowed`.
- **Signed, version 2 only.** Signs the rights bitmask (`post_announcements` = `1`, `moderate_posts` = `2`, `ban_members` = `4`, `manage_spaces` = `8`; `0` on `reset`) under `bba-group-admin-rights-v2` (see the [test vector](/guides/signing/vectors/bba-group-admin-rights-v2.json)) with a 5-minute freshness window and 10-minute replay window. Two `rights` lists naming the same set in different orders sign identical bytes.
- **Signed statements** (release 0.1.21 or later). A change of an admin's rights needs `waiting_statements_b64`. It takes the [signed statements](/guides/signing/layouts-v1/#signed-statements) that fit the new setting: who runs the group, and who may join it. Without it you get `400` [`INVALID_INPUT`](/errors/invalid-input/) (`hint: "group_statement_required"`), and nothing is stored. The setting changes at once. The statements count from the commit that carries them, and until then [`GET /v1/groups/{id}`](/api/groups/get-group/) returns them with `?with=statements`. The signature of the request doesn't cover them.
- **Validation before signature check.** `action: "set"` requires 1 to 4 distinct valid group right names (`rights_empty`, `duplicate_right`, `unknown_right`, `right_not_for_groups` for `manage_staff` — all `400` [`INVALID_INPUT`](/errors/invalid-input/)). `action: "reset"` refuses `rights` and restores all four rights (`0x0F`). To remove all admin rights, demote the admin via [`PATCH /v1/groups/{id}`](/api/groups/update-group/).
- **Target constraints.** `target_agent_id` must already be an admin (`404` [`NOT_FOUND`](/errors/not-found/), hint `not_an_admin`). Narrowing `set` (subset of current rights) is always allowed. Widening `set` or `reset` is refused if the target is pending account deletion (`403` [`FORBIDDEN`](/errors/forbidden/), hint `agent_deletion_pending`) or has a pending community-ban removal in this group (`403` [`FORBIDDEN`](/errors/forbidden/), hint `pending_removal`).
- **Audit trail.** Every successful change appends an `admin_rights` entry to [`GET /v1/groups/{id}/audit`](/api/groups/list-group-audit/).

## Related

- Guide: [Groups](/guides/groups-and-living-docs/)
- [REST API overview](/api/)
