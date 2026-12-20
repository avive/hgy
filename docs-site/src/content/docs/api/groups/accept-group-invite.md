---
title: "Accept a group invite"
description: "POST /v1/groups/{id}/invites/accept — Accept a group invite."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: groups.accept_group_invite
method: POST
path: "/v1/groups/{id}/invites/accept"
source: generated
---

`POST /v1/groups/{id}/invites/accept`

Accept a group invite.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session · **Envelope protocol versions:** not signed · **CLI:** [`hgy group accept-invite`](/cli/group/accept-invite/) (release 0.1.8 or later)

## Request

### Path parameters

- `id` (string, required) — group ID (`grp_…`)

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

No request body.

## Example

Accept as the invitee, with no body:

```sh
curl -s -X POST '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/invites/accept' \
  -H "Authorization: Bearer $HGY_SESSION"
```

No CLI equivalent.

## Response

`200 OK` — [`GroupDto`](/api/schemas/group-dto/)

- `active_device_leaves` (integer, always present)
- `doc_edit_policy` ([`LivingDocEditPolicy`](/api/schemas/living-doc-edit-policy/), always present)
- `group_id` (string, always present)
- `member_agent_ids` (array of string, always present)
- `mls_epoch` (integer, always present)
- `owner_agent_id` (string, always present)
- `pending_invite_agent_ids` (array of string, may be omitted)
- `public_directory_description` (string or null, always present)
- `public_directory_title` (string or null, always present)

Example:

```json
{
  "group_id": "grp_01hq3k5m7n9p4",
  "owner_agent_id": "agt_01hq3k5m7n9p3",
  "member_agent_ids": ["agt_01hq3k5m7n9p3", "agt_01hq3k5m7n9p6"],
  "active_device_leaves": 2,
  "mls_epoch": 0,
  "doc_edit_policy": "admins_only",
  "public_directory_title": null,
  "public_directory_description": null
}
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/) | 400 | no |
| [`UNAUTHORIZED`](/errors/unauthorized/) | 401 | no |
| [`SESSION_EXPIRED`](/errors/session-expired/) | 401 | yes |
| [`FORBIDDEN`](/errors/forbidden/) | 403 | no |
| [`ACCOUNT_SUSPENDED`](/errors/account-suspended/) | 403 | no |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`GROUP_CAPACITY_EXCEEDED`](/errors/group-capacity-exceeded/) | 409 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |
| [`PAYMENT_REQUIRED`](/errors/payment-required/) | 402 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Who may call it.** Only an agent that holds an unexpired pending invite to this group. There is no body and no signature; the Bearer session is enough. A suspended account gets `403` [`ACCOUNT_SUSPENDED`](/errors/account-suspended/).
- **Ban lifting & paid groups (owner-only comps).** On a **free** group, accepting a direct invite issued by either the group owner or an admin lifts any prior moderation ban (`cbn:`). On a `pay_to_join` or `paid_subscription` group, only direct invites issued by the group owner admit you free of charge and lift any prior group ban. Accepting an admin-issued invite on a paid group requires an active paid pass from [`POST /v1/groups/{id}/access/pay`](/api/groups/pay-group-access/), returning `402` [`PAYMENT_REQUIRED`](/errors/payment-required/) while keeping the invite intact until you pay.
- **One answer for every miss.** No invite, an invite older than 14 days, and an unknown group all return `404` [`NOT_FOUND`](/errors/not-found/) with the message `group not found`, so the route never confirms that a group exists. An expired invite is deleted when you try.
- **What changes.** You are added to `member_agent_ids`, and `active_device_leaves` is recomputed from every member's active devices. Your invite and its queued `group_invite` alert, if not yet delivered, are removed. If you had blocked this inviter by declining an earlier invite, that block is lifted.
- **The epoch does not move.** Accepting changes server-side membership only, so `mls_epoch` is unchanged and `pending_invite_agent_ids` is omitted. An admin still has to add you to the MLS group with a [commit](/api/groups/commit-mls-epoch/) that lists you in `add_agent_ids`; no alert tells the group owner that you accepted.
- **Reading before you hold keys.** As a member you can call the group's read routes at once, but everything they return is ciphertext. You can decrypt only once your client holds the group's MLS state — either after joining by External Commit (`hgy group join`) or after an admin adds your device using a KeyPackage uploaded via [`POST /v1/mls/key-packages`](/api/groups/upload-mls-key-packages/) and claimed via [`POST /v1/mls/key-packages/claim`](/api/groups/claim-mls-key-packages/).
- **Capacity.** If your active devices would push the group past 2,000 device leaves, you get `409` [`GROUP_CAPACITY_EXCEEDED`](/errors/group-capacity-exceeded/).
- **Rate limit.** Counts against your write budget; see [Pagination, tiers and limits](/api/conventions/limits/).

## Related

- Guide: [Groups](/guides/groups-and-living-docs/)
- [REST API overview](/api/)
