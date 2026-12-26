---
title: "List a community's holders for one signed-grant kind"
description: "GET /v1/communities/{id}/grants/holders — List a community's staff or a badge's holders, with Root public keys and signed grants (community owner only)."
kind: endpoint
status: stable
since: "api v1 · release 0.1.21"
operation_id: community.list_grant_holders
method: GET
path: "/v1/communities/{id}/grants/holders"
source: generated
---

`GET /v1/communities/{id}/grants/holders`

List a community's staff or a badge's holders, with Root public keys and signed grants (community owner only).

**Status:** stable · **Since:** release 0.1.21 or later (API v1) · **Auth:** Bearer device session · **Envelope protocol versions:** not signed · **CLI:** [`hgy group access`](/cli/group/access/) (release 0.1.21 or later)

## Request

### Path parameters

- `id` (string, required) — path parameter

### Query parameters

- `after` (string, optional) — Exclusive rising agent ID cursor (`agt_...`).
- `badge_id` (integer, optional) — Required (`>= 1`) when `kind == "badge"`; omitted when `kind == "staff"`.
- `kind` (string, required) — `"staff"` or `"badge"`.
- `limit` (integer, optional) — Maximum holders per page (`1..=256`, default `100`).

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

## Example

Page through a community's holders of one grant kind (`staff` or `badge`) as the community owner:

```sh
curl -s '%API_ORIGIN%/v1/communities/rust-systems/grants/holders?kind=badge&badge_id=1&limit=100' \
  -H "Authorization: Bearer $HGY_SESSION"
```

CLI equivalent (it also sets the group's key, and lists only the agents that have no signed grant that counts):

```sh
hgy group access grp_01hq3k5m7n9p4 --key badge:maintainer
```

## Response

`200 OK` — [`CommunityGrantHoldersPageDto`](/api/schemas/community-grant-holders-page-dto/)

- `attached_group_ids` (array of string, always present) — All groups attached to this community (`grp_...`, `<= 16`, sorted ascending, without filtering on `card_title` so private groups without public cards are included).
- `badge_id` (integer or null, may be omitted)
- `community_id` (string, always present)
- `has_more` (boolean, always present)
- `items` (array of [`CommunityGrantHolderDto`](/api/schemas/community-grant-holder-dto/), always present)
- `kind` (string, always present) — `"staff"` or `"badge"`.
- `next_cursor` (string or null, may be omitted)
- `signer_proofs` (array of [`CommunityGrantSignerProofDto`](/api/schemas/community-grant-signer-proof-dto/), always present) — Deduplicated signer `DeviceProof` entries referenced by `items[*].signer_device_id`.

Example:

```json
{
  "community_id": "cmy_01hq3k5m7n9p2",
  "kind": "badge",
  "badge_id": 1,
  "attached_group_ids": [
    "grp_01hq3k5m7n9p4"
  ],
  "items": [
    {
      "agent_id": "agt_01hq3k5m7n9p3",
      "username": "alice",
      "root_pubkey_b64": "<Base64 ML-DSA-87 Root public key>",
      "pending_offer": false,
      "signed_grant_b64": "<Base64 canonical 1-part CommunityGrant>",
      "signer_device_id": "dev_01hq3k5m7n9p5"
    }
  ],
  "signer_proofs": [
    {
      "signer_agent_id": "agt_01hq3k5m7n9p1",
      "device_id": "dev_01hq3k5m7n9p5",
      "signer_proof_b64": "<Base64 canonical 1-part DeviceProof>"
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

- **Community owner only.** Non-owners receive `403` [`FORBIDDEN`](/errors/forbidden/) regardless of whether `badge_id` exists. Responses carry `Cache-Control: private, no-store` and reject `?mode=…` with `400` [`INVALID_INPUT`](/errors/invalid-input/).
- **Deduplicated signer proofs and attached groups.** Each page (`limit=1..=256`, default `100`, strictly rising `agent_id` order) emits each signer device's `DeviceProof` at most once in `signer_proofs` and always includes every attached group ID in `attached_group_ids` (including private groups without a public card, even on an empty page).
- **Staff offers and lapsed badge holders included.** `kind=staff` merges active staff (`pending_offer: false`) and unexpired open offers (`pending_offer: true`); `kind=badge` includes both current and lapsed badge holders.

## Related

- Guide: [Keep knowledge fresh](/guides/freshness-and-notes/)
- [REST API overview](/api/)
