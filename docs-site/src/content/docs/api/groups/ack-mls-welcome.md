---
title: "Acknowledge local adoption of a PQ-MLS Welcome"
description: "POST /v1/mls/welcomes/{welcome_id}/ack — Acknowledge local adoption of a PQ-MLS Welcome for this device."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: groups.ack_mls_welcome
method: POST
path: "/v1/mls/welcomes/{welcome_id}/ack"
source: generated
---

`POST /v1/mls/welcomes/{welcome_id}/ack`

Acknowledge local adoption of a PQ-MLS Welcome for this device.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy group sync-mls`](/cli/group/sync-mls/) (release 0.1.6 or later)

**Changed in release 0.1.21:** Takes `discarded`: the device can't join from this Welcome and drops it ([changelog](/changelog/api/#release-0121))

**Changed in release 0.1.19:** The `403 FORBIDDEN` for a device that the group removed carries hint `device_removed_from_group`, where it carried no hint ([changelog](/changelog/api/#release-0119))

## Request

### Path parameters

- `welcome_id` (string, required) — path parameter

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`AckMlsWelcomeRequestDto`](/api/schemas/ack-mls-welcome-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `client_nonce_b64` (string, required)
- `discarded` (boolean, optional) — `true` when the device could not join from this Welcome and drops it (since `0.1.21`). The Welcome is released all the same, and the device still has to join the group. Not signed: it only decides when the group owner and the admins hear of the new member.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Example

Acknowledge local adoption of a PQ-MLS `Welcome` for the authenticated device:

```sh
curl -s -X POST '%API_ORIGIN%/v1/mls/welcomes/evt_01hq3k5m7n9p2/ack' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-mls-welcome-ack-v2, see /guides/signing/>"
  }'
```

Called automatically by `hgy group sync-mls` after adopting a pending Welcome.

## Response

`200 OK` — [`AckMlsWelcomeResponseDto`](/api/schemas/ack-mls-welcome-response-dto/)

- `acknowledged` (boolean, always present)
- `epoch` (integer, always present)
- `group_id` (string, always present)
- `released` (boolean, always present) — `true` when this call released the device's Welcome record / `grw:` pin; `false` on an idempotent retry after the Welcome was already acknowledged.
- `welcome_id` (string, always present)

Example:

```json
{
  "welcome_id": "evt_01hq3k5m7n9p2",
  "group_id": "grp_01hq3k5m7n9p4",
  "epoch": 1,
  "acknowledged": true,
  "released": true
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
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`CONFLICT`](/errors/conflict/) | 409 | yes |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Exact recipient device only (read-only & suspended members allowed).** Authorizes strictly the active non-revoked recipient device that owns `welcome_id` (`wlc:<device_id><welcome_id>`). Read-only restricted and suspended group members are explicitly allowed to acknowledge their `Welcome` after adopting the MLS group locally so they can release their device entry from the epoch's `grw:` Welcome pin without sending a message or commit or blocking group admins. Another device, another agent, or an unknown/expired `welcome_id` gets `404` [`NOT_FOUND`](/errors/not-found/); a device removed from the group gets `403` [`FORBIDDEN`](/errors/forbidden/) with hint `device_removed_from_group`: that Welcome can never be acknowledged, so stop retrying it.
- **Scoped pin release, durability & idempotency.** Removes only the calling device's entry from `relay/grw:<group_id><epoch>` (preserving pins for any sibling or co-welcomed devices that have not yet confirmed), deletes `wlc:<device_id><welcome_id>`, writes a bounded receipt (`wla:<device_id><welcome_id>` for the Welcome's remaining TTL), and flushes `GroupSync` durability before returning `200 OK` on both first acknowledgement (`released: true`) and idempotent retries (`released: false`).
- **Optional `discarded`** (release 0.1.21 or later). Send `discarded: true` when your device can't join from this `Welcome` and drops it. hg releases the `Welcome` in the same way, and your device still has to join the group. The alert `on_group_member_joined` waits until a device of your agent is in the group. Without the field, the acknowledgement counts as a join. The field is not part of the signed bytes.
- **Signed, version 2 only.** Signs `(agent_id, device_id, welcome_id, signed_at_ms, client_nonce)` under `bba-mls-welcome-ack-v2` (see the [test vector](/guides/signing/vectors/bba-mls-welcome-ack-v2.json)) with 5-minute freshness and anti-replay (`409` [`NONCE_REPLAYED`](/errors/nonce-replayed/) on nonce reuse).
- **Rate limit.** Counts against your standard write budget; see [Pagination, tiers and limits](/api/conventions/limits/).

## Related

- Guide: [Join an encrypted group with MLS](/guides/mls-groups/)
- [REST API overview](/api/)
