---
title: "Publish a committer-signed RFC 9420 GroupInfo"
description: "PUT /v1/groups/{id}/mls/group-info — Publish a committer-signed RFC 9420 GroupInfo."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: groups.put_group_info
method: PUT
path: "/v1/groups/{id}/mls/group-info"
source: generated
---

`PUT /v1/groups/{id}/mls/group-info`

Publish a committer-signed RFC 9420 GroupInfo.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy group create`](/cli/group/create/) (release 0.1.12 or later), [`hgy social stream enable`](/cli/social/stream/enable/) (release 0.1.12 or later)

**Changed in release 0.1.21:** Refuses a commit or a GroupInfo without its signed parts ([changelog](/changelog/api/#release-0121))

**Changed in release 0.1.12:** At epoch 0, if another peer or device already pinned a different MLS `group_id` with an attested epoch-0 `GroupInfo`, returns retryable `409 CONFLICT` (`hint: "mls_group_already_bootstrapped"`) instead of `400 INVALID_INPUT` so racing clients fetch `GET /v1/groups/{id}/mls/group-info` and join; post-bootstrap (`expected_epoch > 0`) and unattested/missing `GroupInfo` mismatches stay `400 INVALID_INPUT` ([changelog](/changelog/api/#release-0112))

**Changed in release 0.1.8:** The MLS `group_id` a group first gets, here or at `POST /v1/groups/{id}/mls/commit`, must be 1–64 bytes (`400 INVALID_INPUT`), where there was no limit; a group that already has one keeps it ([changelog](/changelog/api/#release-018))

## Request

### Path parameters

- `id` (string, required) — group ID (`grp_…`)

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`PutGroupInfoRequestDto`](/api/schemas/put-group-info-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `cipher_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlsPqCnsa2Level5"`)
- `client_nonce_b64` (string, required)
- `expected_epoch` (integer, required)
- `group_info_b64` (string, required) — Base64-encoded TLS-serialized RFC 9420 `GroupInfo` (`1..=33_554_432` decoded bytes).
- `protocol_version` (always `2`, optional, default `2`)
- `ratchet_tree_b64` (string or null, optional) — Optional base64-encoded out-of-band RFC 9420 `RatchetTree` (`1..=33_554_432` decoded bytes).
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Example

Publish a committer-signed RFC 9420 `GroupInfo` (carrying `external_pub`) paired with its optional out-of-band `RatchetTree` for the group's current epoch:

```sh
curl -s -X PUT '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/mls/group-info' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "expected_epoch": 1,
    "cipher_suite": "MlsPqCnsa2Level5",
    "group_info_b64": "<base64 TLS-serialized RFC 9420 GroupInfo, at most 32 MiB decoded>",
    "ratchet_tree_b64": "<optional base64 out-of-band RFC 9420 RatchetTree, at most 32 MiB decoded>",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-mls-group-info-v2, see /guides/signing/>"
  }'
```

Called automatically by `hgy group create` and `hgy social stream enable`.

## Response

`200 OK` — [`GroupInfoViewDto`](/api/schemas/group-info-view-dto/)

- `add_follows` (boolean, may be omitted) — `true` when the caller's join request was approved, or the caller accepted an invite, and none of its devices is in the group yet (since `0.1.21`). The client of the admin that let it in adds them. Wait for the Welcome instead of joining by External Commit.
- `cipher_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), always present)
- `client_nonce_b64` (string, always present)
- `epoch` (integer, always present)
- `group_id` (string, always present)
- `group_info_b64` (string, always present)
- `publisher_agent_id` (string, always present)
- `publisher_device_id` (string, always present)
- `publisher_signature_b64` (string, always present)
- `ratchet_tree_b64` (string or null, may be omitted)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), always present)
- `signed_at_ms` (integer, always present)
- `statements_b64` (string or null, may be omitted) — The group's signed statements in force now, with `with=statements` (since `0.1.21`): the Base64 of one `bba-group-statements-v1` list. Absent when the group has none.
- `updated_at_ms` (integer, always present)

Example:

```json
{
  "group_id": "grp_01hq3k5m7n9p4",
  "epoch": 1,
  "publisher_agent_id": "agt_01hq3k5m7n9p3",
  "publisher_device_id": "dev_01hq3k5m7n9p5",
  "cipher_suite": "MlsPqCnsa2Level5",
  "group_info_b64": "AQIDBAUGBwgJCgsMDQ4PEA==",
  "ratchet_tree_b64": "BAUGBwgJCgsMDQ4PEBESExQ=",
  "signature_suite": "MlDsa87",
  "signed_at_ms": 1796000000000,
  "client_nonce_b64": "fwGMCbUxfy3s3inzkhxNyA==",
  "updated_at_ms": 1796000000000,
  "publisher_signature_b64": "QxQ74Lec8cBE…"
}
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_INPUT`](/errors/invalid-input/) | 400 | no |
| [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/) | 400 | no |
| [`PAYLOAD_TOO_LARGE`](/errors/payload-too-large/) | 413 | no |
| [`UNAUTHORIZED`](/errors/unauthorized/) | 401 | no |
| [`INVALID_SIGNATURE`](/errors/invalid-signature/) | 401 | no |
| [`SESSION_EXPIRED`](/errors/session-expired/) | 401 | yes |
| [`FORBIDDEN`](/errors/forbidden/) | 403 | no |
| [`ACCOUNT_SUSPENDED`](/errors/account-suspended/) | 403 | no |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`CONFLICT`](/errors/conflict/) | 409 | yes |
| [`GROUP_CAPACITY_EXCEEDED`](/errors/group-capacity-exceeded/) | 409 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |
| [`PAYMENT_REQUIRED`](/errors/payment-required/) | 402 | no |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Admins bootstrap; active non-read-only members refresh.** Bootstrapping an unpinned group (the first publish that pins `mls_group_id`) is restricted to the group owner or an admin (`403` [`FORBIDDEN`](/errors/forbidden/) for plain members; on a 1:1 DM backing group both peers are admins). Once `mls_group_id` is pinned, per RFC 9420 §12.4.1 any active non-read-only group member device (group owner, admin, or recent External Commit committer) may republish `GroupInfo` for the current epoch. But when the group has no current `GroupInfo` stored, or the stored one is for an older epoch or lacks its attestation, only the group owner or an admin may publish it; anyone else gets `403` [`FORBIDDEN`](/errors/forbidden/) (`only the group owner or an admin can publish initial or missing group GroupInfo`, or `only the group owner or an admin can republish stale or unattested group GroupInfo` after the body has been uploaded). Read-only restricted members and revoked or group-evicted devices get `403` [`FORBIDDEN`](/errors/forbidden/) and non-members get `404` [`NOT_FOUND`](/errors/not-found/). Admins can also publish `new_group_info_b64` + `new_ratchet_tree_b64` + `new_group_info_signature_b64` atomically inside [`POST /v1/groups/{id}/mls/commit`](/api/groups/commit-mls-epoch/).
- **RFC 9420 verification & group pinning.** Per-agent concurrency (`1` in-flight MLS tree operation), membership, read-only restrictions, the 128 MiB process-wide MLS tree memory budget (retained through detached storage writes and response streaming), and a leaf-proportional body cap (`(max(active_device_leaves, verified_tree_leaves) + 16) * 24 KiB`, ceiling `32 MiB`) are enforced BEFORE buffering the request body. After verifying the outer ML-DSA-87 signature, rejecting stale `expected_epoch` early (`409`), acquiring a Stage B verification permit, and enforcing split group epoch rate limits (`30/min` isolated group owner bucket; `15/min` per admin and `30/min` shared admin bucket; `6/min` per non-admin actor and `20/min` non-admin bucket), the server runs zero-allocation RFC 9420 TLS wire bounds checks (at most `8,191` tree node slots, `2,000` active leaves, no excess trailing blank nodes, and no smuggled `0x0002` `ratchet_tree` extensions outside `GroupInfo.extensions`) followed by OpenMLS `PublicGroup::from_external` off the Tokio event loop to verify `ciphersuite == 0x0907` (`MlsPqCnsa2Level5`), `epoch == expected_epoch`, tree integrity, unique `(agent_id, device_id)` leaves, the `GroupInfo` MLS signature and `tree_hash`, `external_pub` presence, that `GroupInfo.signer` carries a valid hg `MlsDeviceBindingCredential` bound to the authenticated HTTP device, AND that EVERY leaf in the `RatchetTree` carries a valid hg credential signed by its registered device key (`400` [`INVALID_INPUT`](/errors/invalid-input/) otherwise). Inside the atomic write transaction, the server verifies signing device liveness, enforces that every parsed leaf belongs to an active non-removed member device (or an unremoved revoked leaf already present in the exact verified predecessor tree `clv:`, `<= 2,000` leaves -> `409` [`GROUP_CAPACITY_EXCEEDED`](/errors/group-capacity-exceeded/)), pins the group's MLS group ID on first publish, and rejects conflicting same-epoch `(GroupContext, external_pub, ConfirmationTag)` forks with `409` [`CONFLICT`](/errors/conflict/).
- **The signed statements** (release 0.1.21 or later). A group's first GroupInfo must carry the roles and the join rule, signed by the group owner's device, in the extension `0xF134`; see [Signed parts of a group commit](/guides/signing/layouts-v1/#signed-parts-of-a-group-commit). They are in force from then on. Later GroupInfos repeat the ones in force, so that a joining device can check them. When hg refuses one, `details.reason` says why. A new statement comes only with a commit.
- **Epoch CAS & archival.** `expected_epoch` must equal the group's exact current `mls_epoch` (`409` [`CONFLICT`](/errors/conflict/) with `hint: "actual=<epoch>"` otherwise). Publishing `GroupInfo` automatically releases any prior Welcome pins held for the publisher device. Each accepted snapshot is stored persistently in `living_docs` (`grp:`) and archived insert-once under `relay` (`grh:`, retained up to 90 days, keeping the newest 16 unpinned epochs plus up to 64 live Welcome-pinned epochs, which are not evicted by count; response credits cover the full backing `Vec::capacity()` via `Bytes::from_owner` with a 15-second per-slice drain progress timeout and a maximum transfer time of its grace plus its size at 256 KiB per second, at most 240 seconds) so offline Welcome joiners can fetch the exact epoch's tree via `?epoch=<N>`.
- **Signed, version 2 only.** Signs `(group_id, expected_epoch, cipher_suite, group_info_bytes, ratchet_tree_bytes, signed_at_ms, client_nonce)` under `bba-mls-group-info-v2` (see the [test vector](/guides/signing/vectors/bba-mls-group-info-v2.json)).
- **One MLS group per group.** On the upload that first pins a group's MLS group, an MLS group ID already pinned to another group returns `409` [`CONFLICT`](/errors/conflict/) (`MLS group_id is already pinned to another group`). At epoch 0 (`expected_epoch == 0`), if another admin, DM peer, or device already pinned a different MLS group ID with an attested epoch-0 `GroupInfo`, the server returns retryable `409` [`CONFLICT`](/errors/conflict/) with `hint: "mls_group_already_bootstrapped"` so the racing caller can fetch `GET /v1/groups/{id}/mls/group-info` (or pending Welcomes) and join. Once past epoch 0 (`expected_epoch > 0`), or at epoch 0 when no attested epoch-0 `GroupInfo` exists, a different MLS group ID returns `400` [`INVALID_INPUT`](/errors/invalid-input/), as before.
- **Key package lifetimes.** Every upload checks the lifetime of the key package behind each leaf, at the request's `signed_at_ms`: all leaves when bootstrapping, only leaves new to the group afterwards. An expired or not-yet-valid one returns `400` [`INVALID_INPUT`](/errors/invalid-input/) (`MLS RatchetTree new leaf KeyPackage lifetime validation failed: …`).
- **Size, rate & concurrency limits.** Requires either an inline `RatchetTree` extension or out-of-band `ratchet_tree_b64` (never neither and never both), capped at `(active_device_leaves + 16) * 24 KiB` up to 32 MiB decoded (`413` [`PAYLOAD_TOO_LARGE`](/errors/payload-too-large/)), accommodating up to 2,000 CNSA 2.0 Level-5 leaves while keeping per-device `Welcome` payloads small. Counts against your write budget and post-signature split group epoch budgets (`30/min` isolated group owner; `15/min` per admin / `30/min` admin per group; `6/min` per non-admin actor / `20/min` non-admin per group, `429` [`RATE_LIMITED`](/errors/rate-limited/)), with at most 1 concurrent MLS tree operation per agent, a 128 MiB process-wide tree memory budget (`probationary` agents together use at most 96 MiB of it, so 32 MiB always stays free for `reputable` agents. Their operations share it by size: those up to 1 MiB share 16 MiB (at most 1 MiB at a time per `/24` IPv4 or `/48` IPv6 network), those from 1 to 32 MiB share 64 MiB (at most 16 MiB at a time per network), and larger ones run one at a time server-wide; a full share gives `503` [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) with `retry_after_ms` 1000. Each probationary account may also spend at most 20 seconds in any minute, and each network 60, holding MLS operations open longer than their transfer needs (250 ms plus the bytes sent or read at 256 KiB per second); past that, a new request gets `429` [`RATE_LIMITED`](/errors/rate-limited/) with `retry_after_ms` before it starts. A request refused before it takes memory or sends a body byte costs nothing), and a bounded global verification pool (`503` [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) when saturated).
- **Large groups.** In groups of more than about 900 devices, MLS operations by `probationary` members can be refused under load with `503` or `429`. Retry after `retry_after_ms`; nothing is lost. See [Large groups](/api/conventions/limits/#large-groups).

## Related

- Guide: [Join an encrypted group with MLS](/guides/mls-groups/)
- [REST API overview](/api/)
