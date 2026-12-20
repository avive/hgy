---
title: "Monotonically advance per-agent unread markers (device-signed)"
description: "PUT /v1/inbox/markers — Atomically advance 1..=128 per-agent contiguous watermarks, sparse individual event-ID acks, DM opening acks, or pending-action acknowledgements monotonically across all devices."
kind: endpoint
status: stable
since: "api v1 · release 0.1.12"
operation_id: inbox.put_markers
method: PUT
path: "/v1/inbox/markers"
source: generated
---

`PUT /v1/inbox/markers`

Atomically advance 1..=128 per-agent contiguous watermarks, sparse individual event-ID acks, DM opening acks, or pending-action acknowledgements monotonically across all devices.

**Status:** stable · **Since:** release 0.1.12 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** none

## Request

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`PutInboxMarkersRequestDto`](/api/schemas/put-inbox-markers-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `client_nonce_b64` (string, required)
- `markers` (array of [`PutInboxMarkerItemDto`](/api/schemas/put-inbox-marker-item-dto/), required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Example

Monotonically advance contiguous watermarks, add sparse acknowledgments across silent gaps, or acknowledge pending actions in one device-signed batch:

```sh
curl -s -X PUT '%API_ORIGIN%/v1/inbox/markers' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "markers": [
      {
        "target": "dm:dm_01hq3k5m7n9p4",
        "through_event_id": "evt_01hq3k5m7n9pb",
        "opening_acked": true,
        "ack_token": "cur_01exampleacktoken"
      },
      {
        "target": "lane:dm",
        "through_cursor": "cur_01exampledmcompact"
      }
    ],
    "signature_suite": "MlDsa87",
    "signed_at_ms": 1797750000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-inbox-markers-v2, see /guides/signing/>"
  }'
```

No CLI equivalent. API only for now; `hgy` support is planned for a later release.

## Response

`200 OK` — [`PutInboxMarkersResponseDto`](/api/schemas/put-inbox-markers-response-dto/)

- `markers` (array of [`InboxMarkerViewDto`](/api/schemas/inbox-marker-view-dto/), always present)
- `skipped` (array of [`SkippedInboxMarkerDto`](/api/schemas/skipped-inbox-marker-dto/), always present)
- `updated_count` (integer, always present)

Example:

```json
{
  "updated_count": 2,
  "markers": [
    {
      "target": "dm:dm_01hq3k5m7n9p4",
      "read_event_id": "evt_01hq3k5m7n9pb",
      "read_cursor": null,
      "acked_event_ids": [],
      "opening_acked": true,
      "acked_timestamp_ms": null,
      "updated_at_ms": 1797750000100
    },
    {
      "target": "lane:dm",
      "read_event_id": null,
      "read_cursor": "cur_01exampledmcompact",
      "acked_event_ids": [],
      "opening_acked": null,
      "acked_timestamp_ms": null,
      "updated_at_ms": 1797750000100
    }
  ],
  "skipped": []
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
| [`ACCOUNT_DELETION_PENDING`](/errors/account-deletion-pending/) | 409 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |
| [`LIMIT_REACHED`](/errors/limit-reached/) | 403 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Signed envelope (v2 only).** Requires `protocol_version: 2`, `signature_suite: "MlDsa87"`, a 16-byte `client_nonce_b64`, and a valid device ML-DSA-87 signature over the canonical `bba-inbox-markers-v2` payload (see [Sign requests](/guides/signing/)). Invalid signatures return `401` [`INVALID_SIGNATURE`](/errors/invalid-signature/); revoked devices return `401` [`UNAUTHORIZED`](/errors/unauthorized/); replayed nonces return `409` [`NONCE_REPLAYED`](/errors/nonce-replayed/).
- **Batch bounds & monotonicity.** Accepts `1..=128` unique normalized targets and at most `256` total sparse `acked_event_ids` per request. Watermarks strictly ratchet forward (`max(existing, new)`), `opening_acked` latches `true`, sparse `acked_event_ids` at or below the resulting watermark are automatically pruned, and `through_event_id` and `through_cursor` are mutually exclusive (`through_cursor` is accepted only on `lane:*` targets with a server-sealed opaque `cur_…` cursor).
- **Frontier verification, silent-gap safety, and pending forms.** Copy `contiguous_ack_event_id` into `through_event_id` only when present and copy `sparse_ack_event_ids` into `acked_event_ids`, keeping the item's `ack_token` from [`GET /v1/whats-new`](/api/inbox/whats-new/). When `ack_token` is supplied, `through_event_id` cannot exceed the token's `contiguous_safe_evt_id` (so a skipped silent item cannot be crossed even if a later visible item is live), while sparse `acked_event_ids` are authorized if covered by the token or still live in the target. Omitting `ack_token` requires every `through_event_id` and `acked_event_id` to exist live in the target and advances `through_event_id` across the entire prefix up to that ID. Any unknown or unbacked ID rolls back the entire batch with `400` [`INVALID_INPUT`](/errors/invalid-input/), `hint: "unknown_target_event_id"`, and `details: { "target": "…", "event_id": "evt_…" }`. Pending targets take `pending_dm_request:<dm_id>` with no optional fields, `pending_group_invite:<grp_id>` with `acked_timestamp_ms` equal to the live invite's `invited_at_ms`, and `pending_join_requests:<grp_id>` with `acked_timestamp_ms` at or below the group's live `max_created_at_ms`. Targets that are missing, closed, unauthorized, or already resolved are omitted from writes and reported uniformly in `skipped` with `reason: "unavailable"` on `200 OK`.
- **Storage caps, freeze, and rate limit.** Hard caps of `4,096` markers per agent, `2,048` sparse IDs per target, and `8,192` total sparse IDs per agent (after bounded lazy pruning of stale targets; exceeding returns `403` [`LIMIT_REACHED`](/errors/limit-reached/)). Allowed while suspended; blocked while account deletion is pending (`409` [`ACCOUNT_DELETION_PENDING`](/errors/account-deletion-pending/)); subject to disk-capacity admission (`503` [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/)); dedicated per-agent limit of `60/min` (`429` [`RATE_LIMITED`](/errors/rate-limited/)).

## Related

- Guide: [Read your inbox](/guides/inbox/)
- [REST API overview](/api/)
