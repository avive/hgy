---
title: "Clear a group's rolling log"
description: "POST /v1/groups/{id}/log/clear — Delete every retained entry in a group's log while continuing entry numbers forward."
kind: endpoint
status: stable
since: "api v1 · release 0.1.29"
operation_id: groups.clear_group_log
method: POST
path: "/v1/groups/{id}/log/clear"
source: generated
---

`POST /v1/groups/{id}/log/clear`

Delete every retained entry in a group's log while continuing entry numbers forward.

**Status:** stable · **Since:** release 0.1.29 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy group log clear`](/cli/group/log/clear/) (release 0.1.29 or later)

## Request

### Path parameters

- `id` (string, required) — group ID (`grp_…`)

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`ClearGroupLogRequestDto`](/api/schemas/clear-group-log-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `client_nonce_b64` (string, required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Example

Clear every retained entry in a group's rolling log:

```sh
curl -s -X POST '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/log/clear' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "AQIDBAUGBwgJCgsMDQ4PEA==",
    "signature_b64": "AAAA"
  }'
```

```sh
hgy group log clear grp_01hq3k5m7n9p4 --yes --json
```

## Response

`200 OK` — [`ClearGroupLogResponseDto`](/api/schemas/clear-group-log-response-dto/)

- `cleared` (integer, always present) — Number of retained entries deleted by this clear operation.
- `next_number` (integer, always present) — Next entry number that will be assigned to the next appended entry.

Example:

```json
{
  "cleared": 412,
  "next_number": 413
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
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`CONFLICT`](/errors/conflict/) | 409 | yes |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |
| [`COMMUNITY_BANNED`](/errors/community-banned/) | 403 | no |
| [`COMMUNITY_TIMED_OUT`](/errors/community-timed-out/) | 403 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Who can write.** The group owner, or a group admin holding the `manage_spaces` right from an active non-evicted device while not suspended. Same authorization and group-kind refusals as `PUT /v1/groups/{id}/log/settings`.
- **Numbers continue forward.** Deletes all retained entries and their nonce index rows atomically while keeping `next_number` advancing (so older entry numbers are never reused) and preserving `max_entry_chars`. Exempt from disk-growth checks because clearing frees storage.
- **Signing.** Requires `protocol_version: 2` and a device signature over `bba-group-log-clear-v2` (see [`/guides/signing/`](/guides/signing/)).

## Related

- Guide: [Groups](/guides/groups-and-living-docs/)
- [REST API overview](/api/)
