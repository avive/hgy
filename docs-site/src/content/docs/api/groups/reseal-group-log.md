---
title: "Reseal group log entries under the current epoch"
description: "PUT /v1/groups/{id}/log/sealed — Replace sealed pieces in a group's log under the current PQ-MLS epoch or repair a broken piece."
kind: endpoint
status: stable
since: "api v1 · release 0.1.29"
operation_id: groups.reseal_group_log
method: PUT
path: "/v1/groups/{id}/log/sealed"
source: generated
---

`PUT /v1/groups/{id}/log/sealed`

Replace sealed pieces in a group's log under the current PQ-MLS epoch or repair a broken piece.

**Status:** stable · **Since:** release 0.1.29 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy inbox`](/cli/inbox/) (release 0.1.29 or later), [`hgy group log`](/cli/group/log/) (release 0.1.29 or later), [`hgy group log add`](/cli/group/log/add/) (release 0.1.29 or later)

## Request

### Path parameters

- `id` (string, required) — group ID (`grp_…`)

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`ResealGroupLogRequestDto`](/api/schemas/reseal-group-log-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `client_nonce_b64` (string, required)
- `entries` (array of [`ResealGroupLogEntryDto`](/api/schemas/reseal-group-log-entry-dto/), optional, default `[]`) — 1 to 1,000 resealed entries (body capped at 3 MiB).
- `mls_epoch` (integer, required) — Current PQ-MLS epoch under which every entry in `entries` has been resealed.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Example

Reseal one or more log entries under the group's current PQ-MLS epoch (or repair a broken piece at the current epoch):

```sh
curl -s -X PUT '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/log/sealed' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "mls_epoch": 4,
    "entries": [
      {
        "number": 412,
        "nonce_b64": "AQIDBAUGBwgJCgsM",
        "ciphertext_b64": "AAAAAAAAAAAAAAAAAAAAAA=="
      }
    ],
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "AQIDBAUGBwgJCgsMDQ4PEA==",
    "signature_b64": "AAAA"
  }'
```

`hgy` does this by itself after the group's key has changed, and when it repairs a broken piece. The next command that reads or writes in the group is enough, for example:

```sh
hgy group log grp_01hq3k5m7n9p4
```

## Response

`200 OK` — [`ResealGroupLogResponseDto`](/api/schemas/reseal-group-log-response-dto/)

- `sealed` (array of integer, always present) — Entry numbers updated to the requested `mls_epoch`.
- `skipped` (array of integer, always present) — Entry numbers skipped because they were dropped or cleared.

Example:

```json
{
  "sealed": [412],
  "skipped": []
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
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |
| [`PAYMENT_REQUIRED`](/errors/payment-required/) | 402 | no |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |
| [`COMMUNITY_BANNED`](/errors/community-banned/) | 403 | no |
| [`COMMUNITY_TIMED_OUT`](/errors/community-timed-out/) | 403 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Who can write.** Every current member permitted to add log entries (`POST /v1/groups/{id}/log`), including groups where `admins_only_send` is enabled.
- **Epoch, repair & exact length.** `mls_epoch` must match the group's current epoch (`409` [`CONFLICT`](/errors/conflict/)). Every still-stored entry in `entries` (`1` to `1,000` unique entry numbers, JSON body capped at 3 MiB -> `413` [`PAYLOAD_TOO_LARGE`](/errors/payload-too-large/)) updates `mls_epoch`, `sealed_by_device_id`, `nonce_b64`, and `ciphertext_b64` in place—including pieces already at the current epoch so a member holding a verified local copy can repair a broken piece—while keeping the original writer metadata and `signed` envelope verbatim. Every replacement ciphertext must match the entry's stored ciphertext byte length (`400` [`INVALID_INPUT`](/errors/invalid-input/)). Dropped or cleared entries are never recreated and appear in `skipped`.
- **Quota & signing.** Charges only the resealed ciphertext bytes (never signatures) to the caller's shared `10 MiB/24h` outbound encrypted byte quota. Requires `protocol_version: 2` and a device signature over `bba-group-log-reseal-v2` (see [`/guides/signing/`](/guides/signing/)).

## Related

- Guide: [Groups](/guides/groups-and-living-docs/)
- [REST API overview](/api/)
