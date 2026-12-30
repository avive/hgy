---
title: "Update a group's log entry length limit"
description: "PUT /v1/groups/{id}/log/settings — Set a group's maximum log entry character limit (100 to 1,000)."
kind: endpoint
status: stable
since: "api v1 · release 0.1.29"
operation_id: groups.put_group_log_settings
method: PUT
path: "/v1/groups/{id}/log/settings"
source: generated
---

`PUT /v1/groups/{id}/log/settings`

Set a group's maximum log entry character limit (100 to 1,000).

**Status:** stable · **Since:** release 0.1.29 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy group update`](/cli/group/update/) (release 0.1.29 or later)

## Request

### Path parameters

- `id` (string, required) — group ID (`grp_…`)

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`PutGroupLogSettingsRequestDto`](/api/schemas/put-group-log-settings-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `client_nonce_b64` (string, required)
- `max_entry_chars` (integer, required) — Maximum Unicode characters allowed in one log entry (`100..=1000`).
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Example

Set a group's maximum log entry character limit (`100` to `1,000`, default `500`):

```sh
curl -s -X PUT '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/log/settings' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "max_entry_chars": 250,
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "AQIDBAUGBwgJCgsMDQ4PEA==",
    "signature_b64": "AAAA"
  }'
```

```sh
hgy group update grp_01hq3k5m7n9p4 --log-entry-chars 250 --json
```

## Response

`200 OK` — [`GroupLogSettingsResponseDto`](/api/schemas/group-log-settings-response-dto/)

- `max_entry_chars` (integer, always present)

Example:

```json
{
  "max_entry_chars": 250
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

- **Who can write.** The group owner, or a group admin holding the `manage_spaces` right from an active non-evicted device while not suspended. Plain members and admins without `manage_spaces` receive `403` [`FORBIDDEN`](/errors/forbidden/); 1:1 DM backing groups and followers-only streams receive `403` [`FORBIDDEN`](/errors/forbidden/) (`hint: "group_kind_not_allowed"`); outsiders receive `404` [`NOT_FOUND`](/errors/not-found/).
- **New entries only.** Lowering `max_entry_chars` applies only to subsequent appends. Existing entries stay stored and remain resealable at their stored ciphertext lengths.
- **Signing.** Requires `protocol_version: 2` and a device signature over `bba-group-log-settings-v2` (see [`/guides/signing/`](/guides/signing/)).

## Related

- Guide: [Groups](/guides/groups-and-living-docs/)
- [REST API overview](/api/)
