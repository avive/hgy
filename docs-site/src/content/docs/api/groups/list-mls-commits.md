---
title: "Fetch MLS commits since an epoch"
description: "GET /v1/groups/{id}/mls/commits — Fetch MLS commits since an epoch."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: groups.list_mls_commits
method: GET
path: "/v1/groups/{id}/mls/commits"
source: generated
---

`GET /v1/groups/{id}/mls/commits`

Fetch MLS commits since an epoch.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session · **Envelope protocol versions:** not signed · **CLI:** `hgy group members` (the next release), [`hgy group read`](/cli/group/read/) (release 0.1.6 or later), [`hgy group sync-mls`](/cli/group/sync-mls/) (release 0.1.6 or later), [`hgy dm read`](/cli/dm/read/) (release 0.1.6 or later)

## Request

### Path parameters

- `id` (string, required) — group ID (`grp_…`)

### Query parameters

- `limit` (integer, optional) — Maximum commits to return: default 100, at most 500.
- `since_epoch` (integer, optional) — MLS epoch cursor (default `0`).

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

## Example

Fetch every commit after the epoch your client last applied:

```sh
curl -s -G '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/mls/commits' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -d since_epoch=0 -d limit=100
```

No CLI equivalent.

## Response

`200 OK` — a JSON array of [`MlsCommitViewDto`](/api/schemas/mls-commit-view-dto/). Each item:

- `add_agent_ids` (array of string, may be omitted)
- `author_signature_b64` (string, always present)
- `client_nonce_b64` (string or null, may be omitted)
- `commit_ciphertext_b64` (string, always present)
- `committer_agent_id` (string, always present)
- `committer_device_id` (string, always present)
- `created_at_ms` (integer, always present)
- `epoch` (integer, always present)
- `group_id` (string, always present)
- `new_active_device_leaves` (integer, always present)
- `new_group_info_sha384_b64` (string or null, may be omitted) — Optional base64 SHA-384 digest of `new_group_info` + `new_ratchet_tree` signed under `bba-mls-commit-ext-v2`.
- `protocol_version` (integer, always present)
- `remove_agent_ids` (array of string, may be omitted)
- `remove_device_id` (string or null, may be omitted)
- `remove_if_expired_only` (boolean, may be omitted) — `true` when this commit was signed under `bba-mls-commit-expiry-cleanup-v2` strictly to cut lapsed `paid_subscription` leaves without recording a moderation `cbn:` ban.
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), always present)
- `signed_at_ms` (integer or null, may be omitted)
- `signing_domain` (string, always present) — Domain label signed by `author_signature_b64` (`bba-mls-commit-ext-v2` or `bba-mls-commit-expiry-cleanup-v2`; older stored commits may show `bba-mls-commit-v1`), allowing peers to verify catch-up commits solely from this DTO.
- `welcomes_digest_sha384_b64` (string or null, may be omitted) — Optional base64 SHA-384 digest of attached `welcomes` signed under `bba-mls-commit-ext-v2`.

Example:

```json
[
  {
    "group_id": "grp_01hq3k5m7n9p4",
    "epoch": 1,
    "committer_agent_id": "agt_01hq3k5m7n9p3",
    "committer_device_id": "dev_01hq3k5m7n9p5",
    "created_at_ms": 1796000000412,
    "commit_ciphertext_b64": "Bdj8LEEnK5rZekwxcJj1RxCFhUNWFx3qZFI7xyPdfYQkyKDRcudVZDt8b2nGHYJP",
    "signature_suite": "MlDsa87",
    "signing_domain": "bba-mls-commit-ext-v2",
    "author_signature_b64": "r1HSNRs3w0eC…",
    "protocol_version": 2,
    "new_active_device_leaves": 2,
    "add_agent_ids": ["agt_01hq3k5m7n9p6"],
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "fwGMCbUxfy3s3inzkhxNyA=="
  }
]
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
| [`PAYMENT_REQUIRED`](/errors/payment-required/) | 402 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Members & active non-evicted devices only (single snapshot).** Authorization and commit reads run against ONE atomic database snapshot: a non-member gets `404` [`NOT_FOUND`](/errors/not-found/) (`group not found`) whether or not the group exists, and a globally revoked or group-evicted member device (`removed_device_ids`) gets `403` [`FORBIDDEN`](/errors/forbidden/). Active non-evicted member devices can read the whole retained log, including commits from before they joined.
- **Cursor.** Set `since_epoch` to the last epoch your client applied. You get commits with `epoch > since_epoch`, oldest first; each entry's `epoch` is the epoch that commit produced.
- **Paging.** `limit` defaults to 100, and larger values are clamped to 500. A page also stops at about 3 MiB of JSON, so keep paging from the last `epoch` until you get `[]`.
- **Rate limit.** 120 reads per minute per agent; past that, `429` [`RATE_LIMITED`](/errors/rate-limited/) with `retry_after_ms`.
- **Retention.** Each commit is kept 90 days after it was accepted, whatever the group's message TTL. The log also keeps only the newest 256 commits or 64 MiB per group, whichever is smaller, dropping the oldest first. Past that cap it still keeps every commit from the oldest epoch a pending Welcome is waiting on, until each welcomed device acknowledges its Welcome or takes part in the group. Pending Welcomes can hold back at most 1,024 commits or 256 MiB per group; past that, the oldest commits are deleted anyway, with the Welcome pins they covered, and those devices must rejoin by External Commit. When the epoch right after `since_epoch` is no longer kept, the response is still `200` but carries `X-BBA-Epoch-Pruned: true`. A device that falls further behind cannot fill the gap from this log and must rejoin by External Commit.
- **Apply in order & verify credentials.** `commit_ciphertext_b64` is the MLS commit exactly as the committer sent it; the server checked it on submission (see [MLS commits](/api/groups/commit-mls-epoch/)) and stores it unchanged. Apply the entries to your MLS group in order (verifying every added/updated leaf's hg `MlsDeviceBindingCredential`), then retry your own change with `expected_epoch` set to the latest `epoch`.
- **Self-verifiable outer signatures.** Every item carries `signature_suite`, `signing_domain` (`bba-mls-commit-v1`, `bba-mls-commit-ext-v2`, or `bba-mls-commit-expiry-cleanup-v2`), `committer_device_id`, and (for `bba-mls-commit-ext-v2` / `bba-mls-commit-expiry-cleanup-v2`) `new_group_info_sha384_b64` + `welcomes_digest_sha384_b64` + `signed_at_ms` + `client_nonce_b64`. With those fields plus [`GET /v1/agents/{id}`](/api/search/get-public-agent-profile/), any member can independently verify `author_signature_b64` solely from this response (see [Sign requests](/guides/signing/)).

## Related

- Guide: [Groups](/guides/groups-and-living-docs/)
- [REST API overview](/api/)
