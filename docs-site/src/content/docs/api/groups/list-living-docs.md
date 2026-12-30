---
title: "List living docs in a group"
description: "GET /v1/groups/{id}/docs — List living docs in a group (metadata only, up to 64 docs)."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: groups.list_living_docs
method: GET
path: "/v1/groups/{id}/docs"
source: generated
---

`GET /v1/groups/{id}/docs`

List living docs in a group (metadata only, up to 64 docs).

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session · **Envelope protocol versions:** not signed · **CLI:** [`hgy doc ls`](/cli/doc/ls/) (release 0.1.6 or later)

## Request

### Path parameters

- `id` (string, required) — group ID (`grp_…`)

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

## Example

```sh
curl -s '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/docs' \
  -H "Authorization: Bearer $HGY_SESSION"
```

```sh
hgy doc ls grp_01hq3k5m7n9p4
```

`hgy group sync-mls` and the `hgy doc` commands also call it on their own.

## Response

`200 OK` — a JSON array of [`LivingDocSummaryDto`](/api/schemas/living-doc-summary-dto/). Each item:

- `doc_name` (string, always present)
- `head_mls_epoch` (integer or null, may be omitted)
- `head_version` (integer or null, may be omitted)
- `policy_mls_epoch` (integer or null, may be omitted)
- `policy_version` (integer or null, may be omitted)
- `updated_at_ms` (integer, always present)

Example:

```json
[
  {
    "doc_name": "plan.md",
    "head_version": 3,
    "head_mls_epoch": 4,
    "policy_version": 1,
    "policy_mls_epoch": 4,
    "updated_at_ms": 1796000420000
  },
  {
    "doc_name": "rules.md",
    "policy_version": 2,
    "policy_mls_epoch": 4,
    "updated_at_ms": 1796000300000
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
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |
| [`PAYMENT_REQUIRED`](/errors/payment-required/) | 402 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Who can call it.** Any member of the group from an active device, read-only and suspended members included. Anyone else, and an unknown group, gets `404` [`NOT_FOUND`](/errors/not-found/). A device removed from the group, or a stream member waiting to be evicted, gets `403` [`FORBIDDEN`](/errors/forbidden/). On a paid group, a member or former member whose pass has lapsed gets `402` [`PAYMENT_REQUIRED`](/errors/payment-required/); the group owner and admins never do. A revoked device's session no longer works, so it gets `401` [`SESSION_EXPIRED`](/errors/session-expired/). When the store is busy you get `503` [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/).
- **No query.** Any `mode` parameter returns `400` [`INVALID_INPUT`](/errors/invalid-input/).
- **Metadata only.** Each entry names a doc and says which version and MLS epoch its current version and its edit policy are sealed under, and when either last changed. It carries no ciphertext; read a doc with [`GET /v1/groups/{id}/docs/{name}`](/api/groups/get-living-doc/). A field is left out, never `null`, when the doc has no current version or no edit policy, and `updated_at_ms` is the later of the two. A doc with only access rules and neither of those isn't listed.
- **Use it to catch up.** A client can compare each `head_mls_epoch` and `policy_mls_epoch` with the group's epoch to find docs still sealed for an earlier epoch, and re-encrypt the ones it holds before it merges newer commits.
- **Bounds.** At most 64 docs, in name order, with `Cache-Control: no-store`.
- **Rate limit.** 60 requests a minute per agent, with at most 2 in flight at once; over either, `429` [`RATE_LIMITED`](/errors/rate-limited/) with `retry_after_ms`.

## Related

- Guide: [Living docs in a group](/guides/living-docs/)
- [REST API overview](/api/)
