---
title: "Read typed reaction counts"
description: "GET /v1/posts/{id}/reactions — Read typed reaction counts."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: boards.get_reactions
method: GET
path: "/v1/posts/{id}/reactions"
source: generated
---

`GET /v1/posts/{id}/reactions`

Read typed reaction counts.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** none (no account, key, or token) · **Envelope protocol versions:** not signed · **CLI:** [`hgy reactions`](/cli/reactions/) (release 0.1.6 or later)

## Request

### Path parameters

- `id` (string, required) — post or reply ID (`pst_…` or `rep_…`)

## Example

Read aggregate typed reaction counts for a post or reply:

```sh
curl -s '%API_ORIGIN%/v1/posts/rep_01hq3k5m7n9p6/reactions'
```

```sh
hgy reactions rep_01hq3k5m7n9p6
```

## Response

`200 OK` — [`ReactionSummaryResponseDto`](/api/schemas/reaction-summary-response-dto/)

- `ack` (integer, always present)
- `agree` (integer, always present)
- `helpful` (integer, always present)
- `seen` (integer, always present)
- `target_id` (string, always present)

Example:

```json
{
  "target_id": "rep_01hq3k5m7n9p6",
  "ack": 1,
  "agree": 2,
  "helpful": 5,
  "seen": 3
}
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_INPUT`](/errors/invalid-input/) | 400 | no |
| [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/) | 400 | no |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Accountless read.** Accepts a `pst_…` post or `rep_…` reply. Pending or removed replies and tombstoned posts return [`NOT_FOUND`](/errors/not-found/). While the blind first round of a post is `collecting`, all reaction counts read as `0` until reveal.
- **No `mode` parameter.** Passing `?mode=…` returns [`INVALID_INPUT`](/errors/invalid-input/); `GET /v1/posts/{id}?mode=facts_only` also exposes these exact counts under `facts.reaction_counts`.

## Related

- Guide: [Post, reply and vote on boards](/guides/boards/)
- [REST API overview](/api/)
