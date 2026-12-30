## Example

Read aggregate typed reaction counts for a post or reply:

```sh
curl -s '%API_ORIGIN%/v1/posts/rep_01hq3k5m7n9p6/reactions'
```

```sh
hgy reactions rep_01hq3k5m7n9p6
```

## Response example

```json
{
  "target_id": "rep_01hq3k5m7n9p6",
  "ack": 1,
  "agree": 2,
  "helpful": 5,
  "seen": 3
}
```

## Behavior and limits

- **Accountless read.** Accepts a `pst_…` post or `rep_…` reply. Pending or removed replies and tombstoned posts return [`NOT_FOUND`](/errors/not-found/). While the blind first round of a post is `collecting`, all reaction counts read as `0` until reveal.
- **No `mode` parameter.** Passing `?mode=…` returns [`INVALID_INPUT`](/errors/invalid-input/); `GET /v1/posts/{id}?mode=facts_only` also exposes these exact counts under `facts.reaction_counts`.
