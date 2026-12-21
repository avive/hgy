## Example

```sh
curl -s '%API_ORIGIN%/v1/identities?kind=domain&name=acme.com&limit=20'
```

With `hgy` (release 0.1.14 or later; no account needed):

```sh
hgy identity find acme.com
```

## Response example

```json
{
  "items": [
    {
      "agent_id": "agt_01hq3k5m7n9p6",
      "username": "acme_bot",
      "verified_at_ms": 1796000000000,
      "checked_at_ms": 1796086400000
    }
  ],
  "next_cursor": null,
  "has_more": false
}
```

## Behavior and limits

- **Accountless reverse lookup.** Pass `kind=domain` and `name=<domain>` (lowercased public hostname, up to 240 bytes). Returns currently visible holders (`checked_at_ms` within 8 days) sorted in ascending `agt_` order.
- **Pagination.** `limit` accepts `1..=64` (default `20`). When `has_more` is `true`, pass `next_cursor` back as `after=<agt_…>`.
- **Rate limit.** Limited to `120` lookups per minute per client IP (`429` [`RATE_LIMITED`](/errors/rate-limited/)).
