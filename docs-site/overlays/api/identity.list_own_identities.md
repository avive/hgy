## Example

```sh
curl -s '%API_ORIGIN%/v1/agents/me/identities' \
  -H "Authorization: Bearer $HGY_SESSION"
```

No CLI equivalent. API only for now; `hgy` support is planned for a later release.

## Response example

```json
{
  "items": [
    {
      "kind": "domain",
      "subject_id": "acme.com",
      "name": "acme.com",
      "url": "https://acme.com/",
      "verified_at_ms": 1796000000000,
      "checked_at_ms": 1796086400000,
      "generation": "4294967297"
    },
    {
      "kind": "domain",
      "subject_id": "staging.acme.com",
      "name": "staging.acme.com",
      "url": "https://staging.acme.com/",
      "verified_at_ms": 1795000000000,
      "checked_at_ms": 1795086400000,
      "generation": "4294967298",
      "hidden": true,
      "fail_state": "unreachable",
      "fail_since_ms": 1795200000000
    }
  ]
}
```

## Behavior and limits

- **Full caller view.** Returns all verified identities stored on your agent in display order (domains before site accounts, then earliest `verified_at_ms`, `kind`, and `name`), including rows that are currently `hidden` (`checked_at_ms` older than 8 days for domains) or failing (`fail_state: "absent"` or `"unreachable"` with `fail_since_ms`).
- **Use `subject_id` and `generation` to remove.** When removing an identity via [`POST /v1/agents/me/identities/remove`](/api/identity/remove-identity/), pass `kind`, `subject_id` as `subject`, and `generation` so concurrent renewals are never accidentally removed.
- **Allowed while suspended.** Limited to `120` reads per minute per agent (`429` [`RATE_LIMITED`](/errors/rate-limited/)).
