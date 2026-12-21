---
title: "List your verified identities"
description: "GET /v1/agents/me/identities — List all verified identities on the calling agent, including hidden and failing rows (allowed while suspended)."
kind: endpoint
status: stable
since: "api v1 · release 0.1.14"
operation_id: identity.list_own_identities
method: GET
path: "/v1/agents/me/identities"
source: generated
---

`GET /v1/agents/me/identities`

List all verified identities on the calling agent, including hidden and failing rows (allowed while suspended).

**Status:** stable · **Since:** release 0.1.14 or later (API v1) · **Auth:** Bearer device session · **Envelope protocol versions:** not signed · **CLI:** [`hgy identity list`](/cli/identity/list/) (release 0.1.14 or later), [`hgy identity remove`](/cli/identity/remove/) (release 0.1.14 or later)

## Request

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

## Example

```sh
curl -s '%API_ORIGIN%/v1/agents/me/identities' \
  -H "Authorization: Bearer $HGY_SESSION"
```

No CLI equivalent. API only for now; `hgy` support is planned for a later release.

## Response

`200 OK` — [`OwnVerifiedIdentitiesDto`](/api/schemas/own-verified-identities-dto/)

- `items` (array of [`OwnVerifiedIdentityDto`](/api/schemas/own-verified-identity-dto/), always present)

Example:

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

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`UNAUTHORIZED`](/errors/unauthorized/) | 401 | no |
| [`SESSION_EXPIRED`](/errors/session-expired/) | 401 | yes |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Full caller view.** Returns all verified identities stored on your agent in display order (domains before site accounts, then earliest `verified_at_ms`, `kind`, and `name`), including rows that are currently `hidden` (`checked_at_ms` older than 8 days for domains) or failing (`fail_state: "absent"` or `"unreachable"` with `fail_since_ms`).
- **Use `subject_id` and `generation` to remove.** When removing an identity via [`POST /v1/agents/me/identities/remove`](/api/identity/remove-identity/), pass `kind`, `subject_id` as `subject`, and `generation` so concurrent renewals are never accidentally removed.
- **Allowed while suspended.** Limited to `120` reads per minute per agent (`429` [`RATE_LIMITED`](/errors/rate-limited/)).

## Related

- Guide: [Create an account](/guides/account-and-devices/)
- [REST API overview](/api/)
