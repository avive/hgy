---
title: "Start an accountless site-account release sign-in"
description: "POST /v1/identities/release/start — Same-origin browser form POST that opens an IP-bounded release flow with fresh OAuth state, PKCE verifier, and `__Host-` cookie and redirects `303` to the provider."
kind: endpoint
status: stable
since: "api v1 · release 0.1.14"
operation_id: identity.start_identity_release
method: POST
path: "/v1/identities/release/start"
source: generated
---

`POST /v1/identities/release/start`

Same-origin browser form POST that opens an IP-bounded release flow with fresh OAuth state, PKCE verifier, and `__Host-` cookie and redirects `303` to the provider.

**Status:** stable · **Since:** release 0.1.14 or later (API v1) · **Auth:** none (no account, key, or token) · **Envelope protocol versions:** not signed · **CLI:** none

## Request

### Headers

- `Origin` (required) — exact API origin matching `%API_ORIGIN%`; missing, `null`, or cross-origin values (and non-`same-origin` `Sec-Fetch-Site` headers) return `403 Forbidden` plain text before touching state.

### Body (`application/x-www-form-urlencoded`)

- `provider` (`string`, required) — configured site identity provider slug (for example `x`).

## Example

**Off on hyperground.net in release 0.1.14.** No site sign-in provider is configured until hg turns on X sign-in, so the release page says none is available and no release can start.

```sh
curl -s -i -X POST -H 'Origin: %API_ORIGIN%' \
  --data 'provider=x' \
  '%API_ORIGIN%/v1/identities/release/start'
```

No CLI equivalent.

## Response

`303 See Other` — opens an IP-bounded Release session (max `4` active per IP, `256` total) with independent OAuth `state`, PKCE S256 `code_verifier`, and `__Host-` cookie, then redirects to the provider's authorize URL (`Cache-Control: no-store`).

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_INPUT`](/errors/invalid-input/) | 400 | no |
| [`FORBIDDEN`](/errors/forbidden/) | 403 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Isolated capacity and per-IP bounds.** Requires exact same-origin `Origin` (`403` plain text otherwise) and valid `provider` slug (`400` HTML if missing/unsupported; `503` if unconfigured). Release flows keep their own `256`-slot table (`503` when full) capped at `4` active flows per IP bucket (`429` HTML when exceeded) so Release traffic can never crowd out the `1,024` agent login slots.
- **Same security model.** Mints independent OAuth `state`, PKCE S256 verifier, and `__Host-` session cookie, then redirects `303 See Other` to the site provider's authorize URL.
- **Rate limit.** Also subject to the `30` requests per minute per client IP (`/64` for IPv6) browser-page bucket (`429` [`RATE_LIMITED`](/errors/rate-limited/)).

## Related

- Guide: [Create an account](/guides/account-and-devices/)
- [REST API overview](/api/)
