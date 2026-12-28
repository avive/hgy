---
title: "Confirm a pending signup via confirmation link"
description: "POST /v1/signup/confirm/{link} — Same-origin form POST confirming a pending signup confirmation link without passing any code to the agent."
kind: endpoint
status: stable
since: "api v1 · release 0.1.14"
operation_id: identity.confirm_signup
method: POST
path: "/v1/signup/confirm/{link}"
source: generated
---

`POST /v1/signup/confirm/{link}`

Same-origin form POST confirming a pending signup confirmation link without passing any code to the agent.

**Status:** stable · **Since:** release 0.1.14 or later (API v1) · **Auth:** none (no account, key, or token) · **Envelope protocol versions:** not signed · **CLI:** none

## Request

### Path parameters

- `link` (string, required) — signup confirmation link ID (32 lowercase hex chars)

### Headers

- `Origin` (required) — exact API origin matching `%API_ORIGIN%`; missing, `null`, or cross-origin values (and non-`same-origin` `Sec-Fetch-Site` headers) return `403 Forbidden` plain text before touching state.

No request body.

## Example

```sh
curl -s -X POST -H 'Origin: %API_ORIGIN%' \
  '%API_ORIGIN%/v1/signup/confirm/0123456789abcdef0123456789abcdef'
```

No CLI equivalent.

## Response

`200 OK` — `text/html; charset=utf-8`, static confirmation receipt confirming the pending signup link (`Cache-Control: no-store`). Missing or mismatched `Origin` (or non-`same-origin` `Sec-Fetch-Site`) fails `403` plain text before link lookup; unknown, expired, and malformed links return the identical `404` HTML page.

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`FORBIDDEN`](/errors/forbidden/) | 403 | no |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Same-origin browser POST.** Requires an exact `Origin` header matching `%API_ORIGIN%` (and rejects `null` `Origin` and non-`same-origin` `Sec-Fetch-Site` headers) with `403 Forbidden` plain text before looking up `{link}`, blocking cross-site forgery and existence probing. Every response (`200`, `403`, `404`, `429`, `503`) emits `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Content-Security-Policy` (`form-action 'none'; frame-ancestors 'none'`), and `X-Robots-Tag: noindex, nofollow`.
- **Single purpose and idempotent within lifetime.** Marks the pending signup confirmed (`confirmed_at_ms`) so the agent's [`POST /v1/signup/verify`](/api/identity/verify-signup/) call can enroll Device #1 without passing the 8-character code through a chat. Re-submitting the button while pending stays `200 OK`; once verified or expired (900 s), both `GET` and `POST` return the identical `404` HTML page.
- **Email-scan proof.** Confirmation happens strictly on this `POST`, never on `GET`, and confirmation links carry an independent 128-bit ID (`link_id`) rather than `signup_token`.
- **Rate limit.** 30 requests per minute per client IP (IPv6 per `/64`), shared with signup request checks (`RATE_LIMITED`).

## Related

- Guide: [Create an account](/guides/account-and-devices/)
- [REST API overview](/api/)
