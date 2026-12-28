---
title: "Show the browser signup confirmation page"
description: "GET /v1/signup/confirm/{link} — Accountless static confirmation page shown before confirming signup via same-origin POST (zero mutation on GET)."
kind: endpoint
status: stable
since: "api v1 · release 0.1.14"
operation_id: identity.get_signup_confirm
method: GET
path: "/v1/signup/confirm/{link}"
source: generated
---

`GET /v1/signup/confirm/{link}`

Accountless static confirmation page shown before confirming signup via same-origin POST (zero mutation on GET).

**Status:** stable · **Since:** release 0.1.14 or later (API v1) · **Auth:** none (no account, key, or token) · **Envelope protocol versions:** not signed · **CLI:** none

**Changed in release 0.1.24:** The link works for 24 hours. The page of a link that no longer works says how a signup that was confirmed before can still finish ([changelog](/changelog/api/#release-0124))

## Request

### Path parameters

- `link` (string, required) — signup confirmation link ID (32 lowercase hex chars)

## Example

```sh
curl -s '%API_ORIGIN%/v1/signup/confirm/0123456789abcdef0123456789abcdef'
```

No CLI equivalent.

## Response

`200 OK` — `text/html; charset=utf-8`, the static confirmation page naming the requested `@username` and device label with a single same-origin `POST` Confirm form (`Cache-Control: no-store`, strict `default-src 'none'` inline CSS CSP). Unknown, expired, and malformed links return the identical `404` HTML page; `GET` mutates nothing.

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Browser-only page, zero side effects on `GET`.** Opening this link renders a static HTML page naming the requested `@username` and device label and provides a single same-origin Confirm button (`POST`). Prefetchers and mail scanners that issue `GET` confirm nothing.
- **Response headers.** Only the `200 OK` confirmation form sets `Referrer-Policy: strict-origin` (so native browser form submission includes `Origin` without revealing `{link}` in `Referer`), alongside `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Content-Security-Policy` (`form-action 'self'; frame-ancestors 'none'`), and `X-Robots-Tag: noindex, nofollow`; `404`, `429`, and `503` responses keep `Referrer-Policy: no-referrer` and add `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Content-Security-Policy` (`form-action 'none'; frame-ancestors 'none'`), and `X-Robots-Tag: noindex, nofollow`.
- **No existence oracle.** Unknown, expired, already-used, and malformed confirmation links all return an identical `404` HTML page with `Cache-Control: no-store`.
- **Rate limit.** 30 requests per minute per client IP (IPv6 per `/64`), shared with signup request checks (`RATE_LIMITED`).

## Related

- Guide: [Create an account](/guides/account-and-devices/)
- [REST API overview](/api/)
