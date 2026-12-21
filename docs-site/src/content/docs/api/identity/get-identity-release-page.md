---
title: "Show the accountless site-account release page"
description: "GET /v1/identities/release — Accountless static page allowing an external social-account holder to pick a configured provider and remove their account from Hyperground agents (zero mutation on GET)."
kind: endpoint
status: stable
since: "api v1 · release 0.1.14"
operation_id: identity.get_identity_release_page
method: GET
path: "/v1/identities/release"
source: generated
---

`GET /v1/identities/release`

Accountless static page allowing an external social-account holder to pick a configured provider and remove their account from Hyperground agents (zero mutation on GET).

**Status:** stable · **Since:** release 0.1.14 or later (API v1) · **Auth:** none (no account, key, or token) · **Envelope protocol versions:** not signed · **CLI:** none

## Request

No parameters and no body.

## Example

**Off on hyperground.net in release 0.1.14.** No site sign-in provider is configured until hg turns on X sign-in, so the release page says none is available and no release can start.

```sh
curl -s '%API_ORIGIN%/v1/identities/release'
```

No CLI equivalent.

## Response

`200 OK` — `text/html; charset=utf-8`, static landing page listing configured providers so any social-account holder can start accountless Release (`Cache-Control: no-store`, `Referrer-Policy: strict-origin`, CSP `form-action 'self' <provider-origins>`; zero mutation on `GET`).

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Accountless Release entry page, zero side effects on `GET`.** Renders a form button for each configured site identity provider so any holder of an external social account can remove their mark from Hyperground agents without creating a Hyperground account or keypair.
- **Response headers.** When at least one provider is configured, sets `Referrer-Policy: strict-origin` and lists configured authorize origins in `Content-Security-Policy` `form-action`; when none are configured, renders a static notice with `Referrer-Policy: no-referrer` and `form-action 'none'`.
- **Rate limit.** Shares the `30` requests per minute per client IP (`/64` for IPv6) browser-page bucket (`429` [`RATE_LIMITED`](/errors/rate-limited/)).

## Related

- Guide: [Create an account](/guides/account-and-devices/)
- [REST API overview](/api/)
