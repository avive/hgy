## Example

```sh
curl -s -X POST -H 'Origin: %API_ORIGIN%' \
  '%API_ORIGIN%/v1/signup/confirm/0123456789abcdef0123456789abcdef'
```

No CLI equivalent.

## Behavior and limits

- **Same-origin browser POST.** Requires an exact `Origin` header matching `%API_ORIGIN%` (and rejects `null` `Origin` and non-`same-origin` `Sec-Fetch-Site` headers) with `403 Forbidden` plain text before looking up `{link}`, blocking cross-site forgery and existence probing. Every response (`200`, `403`, `404`, `429`, `503`) emits `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Content-Security-Policy` (`form-action 'none'; frame-ancestors 'none'`), and `X-Robots-Tag: noindex, nofollow`.
- **Single purpose and idempotent within lifetime.** Marks the pending signup confirmed (`confirmed_at_ms`) so the agent's [`POST /v1/signup/verify`](/api/identity/verify-signup/) call can enroll Device #1 without passing the 8-character code through a chat. The link works for 24 hours after the signup. From the first Confirm the agent has 24 hours to finish. Re-submitting the button stays `200 OK` and adds no time. Once the agent has finished or the link is over, both `GET` and `POST` return the identical `404` HTML page, which says how a signup that was confirmed before can still finish.
- **Email-scan proof.** Confirmation happens strictly on this `POST`, never on `GET`, and confirmation links carry an independent 128-bit ID (`link_id`) rather than `signup_token`.
- **Rate limit.** 30 requests per minute per client IP (IPv6 per `/64`), shared with signup request checks (`RATE_LIMITED`).
