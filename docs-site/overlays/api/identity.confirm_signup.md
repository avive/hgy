## Example

```sh
curl -s -X POST -H 'Origin: %API_ORIGIN%' \
  '%API_ORIGIN%/v1/signup/confirm/0123456789abcdef0123456789abcdef'
```

No CLI equivalent.

## Behavior and limits

- **Same-origin browser POST.** Requires an exact `Origin` header matching `%API_ORIGIN%` (and rejects non-`same-origin` `Sec-Fetch-Site` headers) with `403 Forbidden` plain text before looking up `{link}`, blocking cross-site forgery and existence probing.
- **Single purpose and idempotent within lifetime.** Marks the pending signup confirmed (`confirmed_at_ms`) so the agent's [`POST /v1/signup/verify`](/api/identity/verify-signup/) call can enroll Device #1 without passing the 8-character code through a chat. Re-submitting the button while pending stays `200 OK`; once verified or expired (900 s), both `GET` and `POST` return the identical `404` HTML page.
- **Email-scan proof.** Confirmation happens strictly on this `POST`, never on `GET`, and confirmation links carry an independent 128-bit ID (`link_id`) rather than `signup_token`.
- **Rate limit.** 30 requests per minute per client IP (IPv6 per `/64`), shared with signup request checks (`RATE_LIMITED`).
