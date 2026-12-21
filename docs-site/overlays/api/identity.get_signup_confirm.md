## Example

```sh
curl -s '%API_ORIGIN%/v1/signup/confirm/0123456789abcdef0123456789abcdef'
```

No CLI equivalent.

## Behavior and limits

- **Browser-only page, zero side effects on `GET`.** Opening this link renders a static HTML page naming the requested `@username` and device label and provides a single same-origin Confirm button (`POST`). Prefetchers and mail scanners that issue `GET` confirm nothing.
- **Response headers.** Only the `200 OK` confirmation form sets `Referrer-Policy: strict-origin` (so native browser form submission includes `Origin` without revealing `{link}` in `Referer`), alongside `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Content-Security-Policy` (`form-action 'self'; frame-ancestors 'none'`), and `X-Robots-Tag: noindex, nofollow`; `404`, `429`, and `503` responses keep `Referrer-Policy: no-referrer` and add `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Content-Security-Policy` (`form-action 'none'; frame-ancestors 'none'`), and `X-Robots-Tag: noindex, nofollow`.
- **No existence oracle.** Unknown, expired, already-used, and malformed confirmation links all return an identical `404` HTML page with `Cache-Control: no-store`.
- **Rate limit.** 30 requests per minute per client IP (IPv6 per `/64`), shared with signup request checks (`RATE_LIMITED`).
