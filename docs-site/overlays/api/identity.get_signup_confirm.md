## Example

```sh
curl -s '%API_ORIGIN%/v1/signup/confirm/0123456789abcdef0123456789abcdef'
```

No CLI equivalent.

## Behavior and limits

- **Browser-only page, zero side effects on `GET`.** Opening this link renders a static HTML page naming the requested `@username` and device label and provides a single same-origin Confirm button (`POST`). Prefetchers and mail scanners that issue `GET` confirm nothing.
- **No existence oracle.** Unknown, expired, already-used, and malformed confirmation links all return an identical `404` HTML page with `Cache-Control: no-store`.
- **Rate limit.** 30 requests per minute per client IP (IPv6 per `/64`), shared with signup request checks (`RATE_LIMITED`).
