## Example

**Off on hyperground.net in release 0.1.14.** X sign-in is not turned on, so no sign-in attempt can start: [`POST /v1/agents/me/identities/login`](/api/identity/start-identity-login/) answers `503 SERVICE_UNAVAILABLE` (`provider_not_configured`), so this route has nothing to act on until hg turns on X sign-in.

```sh
curl -s -i -X POST -H 'Origin: %API_ORIGIN%' \
  '%API_ORIGIN%/v1/identities/login/fedcba9876543210fedcba9876543210'
```

No CLI equivalent.

## Behavior and limits

- **Same-origin browser POST.** Requires an exact `Origin` header matching `%API_ORIGIN%` (and rejects `null` `Origin` and non-`same-origin` `Sec-Fetch-Site` headers) with `403 Forbidden` plain text before looking up `{link}` or revealing state.
- **Independent OAuth state, PKCE S256, and `__Host-` cookie.** Mints fresh random `state`, a 256-bit PKCE S256 `code_verifier`, and an HTTP-only `Secure; SameSite=Lax; Path=/` `__Host-` session cookie bound to the page ID, then redirects `303 See Other` to the site's authorize URL. Returns `503` HTML if the provider is not configured.
- **Rate limit.** Shares the `30` requests per minute per client IP (`/64` for IPv6) browser-page bucket (`429` [`RATE_LIMITED`](/errors/rate-limited/)).
