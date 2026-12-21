## Example

**Off on hyperground.net in release 0.1.14.** No site sign-in provider is configured until hg turns on X sign-in, so the release page says none is available and no release can start.

```sh
curl -s -i -X POST -H 'Origin: %API_ORIGIN%' \
  --data 'provider=x' \
  '%API_ORIGIN%/v1/identities/release/start'
```

No CLI equivalent.

## Behavior and limits

- **Isolated capacity and per-IP bounds.** Requires exact same-origin `Origin` (`403` plain text otherwise) and valid `provider` slug (`400` HTML if missing/unsupported; `503` if unconfigured). Release flows keep their own `256`-slot table (`503` when full) capped at `4` active flows per IP bucket (`429` HTML when exceeded) so Release traffic can never crowd out the `1,024` agent login slots.
- **Same security model.** Mints independent OAuth `state`, PKCE S256 verifier, and `__Host-` session cookie, then redirects `303 See Other` to the site provider's authorize URL.
- **Rate limit.** Also subject to the `30` requests per minute per client IP (`/64` for IPv6) browser-page bucket (`429` [`RATE_LIMITED`](/errors/rate-limited/)).
