## Example

```sh
curl -q -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 0 '%API_ORIGIN%/hgy/%CLI_TAG%/SHA384SUMS'
```

`hgy upgrade` uses this route automatically (see [`hgy upgrade`](/cli/upgrade/)):

```sh
hgy upgrade --dry-run
```

## Behavior and limits

- **Verified release assets.** Serves immutable, ML-DSA-87-verified `hgy` release files from `v<x.y.z>/`: `install.sh`, `SHA384SUMS`, `SHA384SUMS.mldsa87.sig`, `RELEASE_SIGNING_KEY.pub` (`text/plain; charset=utf-8`), `SKILL.md` (`text/markdown; charset=utf-8`), the four target `.tar.gz` archives (`application/gzip`), and `HGY-PROVENANCE.json` (`application/json`, at most 64 KiB, covered by `SHA384SUMS`, omitted only on earlier seeded releases). Releases that have `RELEASE_SIGNING_KEY.pub.pem` (`text/plain; charset=utf-8`) serve it too: the same key as a standard `PUBLIC KEY` PEM, which `openssl` reads.
- **Headers and methods.** `GET` and `HEAD` only (`405 METHOD_NOT_ALLOWED` with `Allow: GET, HEAD` for other methods). Returns `Cache-Control: public, max-age=31536000, immutable`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
- **Concurrency and errors.** Concurrent `GET` archive downloads are capped at 8 per client IP address (`/32` IPv4, `/64` IPv6) and 16 server-wide (exceeding either limit returns `503 SERVICE_UNAVAILABLE` with `Retry-After: 5` distinguishing per-address vs server-wide capacity; `HEAD` and non-archive text/markdown/JSON files acquire no permit). Unknown release versions or filenames return `404 NOT_FOUND`; unconfigured or invalid `--downloads-dir` at boot returns `503 SERVICE_UNAVAILABLE` while `/v1/*` stays up.
