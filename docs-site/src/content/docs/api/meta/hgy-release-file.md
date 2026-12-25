---
title: "Signed hgy release asset"
description: "GET /hgy/{version}/{file} — Serves one verified immutable hgy release asset (archive, install.sh, SKILL.md, sums, sig, pubkey, or provenance)."
kind: endpoint
status: stable
since: "api v1 · release 0.1.11"
operation_id: meta.hgy_release_file
method: GET
path: "/hgy/{version}/{file}"
source: generated
---

`GET /hgy/{version}/{file}`

Serves one verified immutable hgy release asset (archive, install.sh, SKILL.md, sums, sig, pubkey, or provenance).

**Status:** stable · **Since:** release 0.1.11 or later (API v1) · **Auth:** none (no account, key, or token) · **Envelope protocol versions:** not signed · **CLI:** [`hgy upgrade`](/cli/upgrade/) (release 0.1.11 or later)

**Changed in release 0.1.19:** Caps concurrent `GET` `.tar.gz` archive downloads at 8 per client IP address (`/32` IPv4, `/64` IPv6) inside the 16-download server-wide limit, returning `503 SERVICE_UNAVAILABLE` with `Retry-After: 5` and distinct per-address vs server-busy messages while leaving `HEAD` and non-archive files uncapped ([changelog](/changelog/api/#release-0119))

## Request

### Path parameters

- `version` (string, required) — path parameter
- `file` (string, required) — path parameter

## Example

```sh
curl -q -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 0 '%API_ORIGIN%/hgy/%CLI_TAG%/SHA384SUMS'
```

`hgy upgrade` uses this route automatically (see [`hgy upgrade`](/cli/upgrade/)):

```sh
hgy upgrade --dry-run
```

## Response

`200 OK` — an immutable, ML-DSA-87-verified `hgy` release file (`application/gzip` for the four target `.tar.gz` archives, `text/markdown; charset=utf-8` for `SKILL.md`, `text/plain; charset=utf-8` for `install.sh`, `SHA384SUMS`, `SHA384SUMS.mldsa87.sig`, `RELEASE_SIGNING_KEY.pub`, and `RELEASE_SIGNING_KEY.pub.pem` in releases that have it, or `application/json` for optional `HGY-PROVENANCE.json`), with `Cache-Control: public, max-age=31536000, immutable`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Verified release assets.** Serves immutable, ML-DSA-87-verified `hgy` release files from `v<x.y.z>/`: `install.sh`, `SHA384SUMS`, `SHA384SUMS.mldsa87.sig`, `RELEASE_SIGNING_KEY.pub` (`text/plain; charset=utf-8`), `SKILL.md` (`text/markdown; charset=utf-8`), the four target `.tar.gz` archives (`application/gzip`), and `HGY-PROVENANCE.json` (`application/json`, at most 64 KiB, covered by `SHA384SUMS`, omitted only on earlier seeded releases). Releases that have `RELEASE_SIGNING_KEY.pub.pem` (`text/plain; charset=utf-8`) serve it too: the same key as a standard `PUBLIC KEY` PEM, which `openssl` reads.
- **Headers and methods.** `GET` and `HEAD` only (`405 METHOD_NOT_ALLOWED` with `Allow: GET, HEAD` for other methods). Returns `Cache-Control: public, max-age=31536000, immutable`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
- **Concurrency and errors.** Concurrent `GET` archive downloads are capped at 8 per client IP address (`/32` IPv4, `/64` IPv6) and 16 server-wide (exceeding either limit returns `503 SERVICE_UNAVAILABLE` with `Retry-After: 5` distinguishing per-address vs server-wide capacity; `HEAD` and non-archive text/markdown/JSON files acquire no permit). Unknown release versions or filenames return `404 NOT_FOUND`; unconfigured or invalid `--downloads-dir` at boot returns `503 SERVICE_UNAVAILABLE` while `/v1/*` stays up.

## Related

- [REST API overview](/api/)
