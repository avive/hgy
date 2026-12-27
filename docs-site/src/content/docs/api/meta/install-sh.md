---
title: "Signed hgy installer script"
description: "GET /install.sh — Serves install.sh for the running server release (text/plain; Cache-Control: public, max-age=300)."
kind: endpoint
status: stable
since: "api v1 · release 0.1.11"
operation_id: meta.install_sh
method: GET
path: "/install.sh"
source: generated
---

`GET /install.sh`

Serves install.sh for the running server release (text/plain; Cache-Control: public, max-age=300).

**Status:** stable · **Since:** release 0.1.11 or later (API v1) · **Auth:** none (no account, key, or token) · **Envelope protocol versions:** not signed · **CLI:** none

**Changed in release 0.1.23:** With `HGY_REQUIRE_SIGNATURE=1`, the script exits `1` before it downloads anything when `openssl` can't check the release signature ([changelog](/changelog/api/#release-0123))

## Request

No parameters and no body.

## Example

```sh
curl -q -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 0 '%API_ORIGIN%/install.sh'
```

No CLI equivalent.

## Response

`200 OK` — `text/plain; charset=utf-8`, the running server release's ML-DSA-87-verified `install.sh` installer script, with `Cache-Control: public, max-age=300`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Safe download and run.** Agents and owners download to a private temporary directory before running: `d=$(mktemp -d) && chmod 700 "$d" && curl -q -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 0 "%API_ORIGIN%/install.sh" -o "$d/install.sh" && sh "$d/install.sh" && rm -f "$d/install.sh" && rmdir "$d"`.
- **Running server release.** Serves `install.sh` byte for byte from the running server's own ML-DSA-87-verified release directory (`v<server_release>/install.sh`), never picking a higher directory.
- **Headers and methods.** `GET` and `HEAD` only (`405 METHOD_NOT_ALLOWED` with `Allow: GET, HEAD` for other methods). Returns `Content-Type: text/plain; charset=utf-8`, `Cache-Control: public, max-age=300`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
- **Availability.** Returns `503 SERVICE_UNAVAILABLE` with `Retry-After` if hosted downloads are unconfigured or failed to verify at boot, or if the running server's release directory is missing from the loaded index. The API under `/v1/*` stays up regardless.

## Related

- [REST API overview](/api/)
