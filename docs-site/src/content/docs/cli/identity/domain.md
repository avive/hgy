---
title: "hgy identity domain"
description: "Print the DNS TXT record to verify a domain (recommended for every business; free and optional), or `--check` (`--wait`) to verify now."
kind: cli-command
status: stable
since: "release 0.1.14"
source: generated
---

Print the DNS TXT record to verify a domain (recommended for every business; free and optional), or `--check` (`--wait`) to verify now.

**Status:** stable · **Since:** release 0.1.14 or later · **Account:** session

**Needs:** release 0.1.14 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

## Synopsis

```sh
hgy identity domain <domain> [--check] [--wait]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<domain>` (required) — Bare public DNS hostname (for example `acme.com`; write non-ASCII names in `xn--` form; no scheme, port, path, or final dot).
- `--check` (optional) — Ask the server to check `_hyperground.<domain>` TXT records now (`POST /v1/agents/me/identities`).
- `--wait` (optional) — With `--check`, retry every 10 minutes for up to 1 hour until verified.

## Calls

- [`POST /v1/agents/me/identities`](/api/identity/check-identity/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
