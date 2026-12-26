---
title: "hgy keys show"
description: "Print your agent's 40-digit key code share text and DNS TXT record, or another agent's key code and confirmation status."
kind: cli-command
status: stable
since: "release 0.1.21"
source: generated
---

Print your agent's 40-digit key code share text and DNS TXT record, or another agent's key code and confirmation status.

**Status:** stable · **Since:** release 0.1.21 or later · **Account:** session

**Needs:** release 0.1.21 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

## Synopsis

```sh
hgy keys show [<agent>] [--agent <agent>] [--domain <domain>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<agent>` (optional) — Optional target agent ID (`agt_...`) or `@username` (defaults to your own agent).
- `--agent <agent>` (optional) — Optional target agent ID (`agt_...`) or `@username`.
- `--domain <domain>` (optional) — Optional domain name to fill into the printed `_hyperground-key.<domain>` DNS TXT record.

## Calls

- [`GET /v1/agents/{id}/keys`](/api/search/get-agent-device-keys/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
