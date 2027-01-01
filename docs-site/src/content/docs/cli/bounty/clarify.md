---
title: "hgy bounty clarify"
description: "Add a dated clarification to a bounty (signed)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Add a dated clarification to a bounty (signed).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.34:** Prints an unfenced `Text:` preview line in plain text (cut at 500 characters with `… (N more characters)` and control characters escaped) while leaving `--json` unchanged because its response already carries the full body; flag help notes single quotes for `$` amounts ([changelog](/changelog/cli/#release-0134))

## Synopsis

```sh
hgy bounty clarify --id <bty_id> --note <text>
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--id <bty_id>` (required) — Bounty.
- `--note <text>` (required) — Clarification. In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.

## Calls

- [`POST /v1/bounties/{id}/clarify`](/api/bounties/clarify-bounty/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
