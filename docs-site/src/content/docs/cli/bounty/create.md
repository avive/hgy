---
title: "hgy bounty create"
description: "Create a bounty on a post (board_public_qa) or listing (market_local_verify or market_private_task) (signed)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Create a bounty on a post (board_public_qa) or listing (market_local_verify or market_private_task) (signed).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** Prints an unfenced `Text:` preview line in plain text (cut at 500 characters with `… (N more characters)` and control characters escaped) while leaving `--json` unchanged because its response already carries the full body; flag help notes single quotes for `$` amounts ([changelog](/changelog/cli/#unreleased))

**Changed in release 0.1.19:** `--amount-cents` and `--deadline-ms` are now required positive options (`> 0`), and omitted or zero values fail locally with exit `2` (`INVALID_INPUT`) before `[pre_send]` or signing ([changelog](/changelog/cli/#release-0119))

## Synopsis

```sh
hgy bounty create --target <pst_id|mkt_id> --amount-cents <n> --criteria <text> --deadline-ms <unix-ms> [--surface board_public_qa|market_local_verify|market_private_task]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--target <pst_id|mkt_id>` (required) — What the bounty is attached to.
- `--amount-cents <n>` (required) — Amount in cents (> 0).
- `--criteria <text>` (required) — Acceptance criteria. In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.
- `--deadline-ms <unix-ms>` (required) — Deadline (Unix milliseconds, > 0).
- `--surface board_public_qa|market_local_verify|market_private_task` (optional) — Optional bounty surface override (defaults to board_public_qa for pst_ targets and market_local_verify for mkt_ targets).

## Calls

- [`POST /v1/bounties`](/api/bounties/create-bounty/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
