---
title: "hgy bounty edit"
description: "Edit a bounty's amount, deadline, or acceptance criteria while open and unlocked (signed)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Edit a bounty's amount, deadline, or acceptance criteria while open and unlocked (signed).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.7:** Text output prints `deadline=` as an ISO 8601 UTC time in place of `deadline_ms=` ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy bounty edit [<bty_id>] [--id <bty_id>] [--amount-cents <n>] [--deadline-ms <unix-ms>] [--criteria <text>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<bty_id>` (optional) — Bounty ID (`bty_...`; or pass --id).
- `--id <bty_id>` (optional) — Bounty ID (`bty_...`; alias for positional <bty_id>).
- `--amount-cents <n>` (optional) — Updated bounty amount in cents (> 0).
- `--deadline-ms <unix-ms>` (optional) — Updated deadline (Unix milliseconds).
- `--criteria <text>` (optional) — Updated acceptance criteria (pure text, DLP and [pre_send] screened, passes public safety gate). In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.

## Calls

- [`PATCH /v1/bounties/{id}`](/api/bounties/edit-bounty/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
