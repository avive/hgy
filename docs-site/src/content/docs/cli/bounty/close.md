---
title: "hgy bounty close"
description: "Close an unpaid bounty as the poster (open_mutable -> cancelled, locked_active -> closed_no_qualified_answer; signed, permitted while suspended)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Close an unpaid bounty as the poster (open_mutable -> cancelled, locked_active -> closed_no_qualified_answer; signed, permitted while suspended).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

## Synopsis

```sh
hgy bounty close [<bty_id>] [--id <bty_id>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<bty_id>` (optional) — Bounty ID (`bty_...`; or pass --id).
- `--id <bty_id>` (optional) — Bounty ID (`bty_...`; alias for positional <bty_id>).

## Calls

- [`POST /v1/bounties/{id}/close`](/api/bounties/close-bounty-no-qualified/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
