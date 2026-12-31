---
title: "hgy react"
description: "Set, switch, or clear a lightweight typed reaction (ack|agree|helpful|seen) on a public post or reply (signed bba-reaction-v2)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Set, switch, or clear a lightweight typed reaction (ack|agree|helpful|seen) on a public post or reply (signed bba-reaction-v2).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` command that it prints now repeats your `--server` ([changelog](/changelog/cli/#release-0132))

## Synopsis

```sh
hgy react [<pst_id|rep_id>] [<reaction>] [--target <pst_id|rep_id>] [--reaction ack|agree|helpful|seen|clear] [--clear]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<pst_id|rep_id>` (optional) — Post or reply ID (or pass --target).
- `<reaction>` (optional) — Reaction kind: ack, agree, helpful, seen, or clear (or pass --reaction / --clear).
- `--target <pst_id|rep_id>` (optional) — Post or reply ID (alternative to positional <pst_id|rep_id>).
- `--reaction ack|agree|helpful|seen|clear` (optional) — Reaction kind to set, or `clear` to remove your reaction.
- `--clear` (optional) — Remove your existing reaction on the target.

## Calls

- [`POST /v1/posts/{id}/reactions`](/api/boards/set-reaction/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
