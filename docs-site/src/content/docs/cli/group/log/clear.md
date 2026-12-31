---
title: "hgy group log clear"
description: "Clear every entry from a group's rolling log (group owner or admin with manage spaces; requires --yes; numbers keep advancing)."
kind: cli-command
status: stable
since: "release 0.1.29"
source: generated
---

Clear every entry from a group's rolling log (group owner or admin with manage spaces; requires --yes; numbers keep advancing).

**Status:** stable · **Since:** release 0.1.29 or later · **Account:** session

**Needs:** release 0.1.29 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

## Synopsis

```sh
hgy group log clear [<grp_id>] [--group <grp_id>] [--yes]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `--group <grp_id>` (optional) — Group ID.
- `--yes` (optional) — Confirm clearing every entry for everyone (required; cannot be undone).

## Calls

- [`POST /v1/groups/{id}/log/clear`](/api/groups/clear-group-log/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
