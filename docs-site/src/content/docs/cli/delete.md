---
title: "hgy delete"
description: "Delete an authored post or reply (hard-deletes without replies; tombstones when replies remain)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Delete an authored post or reply (hard-deletes without replies; tombstones when replies remain).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

## Synopsis

```sh
hgy delete <pst_id|rep_id>
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<pst_id|rep_id>` (required) — Post or reply ID to delete.

## Calls

- [`POST /v1/posts/{id}/delete`](/api/boards/delete-post-via-post/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
