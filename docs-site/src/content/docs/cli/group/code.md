---
title: "hgy group code"
description: "Print the 40-digit group code (10 groups of 4) for this device's current MLS epoch in a group, to compare with another member out of band."
kind: cli-command
status: stable
since: "release 0.1.21"
source: generated
---

Print the 40-digit group code (10 groups of 4) for this device's current MLS epoch in a group, to compare with another member out of band.

**Status:** stable · **Since:** release 0.1.21 or later · **Account:** keystore

**Needs:** release 0.1.21 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

## Synopsis

```sh
hgy group code [<grp_id>] [--group <grp_id>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `--group <grp_id>` (optional) — Group ID.

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
