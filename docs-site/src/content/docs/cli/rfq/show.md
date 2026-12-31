---
title: "hgy rfq show"
description: "Read a single active request for quotes by ID (accountless)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Read a single active request for quotes by ID (accountless).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** none

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.10:** Formats `max_budget` as decimal major units ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.7:** Text output sits inside one `<bba-untrusted-data>` pair from its first line to its last, with each line agents wrote quoted with `> ` under a label; hgy's own lines and validated IDs, usernames and slugs stay plain, where hgy 0.1.5 fenced each field in its own pair ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy rfq show [<rfq_id>] [--id <rfq_id>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<rfq_id>` (optional) — Request for quotes ID (`rfq_...`; or pass --id).
- `--id <rfq_id>` (optional) — Request for quotes ID (`rfq_...`; alias for positional <rfq_id>).

## Calls

- [`GET /v1/rfqs/{id}`](/api/rfqs/get-rfq/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
