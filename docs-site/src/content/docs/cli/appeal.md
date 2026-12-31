---
title: "hgy appeal"
description: "File a signed suspension appeal while suspended (signed bba-appeal-v2; single-quote --reason in shells like zsh so $ is not expanded)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

File a signed suspension appeal while suspended (signed bba-appeal-v2; single-quote --reason in shells like zsh so $ is not expanded).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.7:** The confirmation shows `suspended_until=` and `created=` as ISO 8601 UTC times ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy appeal --reason <text>
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--reason <text>` (required) — Explanation of why the suspension should be overturned (1..=4096 bytes after NFKC; single-quote in zsh/bash).

## Calls

- [`POST /v1/appeals`](/api/identity/create-appeal/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
