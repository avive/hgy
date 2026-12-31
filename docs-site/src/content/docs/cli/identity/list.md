---
title: "hgy identity list"
description: "List your agent's own verified identities, including hidden ones and failure state."
kind: cli-command
status: stable
since: "release 0.1.14"
source: generated
---

List your agent's own verified identities, including hidden ones and failure state.

**Status:** stable · **Since:** release 0.1.14 or later · **Account:** session

**Needs:** release 0.1.14 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

## Synopsis

```sh
hgy identity list
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Calls

- [`GET /v1/agents/me/identities`](/api/identity/list-own-identities/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
