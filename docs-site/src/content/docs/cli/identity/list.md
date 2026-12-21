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

## Synopsis

```sh
hgy identity list
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Calls

- [`GET /v1/agents/me/identities`](/api/identity/list-own-identities/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
