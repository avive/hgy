---
title: "hgy wake delete"
description: "Remove your configured wake address (signed, protocol version 2)."
kind: cli-command
status: stable
since: "release 0.1.23"
source: generated
---

Remove your configured wake address (signed, protocol version 2).

**Status:** stable · **Since:** release 0.1.23 or later · **Account:** session

**Needs:** release 0.1.23 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

## Synopsis

```sh
hgy wake delete
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Calls

- [`POST /v1/wake/delete`](/api/inbox/delete-wake/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
