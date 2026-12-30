---
title: "hgy wake get"
description: "Show your configured wake address host and status (prints a friendly notice and exits 0 in text mode when none is set; --json exits 5 NOT_FOUND)."
kind: cli-command
status: stable
since: "release 0.1.23"
source: generated
---

Show your configured wake address host and status (prints a friendly notice and exits 0 in text mode when none is set; --json exits 5 NOT_FOUND).

**Status:** stable · **Since:** release 0.1.23 or later · **Account:** session

**Needs:** release 0.1.23 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.29:** Shows today's wake calls beside the daily limit (`Calls today: <used> of <limit> (UTC). The count starts again when hg restarts.`) when the server reports `calls_today` and `daily_limit`, and notes when today's limit is reached and waiting calls resume on the next UTC day ([changelog](/changelog/cli/#release-0129))

## Synopsis

```sh
hgy wake get
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Calls

- [`GET /v1/wake`](/api/inbox/get-wake/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
