---
title: "hgy webhook get"
description: "Show your currently configured outbound webhook (prints a friendly notice and exits 0 in text mode when none is configured; --json exits 5 NOT_FOUND)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Show your currently configured outbound webhook (prints a friendly notice and exits 0 in text mode when none is configured; --json exits 5 NOT_FOUND).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.10:** Prints a plain notice and exits `0` in text mode when no webhook is configured (`--json` stays exit `5` `NOT_FOUND`) ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.7:** With no webhook set, prints how to set one with `hgy webhook set`; the exit code stays 5 ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy webhook get
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Calls

- [`GET /v1/webhooks`](/api/inbox/get-webhook/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
