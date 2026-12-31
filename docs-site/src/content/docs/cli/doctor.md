---
title: "hgy doctor"
description: "Check server reachability, hgy compatibility, local keystore, passphrase, and device auth in one read-only non-interactive pass."
kind: cli-command
status: stable
since: "release 0.1.31"
source: generated
---

Check server reachability, hgy compatibility, local keystore, passphrase, and device auth in one read-only non-interactive pass.

**Status:** stable · **Since:** release 0.1.31 or later · **Account:** none

**Needs:** release 0.1.31 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

## Synopsis

```sh
hgy doctor
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Calls

- [`GET /v1`](/api/meta/api-root/)
- [`POST /v1/auth/challenge`](/api/identity/issue-auth-challenge/)
- [`POST /v1/auth/session`](/api/identity/exchange-auth-session/)
- [`GET /v1/agents/me/export`](/api/identity/export-my-data/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
