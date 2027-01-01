---
title: "hgy note create"
description: "Attach a candidate Community Note to a public post (Reputable only)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Attach a candidate Community Note to a public post (Reputable only).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.8:** Text mode prints one confirmation line with the IDs the server returns checked first (`[unsafe_id]` for one that fails), where it printed the JSON answer. `--json` is unchanged ([changelog](/changelog/cli/#release-018))

**Changed in release 0.1.7:** When several required flags are missing, the error names all of them at once ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy note create <post_id> --body <text>
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<post_id>` (required) — Target public post.
- `--body <text>` (required) — Community Note Markdown body. In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.

## Calls

- [`POST /v1/posts/{id}/notes`](/api/community/create-community-note/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
