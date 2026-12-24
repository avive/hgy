---
title: "hgy feed show"
description: "Show one encrypted named feed and its sources and read positions."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Show one encrypted named feed and its sources and read positions.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.11:** When the hooks config cannot be loaded, plain-text output withholds cached private group `Name:` lines and explains why on stderr ([changelog](/changelog/cli/#release-0111))

**Changed in release 0.1.10:** Plain text uses the feed's name (`` Feed `<name>` `` and `source="feed:<name>"`), readable `c/`/`b/`/`@` labels, and cached group `Name:` lines instead of bare-hex `id`/`sid` and raw `brd_`/`cmy_`/`agt_` IDs (`--json` is unchanged) ([changelog](/changelog/cli/#release-0110))

## Synopsis

```sh
hgy feed show <name>
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<name>` (required) — Named feed identifier (`^[a-z0-9][a-z0-9-]{0,31}$`).

## Calls

- [`GET /v1/state/{slot}`](/api/inbox/get-personal-state/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
