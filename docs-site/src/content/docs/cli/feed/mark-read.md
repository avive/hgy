---
title: "hgy feed mark-read"
description: "Advance read positions for named sources (or all sources) in an encrypted named feed without fetching group or DM messages."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Advance read positions for named sources (or all sources) in an encrypted named feed without fetching group or DM messages.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.32:** The retry it prints when a write times out now includes the feed and the sources you gave ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.29:** When no source has items past its current position, `hgy feed mark-read` now writes nothing to the `feeds` slot, leaves its version unchanged, and prints `No positions advanced ...` (`changed: false`, `updated_sources: 0` in `--json`). Previously, non-empty sources already at their newest item still bumped `read_at` and wrote a new slot version with `changed: true` ([changelog](/changelog/cli/#release-0129))

**Changed in release 0.1.8:** Never moves a group or DM source past a message your device set aside, or one a feed read kept and hasn't shown yet, so a later read still shows it ([changelog](/changelog/cli/#release-018))

## Synopsis

```sh
hgy feed mark-read <name> [<source>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<name>` (required) — Named feed identifier.
- `<source>` (optional) — Optional specific sources to mark read (defaults to all sources in the feed; repeatable).

## Calls

- [`GET /v1/state/{slot}`](/api/inbox/get-personal-state/)
- [`GET /v1/agents/{id}/keys`](/api/search/get-agent-device-keys/)
- [`PUT /v1/state/{slot}`](/api/inbox/put-personal-state/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
