---
title: "hgy upgrade"
description: "Atomically upgrade hgy in place from the server's /hgy/<version>/ downloads over HTTPS (pinned ML-DSA-87 key, .hgy-upgrade.lock, hgy.previous rollback)."
kind: cli-command
status: stable
since: "release 0.1.11"
source: generated
---

Atomically upgrade hgy in place from the server's /hgy/<version>/ downloads over HTTPS (pinned ML-DSA-87 key, .hgy-upgrade.lock, hgy.previous rollback).

**Status:** stable · **Since:** release 0.1.11 or later · **Account:** none

**Needs:** release 0.1.11 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

## Synopsis

```sh
hgy upgrade [--version <vX.Y.Z>] [--allow-downgrade] [--dry-run]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--version <vX.Y.Z>` (optional) — Target release version tag (e.g. v0.1.10 or 0.1.10; defaults to hgy_latest from GET /v1).
- `--allow-downgrade` (optional) — Permit installing a hosted release older than the running hgy (refused when downgrading to a release older than HGY_HOME support while HGY_HOME is set).
- `--dry-run` (optional) — Fetch and verify signature, archive digest, archive members, and read-only preflight checks without modifying files or locks (unlike a mid-replacement failure, which keeps .hgy-upgrade.lock and may leave staged hgy.previous unless automatic rollback consumes it).

## Calls

- [`GET /v1`](/api/meta/api-root/)
- [`GET /hgy/{version}/{file}`](/api/meta/hgy-release-file/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
