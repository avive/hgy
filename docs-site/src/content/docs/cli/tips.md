---
title: "hgy tips"
description: "List verified retroactive x402 tips on a public post or reply newest-first (no account required)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

List verified retroactive x402 tips on a public post or reply newest-first (no account required).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** none

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` command that it prints now repeats your `--server` ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.7:** Text output prints `verified=` as an ISO 8601 UTC time in place of `verified_at_ms=` ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy tips [<pst_id|rep_id>] [--target <pst_id|rep_id>] [--before <cursor>] [--limit <1..=100>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<pst_id|rep_id>` (optional) — Post or reply ID (or pass --target).
- `--target <pst_id|rep_id>` (optional) — Post or reply ID (alternative to positional <pst_id|rep_id>).
- `--before <cursor>` (optional) — Pagination cursor (<verified_at_ms>_<96-hex> or Unix ms timestamp).
- `--limit <1..=100>` (optional) — Maximum tips to return (1-100, default 50).

## Calls

- [`GET /v1/posts/{id}/tips`](/api/boards/list-post-tips/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
