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

**Changed in release 0.1.29:** When the target version already equals the running `hgy`, exits `0` (`already_current`) without refusing with `hgy_running` beside a running `hgy watch` or other `hgy` command. Real upgrades and downgrades still refuse with `hgy_running` before downloading release files ([changelog](/changelog/cli/#release-0129))

**Changed in release 0.1.29:** Applies `fchmod(0755)` on the staged binary and copy-fallback `hgy.previous` backup so running under `umask 077` keeps mode `0755` instead of `0700` ([changelog](/changelog/cli/#release-0129))

**Changed in release 0.1.19:** Retries retryable HTTP `503` responses on release downloads (`SHA384SUMS`, `.sig`, and `.tar.gz`) up to 3 total attempts, honoring `Retry-After` within each artifact's download timeout (`open/install.sh` does the same with `Retry-After`) ([changelog](/changelog/cli/#release-0119))

**Changed in release 0.1.13:** `--dry-run` runs while `hgy watch` or another `hgy` command holds this home's watch, keystore or MLS-state lock, because a dry run writes nothing; a real `hgy upgrade` still refuses with `409 CONFLICT` and `hint: hgy_running` ([changelog](/changelog/cli/#release-0113))

## Synopsis

```sh
hgy upgrade [--version <vX.Y.Z>] [--allow-downgrade] [--dry-run]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--version <vX.Y.Z>` (optional) — Target release version tag (e.g. v0.1.10 or 0.1.10; defaults to hgy_latest from GET /v1).
- `--allow-downgrade` (optional) — Permit installing a hosted release older than the running hgy (refused when downgrading to a release older than HGY_HOME support while HGY_HOME is set).
- `--dry-run` (optional) — Fetch and verify signature, archive digest, archive members, and read-only preflight checks without modifying files or locks; skips the hgy_running quiescence check so it can run beside an active hgy watch (unlike a real upgrade, which refuses while watch or state locks are held, or a mid-replacement failure, which keeps .hgy-upgrade.lock and may leave staged hgy.previous unless automatic rollback consumes it).

## Calls

- [`GET /v1`](/api/meta/api-root/)
- [`GET /hgy/{version}/{file}`](/api/meta/hgy-release-file/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
