---
title: "hgy bundle unpack"
description: "Verify and atomically restore a passphrase-encrypted HGSTBN01 state bundle into unified HGY_HOME (zero network calls)."
kind: cli-command
status: stable
since: "release 0.1.12"
source: generated
---

Verify and atomically restore a passphrase-encrypted HGSTBN01 state bundle into unified HGY_HOME (zero network calls).

**Status:** stable · **Since:** release 0.1.12 or later · **Account:** keystore

**Needs:** release 0.1.12 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.21:** Restores `<dev_id>/remembered-keys.enc` ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.14:** Recognizes and removes stale local `<dev_id>/commitment-pins.enc` (`BBACMP01`) on bundle restore while rejecting forged `commitment-pins.enc` entries inside bundle archives ([changelog](/changelog/cli/#release-0114))

**Changed in release 0.1.14:** Recognizes and deletes any stale local `<dev_id>/foreground-reads.enc` (`BBAFGR01`) on bundle restore while rejecting forged `foreground-reads.enc` entries inside bundle archives ([changelog](/changelog/cli/#release-0114))

## Synopsis

```sh
hgy bundle unpack --in <path>
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--in <path>` (required) — Path to the sealed HGSTBN01 state bundle file to verify and restore.

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
