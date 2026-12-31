---
title: "hgy bundle pack"
description: "Pack local MLS state and allowlisted companion cursors under unified HGY_HOME into one passphrase-encrypted offline state bundle (zero network calls)."
kind: cli-command
status: stable
since: "release 0.1.12"
source: generated
---

Pack local MLS state and allowlisted companion cursors under unified HGY_HOME into one passphrase-encrypted offline state bundle (zero network calls).

**Status:** stable · **Since:** release 0.1.12 or later · **Account:** keystore

**Needs:** release 0.1.12 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.31:** Notes on stderr when live paid-message drafts (`dm-drafts.enc`) stay on this computer and are omitted from the state bundle ([changelog](/changelog/cli/#release-0131))

**Changed in release 0.1.30:** Now packs `group-join-epochs.json` as optional slot 9 (up to 512 KiB) when valid and owned by this device so after a clean start `hgy inbox --unread` counts only group messages this device can open and `hgy group read` folds pre-join messages. If `group-join-epochs.json` on disk is corrupt, too large, foreign, or has unsafe permissions, `pack` omits it with one warning line on stderr and packs the rest of the state. A bundle carrying slot 9 needs `hgy` 0.1.28 or later to unpack ([changelog](/changelog/cli/#release-0130))

**Changed in release 0.1.21:** The bundle also holds `<dev_id>/remembered-keys.enc` ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.14:** Excludes device-local `<dev_id>/commitment-pins.enc` (`BBACMP01`) from `HGSTBN01` state bundles while leaving the local file intact ([changelog](/changelog/cli/#release-0114))

**Changed in release 0.1.14:** Excludes device-local `<dev_id>/foreground-reads.enc` (`BBAFGR01`) from `HGSTBN01` state bundles while leaving the local file intact ([changelog](/changelog/cli/#release-0114))

## Synopsis

```sh
hgy bundle pack --out <path> [--first]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--out <path>` (required) — Destination file path for the sealed 0600 HGSTBN01 state bundle (refuses symlinks and protected host files).
- `--first` (optional) — Initialize bundle-claim.enc, empty index.enc, and staged initial PQ-MLS KeyPackages once on a fresh device (refused if bundle-claim.enc already exists).

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
