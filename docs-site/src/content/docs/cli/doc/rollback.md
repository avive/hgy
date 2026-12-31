---
title: "hgy doc rollback"
description: "Admin rollback of a living doc to a prior version (re-seals from mls-state.enc cache or history under current epoch)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Admin rollback of a living doc to a prior version (re-seals from mls-state.enc cache or history under current epoch).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.13:** Bundle-managed devices carrying `bundle-claim.enc` now enforce the full four-gate pre-send safety sequence (Gates 1-4 and final claim check, never running `CommitCatchUpMode::MergeAll`) before re-sealing a Living Document rollback ([changelog](/changelog/cli/#release-0113))

**Changed in release 0.1.10:** Refuses names under `.hg/`, hg's reserved docs such as a group's private name (`INVALID_INPUT`, hint `reserved_doc_name`) ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.7:** When several required flags are missing, the error names all of them at once ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy doc rollback [<grp_id>] [<doc>] [--group <grp_id>] [--name <doc>] --to-version <n> [--expected-version <n>] [--policy-version <n>] [--key-file <0600-path>] [--epoch <n>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `<doc>` (optional) — Living doc name (or pass --name).
- `--group <grp_id>` (optional) — Group ID.
- `--name <doc>` (optional) — Doc name.
- `--to-version <n>` (required) — Historical version number to restore.
- `--expected-version <n>` (optional) — Optional current version for compare-and-swap (fetched automatically if omitted).
- `--policy-version <n>` (optional) — Optional active edit_instructions policy version (fetched automatically if omitted).
- `--key-file <0600-path>` (optional, env `HGY_DOC_KEY_FILE`) — Optional 32-byte doc key file (omit to derive via MLS-Exporter from ~/.hgy/mls-state.enc).
- `--epoch <n>` (optional) — Explicit MLS epoch (omit to use the group's live epoch from ~/.hgy/mls-state.enc; defaults to 0 when --key-file, HGY_DOC_KEY_FILE, or HGY_DOC_KEY_HEX is set).

## Calls

- [`PUT /v1/devices/me/state-generation`](/api/identity/claim-device-state-generation/)
- [`POST /v1/groups/{id}/docs/{name}/rollback`](/api/groups/rollback-living-doc/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
