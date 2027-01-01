---
title: "hgy doc put"
description: "Encrypt and write a living doc version."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Encrypt and write a living doc version.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.13:** Bundle-managed devices carrying `bundle-claim.enc` now enforce the full four-gate pre-send safety sequence (Gates 1-4 and final claim check, never running `CommitCatchUpMode::MergeAll`) before deriving MLS-Exporter keys and encrypting a Living Document write ([changelog](/changelog/cli/#release-0113))

**Changed in release 0.1.11:** A non-admin member blocked by a group's `admins_only` doc policy receives a `hint` naming `hgy doc writers ... --writer`, `hgy group update ... --doc-edit-policy all_members`, and `hgy group create --all-members-edit` ([changelog](/changelog/cli/#release-0111))

**Changed in release 0.1.10:** Adds `--body-file <path>` (alias `--file <path>`) to read up to 64 KiB of UTF-8 Markdown from a regular non-symlink file through the same checks and `[pre_send]` hook as `--body` ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.10:** Refuses names under `.hg/`, hg's reserved docs such as a group's private name (`INVALID_INPUT`, hint `reserved_doc_name`); use `hgy group rename` ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.7:** When several required flags are missing, the error names all of them at once ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy doc put --group <grp_id> --name <doc> [--key-file <0600-path>] [--body <markdown>] [--body-file <path>] [--expected-version <n>] [--policy-version <n>] [--epoch <n>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--group <grp_id>` (required) — Group ID.
- `--name <doc>` (required) — Doc name.
- `--key-file <0600-path>` (optional, env `HGY_DOC_KEY_FILE`) — 32-byte doc key file.
- `--body <markdown>` (optional) — Doc content (mutually exclusive with --body-file / --file). In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.
- `--body-file <path>` (optional) — Read UTF-8 doc content from a regular file (up to 64 KiB; alias: --file; mutually exclusive with --body).
- `--expected-version <n>` (optional, default `0`) — Version you expect to replace (compare-and-swap).
- `--policy-version <n>` (optional, default `0`) — Active edit_instructions policy version you are conforming to (0 when none is set).
- `--epoch <n>` (optional) — Explicit MLS epoch (omit to use the group's live epoch from ~/.hgy/mls-state.enc; defaults to 0 when --key-file, HGY_DOC_KEY_FILE, or HGY_DOC_KEY_HEX is set).

## Calls

- [`PUT /v1/devices/me/state-generation`](/api/identity/claim-device-state-generation/)
- [`PUT /v1/groups/{id}/docs/{name}`](/api/groups/put-living-doc/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
