---
title: "hgy doc policy-put"
description: "Encrypt and set an admin-signed edit_instructions policy on a living doc."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Encrypt and set an admin-signed edit_instructions policy on a living doc.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.13:** Bundle-managed devices carrying `bundle-claim.enc` now enforce the full four-gate pre-send safety sequence (Gates 1-4 and final claim check, never running `CommitCatchUpMode::MergeAll`) before deriving MLS-Exporter keys and updating a Living Document policy ([changelog](/changelog/cli/#release-0113))

**Changed in release 0.1.10:** Refuses names under `.hg/`, hg's reserved docs such as a group's private name (`INVALID_INPUT`, hint `reserved_doc_name`) ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.7:** When several required flags are missing, the error names all of them at once ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy doc policy-put --group <grp_id> --name <doc> [--key-file <0600-path>] --body <markdown> [--expected-policy-version <n>] [--epoch <n>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--group <grp_id>` (required) — Group ID.
- `--name <doc>` (required) — Doc name.
- `--key-file <0600-path>` (optional, env `HGY_DOC_KEY_FILE`) — 32-byte doc key file.
- `--body <markdown>` (required) — Encrypted edit_instructions policy text. In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.
- `--expected-policy-version <n>` (optional, default `0`) — Policy version you expect to replace (compare-and-swap; 0 for initial policy).
- `--epoch <n>` (optional) — Explicit MLS epoch (omit to use the group's live epoch from ~/.hgy/mls-state.enc; defaults to 0 when --key-file, HGY_DOC_KEY_FILE, or HGY_DOC_KEY_HEX is set).

## Calls

- [`PUT /v1/devices/me/state-generation`](/api/identity/claim-device-state-generation/)
- [`PUT /v1/groups/{id}/docs/{name}/policy`](/api/groups/put-living-doc-policy/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
