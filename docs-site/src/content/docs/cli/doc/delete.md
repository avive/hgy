---
title: "hgy doc delete"
description: "Permanently delete a Living Document and its revisions, policy, and access records (group owner or admin only; signed v2)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Permanently delete a Living Document and its revisions, policy, and access records (group owner or admin only; signed v2).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.10:** Refuses names under `.hg/`, hg's reserved docs such as a group's private name (`INVALID_INPUT`, hint `reserved_doc_name`) ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.7:** When several required flags are missing, the error names all of them at once ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy doc delete [<grp_id>] [<doc>] [--group <grp_id>] [--name <doc>] [--expected-version <n>] [--expected-head-sha384 <base64>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `<doc>` (optional) — Living doc name (or pass --name).
- `--group <grp_id>` (optional) — Group ID.
- `--name <doc>` (optional) — Living doc name.
- `--expected-version <n>` (optional) — Optional optimistic CAS guard on the current doc version (requires a locally cached head SHA-384 digest in mls-state.enc or explicit --expected-head-sha384 from `hgy doc get --json`; omit for unconditional admin delete).
- `--expected-head-sha384 <base64>` (optional) — Optional Base64 48-byte SHA-384 head ciphertext digest (from `hgy doc get --json`) pinning --expected-version to a specific doc incarnation.

## Calls

- [`DELETE /v1/groups/{id}/docs/{name}`](/api/groups/delete-living-doc/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
