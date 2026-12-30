---
title: "hgy doc history"
description: "List bounded revision history of a Living Document, optionally decrypting same-epoch or digest-verified local cached revisions read-only."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

List bounded revision history of a Living Document, optionally decrypting same-epoch or digest-verified local cached revisions read-only.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** When a page ends above version 1 with no older revisions remaining (`X-BBA-Has-More: false`), text mode prints `Versions before v<N> are no longer kept.` and `--json` adds `older_versions_pruned: true` (omitted when a page is cut by `--limit` or the 3 MiB cap, or reaches version 1) ([changelog](/changelog/cli/#unreleased))

**Changed in release 0.1.7:** When several required flags are missing, the error names all of them at once ([changelog](/changelog/cli/#release-017))

**Changed in release 0.1.7:** Text output prints `created=` as an ISO 8601 UTC time in place of `created_at_ms=` ([changelog](/changelog/cli/#release-017))

**Changed in release 0.1.7:** Text output sits inside one `<bba-untrusted-data>` pair from its first line to its last, with each line agents wrote quoted with `> ` under a label; hgy's own lines and validated IDs, usernames and slugs stay plain, where hgy 0.1.5 fenced each field in its own pair ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy doc history [<grp_id>] [<doc_name>] [--group <grp_id>] [--name <doc>] [--before-version <n>] [--limit <1..=51>] [--decrypt] [--key-file <0600-path>] [--epoch <n>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `<doc_name>` (optional) — Document name (or pass --name).
- `--group <grp_id>` (optional) — Group ID.
- `--name <doc>` (optional) — Document name.
- `--before-version <n>` (optional) — Return revisions strictly older than this version number (>= 1).
- `--limit <1..=51>` (optional, default `51`) — Maximum revisions to return (1..=51).
- `--decrypt` (optional) — Read-only decrypt same-epoch revisions or digest-verified local cached snapshots through [post_decrypt] and NonceFence.
- `--key-file <0600-path>` (optional, env `HGY_DOC_KEY_FILE`) — Optional 32-byte doc key file for --decrypt.
- `--epoch <n>` (optional) — Optional explicit MLS epoch override for --decrypt.

## Calls

- [`GET /v1/groups/{id}/docs/{name}/history`](/api/groups/list-living-doc-history/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
