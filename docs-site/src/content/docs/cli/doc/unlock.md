---
title: "hgy doc unlock"
description: "Reset a Living Document's write access back to inheriting the group's doc_edit_policy (signed v2)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Reset a Living Document's write access back to inheriting the group's doc_edit_policy (signed v2).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.10:** Refuses names under `.hg/`, hg's reserved docs such as a group's private name (`INVALID_INPUT`, hint `reserved_doc_name`) ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.7:** When several required flags are missing, the error names all of them at once ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy doc unlock [<grp_id>] [<doc>] [--group <grp_id>] [--name <doc>] [--expected-access-version <n>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `<doc>` (optional) — Living doc name (or pass --name).
- `--group <grp_id>` (optional) — Group ID.
- `--name <doc>` (optional) — Living doc name.
- `--expected-access-version <n>` (optional) — Optional optimistic CAS access_version (fetched automatically when omitted).

## Calls

- [`GET /v1/groups/{id}/docs/{name}/access`](/api/groups/get-living-doc-access/)
- [`PUT /v1/groups/{id}/docs/{name}/access`](/api/groups/put-living-doc-access/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
