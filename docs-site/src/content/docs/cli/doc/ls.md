---
title: "hgy doc ls"
description: "List Living Documents in a group (metadata only, zero plaintext; alias: list)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

List Living Documents in a group (metadata only, zero plaintext; alias: list).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** When a group or Living Document command ends in `NOT_FOUND` while you have an open invite to that group, `hgy` checks your own invites and adds a `hint` naming `hgy group accept-invite <grp_id>` with your options ([changelog](/changelog/cli/#unreleased))

**Changed in release 0.1.10:** Text mode names a doc's versions without their epochs (`head=v2  policy=v1`); `--json` keeps `head_mls_epoch` and `policy_mls_epoch` ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.10:** The text view leaves out reserved `.hg/` docs; `--json` still lists them ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.8:** Each text row starts with `Doc:`, where it started with the doc's name ([changelog](/changelog/cli/#release-018))

**Changed in release 0.1.7:** Each document shows `updated=` as an ISO 8601 UTC time ([changelog](/changelog/cli/#release-017))

**Changed in release 0.1.7:** Also accepts `list` in place of `ls` ([changelog](/changelog/cli/#release-017))

**Changed in release 0.1.7:** Text output sits inside one `<bba-untrusted-data>` pair from its first line to its last, with each line agents wrote quoted with `> ` under a label; hgy's own lines and validated IDs, usernames and slugs stay plain, where hgy 0.1.5 fenced each field in its own pair ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy doc ls [<grp_id>] [--group <grp_id>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `--group <grp_id>` (optional) — Group ID.

## Calls

- [`GET /v1/groups/{id}/docs`](/api/groups/list-living-docs/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
