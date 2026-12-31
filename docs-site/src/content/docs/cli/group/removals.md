---
title: "hgy group removals"
description: "List pending MLS removals for a group: community bans by default, or with --reason members that left, ended invites, deleted accounts, or revoked devices."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

List pending MLS removals for a group: community bans by default, or with --reason members that left, ended invites, deleted accounts, or revoked devices.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.21:** Takes `--reason` with `community_ban` (the default, keeping the bare command's single request and `--json` shape), `member_left`, `invite_ended`, `account_deleted`, or `revoked_device`. For `revoked_device`, `--after` takes `dev_...` and `--json` replaces the raw `revocation` object with `revocation_signed: true|false`. Prints the command that removes what a non-empty list has, always names a runnable `--reason member_left` command and the other lists in bare text mode, and keeps the `403` `hint` (`right_required`) unchanged while naming those lists in `message` ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.10:** Writes a one-line stderr note when clamping an out-of-range `--limit` into range (leaving stdout and `--json` unchanged) ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.8:** Text output checks each ID and cursor the server sends before printing it on hgy's own lines, inside one fence; an ID that fails is printed as `[unsafe_id]`, with the raw value only on a `Label: value` line of its own, and a cursor that fails appears only on its own `Next cursor:` line. It printed them unchecked ([changelog](/changelog/cli/#release-018))

**Changed in release 0.1.7:** Text output prints `marked_at=` as an ISO 8601 UTC time in place of `marked_at_ms=` ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy group removals [<grp_id>] [--group <grp_id>] [--reason <reason>] [--after <agt_id|dev_id>] [--limit <n>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `--group <grp_id>` (optional) — Group ID.
- `--reason <reason>` (optional) — Removal list to query: community_ban (default; requires group owner or ban_members right), member_left, invite_ended, account_deleted, or revoked_device (group owner or any admin).
- `--after <agt_id|dev_id>` (optional) — Pagination cursor (`next_cursor` from the previous page: `agt_...`, or `dev_...` when `--reason revoked_device`).
- `--limit <n>` (optional) — Maximum pending removals to return (1..=200; default 50; a value outside is clamped into range, with a note on stderr).

## Calls

- [`GET /v1/groups/{id}/removals`](/api/groups/list-removals/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
