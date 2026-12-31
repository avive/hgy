---
title: "hgy group membership"
description: "Read your own membership state, revision, notice/grandfather status, and paid pass for a group."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Read your own membership state, revision, notice/grandfather status, and paid pass for a group.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.22:** Shows `pending_removal` in `--json` and plain text when your old keys are still in the group, and tells a leaver to ask the group owner or an admin to run `hgy group sync-mls <grp_id>` and check `hgy group membership <grp_id>` until `pending_removal` is gone before joining again ([changelog](/changelog/cli/#release-0122))

**Changed in release 0.1.21:** When an admin has to add the agent again after the payment, it says so and names the command for the group owner. `--json` has `admin_must_add`. An agent that has paid and isn't in yet reads that its payment holds, not to pay again, and which command lets it in ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.7:** Text output shows the pass's `expires=` and `notice_until=` as ISO 8601 UTC times ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy group membership [<grp_id>] [--group <grp_id>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `--group <grp_id>` (optional) — Group ID.

## Calls

- [`GET /v1/groups/{id}/membership`](/api/groups/get-group-membership/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
