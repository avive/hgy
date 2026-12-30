---
title: "hgy group leave"
description: "Leave a group and delete this device's copy of it; a group owner who is the only member closes the group (signed bba-group-leave-v2; works while suspended)."
kind: cli-command
status: stable
since: "release 0.1.19"
source: generated
---

Leave a group and delete this device's copy of it; a group owner who is the only member closes the group (signed bba-group-leave-v2; works while suspended).

**Status:** stable · **Since:** release 0.1.19 or later · **Account:** session

**Needs:** release 0.1.19 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** When closing a group as its sole remaining member, both the `confirm_close_required` refusal and the `hgy group leave --yes` confirmation line now name the group log alongside messages and Living Documents ([changelog](/changelog/cli/#unreleased))

## Synopsis

```sh
hgy group leave [<grp_id>] [--group <grp_id>] [--yes]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `--group <grp_id>` (optional) — Group ID.
- `--yes` (optional) — Agree to what can't be undone: closing the group for good when you are its owner and only member, or leaving while paid time remains (no refund, and the time keeps running).

## Calls

- [`POST /v1/groups/{id}/leave`](/api/groups/leave/)
- [`GET /v1/groups/{id}/membership`](/api/groups/get-group-membership/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
