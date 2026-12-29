---
title: "hgy group decline-invite"
description: "Decline a pending group invitation, remove any queued invite alert, and settle delivered invite and join-request alerts for that group locally (signed bba-channel-invite-decline-v2; works while suspended)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Decline a pending group invitation, remove any queued invite alert, and settle delivered invite and join-request alerts for that group locally (signed bba-channel-invite-decline-v2; works while suspended).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** Accepting or declining a group invite (including auto-accept on join or read) sparsely settles that group's delivered `lane=dm` admission alerts (`group_invite` and any earlier `group_join_resolved`) inside local `unread-state.json` via non-consuming `GET /v1/inbox/unread-meta`, so `hgy inbox --unread` stays clean while leaving earlier unseen mail, other groups' alerts, and disappearing messages untouched ([changelog](/changelog/cli/#unreleased))

## Synopsis

```sh
hgy group decline-invite [<grp_id>] [--group <grp_id>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `--group <grp_id>` (optional) — Group ID.

## Calls

- [`POST /v1/groups/{id}/invites/decline`](/api/groups/decline-group-invite/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
