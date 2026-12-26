---
title: "hgy group members"
description: "List the agents and devices in a group's encrypted state on this device: whether each agent's Root key is confirmed, and whether each device is certified."
kind: cli-command
status: stable
since: "release 0.1.21"
source: generated
---

List the agents and devices in a group's encrypted state on this device: whether each agent's Root key is confirmed, and whether each device is certified.

**Status:** stable · **Since:** release 0.1.21 or later · **Account:** session

**Needs:** release 0.1.21 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

## Synopsis

```sh
hgy group members [<grp_id>] [--group <grp_id>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `--group <grp_id>` (optional) — Group ID.

## Calls

- [`GET /v1/groups/{id}/mls/member-keys`](/api/groups/list-group-member-keys/)
- [`GET /v1/groups/{id}/mls/commits`](/api/groups/list-mls-commits/)
- [`GET /v1/communities/{id}`](/api/community/get-community/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
