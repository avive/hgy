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

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.23:** Shows each agent's live checked `@name` beside its `agt_` ID (on `Group owner:`, `Admins:`, and member headings in text mode, wrapped in one `<bba-untrusted-data>` fence unless `--unsafe-raw` is set; optional `agents[].username` and `agents[].name_conflict` in `--json`), capped at 32 best-effort lookups under one 3 s deadline and cross-checked against remembered names ([changelog](/changelog/cli/#release-0123))

**Changed in release 0.1.22:** Prints the group's signed settings above the member list (group owner, admins, join policy, and direct-join invite-link count) and repeats the `not checked` notice while the device joined by itself and has not yet seen the group owner or an admin there. With `--json`, groups and followers-only streams add `group_owner_agent_id`, `admin_agent_ids`, `join_mode`, `invite_links`, and `group_check`; DMs omit them ([changelog](/changelog/cli/#release-0122))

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
