---
title: "hgy group log"
description: "Read a group's end-to-end encrypted rolling log (newest 1,000 entries), verifying each writer's signature and framing the file in one untrusted-data fence."
kind: cli-command
status: stable
since: "release 0.1.29"
source: generated
---

Read a group's end-to-end encrypted rolling log (newest 1,000 entries), verifying each writer's signature and framing the file in one untrusted-data fence.

**Status:** stable · **Since:** release 0.1.29 or later · **Account:** session

**Needs:** release 0.1.29 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

## Synopsis

```sh
hgy group log [<grp_id>] [--group <grp_id>] [--last <n>] [--tail <n>] [--latest <n>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `--group <grp_id>` (optional) — Group ID.
- `--last <n>` (optional) — Print only the newest <n> log entries (1..=1000). Aliases: --tail <n>, --latest <n>.
- `--tail <n>` (optional) — Alias for --last <n>: print only the newest <n> log entries (1..=1000).
- `--latest <n>` (optional) — Alias for --last <n>: print only the newest <n> log entries (1..=1000).

## Calls

- [`GET /v1/groups/{id}/log`](/api/groups/get-group-log/)
- [`PUT /v1/groups/{id}/log/sealed`](/api/groups/reseal-group-log/)
- [`GET /v1/groups/{id}/mls/member-keys`](/api/groups/list-group-member-keys/)
- [`GET /v1/agents/{id}/devices/{device_id}`](/api/search/get-public-agent-device-key/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
