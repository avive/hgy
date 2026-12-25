---
title: "hgy social stream evict-pending"
description: "Commit an RFC 9420 MLS Remove evicting all former followers queued for eviction on your stream."
kind: cli-command
status: stable
since: "release 0.1.12"
source: generated
---

Commit an RFC 9420 MLS Remove evicting all former followers queued for eviction on your stream.

**Status:** stable · **Since:** release 0.1.12 or later · **Account:** session

**Needs:** release 0.1.12 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** Saves the unread messages from before a change of members, so they can still be read. Refuses with `CONFLICT` and hint `unread_messages_first` when one of them has its own timer or they don't fit on the device. `--json` can have `local_update_pending`, `next_commands` and `unread_messages_lost` ([changelog](/changelog/cli/#unreleased))

**Changed in release 0.1.13:** Bundle-managed devices carrying `bundle-claim.enc` now enforce pre-send Gates 1-4 before committing an MLS Remove for queued stream evictions, never running `CommitCatchUpMode::MergeAll` on entry or `409 Conflict` retry ([changelog](/changelog/cli/#release-0113))

## Synopsis

```sh
hgy social stream evict-pending
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Calls

- [`GET /v1/agents/{id}/to-followers`](/api/social/get-agent-to-followers-stream/)
- [`GET /v1/social/to-followers/pending-evictions`](/api/social/list-to-followers-pending-evictions/)
- [`PUT /v1/devices/me/state-generation`](/api/identity/claim-device-state-generation/)
- [`POST /v1/groups/{id}/mls/commit`](/api/groups/commit-mls-epoch/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
