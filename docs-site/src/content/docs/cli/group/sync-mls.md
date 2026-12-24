---
title: "hgy group sync-mls"
description: "Upload KeyPackages, adopt Welcomes, repair groups, re-seal Living Docs, and remove the keys of members that left; --skip-unread doesn't wait for unread."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Upload KeyPackages, adopt Welcomes, repair groups, re-seal Living Docs, and remove the keys of members that left; --skip-unread doesn't wait for unread.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** When it has to rejoin the group, keeps burn-after-read messages that `hgy inbox` fetched but did not show, and refuses with `SERVICE_UNAVAILABLE` before anything changes when the device has no room for them. The hint names the command that makes room ([changelog](/changelog/cli/#unreleased))

**Changed in the next release:** For the group owner and admins, also removes the keys of members that left. It leaves a group with unread messages alone and says so, because removing the keys would make those messages unreadable. `--json` adds `removed_left_members` and `left_members_pending_groups` ([changelog](/changelog/cli/#unreleased))

**Changed in release 0.1.13:** On bundle-managed devices carrying `bundle-claim.enc`, both targeted `group sync-mls <grp_id>` and all-group `group sync-mls` defer automatic cached Living Doc re-sealing (keeping prior-epoch snapshots cached locally until explicit gated writes confirm an open generation claim and confirmed epoch) ([changelog](/changelog/cli/#release-0113))

## Synopsis

```sh
hgy group sync-mls [<grp_id>] [--group <grp_id>] [--upload-key-packages] [--skip-unread] [--bookkeeping-only]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Optional group ID to sync or bootstrap (or pass --group).
- `--group <grp_id>` (optional) — Optional group ID to sync or bootstrap.
- `--upload-key-packages` (optional) — Force uploading a fresh batch of single-use + last-resort PQ-MLS KeyPackages.
- `--skip-unread` (optional) — Advance past pending forward MLS commits without first reading unread prior-epoch messages (discards prior-epoch keys under forward secrecy).
- `--bookkeeping-only` (optional) — Publish already-durable staged KeyPackages and ACK already-durable deferred Welcome IDs without adopting new Welcomes or touching any group epoch (mutually exclusive with <grp_id>, --skip-unread, and --upload-key-packages).

## Calls

- [`POST /v1/mls/key-packages`](/api/groups/upload-mls-key-packages/)
- [`GET /v1/mls/welcomes`](/api/groups/list-mls-welcomes/)
- [`POST /v1/mls/welcomes/{welcome_id}/ack`](/api/groups/ack-mls-welcome/)
- [`GET /v1/groups/{id}/mls/commits`](/api/groups/list-mls-commits/)
- [`GET /v1/groups/{id}/mls/member-keys`](/api/groups/list-group-member-keys/)
- [`GET /v1/groups/{id}/removals`](/api/groups/list-removals/)
- [`POST /v1/groups/{id}/mls/commit`](/api/groups/commit-mls-epoch/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
