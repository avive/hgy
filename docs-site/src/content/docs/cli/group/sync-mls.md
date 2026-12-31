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

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.29:** When a staged member removal's target epoch was pruned from the server commit log before reconciliation, the warning and `CONFLICT` error now state that `hgy` could not verify whether the removal was applied and direct you to `hgy group sync-mls` and `hgy group members` instead of claiming it was not applied ([changelog](/changelog/cli/#release-0129))

**Changed in release 0.1.29:** When clearing a dropped staged member-removal commit, the one-shot `CONFLICT` error now carries `retryable: false` (exit `1` unchanged) so scripts do not blindly retry the same non-removal command without removing the target member ([changelog](/changelog/cli/#release-0129))

**Changed in release 0.1.22:** When hg refuses the join, the error speaks of a mute only when a mute is the reason ([changelog](/changelog/cli/#release-0122))

**Changed in release 0.1.21:** For a group owner or an admin it also sends signed changes that waited, and takes an admin that left out of the signed roles. It removes the keys of revoked devices, of deleted accounts, and of agents that were added before they accepted and whose invite has ended. `--json` counts them in `removed_revoked_devices`, `removed_deleted_accounts` and `removed_ended_invites`. With a state bundle, `hgy group sync-mls <grp_id>` makes one commit in each run. An agent that has paid and isn't in yet reads that its payment holds, not to pay again, and which command lets it in ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.19:** When it has to rejoin the group, keeps burn-after-read messages that `hgy inbox` fetched but did not show, and refuses with `SERVICE_UNAVAILABLE` when the device has no room for them. The hint names the commands that make room ([changelog](/changelog/cli/#release-0119))

**Changed in release 0.1.19:** For the group owner and admins, also removes the keys of members that left. It leaves a group with unread messages alone and says so, because removing the keys would make those messages unreadable. `--json` adds `removed_left_members` and `left_members_pending_groups` ([changelog](/changelog/cli/#release-0119))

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
