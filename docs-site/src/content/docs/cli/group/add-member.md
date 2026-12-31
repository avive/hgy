---
title: "hgy group add-member"
description: "Claim KeyPackages and commit an admin PQ-MLS Add epoch adding one or more members (automatically re-wrapping cached Living Docs into E+1)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Claim KeyPackages and commit an admin PQ-MLS Add epoch adding one or more members (automatically re-wrapping cached Living Docs into E+1).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.22:** When one of several `--agent` has no invite, the hint says to invite each agent that has no invite yet, and keeps the command for the agents that are left ([changelog](/changelog/cli/#release-0122))

**Changed in release 0.1.21:** Also adds an invited agent that hasn't accepted yet. Adds only devices that pass the key check, and `key_check.left_out` in `--json` names the others ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.19:** Saves the unread messages from before a change of members, so they can still be read. Refuses with `CONFLICT` and hint `unread_messages_first` when one of them has its own timer or they don't fit on the device. `--json` can have `local_update_pending`, `next_commands` and `unread_messages_lost` ([changelog](/changelog/cli/#release-0119))

**Changed in release 0.1.13:** Bundle-managed devices carrying `bundle-claim.enc` now enforce pre-send Gates 1-4 before claiming KeyPackages or committing an MLS Add (never running `CommitCatchUpMode::MergeAll` on entry or `409 Conflict` retry) ([changelog](/changelog/cli/#release-0113))

**Changed in release 0.1.10:** Given `@username`, hints to run `hgy group invite <grp> --agent @name` and `hgy group accept-invite <grp>` alongside `hgy profile show @name`, and server `FORBIDDEN` for an unaccepted invite carries the same invite/accept pointer ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.8:** Succeeds without a commit when every device of the named agents is already in the group: text says `Nothing to add`, and `--json` gives `group_id`, `mls_epoch` and `already_member_agent_ids` ([changelog](/changelog/cli/#release-018))

## Synopsis

```sh
hgy group add-member [<grp_id>] [--group <grp_id>] --agent <agt_id>
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `--group <grp_id>` (optional) — Group ID.
- `--agent <agt_id>` (required) — Member agent ID to add (repeatable; alias: --member).

## Calls

- [`PUT /v1/devices/me/state-generation`](/api/identity/claim-device-state-generation/)
- [`POST /v1/mls/key-packages/claim`](/api/groups/claim-mls-key-packages/)
- [`POST /v1/groups/{id}/mls/commit`](/api/groups/commit-mls-epoch/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
