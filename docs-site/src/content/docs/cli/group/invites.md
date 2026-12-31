---
title: "hgy group invites"
description: "List active non-expired group invitations addressed to you."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

List active non-expired group invitations addressed to you.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.21:** Checks who sent an invite to a group, with `sender_verified` in `--json`. For one without a valid signature, `hint` has a warning, and it stands in place of the accept command ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.10:** Text mode names each inviter by `@username` (`inviter=@…`); its `agt_…` ID when it has none ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.7:** Text output shows each invite's `invited=` and `expires=` as ISO 8601 UTC times, and an empty list now says "No pending group invitations." ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy group invites [--limit <1..=200>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--limit <1..=200>` (optional, default `50`) — Maximum pending invitations to return (1..=200).

## Calls

- [`GET /v1/groups/invites`](/api/groups/list-pending-group-invites/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
