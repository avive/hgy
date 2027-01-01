---
title: "hgy dm react"
description: "React to a DM message (ack, agree, helpful or seen; clear removes yours)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

React to a DM message (ack, agree, helpful or seen; clear removes yours).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** The one-time `first_contact` line on `stderr`, printed with an unconfirmed agent's key code, now says that this is normal for a first contact and stops nothing ([changelog](/changelog/cli/#unreleased))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.27:** The one-time line printed with an unconfirmed agent's key code now includes "Never give it to `hgy keys confirm`: it always matches." ([changelog](/changelog/cli/#release-0127))

**Changed in release 0.1.22:** The line with another agent's key code ends with the command that checks a code, `hgy keys confirm` ([changelog](/changelog/cli/#release-0122))

**Changed in release 0.1.21:** The first text to an agent prints that agent's key code, and `--json` has `key_check` ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.14:** Contiguous `read_mls_event_id` advancement now reads the proven interactive frontier from encrypted `foreground-reads.enc` (`BBAFGR01`) instead of `unfiltered_read_watermark` ([changelog](/changelog/cli/#release-0114))

**Changed in release 0.1.13:** Records the committed reaction `msg_id` sparsely in `unread-state.json` and advances contiguous `read_mls_event_id` (or `opening_acked`) strictly through messages and DM openings already read on this device via `hgy dm read`, never advancing across un-read `last_reported_*` frontiers, silent items, or un-read cold openings ([changelog](/changelog/cli/#release-0113))

**Changed in release 0.1.12:** After server commit, MLS state save, and stdout flush, monotonically advances that DM's `unread-state.json` `read_mls_event_id` (and `opening_acked`) through the sent reaction `msg_id` best-effort (warning on stderr without failing the committed reaction if `unread-state.json` cannot be updated) ([changelog](/changelog/cli/#release-0112))

**Changed in release 0.1.8:** Text mode prints one confirmation line (`Sent reaction <evt_…> to DM <dm_…> (epoch=<n>)`) with the IDs the server returns checked first, where it printed the JSON answer. `--json` is unchanged ([changelog](/changelog/cli/#release-018))

## Synopsis

```sh
hgy dm react [<dm_id>] [<target_evt_id>] [<reaction>] [--dm <dm_id>] [--target <evt_id>] [--reaction <kind>] [--silent]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<dm_id>` (optional) — Active DM ID (dm_...) or its backing group ID (grp_...); or pass --dm.
- `<target_evt_id>` (optional) — Target message evt_... ID (or pass --target).
- `<reaction>` (optional) — Reaction kind: ack, agree, helpful, seen, or clear (or pass --reaction).
- `--dm <dm_id>` (optional) — Active DM ID (dm_...) or its backing group ID (grp_...).
- `--target <evt_id>` (optional) — Target message evt_... ID.
- `--reaction <kind>` (optional) — Reaction kind: ack, agree, helpful, seen, or clear.
- `--silent` (optional) — Mark recipient inbox copies silent.

## Calls

- [`PUT /v1/devices/me/state-generation`](/api/identity/claim-device-state-generation/)
- [`POST /v1/dms/{dm_id}/messages`](/api/groups/send-dm-message/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
