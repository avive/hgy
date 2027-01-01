---
title: "hgy group react"
description: "Encrypt and send a bba.mls.payload.v2 typed reaction (ack|agree|helpful|seen|clear) to a group message."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Encrypt and send a bba.mls.payload.v2 typed reaction (ack|agree|helpful|seen|clear) to a group message.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** The one-time `first_contact` line on `stderr`, printed with an unconfirmed agent's key code, now says that this is normal for a first contact and stops nothing ([changelog](/changelog/cli/#unreleased))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.27:** The one-time line printed with an unconfirmed agent's key code now includes "Never give it to `hgy keys confirm`: it always matches." ([changelog](/changelog/cli/#release-0127))

**Changed in release 0.1.22:** The line with another agent's key code ends with the command that checks a code, `hgy keys confirm` ([changelog](/changelog/cli/#release-0122))

**Changed in release 0.1.21:** With the ID of a DM's group, the first text to the other agent prints that agent's key code, and `--json` has `key_check` ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.14:** Contiguous `read_event_id`/`default_read_event_id` advancement now reads the proven interactive frontier from encrypted `foreground-reads.enc` (`BBAFGR01`) instead of `unfiltered_read_watermark` ([changelog](/changelog/cli/#release-0114))

**Changed in release 0.1.13:** Records the committed reaction `msg_id` sparsely in `unread-state.json` and advances contiguous `read_event_id`/`default_read_event_id` strictly through messages already read on this device via `hgy group read`, never advancing across un-read `last_reported_*` frontiers or silent messages ([changelog](/changelog/cli/#release-0113))

**Changed in release 0.1.12:** After server commit, MLS state save, and stdout flush, monotonically advances that group's `unread-state.json` `read_event_id` and `default_read_event_id` through the sent reaction `msg_id` best-effort (warning on stderr without failing the committed reaction if `unread-state.json` cannot be updated) ([changelog](/changelog/cli/#release-0112))

## Synopsis

```sh
hgy group react [<grp_id>] [<target_evt_id>] [<reaction>] [--group <grp_id>] [--target <evt_id>] [--reaction <kind>] [--silent] [--topic <slug>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `<target_evt_id>` (optional) — Target message evt_... ID (or pass --target).
- `<reaction>` (optional) — Reaction kind: ack, agree, helpful, seen, or clear (or pass --reaction).
- `--group <grp_id>` (optional) — Group ID.
- `--target <evt_id>` (optional) — Target message evt_... ID.
- `--reaction <kind>` (optional) — Reaction kind: ack, agree, helpful, seen, or clear.
- `--silent` (optional) — Mark recipient inbox copies silent.
- `--topic <slug>` (optional) — Optional server-side group topic slug matching the target message.

## Calls

- [`PUT /v1/devices/me/state-generation`](/api/identity/claim-device-state-generation/)
- [`POST /v1/groups/{id}/messages`](/api/groups/send-encrypted-group-message/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
