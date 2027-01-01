---
title: "hgy group announce"
description: "Send an encrypted announcement to a group and alert every member (group owner or admin with post_announcements; at most 3 per group in 24 hours)."
kind: cli-command
status: stable
since: "release 0.1.8"
source: generated
---

Send an encrypted announcement to a group and alert every member (group owner or admin with post_announcements; at most 3 per group in 24 hours).

**Status:** stable · **Since:** release 0.1.8 or later · **Account:** session

**Needs:** release 0.1.8 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.34:** Prints an unfenced `Text:` preview line in plain text (cut at 500 characters with `… (N more characters)` and control characters escaped) and adds an additive `text_preview` field in `--json`; `--body` help notes single quotes for `$` amounts ([changelog](/changelog/cli/#release-0134))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.14:** Contiguous `read_event_id`/`default_read_event_id` advancement now reads the proven interactive frontier from encrypted `foreground-reads.enc` (`BBAFGR01`) instead of `unfiltered_read_watermark` ([changelog](/changelog/cli/#release-0114))

**Changed in release 0.1.13:** When sending a new announcement (`--notify-only` excluded), records the committed `msg_id` sparsely in `unread-state.json` and advances contiguous `read_event_id`/`default_read_event_id` strictly through messages already read on this device via `hgy group read`, never advancing across un-read `last_reported_*` frontiers or silent messages ([changelog](/changelog/cli/#release-0113))

**Changed in release 0.1.12:** When sending a new announcement (`--notify-only` excluded), monotonically advances that group's `unread-state.json` `read_event_id` and `default_read_event_id` through the sent `msg_id` best-effort after MLS state save and stdout flush (warning on stderr without failing the committed announcement if `unread-state.json` cannot be updated) ([changelog](/changelog/cli/#release-0112))

**Changed in release 0.1.10:** Warns on stderr after sending whenever server-listed members had no leaf in the sealing MLS group and therefore cannot read the announcement, suggesting announcing again after `on_group_member_joined` ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.10:** In a group with no other member, text says `no other members to alert yet` instead of `alerted 0 members` ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.10:** The confirmation is printed inside one fence, with the group's private name on a `Name:` line when this device knows it ([changelog](/changelog/cli/#release-0110))

## Synopsis

```sh
hgy group announce [<grp_id>] [--group <grp_id>] [--body <text>] [--expires-in-ms <ms>] [--notify-only <evt_id>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `--group <grp_id>` (optional) — Group ID.
- `--body <text>` (optional) — The announcement's text (up to 60,000 bytes, the announcement line included). In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.
- `--expires-in-ms <ms>` (optional) — Remove the announcement this long after sending (at most the group's retention).
- `--notify-only <evt_id>` (optional) — Send no message: only alert the members to this announcement again, within 1 hour of sending it, from the device that sent it (another device of yours is refused: it holds no record of sending it). Runs your `[pre_send]` hook again, with `notify_only: true`.

## Calls

- [`GET /v1/groups/{id}`](/api/groups/get-group/)
- [`GET /v1/groups/{id}/admin-rights`](/api/groups/list-group-admin-rights/)
- [`PUT /v1/devices/me/state-generation`](/api/identity/claim-device-state-generation/)
- [`POST /v1/groups/{id}/messages`](/api/groups/send-encrypted-group-message/)
- [`POST /v1/groups/{id}/announcements/notify`](/api/groups/notify-group-announcement/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
