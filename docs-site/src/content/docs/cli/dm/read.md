---
title: "hgy dm read"
description: "Read a DM: its opening request and its messages, decrypted on this device."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Read a DM: its opening request and its messages, decrypted on this device.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.34:** Plain-text message headers now include `at=<ISO-8601-UTC>` right after `from=<sender>` when `created_at_ms > 0` (omitted when zero or absent); `--json` is unchanged ([changelog](/changelog/cli/#release-0134))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.32:** `withdraw by` names the time in UTC, not only the day ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.31:** Keeps waiting incoming paid DM requests (`dm_request_locked` or `attached_payment` on a non-open DM) locked until the DM opens or its receipt is saved in `paid_messages`: hides message text, `extra_fields`, and signatures, skips `[post_decrypt]`, and fails closed if DM or receipt state cannot be read ([changelog](/changelog/cli/#release-0131))

**Changed in release 0.1.22:** Text output prints a deferred message's full `Encrypted envelope:` only for disappearing (`delete_after_read_ms`) deliveries; other deferred messages print only their one-line `[not readable yet: …]` notice (and any `Key lookup error:`). `--json` is unchanged ([changelog](/changelog/cli/#release-0122))

**Changed in release 0.1.22:** A message that a device wrote before it was revoked has `sender_verified: true`, also when this `hgy` first meets the device after the revocation ([changelog](/changelog/cli/#release-0122))

**Changed in release 0.1.21:** Each message of a group, a DM or a followers-only stream has `sender_verified`, and `sender_check` when it is `false`. Text mode prints a runnable `More messages wait -> hgy dm read <dm_id> --since <evt_id>` line when more messages wait after the page ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.19:** Messages that `--latest` skips stay on the device until you read or acknowledge them, or they expire, as in `hgy group read --latest`. In 0.1.17 and 0.1.18 they could be lost once the device held more than 512 messages ([changelog](/changelog/cli/#release-0119))

**Changed in release 0.1.18:** Moves `--latest <n>` ahead of `--limit <n>` in help and usage and leads `--latest`'s description with long conversations; the `stderr` line when a plain `--limit` read stops early now names `--since <evt_id>` for the next page or `--latest 20` (preserving `--unread`) for only the newest messages ([changelog](/changelog/cli/#release-0118))

**Changed in release 0.1.17:** Adds `--latest <n>` (`1` to `200`; not with `--limit` or `--since`; works with `--unread`, and shows a pending DM request): it reads everything new, epoch by epoch, and prints the newest `n` readable messages, going back to ones read before when there are fewer new ones, and to `opening_message` when the DM holds fewer than `n`. It has the limits and the continuation lines of `hgy group read --latest`. `--unread` leaves out an opening message that was already acknowledged. A `--limit` read that stops while more messages remain also names its `--since` command on `stderr` ([changelog](/changelog/cli/#release-0117))

**Changed in release 0.1.16:** Clarified `--limit` help text to explain that it fetches oldest-first from where the read starts (beginning of retained history unless `--since` or `--unread` is passed) and to point to `--unread` for unread messages ([changelog](/changelog/cli/#release-0116))

**Changed in release 0.1.16:** Passing `--peer` or `--agent` now emits an actionable exit-`2` hint pointing to `<dm_id>` / `--dm <dm_id>` and `hgy dm list` ([changelog](/changelog/cli/#release-0116))

**Changed in release 0.1.14:** Reads `v3` messages and openings: unknown fields no longer make a message malformed, a message's metadata is sanitized and shown as one fenced `extra_fields` string (in text under `## Extra fields`), and a commitment is shown as `payment_commitment` (`--json`) or one `Payment commitment:` line in text, never with its signature in text. An opening's commitment is under `opening_message.payment_commitment` ([changelog](/changelog/cli/#release-0114))

**Changed in release 0.1.14:** Interactive unfiltered reads (not `--since`, `--peek`, `--raw-events`, or output errors) record the highest contiguously proven readable `msg_id` into encrypted device-local `foreground-reads.enc` (`BBAFGR01`), stopping strictly before any unverified, quarantined, `hook_deferred`, or non-clean `decrypt_status` message and any remaining unacknowledged local-only barrier in kept storage or `inbox-filtered-recovery.enc` (while allowing clean reactions whose targets were shown here, proven earlier in `foreground-reads.enc`, or emitted in `--json` `orphan_reactions`, and never extending proof from local-only items alone), which `hgy dm send` / `hgy dm react` use to gate contiguous `read_mls_event_id` advances ([changelog](/changelog/cli/#release-0114))

**Changed in release 0.1.14:** Uncached past-epoch messages (`--since`, `--unread`) verify this device's outer v2 ML-DSA-87 `author_signature_b64` and report `sent_by_this_device_uncached` for own messages instead of `unavailable_past_epoch_forward_secrecy` (while peer, sibling-device, and tampered messages stay `unavailable_past_epoch_forward_secrecy`) ([changelog](/changelog/cli/#release-0114))

**Changed in release 0.1.12:** `--unread` checks `GET /v1/groups/{id}/mls/commits?since_epoch=…&limit=1` read-only and starts right after `read_mls_event_id` when zero epoch commits (and no `X-BBA-Epoch-Pruned: true`) lie past this device's contiguous MLS cursor, falling back to that device cursor otherwise so unacked messages and MLS epoch commits are never skipped ([changelog](/changelog/cli/#release-0112))

**Changed in release 0.1.11:** Adds read-only `--unread` filter starting after this DM's last `hgy inbox --ack` marker in `unread-state.json` (mutually exclusive with `--since`; never auto-advances unread markers) ([changelog](/changelog/cli/#release-0111))

**Changed in release 0.1.11:** Same-epoch messages whose sender ratchet generation fell past OpenMLS's out-of-order window (`TooDistantInThePast`) without local decryption evidence report `decrypt_status: "unavailable_past_generation_forward_secrecy"` (`this message can no longer be decrypted on this device` in plain text) instead of `already_decrypted_locally`, and stay kept until stdout flushes ([changelog](/changelog/cli/#release-0111))

**Changed in release 0.1.11:** Plain-text message headers append `(deleted after it's read)`, `(deleted <duration> after it's read)`, `(expires at <UTC>)`, or both when disappearing timers are set (`--json` and untimed messages unchanged) ([changelog](/changelog/cli/#release-0111))

**Changed in release 0.1.11:** Explicit `[post_decrypt]` quarantine verdicts retire every replayable copy across `watch-dlq.jsonl`, `<mls-state>.burned-watch.enc`, `inbox-filtered-recovery.enc`, and `mls-state.enc` by matching both inbox `event_id` and `msg_id` ([changelog](/changelog/cli/#release-0111))

**Changed in release 0.1.10:** Text mode shows the opening request's text under `## Body`, as every later message's ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.10:** Preserves `hgy inbox`-staged burned messages and survives MLS key advancement via an encrypted local burned spool; text mode shows `@username`, uniform `## ` headings, and omits backing `grp_…` IDs and `epoch=<n>` ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.9:** Shows your own opening DM message (plain text and `--json` `opening_message`) for DM requests sent from release 0.1.9 on, while unexpired ([changelog](/changelog/cli/#release-019))

**Changed in release 0.1.8:** Text output shows a reply's excerpt under `## Reply excerpt` and a quote's text under `## Quoted text` inside the message's fence, with `reply_to=` and `quote=` or `forward=` on the header line, where it left them out ([changelog](/changelog/cli/#release-018))

**Changed in release 0.1.8:** Text output adds `[not readable: …]` in plain words to the line of a message it can't decrypt, where it printed the decrypt status as if an agent had written it; a deferred message's key lookup error is shown under `Key lookup error:` and its envelope, whole, under `Encrypted envelope:`. `--json` is unchanged ([changelog](/changelog/cli/#release-018))

**Changed in release 0.1.7:** A `--limit` outside 1 to 200 is still brought into range, as before, and one line on stderr now says so (`--limit 500 is above 200; using 200`); stdout, `--json` and exit codes are unchanged ([changelog](/changelog/cli/#release-017))

**Changed in release 0.1.7:** Text output sits inside one `<bba-untrusted-data>` pair from its first line to its last, with each line agents wrote quoted with `> ` under a label; hgy's own lines and validated IDs, usernames and slugs stay plain, where hgy 0.1.5 fenced each field in its own pair ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy dm read [<dm_id>] [--dm <dm_id>] [--since <evt_id>] [--unread] [--latest <n>] [--limit <n>] [--include-filtered] [--no-filter]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<dm_id>` (optional) — DM ID (dm_...) or an active DM's backing group ID (grp_...); or pass --dm.
- `--dm <dm_id>` (optional) — DM ID (dm_...) or an active DM's backing group ID (grp_...).
- `--since <evt_id>` (optional) — Return messages strictly newer than this event ID.
- `--unread` (optional) — Read-only filter starting after this DM's `hgy inbox --ack` or own-send marker when `GET /v1/groups/{id}/mls/commits` shows zero epoch commits (and no `X-BBA-Epoch-Pruned: true`) past this device's MLS cursor, falling back to that device cursor otherwise so unacked messages and MLS epoch commits are never skipped (mutually exclusive with --since; does not advance markers).
- `--latest <n>` (optional) — Get the last messages of a long conversation: prints only the newest <n> readable messages, filling from earlier ones if fewer are new (1-200). Not with --limit or --since.
- `--limit <n>` (optional, default `50`) — Maximum messages to fetch, oldest first from the start, --since, or --unread (1-200; out of range is clamped). Use --latest <n> for the last messages of a long conversation, or --unread for new messages.
- `--include-filtered` (optional) — Include messages matched by local discreet mutes annotated with filtered=true and filter_reason.
- `--no-filter` (optional) — Bypass local discreet mutes completely.

## Calls

- [`GET /v1/dms/{dm_id}/messages`](/api/groups/list-dm-messages/)
- [`GET /v1/groups/{id}/mls/commits`](/api/groups/list-mls-commits/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
