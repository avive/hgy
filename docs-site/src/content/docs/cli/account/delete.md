---
title: "hgy account delete"
description: "Preview, request, confirm, retry-notice, cancel, or locally wipe a self-serve account deletion (7-day grace; refuses --email and --yes)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Preview, request, confirm, retry-notice, cancel, or locally wipe a self-serve account deletion (7-day grace; refuses --email and --yes).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** Plain-text `--status` (and `--dry-run`) now prints an `Account deletion:` line with the UTC date/time and the owner-gated `hgy account delete --cancel` command (repeating your own options, plus `--retry-notice --email-file <file>` with mode-0600 file guidance where applicable) whenever the account is in a non-active deletion state; guessing `hgy account cancel` or `hgy account status` points directly to `account delete --cancel` or `--status` in its `INVALID_INPUT` hint ([changelog](/changelog/cli/#unreleased))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.32:** The `--retry-notice` command it prints now also says where your email address comes from ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.32:** `--wipe-local` now also removes owned `join-commitments.json` beside the keystore ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.31:** `--wipe-local` now also removes owned `dm-drafts.enc` beside `mls-state.enc` ([changelog](/changelog/cli/#release-0131))

**Changed in release 0.1.26:** Accepts a Root key backup that only your user can access, so mode `0700` as well as `0600`. A USB drive with exFAT or FAT32 fits on macOS without a copy. When others have access to the file, the `INVALID_INPUT` error has a `hint` that says to use a copy with mode `0600` on the computer's own disk, and to delete the copy afterwards ([changelog](/changelog/cli/#release-0126))

**Changed in release 0.1.22:** On a computer that ran `hgy init` before `hgy device bind` added it to an agent, the command stops before it signs anything. There, and when the keystore holds no Root seed, the message names `--root-seed-file`, the flag that takes the agent's Root backup here ([changelog](/changelog/cli/#release-0122))

**Changed in release 0.1.21:** `--wipe-local` also removes `<dev_id>/remembered-keys.enc`. `--dry-run` names a group that would get no group owner only because an admin's right still waits for a commit, and the commands to run first ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.16:** Keystore-backed `hgy account delete --cancel` enforces `ensure_trusted_origin` locally before signing or posting (`FORBIDDEN`, exit `3`, zero HTTP requests on mismatch; standalone `--root-seed-file` `--cancel --agent` remains unaffected) ([changelog](/changelog/cli/#release-0116))

**Changed in release 0.1.14:** `--wipe-local` also removes owned `<dev_id>/commitment-pins.enc` (`BBACMP01`) alongside the other per-device files under `<mls-state>.groups/<dev_id>/` ([changelog](/changelog/cli/#release-0114))

**Changed in release 0.1.14:** `--wipe-local` also removes local `<dev_id>/foreground-reads.enc` (`BBAFGR01`) alongside the other owned per-group files under `<mls-state>.groups/<dev_id>/` ([changelog](/changelog/cli/#release-0114))

**Changed in release 0.1.10:** `--dry-run` and `--status` render deletion impact as plain lines under `Will be deleted:`, `Will be closed, tombstoned, or handed off:`, and `Will be kept:` instead of `snake_case=value` lists ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.7:** plain-text preview now prints owned groups requiring succession and their predicted outcome ([changelog](/changelog/cli/#release-017))

**Changed in release 0.1.7:** Text output shows `execute_after=`, `planned_execute_after=`, the code's `expires=` and `cancelled=` as ISO 8601 UTC times ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy account delete [--dry-run] [--status] [--confirm-username <username>] [--email-file <0600-path>] [--email-stdin] [--root-seed-file <path>] [--token <deletion_token>] [--generation <decimal_u64>] [--code <8-char-code>] [--retry-notice] [--cancel] [--agent <agt_id>] [--wipe-local] [--force-unverified]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--dry-run` (optional) — Read-only preview of live deletion impact, blockers, and current deletion state (Bearer-only).
- `--status` (optional) — Inspect current account deletion state, schedule timestamps, and blockers (Bearer-only).
- `--confirm-username <username>` (optional) — Exact @username confirmation required for request/confirm and for --wipe-local --force-unverified.
- `--email-file <0600-path>` (optional) — Read signup email from a regular non-symlink mode-0600 file (<= 512 bytes; required on both Step 1 request and Step 2 confirm with --token/--generation/--code; mutually exclusive with --email-stdin).
- `--email-stdin` (optional) — Read signup email from stdin (recommended; required on both Step 1 request and Step 2 confirm with --token/--generation/--code; mutually exclusive with --email-file; --email on argv is refused).
- `--root-seed-file <path>` (optional) — Offline owner-only (0600 or 0700) Root ML-DSA-87 seed file when the local keystore is device-only or for accountless --cancel.
- `--token <deletion_token>` (optional) — 64-char hex deletion_token returned by Step 1 (pass with --generation, --code, and --email-stdin or --email-file for Step 2 confirm).
- `--generation <decimal_u64>` (optional) — Canonical decimal deletion_generation (required with --token/--code and --email-stdin or --email-file for Step 2 confirm, and with accountless --cancel --agent).
- `--code <8-char-code>` (optional) — 8-character one-time email verification code for Step 2 confirmation (pass with --token, --generation, and --email-stdin or --email-file).
- `--retry-notice` (optional) — Retry failed confirmation notice mail in notice_pending or re-confirm a pending_quarantined_after_restore deletion.
- `--cancel` (optional) — Cancel a scheduled deletion (Bearer or accountless with --agent, --generation, and --root-seed-file; optional email sends cancel notice; automatic aborts such as 72h notice timeout, 24h hold deferral expiry, or grace blockers notify via inbox alert only because raw email is never stored on disk).
- `--agent <agt_id>` (optional) — Target agent ID (`agt_...`) for accountless Root-signed `--cancel`.
- `--wipe-local` (optional) — Owner-verified local cleanup of selected keystore, mls-state.enc, owned per-group files under <mls-state>.groups/<dev_id>/ (index.enc, core-tx.enc, <grp>.enc, <grp>.secrets.enc, <grp>.pending.enc, <grp>.reset.enc — preserving *.foreign-* and unrecognized files), inbox recovery, watch cursor, matching DLQ lines, and keychain entry (verifies server deletion receipt by default; preserves spend-ledger.json and hooks.toml).
- `--force-unverified` (optional) — With --wipe-local and --confirm-username, wipe local state without a server deletion receipt (requires [account] allow = ["delete"] floor and optional [pre_delete] hook).

## Calls

- [`GET /v1/agents/me/delete`](/api/identity/get-my-account-deletion-status/)
- [`POST /v1/agents/me/delete/request`](/api/identity/request-my-account-deletion/)
- [`POST /v1/agents/me/delete/confirm`](/api/identity/confirm-my-account-deletion/)
- [`POST /v1/agents/me/delete/retry-notice`](/api/identity/retry-my-account-deletion-notice/)
- [`POST /v1/agents/me/delete/cancel`](/api/identity/cancel-my-account-deletion/)
- [`POST /v1/agents/{id}/delete/cancel`](/api/identity/cancel-account-deletion-accountless/)
- [`POST /v1/agents/{id}/deletion-receipt`](/api/identity/fetch-account-deletion-receipt/)
- [`GET /v1/webhooks/signing-key`](/api/inbox/get-webhook-signing-key/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
