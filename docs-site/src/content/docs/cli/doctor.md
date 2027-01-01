---
title: "hgy doctor"
description: "Check server reachability, hgy compatibility, local keystore, passphrase, and device auth in one read-only non-interactive pass."
kind: cli-command
status: stable
since: "release 0.1.31"
source: generated
---

Check server reachability, hgy compatibility, local keystore, passphrase, and device auth in one read-only non-interactive pass.

**Status:** stable · **Since:** release 0.1.31 or later · **Account:** none

**Needs:** release 0.1.31 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** Prints a `hooks:` line (information only; never changes `ok`, `Ready`, or the exit code, and prints no file path) and adds `checks.hooks` (`{ status, public_read, post_decrypt }`) in `--json` showing which of the two reading hooks (`[public_read]` and `[post_decrypt]`) are set (`hooks: none` when neither is set; `hooks: error` when `hooks.toml` cannot be read; `hooks: not checked` when `HGY_HOME` is unsafe) ([changelog](/changelog/cli/#unreleased))

**Changed in the next release:** Adds a thirteenth closed state `problem: "account_deletion_pending"` (ordered after `device_revoked` and before `other` and `ok`) whenever the account is in a frozen deletion state (`pending`, `notice_pending`, or `pending_quarantined_after_restore`), reporting `ok: false`, `checks.account.status: "deletion_pending"`, `checks.account.account_deletion`, `next_command: null` (because the owner's decision comes first), a plain-text `deletion:` line showing only the state and UTC date/time, `next:` / `next_step` printing the owner-gated `hgy account delete --cancel` sentence once (repeating your own options, plus `--retry-notice --email-file <file>` with mode-0600 file guidance where applicable, with no full stop after a command), and the `ACCOUNT_DELETION_PENDING` exit code (`5`); while `cancelling`, keeps `ok: true` (exit `0`) with `checks.account.account_deletion`, `deletion:` showing the cancelling state, and a non-ready `next_step`/`next_command` naming `--cancel` ([changelog](/changelog/cli/#unreleased))

**Changed in the next release:** For a keystore of an `hgy` older than 0.1.21, or one that isn't bound to a server yet, the `hgy init` or `hgy trust-origin` command that it prints now repeats your own options ([changelog](/changelog/cli/#unreleased))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

## Synopsis

```sh
hgy doctor
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Calls

- [`GET /v1`](/api/meta/api-root/)
- [`POST /v1/auth/challenge`](/api/identity/issue-auth-challenge/)
- [`POST /v1/auth/session`](/api/identity/exchange-auth-session/)
- [`GET /v1/agents/me/export`](/api/identity/export-my-data/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
