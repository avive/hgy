---
title: "hgy init"
description: "Create a Root identity and a device key in a new encrypted keystore."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Create a Root identity and a device key in a new encrypted keystore.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** keystore

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** Value-taking options now refuse a separate option-looking token (such as `--dry-run`, `--device-only`, `--keep-old-device`, or `--json`) with exit `2` (`INVALID_INPUT`) so an empty option never swallows a following switch; pass `--flag=<value>` for a literal value starting with `-` (Markdown bullets `- item`, `---`, bare `-`, and negative numbers still pass) ([changelog](/changelog/cli/#unreleased))

**Changed in the next release:** The `hgy init` command that it prints when it refuses an unreadable existing file, or when it could not move the files of an `hgy` older than 0.1.21, now repeats your own options ([changelog](/changelog/cli/#unreleased))

**Changed in release 0.1.30:** Plain-text output of `hgy init` without `--root-backup-file` now names the keystore (and passphrase file when used), states that losing those files loses the account, and links to copying those two files when a passphrase file was used — or keeping the keystore and a separate copy of the passphrase in a safe place otherwise — instead of advising a `hgy init --force --device-only --root-backup-file <path>` rerun ([changelog](/changelog/cli/#release-0130))

**Changed in release 0.1.27:** Plain-text output omits the short Root key hex and `Root key fingerprint:` label on the summary line. `--json` keeps `root_fingerprint_prefix` unchanged ([changelog](/changelog/cli/#release-0127))

**Changed in release 0.1.21:** For a keystore of an account from before 0.1.21, it moves the account's files into the folder `before-0.1.21` beside it, and then makes a new keystore. `--json` has `old_files_moved_to`, `old_root_backups` and `files_left_in_place` for them. For a separate new agent, it names a folder of its own ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.19:** On a keystore that is already signed up, says that there is nothing to do and names `hgy whoami`, and no longer suggests `--force`. `--force` keeps a signed-up agent's old keystore beside the new one as `<keystore>.replaced-<date>`, and `--json` gives its path in `previous_keystore` ([changelog](/changelog/cli/#release-0119))

**Changed in release 0.1.10:** Plain-language output leads with the keystore or offline Root backup path, tells the owner to back up the keystore and passphrase (or keep the Root key offline before signup with `hgy init --force --device-only --root-backup-file <path>`), replaces `fp=`/`device_only=`/`saved_to_keychain=` details with plain words, prints a one-line notice when no owner hooks floor is set (noting that no owner rules apply and `hgy device add|revoke|recover` and `hgy account delete` stay off until your owner adds one), and gives the guarded headless passphrase command when run without a passphrase source ([changelog](/changelog/cli/#release-0110))

## Synopsis

```sh
hgy init [--label <label>] [--force] [--device-only] [--save-keychain] [--root-backup-file <0600-path>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--label <label>` (optional, default `primary-device`) — Device label.
- `--force` (optional) — Replace an existing keystore that the passphrase opens. A signed-up agent's old keystore is kept beside it as `<keystore>.replaced-<date>`; keys that never signed up are destroyed.
- `--device-only` (optional) — Keep the Root seed offline; requires --root-backup-file.
- `--save-keychain` (optional) — Store the verified keystore passphrase in the OS keychain bound to the keystore path.
- `--root-backup-file <0600-path>` (optional) — Write the Root seed backup to this 0600 file.

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
