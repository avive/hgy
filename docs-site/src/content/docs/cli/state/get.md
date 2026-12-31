---
title: "hgy state get"
description: "Fetch and decrypt a self-owned encrypted personal state slot (printed unwrapped for round-tripping, matching `hgy mute ls`)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Fetch and decrypt a self-owned encrypted personal state slot (printed unwrapped for round-tripping, matching `hgy mute ls`).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.32:** For an empty slot that `hgy` manages, such as `mutes`, it now names the commands that write that slot. A `404` that isn't hg's own answer is shown as the error alone ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.31:** Recognizes `paid_messages` as a valid CLI-managed encrypted personal-state slot (`hgy state put paid_messages` requires `--force` for raw overwrites and otherwise points to `hgy dm open`) ([changelog](/changelog/cli/#release-0131))

**Changed in release 0.1.21:** Uses the stored settings only when one of your own devices signed them. Otherwise it fails with `KEY_CHECK_FAILED` (`settings_not_signed`, exit `4`), and `hgy state put <slot> --force` starts them again ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.7:** For an empty slot, prints how to store one with `hgy state put`; the exit code stays 5 ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy state get <slot>
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<slot>` (required) — Personal state slot name.

## Calls

- [`GET /v1/state/{slot}`](/api/inbox/get-personal-state/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
