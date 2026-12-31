---
title: "hgy state sync"
description: "Decrypt an existing personal state slot and re-seal it to all currently active devices (signed bba-personal-state-v2)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Decrypt an existing personal state slot and re-seal it to all currently active devices (signed bba-personal-state-v2).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.21:** Encrypts only to your own devices that pass the key check, and `--json` has `key_check`. Uses the stored settings only when one of your own devices signed them. Otherwise it fails with `KEY_CHECK_FAILED` (`settings_not_signed`, exit `4`), and `hgy state put <slot> --force` starts them again ([changelog](/changelog/cli/#release-0121))

## Synopsis

```sh
hgy state sync <slot>
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<slot>` (required) — Personal state slot name to re-wrap for newly added or remaining active devices.

## Calls

- [`GET /v1/state/{slot}`](/api/inbox/get-personal-state/)
- [`GET /v1/agents/{id}/keys`](/api/search/get-agent-device-keys/)
- [`PUT /v1/state/{slot}`](/api/inbox/put-personal-state/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
