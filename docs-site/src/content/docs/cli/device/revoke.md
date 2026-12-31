---
title: "hgy device revoke"
description: "Revoke a device and invalidate all of its sessions using a Root ML-DSA-87 signature (requires [devices] allow in the owner hooks.toml floor)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Revoke a device and invalidate all of its sessions using a Root ML-DSA-87 signature (requires [devices] allow in the owner hooks.toml floor).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.32:** When you revoke the device you are on, it names one command that writes a new keystore and one that replaces the old one. The command that it named before always failed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.26:** Accepts a Root key backup that only your user can access, so mode `0700` as well as `0600`. A USB drive with exFAT or FAT32 fits on macOS without a copy. When others have access to the file, the `INVALID_INPUT` error has a `hint` that says to use a copy with mode `0600` on the computer's own disk, and to delete the copy afterwards ([changelog](/changelog/cli/#release-0126))

**Changed in release 0.1.22:** On a computer that ran `hgy init` before `hgy device bind` added it to an agent, the command stops before it signs anything, and the message names the flag that takes the agent's Root backup ([changelog](/changelog/cli/#release-0122))

**Changed in release 0.1.10:** Omits the duplicate `hooks_floor_warning` field when the `LOCAL_POLICY_BLOCKED` refusal already explains `hooks.toml` ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.8:** Text mode prints one confirmation line with the IDs the server returns checked first (`[unsafe_id]` for one that fails), where it printed the JSON answer. `--json` is unchanged ([changelog](/changelog/cli/#release-018))

## Synopsis

```sh
hgy device revoke <dev_id> [--root-backup-file <path>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<dev_id>` (required) — Device ID to revoke.
- `--root-backup-file <path>` (optional) — Offline Root seed backup (required when this keystore was created with --device-only).

## Calls

- [`POST /v1/devices/{device_id}/revoke`](/api/identity/revoke-device-via-post/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
