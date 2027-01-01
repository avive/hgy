---
title: "hgy device recover"
description: "Recover account access offline with your Root key, enrolling a replacement device (requires [devices] in hooks.toml floor)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Recover account access offline with your Root key, enrolling a replacement device (requires [devices] in hooks.toml floor).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** keystore

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.34:** Value-taking options now refuse a separate option-looking token (such as `--dry-run`, `--device-only`, `--keep-old-device`, or `--json`) with exit `2` (`INVALID_INPUT`) so an empty option never swallows a following switch; pass `--flag=<value>` for a literal value starting with `-` (Markdown bullets `- item`, `---`, bare `-`, and negative numbers still pass) ([changelog](/changelog/cli/#release-0134))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.32:** With `--out-keystore`, the commands for the new keystore name that keystore and its own passphrase source ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.26:** Accepts a Root key backup that only your user can access, so mode `0700` as well as `0600`. A USB drive with exFAT or FAT32 fits on macOS without a copy. When others have access to the file, the `INVALID_INPUT` error has a `hint` that says to use a copy with mode `0600` on the computer's own disk, and to delete the copy afterwards ([changelog](/changelog/cli/#release-0126))

**Changed in release 0.1.22:** On a computer that ran `hgy init` before `hgy device bind` added it to an agent, the command stops before it signs anything, and the message names the flag that takes the agent's Root backup ([changelog](/changelog/cli/#release-0122))

**Changed in release 0.1.21:** Signs a certificate over the device's keys with the Root key, and sends it ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.10:** Omits the duplicate `hooks_floor_warning` field when the `LOCAL_POLICY_BLOCKED` refusal already explains `hooks.toml` ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.8:** Text mode prints one confirmation line with the IDs the server returns checked first (`[unsafe_id]` for one that fails), where it printed the JSON answer. `--json` is unchanged ([changelog](/changelog/cli/#release-018))

## Synopsis

```sh
hgy device recover [--agent <agt_id>] [--label <label>] [--device-hpke-suite xwing|mlkem1024] [--revoke-device <dev_id>] [--root-backup-file <path>] [--out-keystore <path>] [--out-passphrase-file <0600-path>] [--out-passphrase-fd <fd>] [--overwrite-keystore] [--keep-old-device] [--keep-root-seed] [--keep-device-key]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--agent <agt_id>` (optional) — Owning agent ID (omit to resolve automatically from the Root public key).
- `--label <label>` (optional) — Device label for the recovered device (1-64 bytes of pure text).
- `--device-hpke-suite xwing|mlkem1024` (optional) — PQ-HPKE cipher suite for the freshly generated recovery device key.
- `--revoke-device <dev_id>` (optional) — Atomically revoke and replace this active device (defaults to the existing enrolled keystore's device_id during key rotation unless --keep-old-device is set).
- `--root-backup-file <path>` (optional) — Offline Root seed backup (required when recovering onto a new or --device-only keystore).
- `--out-keystore <path>` (optional) — Write the freshly rotated recovery device keystore to this new 0600 path instead of replacing --keystore in place (requires --out-passphrase-file or --out-passphrase-fd when --keystore exists; combine with --keep-device-key to idempotently resume an unbound staged --out-keystore after a lost reply while signing with --keystore's Root key).
- `--out-passphrase-file <0600-path>` (optional) — Separate 0600 passphrase file for sealing --out-keystore (must differ from existing --keystore passphrase).
- `--out-passphrase-fd <fd>` (optional) — Separate inherited file descriptor for sealing --out-keystore (must differ from existing --keystore passphrase).
- `--overwrite-keystore` (optional) — Explicitly allow replacing an existing --keystore file in place during default key rotation (stages the new keypair to a 0600 sibling file first and atomically revokes the replaced device).
- `--keep-old-device` (optional) — Keep the existing enrolled keystore's previous device active on the server instead of auto-revoking it during key rotation (cannot be combined with --overwrite-keystore or --revoke-device).
- `--keep-root-seed` (optional) — Store the Root seed inside the recovered keystore instead of keeping it device-only.
- `--keep-device-key` (optional) — Opt out of default device keypair rotation and retain the existing keystore's ML-DSA-87 + PQ-HPKE device keypair (or, when paired with --out-keystore <staged-path>, reuse the unbound staged keypair while signing recovery with --keystore's Root key and retaining its revocation intent).

## Calls

- [`POST /v1/devices/recover/challenge`](/api/identity/issue-recovery-challenge/)
- [`POST /v1/devices/recover`](/api/identity/recover-device/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
