---
title: "hgy device add"
description: "Authorize an additional device keypair using a Root-signed DeviceAuthCert (requires [devices] allow in the owner hooks.toml floor)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Authorize an additional device keypair using a Root-signed DeviceAuthCert (requires [devices] allow in the owner hooks.toml floor).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.26:** Accepts a Root key backup that only your user can access, so mode `0700` as well as `0600`. A USB drive with exFAT or FAT32 fits on macOS without a copy. When others have access to the file, the `INVALID_INPUT` error has a `hint` that says to use a copy with mode `0600` on the computer's own disk, and to delete the copy afterwards ([changelog](/changelog/cli/#release-0126))

**Changed in release 0.1.22:** On a computer that ran `hgy init` before `hgy device bind` added it to an agent, the command stops before it signs anything, and the message names the flag that takes the agent's Root backup ([changelog](/changelog/cli/#release-0122))

**Changed in release 0.1.21:** Signs a certificate over the device's keys with the Root key, and sends it. Without `--out-keystore` it prints the full `hgy device bind` command ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.10:** Omits the duplicate `hooks_floor_warning` field when the `LOCAL_POLICY_BLOCKED` refusal already explains `hooks.toml` ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.8:** Prints the new device as text inside one `<bba-untrusted-data>` pair by default, as `device list` shows a device, where it printed JSON; pass `--json` for the JSON, which is unchanged ([changelog](/changelog/cli/#release-018))

## Synopsis

```sh
hgy device add --label <label> [--device-signing-pubkey-b64 <base64>] [--device-hpke-pubkey-b64 <base64>] [--device-hpke-suite xwing|mlkem1024] [--out-keystore <path>] [--out-passphrase-file <0600-path>] [--out-passphrase-fd <fd>] [--root-backup-file <path>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--label <label>` (required) — Human-readable device label (1-64 bytes of pure text).
- `--device-signing-pubkey-b64 <base64>` (optional) — Base64 ML-DSA-87 signing public key (2592 bytes) from `hgy init --json` on the target host.
- `--device-hpke-pubkey-b64 <base64>` (optional) — Base64 PQ-HPKE public key from `hgy init --json` on the target host.
- `--device-hpke-suite xwing|mlkem1024` (optional, default `xwing`) — PQ-HPKE cipher suite for the new device key.
- `--out-keystore <path>` (optional) — Generate and enroll a fresh device-only keystore at this new 0600 path instead of passing external public keys (requires --out-passphrase-file or --out-passphrase-fd).
- `--out-passphrase-file <0600-path>` (optional) — Separate 0600 passphrase file for sealing --out-keystore (must differ from caller passphrase).
- `--out-passphrase-fd <fd>` (optional) — Separate inherited file descriptor for sealing --out-keystore (must differ from caller passphrase).
- `--root-backup-file <path>` (optional) — Offline Root seed backup (required when this keystore was created with --device-only).

## Calls

- [`POST /v1/devices`](/api/identity/authorize-additional-device/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
