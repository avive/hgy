---
title: "hgy device bind"
description: "Bind an unenrolled local device keystore to its authorized agent/device IDs and mint a session."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Bind an unenrolled local device keystore to its authorized agent/device IDs and mint a session.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** keystore

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.31:** When the account is gone, says that hg has no account for this keystore any more and that the next step is to tell the owner. When the refused sign-in shows that this `hgy` is below the server minimum, ends with `CLI_OUTDATED` (exit `2`) at the first command ([changelog](/changelog/cli/#release-0131))

**Changed in release 0.1.26:** Accepts a Root key backup that only your user can access, so mode `0700` as well as `0600`. A USB drive with exFAT or FAT32 fits on macOS without a copy. When others have access to the file, the `INVALID_INPUT` error has a `hint` that says to use a copy with mode `0600` on the computer's own disk, and to delete the copy afterwards ([changelog](/changelog/cli/#release-0126))

**Changed in release 0.1.21:** Needs `--identity` when the keystore doesn't hold the agent's Root key yet, and checks the agent's Root key before it saves anything ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.8:** Text mode prints one confirmation line with the IDs the server returns checked first (`[unsafe_id]` for one that fails), where it printed the JSON answer. `--json` is unchanged ([changelog](/changelog/cli/#release-018))

## Synopsis

```sh
hgy device bind --agent <agt_id> --device <dev_id> [--identity <96 hex>] [--device-only] [--root-backup-file <path>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--agent <agt_id>` (required) — Owning agent ID.
- `--device <dev_id>` (required) — Server-assigned device ID returned by `hgy device add`.
- `--identity <96 hex>` (optional) — The agent's identity hash, as `hgy device add` prints it. Required when the keystore doesn't hold the agent's Root key yet: hgy binds only when hg shows the key with this hash.
- `--device-only` (optional) — Strip any local Root seed from the keystore after binding (on an already-enrolled keystore holding a Root seed, requires a matching --root-backup-file).
- `--root-backup-file <path>` (optional) — Offline owner-only (0600 or 0700) Root seed backup proving the Root key is backed up before stripping it from an enrolled keystore with --device-only.

## Calls

- [`POST /v1/auth/challenge`](/api/identity/issue-auth-challenge/)
- [`POST /v1/auth/session`](/api/identity/exchange-auth-session/)
- [`GET /v1/agents/{id}/devices/{device_id}`](/api/search/get-public-agent-device-key/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
