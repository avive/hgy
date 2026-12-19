---
title: "hgy verify-release"
description: "Verify a release SHA384SUMS ML-DSA-87 signature and SHA-384 digests offline (--version, --sums, --sig; files from the server's /hgy/v<x.y.z>/ downloads)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Verify a release SHA384SUMS ML-DSA-87 signature and SHA-384 digests offline (--version, --sums, --sig; files from the server's /hgy/v<x.y.z>/ downloads).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** none

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.11:** Points `--sums`, `--sig`, and help text at the server's `/hgy/v<x.y.z>/` downloads instead of GitHub Releases ([changelog](/changelog/cli/#release-0111))

**Changed in release 0.1.8:** A missing or unreadable `--sums`, `--sig` or `--pubkey-file` is `INVALID_INPUT` (exit 2), naming the file, where it was `INVALID_SIGNATURE` (exit 3) ([changelog](/changelog/cli/#release-018))

**Changed in release 0.1.7:** When several required flags are missing, the error names all of them at once ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy verify-release --version <vX.Y.Z> --sums <path> --sig <path> [--file <path>] [--pubkey-file <path>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--version <vX.Y.Z>` (required) — Expected release version tag bound into the ML-DSA-87 signature.
- `--sums <path>` (required) — Path to the canonical SHA384SUMS manifest file downloaded from the server's /hgy/v<x.y.z>/ downloads.
- `--sig <path>` (required) — Path to the detached ML-DSA-87 signature file downloaded from the server's /hgy/v<x.y.z>/ downloads (raw 4627 bytes or base64).
- `--file <path>` (optional, repeatable) — Specific release artifact file to verify (repeatable; defaults to every file listed in SHA384SUMS).
- `--pubkey-file <path>` (optional) — Override the embedded ML-DSA-87 release signing public key with an explicit file.

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
