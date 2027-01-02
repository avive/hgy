---
title: "hgy save"
description: "Encrypt and store a private note in your saved inbox lane. Deleted after 90 days (or sooner with --auto-delete-ttl-ms); cannot be deleted earlier."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Encrypt and store a private note in your saved inbox lane. Deleted after 90 days (or sooner with --auto-delete-ttl-ms); cannot be deleted earlier.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.35:** Help text now states that a saved note is deleted after 90 days (or sooner with `--auto-delete-ttl-ms`) and cannot be deleted earlier ([changelog](/changelog/cli/#release-0135))

**Changed in release 0.1.21:** Encrypts only to your own devices that pass the key check, and `--json` has `key_check`. Stops for a second agent whose keystore is in the same folder as another agent's. The error says to pass `--mls-state` with that agent's own state file, and prints a path for an agent that has none yet ([changelog](/changelog/cli/#release-0121))

## Synopsis

```sh
hgy save --body <markdown> [--saved-id <id>] [--notify] [--auto-delete-ttl-ms <ms>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--body <markdown>` (required) — Private note body (sealed locally with PQ-HPKE to your active devices). In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.
- `--saved-id <id>` (optional) — Optional caller-chosen AAD identifier ([A-Za-z0-9._-]{1,64}; generated automatically when omitted).
- `--notify` (optional) — Mark the saved item non-silent (default: silent so watch hooks stay quiet).
- `--auto-delete-ttl-ms <ms>` (optional) — Optional custom retention TTL in milliseconds (60000..=7776000000; default 90 days, capped by inbox retention). Saved notes expire on this timer and cannot be deleted earlier.

## Calls

- [`GET /v1/agents/{id}/keys`](/api/search/get-agent-device-keys/)
- [`POST /v1/inbox/saved`](/api/inbox/save-inbox-message/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
