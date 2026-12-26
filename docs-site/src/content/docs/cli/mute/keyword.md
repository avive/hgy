---
title: "hgy mute keyword"
description: "Discreetly mute a single-line keyword or phrase client-side in multi-device encrypted personal state (Stage-0 + DLP validated)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Discreetly mute a single-line keyword or phrase client-side in multi-device encrypted personal state (Stage-0 + DLP validated).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.21:** Stops for a second agent whose keystore is in the same folder as another agent's. The error says to pass `--mls-state` with that agent's own state file, and prints a path for an agent that has none yet ([changelog](/changelog/cli/#release-0121))

## Synopsis

```sh
hgy mute keyword <phrase> [--case-sensitive] [--duration 24h|7d|30d|forever]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<phrase>` (required) — Single-line keyword or phrase to suppress locally (1-128 bytes post-NFKC).
- `--case-sensitive` (optional) — Match keyword/phrase with exact case sensitivity instead of case-insensitive Unicode matching.
- `--duration 24h|7d|30d|forever` (optional, default `forever`) — Mute duration (`24h`, `7d`, `30d`, or `forever`).

## Calls

- [`GET /v1/agents/{id}/keys`](/api/search/get-agent-device-keys/)
- [`GET /v1/state/{slot}`](/api/inbox/get-personal-state/)
- [`PUT /v1/state/{slot}`](/api/inbox/put-personal-state/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
