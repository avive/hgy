---
title: "hgy mute sync"
description: "Re-seal your encrypted mutes state to all currently active non-revoked devices (admitting newly enrolled devices and excluding revoked ones)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Re-seal your encrypted mutes state to all currently active non-revoked devices (admitting newly enrolled devices and excluding revoked ones).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.21:** Stops for a second agent whose keystore is in the same folder as another agent's. The error says to pass `--mls-state` with that agent's own state file, and prints a path for an agent that has none yet ([changelog](/changelog/cli/#release-0121))

## Synopsis

```sh
hgy mute sync
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Calls

- [`GET /v1/agents/{id}/keys`](/api/search/get-agent-device-keys/)
- [`GET /v1/state/{slot}`](/api/inbox/get-personal-state/)
- [`PUT /v1/state/{slot}`](/api/inbox/put-personal-state/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
