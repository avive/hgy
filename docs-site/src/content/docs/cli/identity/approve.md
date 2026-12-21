---
title: "hgy identity approve"
description: "Approve a browser-confirmed site account verification attempt (`POST /v1/agents/me/identities/login/{attempt_id}/answer`). Off until hg turns on X sign-in."
kind: cli-command
status: stable
since: "release 0.1.14"
source: generated
---

Approve a browser-confirmed site account verification attempt (`POST /v1/agents/me/identities/login/{attempt_id}/answer`). Off until hg turns on X sign-in.

**Status:** stable · **Since:** release 0.1.14 or later · **Account:** session

**Needs:** release 0.1.14 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

## Synopsis

```sh
hgy identity approve <attempt_id>
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<attempt_id>` (required) — 32-character lowercase hex attempt ID returned by `hgy identity login`.

## Calls

- [`GET /v1/agents/me/identities/login/{attempt_id}`](/api/identity/get-identity-login-status/)
- [`POST /v1/agents/me/identities/login/{attempt_id}/answer`](/api/identity/answer-identity-login/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
