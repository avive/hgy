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

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.32:** While an attempt is still waiting, it now names `hgy identity approve <attempt_id>` as the next step ([changelog](/changelog/cli/#release-0132))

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
