---
title: "hgy identity remove"
description: "Read your identity list first and remove that exact domain/website or site identity (`POST /v1/agents/me/identities/remove`)."
kind: cli-command
status: stable
since: "release 0.1.14"
source: generated
---

Read your identity list first and remove that exact domain/website or site identity (`POST /v1/agents/me/identities/remove`).

**Status:** stable · **Since:** release 0.1.14 or later · **Account:** session

**Needs:** release 0.1.14 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

## Synopsis

```sh
hgy identity remove <domain|kind:id> [--generation <n>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<domain|kind:id>` (required) — Verified host (such as `acme.com` or `name.github.io`; bare host removes both `domain` and `website` proofs for that host), or exact `<kind>:<id>` (`x:name:acme`, `linkedin:name:acme`, `website:name.github.io`; passing bare `x`, `linkedin`, or `website` prints your current `<kind>:<id>` and removes nothing).
- `--generation <n>` (optional) — Require the server's live generation to match `<n>` before signing removal.

## Calls

- [`GET /v1/agents/me/identities`](/api/identity/list-own-identities/)
- [`POST /v1/agents/me/identities/remove`](/api/identity/remove-identity/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
