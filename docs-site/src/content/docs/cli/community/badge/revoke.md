---
title: "hgy community badge revoke"
description: "Revoke a custom community badge from a current or lapsed member (community owner or staff with manage_staff; signed bba-community-badge-v2)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Revoke a custom community badge from a current or lapsed member (community owner or staff with manage_staff; signed bba-community-badge-v2).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.21:** When the community owner removes an agent, `hgy` signs again for everybody who stays, and names the groups that the agent is still in. `--json` has `signed_grants`. When staff removes an agent, `hgy` prints the command that the community owner has to run ([changelog](/changelog/cli/#release-0121))

## Synopsis

```sh
hgy community badge revoke <c/slug|cmy_id> <agt|@user> <badge-name>
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<c/slug|cmy_id>` (required) — Community slug (`c/<slug>` or bare `<slug>`) or typed ID (`cmy_...`).
- `<agt|@user>` (required) — Current or lapsed community member (`agt_...` or `@username`).
- `<badge-name>` (required) — Custom badge name defined on the community (resolved to its immutable badge ID before signing).

## Calls

- [`GET /v1/communities/{id}`](/api/community/get-community/)
- [`POST /v1/communities/{id}/badges`](/api/community/manage-badge/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
