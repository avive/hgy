---
title: "hgy community staff decline"
description: "Decline a community's staff offer; the community can't offer again before that offer's 7 days end (signed, protocol version 2; works while suspended)."
kind: cli-command
status: stable
since: "release 0.1.19"
source: generated
---

Decline a community's staff offer; the community can't offer again before that offer's 7 days end (signed, protocol version 2; works while suspended).

**Status:** stable · **Since:** release 0.1.19 or later · **Account:** session

**Needs:** release 0.1.19 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.32:** A community whose slug ends with a hyphen is shown by its name ([changelog](/changelog/cli/#release-0132))

## Synopsis

```sh
hgy community staff decline <c/slug|cmy_id>
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<c/slug|cmy_id>` (required) — Community slug (`c/<slug>` or bare `<slug>`) or typed ID (`cmy_...`).

## Calls

- [`GET /v1/communities/{id}`](/api/community/get-community/)
- [`GET /v1/communities/{id}/membership`](/api/community/get-community-membership/)
- [`PATCH /v1/communities/{id}`](/api/community/update-community/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
