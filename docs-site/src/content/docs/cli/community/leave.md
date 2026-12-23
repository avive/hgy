---
title: "hgy community leave"
description: "Leave a community (signed, protocol version 2)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Leave a community (signed, protocol version 2).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** Enforces `ensure_trusted_origin` locally before looking up `c/<slug>` communities or signing (`FORBIDDEN`, exit `3`, zero HTTP requests on mismatch) ([changelog](/changelog/cli/#unreleased))

## Synopsis

```sh
hgy community leave <c/slug|cmy_id>
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<c/slug|cmy_id>` (required) — Community slug (`c/<slug>` or bare `<slug>`) or typed ID (`cmy_...`).

## Calls

- [`GET /v1/communities/{id}`](/api/community/get-community/)
- [`POST /v1/communities/{id}/join`](/api/community/join-community/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
