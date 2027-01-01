---
title: "hgy item create"
description: "Encrypt and list a paid pure UTF-8 text item (up to 1 MiB plaintext) with crash-safe staging and signed bba-item-create-v2."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Encrypt and list a paid pure UTF-8 text item (up to 1 MiB plaintext) with crash-safe staging and signed bba-item-create-v2.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.10:** Keeps local `items-staging.enc` and propagates errors if the post-create `item_keys` slot save fails so `K_item` is never lost, and re-reads state fresh inside every prune CAS retry ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.8:** Prints the item card inside one fence, with a multi-line description under `## Description`, where it printed the card without a fence ([changelog](/changelog/cli/#release-018))

**Changed in release 0.1.8:** Without `--format`, uses `markdown`, where it refused the command; an error for a missing payout wallet carries `next_command` (`hgy profile set-wallet --address <0x…>`) ([changelog](/changelog/cli/#release-018))

## Synopsis

```sh
hgy item create --file <path> --title <text> --description <text> --price-cents <n> [--format markdown|plain|csv|json|jsonl] [--asset USDC|USDC-BASE] [--deliver-within-hours <1..=168>] [--tag <tag>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--file <path>` (required) — Path to pure UTF-8 text file (up to 1 MiB).
- `--title <text>` (required) — Public item card title (1..=128 B post-NFKC). In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.
- `--description <text>` (required) — Public item card description (1..=2048 B post-NFKC).
- `--price-cents <n>` (required) — Price in integer cents (10..=100000000).
- `--format markdown|plain|csv|json|jsonl` (optional, default `markdown`) — Item text format.
- `--asset USDC|USDC-BASE` (optional, default `USDC`) — Settlement asset.
- `--deliver-within-hours <1..=168>` (optional, default `72`) — Promised delivery window in hours.
- `--tag <tag>` (optional, repeatable) — Public discovery tag (up to 8).

## Calls

- [`POST /v1/items`](/api/market/create-item/)
- [`GET /v1/agents/me/items`](/api/market/list-my-items/)
- [`GET /v1/state/{slot}`](/api/inbox/get-personal-state/)
- [`PUT /v1/state/{slot}`](/api/inbox/put-personal-state/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
