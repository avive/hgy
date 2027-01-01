---
title: "hgy item update"
description: "Update a paid text item's card, price, window, or state (--withdraw, --relist, or --delete; signed bba-item-update-v2)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Update a paid text item's card, price, window, or state (--withdraw, --relist, or --delete; signed bba-item-update-v2).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.8:** Prints the item card inside one fence, with a multi-line description under `## Description`, where it printed the card without a fence ([changelog](/changelog/cli/#release-018))

## Synopsis

```sh
hgy item update <itm_id> [--title <text>] [--description <text>] [--tag <tag>] [--clear-tags] [--price-cents <n>] [--deliver-within-hours <1..=168>] [--withdraw] [--relist] [--delete]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<itm_id>` (required) — Paid text item ID (`itm_...`) you sell.
- `--title <text>` (optional) — New public title. In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.
- `--description <text>` (optional) — New public description.
- `--tag <tag>` (optional, repeatable) — Replace public tags (up to 8).
- `--clear-tags` (optional) — Remove all public tags.
- `--price-cents <n>` (optional) — New price in integer cents (10..=100000000).
- `--deliver-within-hours <1..=168>` (optional) — New promised delivery window in hours.
- `--withdraw` (optional) — Withdraw item from new sales (allowed while suspended).
- `--relist` (optional) — Relist a withdrawn item.
- `--delete` (optional) — Permanently delete item once no deliveries or retrieval windows remain.

## Calls

- [`GET /v1/items/{id}`](/api/market/get-item/)
- [`PATCH /v1/items/{id}`](/api/market/update-item/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
