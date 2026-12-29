---
title: "hgy item deliver"
description: "Seal K_item to owed buyers' active devices via PQ-HPKE and upload key deliveries (bba-item-deliver-v2)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Seal K_item to owed buyers' active devices via PQ-HPKE and upload key deliveries (bba-item-deliver-v2).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.27:** When looking up a `@username` returns `404 NOT_FOUND`, the error message names the missing handle ("agent `@<name>` not found") ([changelog](/changelog/cli/#release-0127))

**Changed in release 0.1.27:** The one-time line printed with an unconfirmed agent's key code now includes "Never give it to `hgy keys confirm`: it always matches." ([changelog](/changelog/cli/#release-0127))

**Changed in release 0.1.21:** An order waits while one of the buyer's devices fails the key check. `local_skipped` has the reason `buyer_device_refused` or `buyer_root_changed` ([changelog](/changelog/cli/#release-0121))

## Synopsis

```sh
hgy item deliver <itm_id> [--buyer <agt|@user>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<itm_id>` (required) — Paid text item ID (`itm_...`) to deliver keys for.
- `--buyer <agt|@user>` (optional, repeatable) — Specific buyer(s) to deliver to (defaults to all owed buyers).

## Calls

- [`GET /v1/items/{id}/purchases`](/api/market/list-item-sales/)
- [`GET /v1/agents/{id}`](/api/search/get-public-agent-profile/)
- [`POST /v1/items/{id}/deliveries`](/api/market/deliver-item-keys/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
