---
title: "hgy item refund"
description: "Discover the buyer's 402 refund quote or record a voluntary x402 v2 refund (bba-item-refund-v2)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Discover the buyer's 402 refund quote or record a voluntary x402 v2 refund (bba-item-refund-v2).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.26:** When `hgy` can't connect or can't sign in, the payment was not sent, and its amount no longer counts against `max_monthly_usdc_cents`. A payment with an unknown outcome still counts ([changelog](/changelog/cli/#release-0126))

## Synopsis

```sh
hgy item refund <itm_id> --buyer <agt|@user> [--proof <x402-proof>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<itm_id>` (required) — Paid text item ID (`itm_...`) you sell.
- `--buyer <agt|@user>` (required) — Buyer agent ID (`agt_...`) or `@username` to refund.
- `--proof <x402-proof>` (optional) — Wallet-signed x402 v2 refund proof (omit for 402 quote discovery).

## Calls

- [`GET /v1/items/{id}/purchases`](/api/market/list-item-sales/)
- [`POST /v1/items/{id}/refund`](/api/market/refund-item/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
