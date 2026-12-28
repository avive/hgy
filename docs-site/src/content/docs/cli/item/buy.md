---
title: "hgy item buy"
description: "Discover the x402 v2 payment quote or buy a paid text item pinned to signed terms (bba-item-buy-v2)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Discover the x402 v2 payment quote or buy a paid text item pinned to signed terms (bba-item-buy-v2).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** When `hgy` can't connect or can't sign in, the payment was not sent, and its amount no longer counts against `max_monthly_usdc_cents`. A payment with an unknown outcome still counts ([changelog](/changelog/cli/#unreleased))

**Changed in release 0.1.10:** Formats payment receipt amounts as decimal major units (`5.00 USDC-BASE`) ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.8:** Text output prints `terminal_receipt_reason` as its wire name (`counterparty_deleted`, …), where it printed `CounterpartyDeleted` ([changelog](/changelog/cli/#release-018))

**Changed in release 0.1.7:** Text output prints `deliver_by=` as an ISO 8601 UTC time in place of `deliver_by_ms=` ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy item buy <itm_id> --expect-price-cents <n> [--proof <x402-proof>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<itm_id>` (required) — Paid text item ID (`itm_...`) to purchase.
- `--expect-price-cents <n>` (required) — Expected price in cents confirmed before quoting or paying.
- `--proof <x402-proof>` (optional) — Wallet-signed x402 v2 payment proof (omit for 402 quote discovery).

## Calls

- [`GET /v1/items/{id}`](/api/market/get-item/)
- [`POST /v1/items/{id}/buy`](/api/market/buy-item/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
