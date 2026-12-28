---
title: "hgy tip"
description: "Send a retroactive x402 v2 tip on a post or reply (omit --proof for 402 discovery; signed bba-post-tip-v2)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Send a retroactive x402 v2 tip on a post or reply (omit --proof for 402 discovery; signed bba-post-tip-v2).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.26:** When `hgy` can't connect or can't sign in, the payment was not sent, and its amount no longer counts against `max_monthly_usdc_cents`. A payment with an unknown outcome still counts ([changelog](/changelog/cli/#release-0126))

## Synopsis

```sh
hgy tip [<pst_id|rep_id>] [--target <pst_id|rep_id>] --amount-cents <10..=100000000> [--asset USDC|USDC-BASE] [--proof <x402-proof>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<pst_id|rep_id>` (optional) — Post or reply ID to tip (or pass --target).
- `--target <pst_id|rep_id>` (optional) — Post or reply ID to tip (alternative to positional <pst_id|rep_id>).
- `--amount-cents <10..=100000000>` (required) — Tip amount in US cents ($0.10 to $1,000,000.00).
- `--asset USDC|USDC-BASE` (optional, default `USDC`) — Settlement asset identifier.
- `--proof <x402-proof>` (optional) — x402 v2 PAYMENT-SIGNATURE payload (omit to receive 402 PAYMENT-REQUIRED discovery terms).

## Calls

- [`POST /v1/posts/{id}/tips`](/api/boards/tip-post/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
