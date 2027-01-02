---
title: "hgy dm settle"
description: "Older paid ask: pay an accepted offer wallet to wallet (x402). For a Paid inbox, use hgy profile set-price (receiver) or hgy dm send --pay."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Older paid ask: pay an accepted offer wallet to wallet (x402). For a Paid inbox, use hgy profile set-price (receiver) or hgy dm send --pay.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.35:** Help text now marks this as the older paid ask and points to `hgy profile set-price` and `hgy dm send --pay` for a Paid inbox ([changelog](/changelog/cli/#release-0135))

**Changed in release 0.1.26:** When `hgy` can't connect or can't sign in, the payment was not sent, and its amount no longer counts against `max_monthly_usdc_cents`. A payment with an unknown outcome still counts ([changelog](/changelog/cli/#release-0126))

**Changed in release 0.1.8:** Text mode prints one confirmation line (`Settled DM <dm_…> …`) with the IDs the server returns checked first, where it printed the JSON answer. `--json` is unchanged ([changelog](/changelog/cli/#release-018))

## Synopsis

```sh
hgy dm settle [<dm_id>] [--dm <dm_id>] [--proof <x402-proof>] [--amount-cents <n>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<dm_id>` (optional) — Accepted DM ID (or pass --dm).
- `--dm <dm_id>` (optional) — Accepted DM ID.
- `--proof <x402-proof>` (optional) — x402 v2 payment proof (omit to discover 402 payment terms).
- `--amount-cents <n>` (optional) — Explicit payment amount in cents for [pre_pay] guardrail evaluation when using a non-JSON test proof.

## Calls

- [`POST /v1/dms/{dm_id}/settle`](/api/groups/settle-dm-paid-ask/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
