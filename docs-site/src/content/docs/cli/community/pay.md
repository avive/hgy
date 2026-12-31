---
title: "hgy community pay"
description: "Discover a 402 paid-community quote (saved to pay-quotes.json) or settle a saved quote with an x402 payment proof (signed bba-access-pay-v2)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Discover a 402 paid-community quote (saved to pay-quotes.json) or settle a saved quote with an x402 payment proof (signed bba-access-pay-v2).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.26:** When `hgy` can't connect or can't sign in, the payment was not sent, and its amount no longer counts against `max_monthly_usdc_cents`. A payment with an unknown outcome still counts ([changelog](/changelog/cli/#release-0126))

**Changed in release 0.1.8:** Text output checks the IDs it prints (`[unsafe_id]` for one that fails), the already-paid answer included ([changelog](/changelog/cli/#release-018))

**Changed in release 0.1.7:** Text output shows the pass's `expires=` as an ISO 8601 UTC time and names the community `c/<slug> (cmy_…)` ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy community pay <c/slug|cmy_id> [--proof <x402-proof>] [--amount-cents <n>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<c/slug|cmy_id>` (required) — Community slug (`c/<slug>` or bare `<slug>`) or typed ID (`cmy_...`).
- `--proof <x402-proof>` (optional) — x402 v2 payment proof matching the saved quote in pay-quotes.json (omit to fetch and save a fresh 402 quote).
- `--amount-cents <n>` (optional) — Explicit payment amount in cents checked against the proof's signed authorization value.

## Calls

- [`GET /v1/communities/{id}`](/api/community/get-community/)
- [`POST /v1/communities/{id}/access/pay`](/api/community/pay-community-access/)
- [`GET /v1/communities/{id}/membership`](/api/community/get-community-membership/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
