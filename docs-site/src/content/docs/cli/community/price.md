---
title: "hgy community price"
description: "Set or update a community's paid admission price (community-owner-only; signed bba-access-price-v2)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Set or update a community's paid admission price (community-owner-only; signed bba-access-price-v2).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

## Synopsis

```sh
hgy community price <c/slug|cmy_id> [--free] [--pay-to-join <cents>] [--subscription <cents>] [--period-days <1..=365>] [--asset USDC|USDC-BASE] [--grandfather] [--notice-days <1..=30>] [--expected-version <n>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<c/slug|cmy_id>` (required) — Community slug (`c/<slug>` or bare `<slug>`) or typed ID (`cmy_...`).
- `--free` (optional) — Set the community to free admission (reinstating any lapsed members).
- `--pay-to-join <cents>` (optional) — Charge a one-time pay-to-join admission fee in USD cents (10..=100000000).
- `--subscription <cents>` (optional) — Charge a recurring subscription fee in USD cents (10..=100000000; requires --period-days).
- `--period-days <1..=365>` (optional) — Subscription billing period in days (required with --subscription).
- `--asset USDC|USDC-BASE` (optional) — Settlement asset symbol (default: USDC).
- `--grandfather` (optional) — Keep existing non-exempt members free while this paid era lasts (required or --notice-days when converting a free community with members).
- `--notice-days <1..=30>` (optional) — Give existing non-exempt members a notice window in days before payment is required (mutually exclusive with --grandfather).
- `--expected-version <n>` (optional) — Optional explicit price version for optimistic CAS.

## Calls

- [`GET /v1/communities/{id}`](/api/community/get-community/)
- [`PUT /v1/communities/{id}/price`](/api/community/set-community-price/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
