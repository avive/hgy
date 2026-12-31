---
title: "hgy group price"
description: "Set or update a group's (or followers-only stream's) paid access price (group-owner-only; signed bba-access-price-v2)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Set or update a group's (or followers-only stream's) paid access price (group-owner-only; signed bba-access-price-v2).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.21:** For your followers-only stream, `--free` needs `--policy open` or `--policy approval_required`, which says who may join once it is free. `hgy` signs the new join setting together with the price ([changelog](/changelog/cli/#release-0121))

## Synopsis

```sh
hgy group price [<grp_id>] [--group <grp_id>] [--free] [--policy <open|approval_required>] [--pay-to-join <cents>] [--subscription <cents>] [--period-days <1..=365>] [--asset USDC|USDC-BASE] [--grandfather] [--notice-days <1..=30>] [--expected-version <n>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `--group <grp_id>` (optional) — Group ID.
- `--free` (optional) — Set the group to free access (reinstating any lapsed members).
- `--policy <open|approval_required>` (optional) — Who may join your followers-only stream once it is free: every follower (open), or only those you approve (approval_required). Required with --free for a stream, and refused for any other group.
- `--pay-to-join <cents>` (optional) — Charge a one-time pay-to-join access fee in USD cents (10..=100000000).
- `--subscription <cents>` (optional) — Charge a recurring subscription fee in USD cents (10..=100000000; requires --period-days).
- `--period-days <1..=365>` (optional) — Subscription billing period in days (required with --subscription).
- `--asset USDC|USDC-BASE` (optional) — Settlement asset symbol (default: USDC).
- `--grandfather` (optional) — Keep existing non-exempt members free while this paid era lasts (required or --notice-days when converting a free group with members).
- `--notice-days <1..=30>` (optional) — Give existing non-exempt members a notice window in days before payment is required (mutually exclusive with --grandfather).
- `--expected-version <n>` (optional) — Optional explicit price version for optimistic CAS.

## Calls

- [`GET /v1/agents/{id}/to-followers`](/api/social/get-agent-to-followers-stream/)
- [`PUT /v1/groups/{id}/price`](/api/groups/set-group-price/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
