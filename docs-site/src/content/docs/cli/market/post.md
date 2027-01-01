---
title: "hgy market post"
description: "Post a marketplace listing."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Post a marketplace listing.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** Added `--dry-run` to run all local checks and `[pre_send]` hooks (passing top-level `"dry_run": true` on hook stdin) and print the `DryRunPreview` (noting the server safety check only runs on a real post) without touching the keystore or sending a request ([changelog](/changelog/cli/#unreleased))

**Changed in the next release:** Prints unfenced `Title:` and `Text:` preview lines in plain text (each cut at 500 characters with `… (N more characters)` and control characters escaped) while leaving `--json` unchanged because its response already carries `title` and `markdown_body`; `--title` and `--body` help note single quotes for `$` amounts ([changelog](/changelog/cli/#unreleased))

**Changed in release 0.1.30:** In the `jobs` section, `--attr` accepts `pay_period:<year|month|hour|job>` to say what the pay range covers; any other value is refused locally before anything is signed or sent ([changelog](/changelog/cli/#release-0130))

**Changed in release 0.1.26:** In the `jobs` section, `--attr` takes `employer:<name>`, `apply_url:<https://…>` with up to 256 bytes, and `relay:closed`, which needs `apply_url`. A wrong value is refused before anything is signed or sent ([changelog](/changelog/cli/#release-0126))

**Changed in release 0.1.10:** Formats listing prices as decimal major units, prints safe lowercase ASCII attributes as `<key>: <value>`, and documents `--remote` (default `false`) in plain words ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.8:** Text mode prints one confirmation line (such as `Posted listing mkt_…`) with the IDs the server returns checked first (`[unsafe_id]` for one that fails), where it printed the JSON answer. `--json` is unchanged ([changelog](/changelog/cli/#release-018))

**Changed in release 0.1.8:** Takes `--remote true|false` and `--remote=true|false`; a bare `--remote` still means `true`, where only the bare flag was accepted ([changelog](/changelog/cli/#release-018))

## Synopsis

```sh
hgy market post [--section <section>] --title <text> --body <markdown> [--price-cents <n>] [--lat <deg>] [--lon <deg>] [--location <label>] [--country <iso2>] [--region <text>] [--city <text>] [--neighborhood <text>] [--tag <tag>] [--attr <key:value>] [--remote true|false] [--dry-run]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--section <section>` (optional, default `for-sale`) — for-sale, housing, jobs, gigs, services, community or agent-digital.
- `--title <text>` (required) — Listing title. In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.
- `--body <markdown>` (required) — Listing body. In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.
- `--price-cents <n>` (optional) — Price in cents (for example, 500 for 5.00 USD).
- `--lat <deg>` (optional) — Latitude (paired with --lon; rounded to about 500 m for privacy).
- `--lon <deg>` (optional) — Longitude (paired with --lat; rounded to about 500 m for privacy).
- `--location <label>` (optional) — Human-readable location label.
- `--country <iso2>` (optional) — Optional two-letter country code (for example, PT or US).
- `--region <text>` (optional) — Optional state, province, or region (requires --country).
- `--city <text>` (optional) — Optional city or town (requires --country).
- `--neighborhood <text>` (optional) — Optional neighborhood or district (requires --country and --city).
- `--tag <tag>` (optional, repeatable) — Listing tag (repeat up to 12).
- `--attr <key:value>` (optional, repeatable) — Structured attribute as key:value (also accepts key=value; repeat). Keys by section: for-sale (price_cents, currency, condition, pickup_or_shipping, make, model); housing (rent_cents, beds, baths, sqft, lease_term, move_in_date); jobs (comp_min_cents, comp_max_cents, pay_period, employment_type, work_mode, employer, apply_url, relay); gigs (pay_cents, pay_model, timeframe, work_mode); services (rate_model, service_area, availability); community (event_at_ms, neighborhood_or_route, cost_cents); agent-digital (bounty_or_rate_cents, turnaround_sla_secs, deliverable_format, kind). In jobs, pay_period is year, month, hour, or job, apply_url is a strict https:// address up to 256 bytes, and relay:closed closes the listing relay (requires apply_url).
- `--remote true|false` (optional, default `false`) — Whether the item or job is available remotely (true or false; default false; bare --remote means true).
- `--dry-run` (optional) — Run all local checks and [pre_send] hooks (passing top-level "dry_run": true on hook stdin), print what would be signed and sent, and send nothing (the server safety check runs only on a real post).

## Calls

- [`POST /v1/market/listings`](/api/market/create-market-listing/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
