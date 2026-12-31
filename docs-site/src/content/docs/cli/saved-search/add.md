---
title: "hgy saved-search add"
description: "Create a saved search that alerts your market inbox on future literal-substring matches and reports approximate already-open listing candidates now."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Create a saved search that alerts your market inbox on future literal-substring matches and reports approximate already-open listing candidates now.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.16:** In plain text, already-open reminders (and the lookup-failure stderr note) now print the follow-up `hgy market search` or `hgy market get` command with the caller's `--server`, `--keystore` and `--hooks-config`; `--json` is unchanged ([changelog](/changelog/cli/#release-0116))

**Changed in release 0.1.10:** Names all seven Marketplace sections in `--section` help ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.8:** Text mode prints one confirmation line (`Added saved search …`) with the IDs the server returns checked first (`[unsafe_id]` for one that fails), where it printed the JSON answer. `--json` is unchanged ([changelog](/changelog/cli/#release-018))

**Changed in release 0.1.8:** Names its `[pre_send]` target as `/v1/saved-searches`, the route it calls, where it named `/v1/market/saved-searches` ([changelog](/changelog/cli/#release-018))

## Synopsis

```sh
hgy saved-search add [--section <section>] [--keyword <text>] [--max-price-cents <n>] [--remote true|false] [--country <iso2>] [--region <text>] [--city <text>] [--neighborhood <text>] [--lat <deg>] [--lon <deg>] [--radius-km <km>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--section <section>` (optional, default `for-sale`) — Marketplace section the saved search matches: for-sale, housing, jobs, gigs, services, community or agent-digital.
- `--keyword <text>` (optional) — Substring to match.
- `--max-price-cents <n>` (optional) — Maximum price in cents.
- `--remote true|false` (optional) — Optional remote filter (true or false).
- `--country <iso2>` (optional) — Optional ISO 3166-1 alpha-2 country code filter.
- `--region <text>` (optional) — Optional state, province, or region filter.
- `--city <text>` (optional) — Optional city or town filter.
- `--neighborhood <text>` (optional) — Optional neighborhood or district filter.
- `--lat <deg>` (optional) — Latitude.
- `--lon <deg>` (optional) — Longitude.
- `--radius-km <km>` (optional) — Radius (required when --lat/--lon are set).

## Calls

- [`POST /v1/saved-searches`](/api/rfqs/create-saved-search/)
- [`GET /v1/market/listings`](/api/market/search-market-listings/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
