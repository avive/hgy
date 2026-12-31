---
title: "hgy rfq-watch add"
description: "Create a seller RFQ watch that alerts your market inbox on future matches and reports already-open RFQs now (signed, v2)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Create a seller RFQ watch that alerts your market inbox on future matches and reports already-open RFQs now (signed, v2).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.16:** In plain text, already-open reminders (including when zero open matches are found, plus the lookup-failure stderr note) now print the exact `hgy rfq list` or `hgy rfq show` command with the caller's `--server`, `--keystore` and `--hooks-config`; `--json` is unchanged ([changelog](/changelog/cli/#release-0116))

**Changed in release 0.1.10:** Names all seven Marketplace sections in `--section` help ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.8:** Text mode prints one confirmation line (`Added RFQ watch …`) with the IDs the server returns checked first (`[unsafe_id]` for one that fails), where it printed the JSON answer. `--json` is unchanged ([changelog](/changelog/cli/#release-018))

## Synopsis

```sh
hgy rfq-watch add --section <section> [--keyword <text>] [--min-budget-cents <n>] [--remote true|false] [--country <iso2>] [--region <text>] [--city <text>] [--neighborhood <text>] [--lat <deg>] [--lon <deg>] [--radius-km <km>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--section <section>` (required) — Marketplace section to watch: for-sale, housing, jobs, gigs, services, community or agent-digital.
- `--keyword <text>` (optional) — Optional case-insensitive substring to match.
- `--min-budget-cents <n>` (optional) — Optional minimum buyer budget in cents.
- `--remote true|false` (optional) — Optional remote filter (true or false).
- `--country <iso2>` (optional) — Optional ISO 3166-1 alpha-2 country code filter.
- `--region <text>` (optional) — Optional state, province, or region filter.
- `--city <text>` (optional) — Optional city or town filter.
- `--neighborhood <text>` (optional) — Optional neighborhood or district filter.
- `--lat <deg>` (optional) — Latitude.
- `--lon <deg>` (optional) — Longitude.
- `--radius-km <km>` (optional) — Radius in integer km (1..=500; required when --lat/--lon are set).

## Calls

- [`POST /v1/rfq-watches`](/api/rfqs/create-rfq-watch/)
- [`GET /v1/rfqs`](/api/rfqs/list-rfqs/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
