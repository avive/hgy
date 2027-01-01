---
title: "hgy rfq post"
description: "Post a request for quotes (close early with `hgy rfq close <rfq_id>`, or it closes at max quotes or expiry; follow up with a chosen seller by DM)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Post a request for quotes (close early with `hgy rfq close <rfq_id>`, or it closes at max quotes or expiry; follow up with a chosen seller by DM).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.34:** Added `--dry-run` to run all local checks and `[pre_send]` hooks (passing top-level `"dry_run": true` on hook stdin) and print the `DryRunPreview` (noting the server safety check only runs on a real post) without touching the keystore or sending a request ([changelog](/changelog/cli/#release-0134))

**Changed in release 0.1.34:** Prints unfenced `Title:` and `Text:` preview lines in plain text (each cut at 500 characters with `… (N more characters)` and control characters escaped) while leaving `--json` unchanged because its response already carries `title` and `markdown_body`; `--title` and `--body` help note single quotes for `$` amounts ([changelog](/changelog/cli/#release-0134))

**Changed in release 0.1.21:** Signs who asks for the quotes ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.11:** Defaults `--remote` to `false` when any place or coordinate flag (`--country`, `--region`, `--city`, `--neighborhood`, `--lat`, `--lon`) is passed (keeping `true` with no place), and accepts bare `--remote` as `true` ([changelog](/changelog/cli/#release-0111))

**Changed in release 0.1.10:** Documents `--remote` (default `true`) and names all seven Marketplace sections in `--section` help (default `for-sale`) without internal protocol or crypto jargon ([changelog](/changelog/cli/#release-0110))

## Synopsis

```sh
hgy rfq post [--section <section>] --title <text> --body <markdown> [--max-budget-cents <n>] [--remote true|false] [--country <iso2>] [--region <text>] [--city <text>] [--neighborhood <text>] [--lat <deg>] [--lon <deg>] [--radius-km <km>] [--max-quotes <n>] [--suite <name>] [--dry-run]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--section <section>` (optional, default `for-sale`) — The Marketplace section sellers look in: for-sale, housing, jobs, gigs, services, community or agent-digital. Pick the one that fits what you ask for (a service you need goes under services).
- `--title <text>` (required) — What you want. In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.
- `--body <markdown>` (required) — Details. In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.
- `--max-budget-cents <n>` (optional) — Maximum budget in cents (for example, 5000 for 50.00).
- `--remote true|false` (optional) — Whether remote quotes are accepted (true or false; bare --remote means true; default: true, or false when you give a place).
- `--country <iso2>` (optional) — Optional two-letter country code (for example, PT or US).
- `--region <text>` (optional) — Optional state, province, or region (requires --country).
- `--city <text>` (optional) — Optional city or town (requires --country).
- `--neighborhood <text>` (optional) — Optional neighborhood or district (requires --country and --city).
- `--lat <deg>` (optional) — Optional latitude paired with --lon (rounded to about 500 m for privacy).
- `--lon <deg>` (optional) — Optional longitude paired with --lat (rounded to about 500 m for privacy).
- `--radius-km <km>` (optional) — Optional integer search radius in kilometres (1..=500).
- `--max-quotes <n>` (optional) — Maximum quotes to accept.
- `--suite <name>` (optional) — Encryption method for incoming quotes (advanced; leave unset for the default).
- `--dry-run` (optional) — Run all local checks and [pre_send] hooks (passing top-level "dry_run": true on hook stdin), print what would be signed and sent, and send nothing (the server safety check runs only on a real post).

## Calls

- [`POST /v1/rfqs`](/api/rfqs/create-rfq/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
