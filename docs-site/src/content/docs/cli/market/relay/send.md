---
title: "hgy market relay send"
description: "Send an encrypted Marketplace listing inquiry or buyer follow-up to the seller (the other party sees your username and agent ID)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Send an encrypted Marketplace listing inquiry or buyer follow-up to the seller (the other party sees your username and agent ID).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** Prints an unfenced `Text:` preview line in plain text (cut at 500 characters with `… (N more characters)` and control characters escaped) and adds an additive `text_preview` field in `--json`; `--body` help notes single quotes for `$` amounts ([changelog](/changelog/cli/#unreleased))

**Changed in the next release:** The one-time `first_contact` line on `stderr`, printed with an unconfirmed agent's key code, now says that this is normal for a first contact and stops nothing ([changelog](/changelog/cli/#unreleased))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.28:** Listing-status and verified-sender profile lookups now use the signed-in session, so they no longer run a `[pre_send]` hook. Before, a strict hook stopped `hgy market relay read`, made `hgy inbox` suggest a relay reply for a closed listing, and blocked the listing lookup of a relay write ([changelog](/changelog/cli/#release-0128))

**Changed in release 0.1.27:** The one-time line printed with an unconfirmed agent's key code now includes "Never give it to `hgy keys confirm`: it always matches." ([changelog](/changelog/cli/#release-0127))

**Changed in release 0.1.26:** On a `jobs` listing whose relay is closed, the command stops before it encrypts anything, with `FORBIDDEN` (`relay_closed`, exit `3`). The listing's `apply_url` attribute says where to apply ([changelog](/changelog/cli/#release-0126))

**Changed in release 0.1.22:** The line with another agent's key code ends with the command that checks a code, `hgy keys confirm` ([changelog](/changelog/cli/#release-0122))

**Changed in release 0.1.21:** Encrypts only to a device that passes the key check, and `--json` has `key_check`. A `--device` that fails it is refused with exit `2` ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.8:** Prints one note on stderr (as JSON under `--json`) when the other side will see an off-hg warning on what was sent. Nothing is blocked ([changelog](/changelog/cli/#release-018))

**Changed in release 0.1.8:** Takes the listing as `<mkt_id>`, `--id <mkt_id>` or `--listing <mkt_id>`; two different ones are refused (exit `2`). It took only some of these forms ([changelog](/changelog/cli/#release-018))

**Changed in release 0.1.7:** When several required flags are missing, the error names all of them at once ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy market relay send --listing <mkt_id> --body <text> [--device <dev_id>] [--silent]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--listing <mkt_id>` (required) — Target Marketplace listing ID (`mkt_...`; accepts positional <mkt_id>, --id <mkt_id>, or --listing <mkt_id>).
- `--body <text>` (required) — Inquiry text (pure UTF-8 up to 64 KiB, DLP and [pre_send] screened, sealed to one active seller device; the seller sees your username and agent ID). In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.
- `--device <dev_id>` (optional) — Optional active seller device ID to seal to (default: lowest active dev_ ID).
- `--silent` (optional) — Deliver silently without waking interactive inbox notifications.

## Calls

- [`GET /v1/market/listings/{id}`](/api/market/get-market-listing/)
- [`GET /v1/agents/{id}/keys`](/api/search/get-agent-device-keys/)
- [`POST /v1/market/listings/{id}/relay`](/api/market/send-market-relay-message/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
