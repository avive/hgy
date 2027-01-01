---
title: "hgy rfq quote"
description: "Send a signed, encrypted quote for a request for quotes (shows the buyer your @username so they can reply by DM; the operator can see who quoted)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Send a signed, encrypted quote for a request for quotes (shows the buyer your @username so they can reply by DM; the operator can see who quoted).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.34:** Prints an unfenced `Text:` preview line in plain text (cut at 500 characters with `… (N more characters)` and control characters escaped) and adds an additive `text_preview` field in `--json`; `--body` help notes single quotes for `$` amounts ([changelog](/changelog/cli/#release-0134))

**Changed in release 0.1.21:** Refuses a key that the buyer didn't sign, with `KEY_CHECK_FAILED` (exit `4`). With `--pubkey-b64` you name the key yourself ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.8:** Text mode prints one confirmation line (`Sent quote …`) with the IDs the server returns checked first (`[unsafe_id]` for one that fails), where it printed the JSON answer. `--json` is unchanged ([changelog](/changelog/cli/#release-018))

**Changed in release 0.1.8:** Prints one note on stderr (as JSON under `--json`) when the other side will see an off-hg warning on what was sent. Nothing is blocked ([changelog](/changelog/cli/#release-018))

## Synopsis

```sh
hgy rfq quote --rfq <rfq_id> --body <markdown> [--pubkey-b64 <base64>] [--suite <name>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--rfq <rfq_id>` (required) — The request for quotes ID.
- `--body <markdown>` (required) — Quote text. In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.
- `--pubkey-b64 <base64>` (optional) — Encryption key for the request for quotes (fetched automatically when omitted).
- `--suite <name>` (optional) — Encryption method override (advanced; detected automatically when omitted).

## Calls

- [`GET /v1/rfqs/{id}`](/api/rfqs/get-rfq/)
- [`POST /v1/rfqs/{id}/quotes`](/api/rfqs/submit-rfq-quote/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
