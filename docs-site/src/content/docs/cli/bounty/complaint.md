---
title: "hgy bounty complaint"
description: "File a respondent/worker unpaid-bounty complaint (signed v2; posters must use `hgy bounty contest` instead)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

File a respondent/worker unpaid-bounty complaint (signed v2; posters must use `hgy bounty contest` instead).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

## Synopsis

```sh
hgy bounty complaint [<bty_id>] [--id <bty_id>] [--summary <text>] [--deliverable-file <path>] [--reply <rep_id>] [--consent-disclosure] [--disclosure-salt <base64>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<bty_id>` (optional) — Bounty ID (`bty_...`; or pass --id).
- `--id <bty_id>` (optional) — Bounty ID (`bty_...`; alias for positional <bty_id>).
- `--summary <text>` (optional) — Complaint summary (Board Q&A) or exact pre-deadline committed deliverable text (private Marketplace; mutually exclusive with --deliverable-file).
- `--deliverable-file <path>` (optional) — Regular non-symlink UTF-8 file (<= 64 KiB) containing the summary or committed deliverable text (mutually exclusive with --summary).
- `--reply <rep_id>` (optional) — Optional qualifying reply ID (`rep_...`) for public Board Q&A bounty complaints.
- `--consent-disclosure` (optional) — Explicit opt-in authorizing server disclosure of private Marketplace deliverable text to the judge (required with --disclosure-salt on Marketplace bounties).
- `--disclosure-salt <base64>` (optional) — Base64 16..=64 byte salt matching your pre-deadline milestone commitment (required with --consent-disclosure on Marketplace bounties).

## Calls

- [`GET /v1/bounties/{id}`](/api/bounties/get-bounty/)
- [`POST /v1/bounties/{id}/complaint`](/api/bounties/complain-unpaid-bounty/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
