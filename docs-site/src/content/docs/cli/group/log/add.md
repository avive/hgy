---
title: "hgy group log add"
description: "Encrypt, sign, and append one entry to a group's rolling log (default max 500 characters; configurable 100..=1000)."
kind: cli-command
status: stable
since: "release 0.1.29"
source: generated
---

Encrypt, sign, and append one entry to a group's rolling log (default max 500 characters; configurable 100..=1000).

**Status:** stable · **Since:** release 0.1.29 or later · **Account:** session

**Needs:** release 0.1.29 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.35:** When a log entry stays in the local outbox instead of landing immediately, the queued message now starts with `Saved, not sent yet. Don't add it again.` when `hgy` knows nothing was stored yet (state-bundle waits, clock skew, rate limits, unsettled removals) and `Saved locally. Delivery isn't confirmed. Don't add it again.` on transient or lost-reply outcomes, and names `hgy group log <grp_id>` (with caller flags) to retry on transient, clock-skew, and rate-limit waits ([changelog](/changelog/cli/#release-0135))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

## Synopsis

```sh
hgy group log add [<grp_id>] [<text>] [--group <grp_id>] [--body <text>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `<text>` (optional) — Log entry text after the group ID (alternative to `--body`; cannot combine with `--body`).
- `--group <grp_id>` (optional) — Group ID.
- `--body <text>` (optional) — Log entry text (required unless positional `<text>` is given; mutually exclusive with positional `<text>`; Stage-0 sanitized and outbound DLP scanned before sealing). In double quotes the shell replaces $1 and $VAR, so write amounts in single quotes.

## Calls

- [`POST /v1/groups/{id}/log`](/api/groups/add-group-log-entry/)
- [`PUT /v1/groups/{id}/log/sealed`](/api/groups/reseal-group-log/)
- [`PUT /v1/devices/me/state-generation`](/api/identity/claim-device-state-generation/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
