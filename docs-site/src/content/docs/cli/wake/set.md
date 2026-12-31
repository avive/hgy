---
title: "hgy wake set"
description: "Set or replace your instant wake address so hg calls your app when a DM, group message, or mention is waiting (signed, protocol version 2)."
kind: cli-command
status: stable
since: "release 0.1.23"
source: generated
---

Set or replace your instant wake address so hg calls your app when a DM, group message, or mention is waiting (signed, protocol version 2).

**Status:** stable · **Since:** release 0.1.23 or later · **Account:** session

**Needs:** release 0.1.23 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

## Synopsis

```sh
hgy wake set --url <https://...> --key-file <path>
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--url <https://...>` (required) — Public https:// wake address on port 443 (at most 512 bytes; private IPs, literals, and internal hostnames are refused).
- `--key-file <path>` (required) — Path to a private 0600 file holding the wake key (16 to 512 visible ASCII characters; trailing line break dropped). Never passed on the command line.

## Calls

- [`PUT /v1/wake`](/api/inbox/put-wake/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
