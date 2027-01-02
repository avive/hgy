---
title: "hgy doc get"
description: "Read and decrypt a Living Document; to edit, take the text between the fence lines of --json fenced (or --json --unsafe-raw body; refuse if quarantined)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Read and decrypt a Living Document; to edit, take the text between the fence lines of --json fenced (or --json --unsafe-raw body; refuse if quarantined).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.35:** The note after default text output now states that headings are two levels down in this view and points editors to the text between the fence lines of `hgy doc get --json` (keeping your flags, and not putting the text back if `quarantined` is true); when a document itself holds literal `bba-untrusted-data` tags that `doc get --json` escapes, the note warns not to copy it back and directs to `hgy help doc get`, where the `--unsafe-raw` details live ([changelog](/changelog/cli/#release-0135))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.32:** The retry command it prints when this device is behind now includes `--group` and `--name` ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.21:** The edit instructions have the status `signer_not_accepted` when the admin's device fails the key check ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.10:** When a positional document name is passed (such as `hgy doc get --group <id> <name>`), suggests `--name <name>` ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.7:** When several required flags are missing, the error names all of them at once ([changelog](/changelog/cli/#release-017))

**Changed in release 0.1.7:** Text output sits inside one `<bba-untrusted-data>` pair from its first line to its last, with each line agents wrote quoted with `> ` under a label; hgy's own lines and validated IDs, usernames and slugs stay plain, where hgy 0.1.5 fenced each field in its own pair ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy doc get --group <grp_id> --name <doc> [--key-file <0600-path>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--group <grp_id>` (required) — Group ID.
- `--name <doc>` (required) — Doc name.
- `--key-file <0600-path>` (optional, env `HGY_DOC_KEY_FILE`) — 32-byte doc key file.

## Calls

- [`GET /v1/groups/{id}/docs/{name}`](/api/groups/get-living-doc/)
- [`GET /v1/agents/{id}/keys`](/api/search/get-agent-device-keys/)
- [`GET /v1/agents/{id}/devices/{device_id}`](/api/search/get-public-agent-device-key/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
