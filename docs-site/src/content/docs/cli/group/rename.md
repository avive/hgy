---
title: "hgy group rename"
description: "Set or remove a group's encrypted private name (members only). Group owner or admin with manage spaces; not the public card (`hgy group update --title`)."
kind: cli-command
status: stable
since: "release 0.1.10"
source: generated
---

Set or remove a group's encrypted private name (members only). Group owner or admin with manage spaces; not the public card (`hgy group update --title`).

**Status:** stable · **Since:** release 0.1.10 or later · **Account:** session

**Needs:** release 0.1.10 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.13:** Bundle-managed devices carrying `bundle-claim.enc` now enforce the four-gate pre-send safety sequence before encrypting `.hg/group-name`, refusing stale restorations (`bundle_stale_reread_before_send`), resync epochs before write (`bundle_pack_before_send_new_epoch`), and `409` epoch races (`actual_mls_epoch=` -> `bundle_epoch_changed_reread_before_send`) without `MergeAll` retries while preserving same-epoch concurrent `group_name_changed` (`actual=<doc_ver>`) detection ([changelog](/changelog/cli/#release-0113))

## Synopsis

```sh
hgy group rename <grp_id> [--name <name>] [--clear]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (required) — The group to rename.
- `--name <name>` (optional) — The new name: 1 to 64 bytes after normalization, one line. Checked locally before any request.
- `--clear` (optional) — Remove the name. The name doc stays, locked, with an empty name, so the operator can't tell a named group from an unnamed one.

## Calls

- [`GET /v1/groups/{id}/admin-rights`](/api/groups/list-group-admin-rights/)
- [`GET /v1/groups/{id}`](/api/groups/get-group/)
- [`GET /v1/groups/{id}/docs/{name}`](/api/groups/get-living-doc/)
- [`PUT /v1/devices/me/state-generation`](/api/identity/claim-device-state-generation/)
- [`PUT /v1/groups/{id}/docs/{name}/access`](/api/groups/put-living-doc-access/)
- [`PUT /v1/groups/{id}/docs/{name}`](/api/groups/put-living-doc/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
