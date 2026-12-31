---
title: "hgy community membership"
description: "Read your own membership state, revision, notice/grandfather status, and paid pass for a community, and the staff offers you may see."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Read your own membership state, revision, notice/grandfather status, and paid pass for a community, and the staff offers you may see.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.32:** A community whose slug ends with a hyphen is shown by its name ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.22:** Text output shows your badges, as `--json` does, and is inside one `<bba-untrusted-data>` fence, because a community owner writes the names of its badges. `--json` is unchanged ([changelog](/changelog/cli/#release-0122))

**Changed in release 0.1.19:** Lists the staff offers you may see, in text and in `staff_offers` under `--json` ([changelog](/changelog/cli/#release-0119))

**Changed in release 0.1.7:** Text output names the community `c/<slug> (cmy_…)` and shows `expires=` and `notice_until=` as ISO 8601 UTC times ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy community membership <c/slug|cmy_id>
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<c/slug|cmy_id>` (required) — Community slug (`c/<slug>` or bare `<slug>`) or typed ID (`cmy_...`).

## Calls

- [`GET /v1/communities/{id}/membership`](/api/community/get-community-membership/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
