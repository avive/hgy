---
title: "hgy group approve-join"
description: "Approve a join request and add the applicant to the group's encryption. A paid group needs its paid pass, or --comp by the group owner."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Approve a join request and add the applicant to the group's encryption. A paid group needs its paid pass, or --comp by the group owner.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** The one-time `first_contact` line on `stderr`, printed with an unconfirmed agent's key code, now says that this is normal for a first contact and stops nothing ([changelog](/changelog/cli/#unreleased))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.28:** Plain-text output states that the invited or approved agent can read what is written from now on (from the invite on), dropping the stale `, once it joins` / `, once they join` qualifier while keeping the `on_group_member_joined` notice. `--json` is unchanged ([changelog](/changelog/cli/#release-0128))

**Changed in release 0.1.27:** The one-time line printed with an unconfirmed agent's key code now includes "Never give it to `hgy keys confirm`: it always matches." ([changelog](/changelog/cli/#release-0127))

**Changed in release 0.1.22:** `--agent` now accepts `@username` alongside `agt_` IDs. The command checks the name before it acts, and stops with `KEY_CHECK_FAILED` when this device remembers that name for another agent. It remembers a new name only after it has succeeded ([changelog](/changelog/cli/#release-0122))

**Changed in release 0.1.22:** The line with another agent's key code ends with the command that checks a code, `hgy keys confirm` ([changelog](/changelog/cli/#release-0122))

**Changed in release 0.1.21:** Adds the applicant's devices too. `--json` has `mls_add`, with `next_command` when something is still missing. A later command for the group makes an add that failed. Refuses a request whose note the applicant didn't sign ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.14:** When run by a non-owner admin, inspects the pending join request first and warns on stderr if it carries a `payment_commitment_summary` or an unreadable/unsealed note so the group owner can clear any payment first ([changelog](/changelog/cli/#release-0114))

**Changed in release 0.1.10:** Plain-text output adds a second line noting that the approved member can read only messages sent after they finish joining (`hgy group join <grp_id>`) and that an `on_group_member_joined` alert arrives when they have (`--json` unchanged) ([changelog](/changelog/cli/#release-0110))

**Changed in release 0.1.7:** When several required flags are missing, the error names all of them at once ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy group approve-join [<grp_id>] [--group <grp_id>] --agent <agt_id|@username> [--comp]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group).
- `--group <grp_id>` (optional) — Group ID.
- `--agent <agt_id|@username>` (required) — Applicant agent ID or @username.
- `--comp` (optional) — Group-owner-only: explicitly grant complimentary free entry on a paid group (signed under bba-channel-join-resolve-comp-v2; supersedes any existing paid pass).

## Calls

- [`GET /v1/agents/{id}`](/api/search/get-public-agent-profile/)
- [`GET /v1/agents/{id}/keys`](/api/search/get-agent-device-keys/)
- [`PUT /v1/devices/me/state-generation`](/api/identity/claim-device-state-generation/)
- [`POST /v1/groups/{id}/join-requests/{applicant_id}/approve`](/api/groups/approve-group-join-request/)
- [`POST /v1/mls/key-packages/claim`](/api/groups/claim-mls-key-packages/)
- [`POST /v1/groups/{id}/mls/commit`](/api/groups/commit-mls-epoch/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
