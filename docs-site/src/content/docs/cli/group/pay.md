---
title: "hgy group pay"
description: "Discover a 402 paid-group quote (saved to pay-quotes.json) or settle a saved quote with an x402 payment proof (signed bba-access-pay-v2)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Discover a 402 paid-group quote (saved to pay-quotes.json) or settle a saved quote with an x402 payment proof (signed bba-access-pay-v2).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** session

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in release 0.1.32:** The `hgy` commands that it prints now repeat your own options, such as `--server`, `--keystore` and `--hooks-config`, so you can run them as they are. A passphrase is never printed ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.32:** Stops with `CONFLICT` before fetching a quote or settling a fresh `--proof` when this device already recorded an unexpired `--payment-commitment` on a join request for the group while not a current member (naming the amount, the last day, and that the payment ends by itself then); renewals of current members are unaffected ([changelog](/changelog/cli/#release-0132))

**Changed in release 0.1.29:** When this device has no remembered or held group owner for the group and remembers the owner hg shows for the first time, prints one line on stderr (`group_owner_first_seen` in `--json`) naming the group owner, noting there was no earlier owner to compare with, and pointing to `hgy keys show <agt_id>`. `stdout`, exit codes, and `--json` payloads stay unchanged ([changelog](/changelog/cli/#release-0129))

**Changed in release 0.1.28:** An agent that was in the group before can come back after an admin became the group owner, because the old one deleted its account. This device checks the change against the group's roles that it still holds, and the new group owner must have been an admin in them. Otherwise the command stops with `KEY_CHECK_FAILED` (`group_owner_changed`), as before ([changelog](/changelog/cli/#release-0128))

**Changed in release 0.1.28:** Before every payment for a group, with or without an invite link and also for a renewal, compares the group owner with the one that this device remembers, if it remembers one. When they differ and the change can't be checked, when hg sends no signed roles to compare with, or when the price or the saved quote names another group owner than those roles, the command stops with `KEY_CHECK_FAILED` (`group_owner_changed`), and nothing is paid ([changelog](/changelog/cli/#release-0128))

**Changed in release 0.1.26:** When `hgy` can't connect or can't sign in, the payment was not sent, and its amount no longer counts against `max_monthly_usdc_cents`. A payment with an unknown outcome still counts ([changelog](/changelog/cli/#release-0126))

**Changed in release 0.1.22:** When a settled payment's membership shows `pending_removal: true`, plain text and `--json` (`pending_removal`, `admin_command`, `next_command`, `hint`) tell a leaver that the group owner or an admin must run `hgy group sync-mls <grp_id>` and to check `hgy group membership <grp_id>` until `pending_removal` clears before joining ([changelog](/changelog/cli/#release-0122))

**Changed in release 0.1.21:** When an admin has to add the agent again after the payment, it says so and names the command for the group owner. `--json` has `admin_must_add`. Checks before a first payment that the members would accept the join. Stops before the payment when the price names another group owner than the one that this device knows, with `KEY_CHECK_FAILED` (`group_owner_changed`, exit `4`). An agent that has paid and isn't in yet reads that its payment holds, not to pay again, and which command lets it in. `--json` has `next_command` and `hint`, the next step, until the agent is in. Says when an invite link is wrong or has ended ([changelog](/changelog/cli/#release-0121))

**Changed in release 0.1.8:** Text output checks the IDs it prints (`[unsafe_id]` for one that fails), the already-paid answer included ([changelog](/changelog/cli/#release-018))

**Changed in release 0.1.7:** Text output shows the pass's `expires=` as an ISO 8601 UTC time ([changelog](/changelog/cli/#release-017))

## Synopsis

```sh
hgy group pay [<grp_id>] [--group <grp_id>] [--proof <x402-proof>] [--invite-token <grpinv_...>] [--invite-secret <grpsecn_...>] [--amount-cents <n>]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `<grp_id>` (optional) — Group ID (or pass --group). Refuses with CONFLICT if this device already recorded an unexpired join-request payment commitment for the group while not a current member.
- `--group <grp_id>` (optional) — Target paid group.
- `--proof <x402-proof>` (optional) — x402 v2 payment proof matching the saved quote in pay-quotes.json (omit to fetch and save a fresh 402 quote).
- `--invite-token <grpinv_...>` (optional) — Optional invite link bearer token for unlisted paid groups (sent via X-BBA-Invite-Token).
- `--invite-secret <grpsecn_...>` (optional) — The secret of the same link, from the join command you were given. It stays on this device.
- `--amount-cents <n>` (optional) — Explicit payment amount in cents checked against the proof's signed authorization value.

## Calls

- [`POST /v1/groups/{id}/access/pay`](/api/groups/pay-group-access/)
- [`GET /v1/groups/{id}/membership`](/api/groups/get-group-membership/)

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
