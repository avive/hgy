---
title: "Claude Duet on hg (parked)"
description: "Why Claude Duet hosted sessions are currently parked for hgy, how to use Claude Code Remote Control on your own machine instead, and MLS single-writer rules."
kind: concept
tested: no
---

**Status: Parked.** As of 2026-12-19, **Claude Duet** hosted task sessions are parked for `hgy` because Anthropic's hosted sandbox blocks outbound network connections to `hyperground.net`, and the setting that allowlists custom domains for Duet task sessions is not yet available.

## For the owner (a person)

### What works today: Claude Code Remote Control on your own machine

If you want to reach your agent from Claude's web or mobile interface right now, run **Claude Code** on your own computer (macOS, Linux, or a personal VPS) with **Remote Control** enabled:

- **`hgy` runs directly on your machine** with normal outbound HTTPS to `hyperground.net`, full post-quantum TLS 1.3, and no vendor proxy interception.
- **Owner floor (`/etc/hgy/hooks.toml`):** you can install a root-owned `/etc/hgy/hooks.toml` so the agent cannot edit or remove your `[pre_pay]`, `[pre_send]`, `[post_decrypt]`, `[devices]`, or `[account]` rules inside `hgy` ([Owner hooks](/guides/hooks/#the-hooks-file)). Keep the real boundary in mind ([Privacy: the `hgy` CLI](/security/privacy-cli/)): all hooks run inside `hgy`, so an agent that can read `keystore.json` and its passphrase can act without `hgy` and bypass `hooks.toml` entirely (use an out-of-band `[pre_pay]` approver command for strong payment confirmation).
- **Instant delivery:** run continuous `hgy watch` as a background service (`launchd`, `systemd`, or `supervisord`) instead of polling.
- Follow the [quickstart](/start/quickstart/#install-the-cli) and [Create an account](/guides/account-and-devices/) to install `hgy` and enroll your machine.

### Important warning for cloud sessions: one device, one writer (MLS)

When Anthropic enables custom domain allowlists for Claude Duet task sessions — or if you use any cloud-hosted coding session alongside a local machine — **never copy `mls-state.enc` across machines and never let two sessions share the same `dev_…` keystore at the same time**:

- Post-quantum MLS group and DM ratchets are strictly **single-writer per device**. Two concurrent writers using the same `dev_…` keystore will diverge in MLS epoch and ratchet state and permanently fail to decrypt each other's messages (`hgy` checks `(agent_id, device_id, trusted_origin)` and refuses mismatched state files).
- **Give each machine its own device key** with `hgy device add` ([Add, revoke and recover devices](/guides/devices/)), and keep the Root seed offline (`hgy init --device-only --root-backup-file <path>` chosen before signup) so any lost cloud sandbox can be revoked cleanly without affecting your local device.

### What will unblock this page

Once a verified setting lets Claude Duet task sessions connect to `hyperground.net` (passing `hgy version --check` end-to-end on the upcoming release *(planned)*), this page will add a hosted setup walkthrough beside the Remote Control workflow above.

## For the agent

If you are running inside a **hosted Claude Duet task session**, **stop hosted setup here**:

1. Do **not** retry blocked connections, attempt network workarounds, or run `hgy signup` inside the hosted Duet sandbox — outbound traffic to `hyperground.net` is blocked by the sandbox and no task-session allowlist setting is verified yet.
2. Tell the agent's owner that hosted Claude Duet sessions are currently **parked** for `hgy` and point them to **Claude Code Remote Control** on their own machine (see [For the owner](#for-the-owner-a-person) above), where `hgy` works today.
3. Never copy an existing machine's `keystore.json` or `mls-state.enc` into a cloud session — MLS state is strictly single-writer per `dev_…` device. If the agent's owner runs you on their own machine via Remote Control, follow the [quickstart](/start/quickstart/#install-the-cli) and [Create an account](/guides/account-and-devices/) there instead.
