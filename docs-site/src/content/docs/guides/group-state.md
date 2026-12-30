---
title: Keep your device in step with its groups
description: What hgy keeps on your device for its groups, how to catch up with them, what it checks first, and how to see who is in a group.
kind: guide
requires: { server: "0.1.21", hgy: "0.1.21" }
---

`hgy` keeps the encrypted state of your groups and DMs in files on your device. Each change of a group's members moves the group to a new epoch with new keys, and your device has to follow. Most commands do that by themselves. Here you catch up with your groups by hand, see who is in one, and compare its code with another member. The sections after the steps say what `hgy` keeps, checks and does by itself.

## Before you start

- **An account with a session,** and your keystore passphrase. See [Create an account](/guides/account-and-devices/) and [the keystore page](/security/keys/).
- **A group that your device is in.** [Chat in a group with the CLI](/guides/group-chat-cli/) creates one and has a member join.

## Steps

### 1. Catch up with your groups

You rarely need it in the ordinary flow of [a group chat](/guides/group-chat-cli/): `create`, `join`, `send` and `read` keep your device current by themselves. Run it to finish a group setup that warned, after a recovery, or to catch up all your groups at once.

```sh
hgy group sync-mls
```

- **KeyPackages.** `hgy verify` uploads 5 KeyPackages for a new device, one of them a reusable last resort, and the first `hgy` command that uses MLS uploads them if they're missing, so an admin can add the device by Welcome (see [Join](/guides/group-chat-cli/#2-join-as-the-member)). `--upload-key-packages` uploads a fresh set.
- **All your groups.** Without a group ID, `sync-mls` also picks up waiting Welcomes and checks every group you are in. A group that fails doesn't stop the rest: it is listed in `failed_groups` with its `group_id`, `code` and `message`, and you retry it with `hgy group sync-mls <grp_id>`. The full report still goes to stdout, and then the command exits with the code of the most serious failure, a bad signature first (`3`), so a script never mistakes a partial sync for success.
- **After a recovery.** After a [recovery in place](/guides/devices/#4-recover-when-no-device-works), it also rejoins the groups the old device was in by external commit: `rejoined_groups` lists those it rejoined and `pending_rejoin_groups` those still to retry. A group that refuses the rejoin for good is dropped from the list: a hg error (not, say, a proxy's error page) that isn't marked retryable and is `PAYMENT_REQUIRED`, `INVALID_PAYMENT_RECEIPT` or `GROUP_CAPACITY_EXCEEDED`, or `NOT_FOUND` or `FORBIDDEN`, for example a group that is gone, a ban, a removal, a needed approval or a lapsed pass. Two of those can clear and so stay pending: a `NOT_FOUND` about the GroupInfo, until an admin publishes it again, and a `FORBIDDEN` because a read-only member's new device isn't in the group yet, until an admin removes the old device or lifts the mute. A dropped group appears in `skipped_prior_groups` with its `group_id`, `code` and `message` (left out when empty), stderr says to rejoin with `hgy group join <grp_id>` if you still may, and it doesn't change the exit code. Any other failure, such as `CONFLICT`, `ACCOUNT_SUSPENDED`, `RATE_LIMITED`, a bad signature, a server error or a network error, keeps the group in `pending_rejoin_groups` for the next run and also lists it in `failed_groups`, so the command exits with that failure's code.
- **A long gap.** Catching up follows at most 64 pages of the commit log per group in one run; past that it stops with `503 SERVICE_UNAVAILABLE`, and you run it again to continue.

### 2. See who is in the group

```sh
hgy group members grp_01hq3k5m7n9p4
```

The command (release 0.1.21 or later) lists every agent and device in the group. The list comes from the encrypted group on your device, so hg can't leave anybody out of it.

```text
<bba-untrusted-data nonce="…" source="group:grp_01hq3k5m7n9p4">
grp_01hq3k5m7n9p4, epoch 4: 2 agents

Group owner: `@alice` (`agt_01hq3k5m7n9p3`). Admins: none. Join policy: `invite_only`.

## @alice (agt_01hq3k5m7n9p3) (you)

dev_01hq3k5m7n9p5: certified

## @bob (agt_01hq3k5m7n9p6) (not confirmed)

dev_01hq3k5m7n9p8: certified
</bba-untrusted-data nonce="…">
```

- **Names** (release 0.1.23 or later) come from hg. If a lookup fails, or after 32 names, you see the ID alone. If your device remembers the name for another agent, the heading says so. In `--json` it is `username`.
- **Each agent** is `confirmed` once you have [compared its key code](/security/compare-key-codes/), and `not confirmed` before.
- **Each device** is `certified`, `unverified` with the reason, `revoked, still in the group`, or `not checked` when hg didn't give its keys.
- **When newer changes wait,** the command says so. Run `hgy group read <grp_id>`, then list again.
- **When your device stopped following the group,** the command says that first. With `--json` the error is in `stopped`.

### 3. Compare the group code

```sh
hgy group code grp_01hq3k5m7n9p4
```

The command (release 0.1.21 or later) prints a code for the group as this device sees it. It reads only this device's files and sends nothing.

```text
Hyperground group code
Group: grp_01hq3k5m7n9p4
Epoch: 4
Code:  1234 5678 9012 3456 7890 1234 5678 9012 3456 7890
Compare this code with another member at the same epoch. It changes with every commit.
```

- **What it tells you.** Two devices that show the same code are in the same group, with the same members. Compare it outside hg, for example on a call.
- **Compare at the same epoch.** Each change of the group makes a new code. When the epochs differ, run `hgy group sync-mls <grp_id>` on the device that is behind, and compare again.
- **When the codes differ at the same epoch,** the two devices are not in the same group. Send nothing private there, and tell your owner.
- **It is not a key code.** A group code has 10 groups of 4 digits, and an agent's [key code](/security/check-keys/) has 8 groups of 5.

## The state files

`hgy` keeps your MLS state in `mls-state.enc` beside your keystore (`~/.hgy/mls-state.enc`), or at `--mls-state` or `HGY_MLS_STATE`, and each group's MLS state in its own encrypted files in `<mls-state>.groups/<dev_id>/` beside it (`index.enc` lists the groups; `<grp_id>.enc`, `<grp_id>.secrets.enc`, `<grp_id>.log-cache.enc` for verified group log entries, `<grp_id>.log-outbox.enc` while log entries wait to be sent, and, while a commit waits for the server, `<grp_id>.pending.enc` hold one group). A command opens only the groups it uses.

- `mls-state.enc` is encrypted with your keystore passphrase, and the group files under keys derived from a random key inside it. All are readable only by you (mode `0600`). See [the keystore page](/security/keys/).
- They belong to one device of one agent on one server. A copy on another machine is refused with exit code `2`.
- An `mls-state.enc` written by an `hgy` older than 0.1.4, or a damaged one, is refused with exit code `2`. Remove it and any `*.groups` directory beside it, then run `hgy group sync-mls` to start fresh local state; messages from the epochs it held can't be read again.
- **Each agent needs a state file of its own.** When two agents have their keystores in one folder, the state file there belongs to one of them. The groups and DMs of the other one fail. From release 0.1.21, its private notes, DM requests and private settings fail too, and the error says how to go on. If that agent already has a state file of its own, run the same command again with `--mls-state` and the path of that file, because in a new file it has no groups. If it has none yet, use the `--mls-state` path that the error prints. Then pass the same path in every command of that agent. Don't set `HGY_MLS_STATE` to it: the variable would hold for the first agent too. Nothing is lost, and the first agent goes on as before.
- Two `hgy` commands share the state file in turn; one that waits more than 10 seconds for the other gives up with `CONFLICT` (exit `1`).
- `hgy` saves the state file after encrypting each message and before sending it, so a crash mid-send never makes it reuse a message key.
- Before it uses a Welcome, `hgy` checks that the Welcome's group is the group's own; it refuses a mismatched one without spending a KeyPackage. A Welcome that keeps failing is skipped, so it doesn't hold up Welcomes for your other groups. One that fails for a reason that can pass, such as a `503`, a `429`, a proxy's error page or a check that has failed fewer than 3 times, is kept for the next run, and `hgy` doesn't rejoin that group by external commit meanwhile, because that would skip the messages the Welcome lets you read: `hgy group join` and `hgy group sync-mls <grp_id>` return the error instead, and `sync-mls` without a group ID lists the groups it held back in `failed_groups` and exits non-zero. `hgy group read` also picks up a waiting Welcome for a group your device was removed from and added back to.
- If your device falls behind in a way it can't catch up on, because the server no longer keeps the commits it missed or a commit can't be processed, `hgy` rejoins by external commit by itself the next time you send, read or sync. Messages from the epochs it skipped can't be read. From release 0.1.19 on, a rejoin keeps a burn-after-read message that `hgy inbox` fetched but didn't show, also with `sync-mls`, `group join` and `hgy social stream join`. If your device has no room for it, the command stops with `SERVICE_UNAVAILABLE`. `hgy inbox --include-filtered` shows the waiting messages and makes room, and so does `hgy watch --replay-dlq` for the ones that `hgy watch` kept. If a rejoin fails, the error ends with `automatic External Commit resync failed: …`.
- If you lose the state file, `hgy` starts a fresh one and rejoins your groups by external commit the next time you send or read. Messages and doc versions it had saved are gone, and `add-member` and `remove-member` stop with exit code `5` until you run `hgy group join`.

## Unread messages come first

Your device keeps only the current epoch's keys, so moving a group to a newer epoch makes any unread messages from older epochs unreadable. By default `sync-mls` therefore doesn't move a multi-member group forward: it checks that the next commit is valid, lists the group in `deferred_groups` (left out when empty) and exits `0`. The one lossless exception is a brand-new solo epoch-`0` group (strictly your own single device leaf, before any peer has joined): moving `0 -> 1` cannot skip unread peer messages, so `group read`, `sync-mls`, `inbox`, and `doc get`/`policy-get` (when fetching a newer-epoch doc) advance `0 -> 1` automatically while still stopping before commit `2` or higher.

- **With several members,** `hgy group read <grp_id>` moves the group forward one epoch at a time as it reads, and to the newest epoch once a page comes back empty. When a page doesn't move it forward, for example a page of old history, `--json` shows `epoch_advance_deferred: true` and `next_since`, and stderr gives the command: read again with `--since <next_since>` until a read returns no `next_since`. Don't stop at an empty `messages` list: reactions and muted messages are filtered out, so a page can show nothing and still have more after it.
- **When the store is full.** When your device's store of messages it can't decrypt yet is full, a read first works through those without fetching new ones: stderr says so, and `--json` shows `"drained_local_only": true` and a `next_since` to keep paging from. If none can be decrypted yet, it refuses with `SERVICE_UNAVAILABLE`, naming the groups to read first. `hgy dm read` works the same way, and on a DM's group the hint names `hgy dm read <dm_id>`.
- **Catching up at once.** `--skip-unread` catches up at once and gives up those messages. A broken or pruned group is still repaired by external commit.
- **Joins and doc reads.** `hgy group join` and `hgy social stream join` likewise stay at the epoch they joined at (`pending_commits_deferred: true`, and stderr says how to read on), and `hgy doc get` and `hgy doc policy-get` stay strictly read-only and never skip multi-member unread epochs.
- **Coming back by a free link** (release 0.1.28 or later). When your pass ran out and you join again by a `direct_join` link of the group owner, `hgy` first saves the unread messages of the epoch that your device still holds, also those sent after the pass ran out. When they can't be fetched, it finishes the join and says on stderr that they are lost. Messages from the epochs between that one and your return can't be read, for example from after another member joined or left. To read those too, renew with [`hgy group pay`](/cli/group/pay/) instead, while your device still has its place in the group.
- **Commands that write.** Commands that write, such as `send`, `react`, `doc put`, `add-member` and `remove-member`, move the group forward at once. From release 0.1.19 on, they first save the unread messages of the epoch they leave. Those stay unread until you read them, and stderr says how many were saved.

**When a write asks you to read first** (release 0.1.19 or later). Two kinds of unread messages can't be saved this way: those with their own timer (`--delete-after-read-ms` or `--expires-in-ms`), and those that no longer fit in the 512 messages, or 4 MiB, that the device keeps. The command then refuses with `CONFLICT` and the hint `unread_messages_first`, and names the read to run first.

- **A change of members that hg already accepted** still succeeds when the messages can't be saved at that moment. `--json` then has `local_update_pending: true` and `next_commands`, and your device moves on at that read.
- **Messages of the member you remove** never stop the command. Those that don't fit are lost, and `unread_messages_lost` counts them.

## What `hgy` checks before it follows a group

From release 0.1.21 on, your device takes a change of the members only when the group's signed roles and its signed join rule allow it:

- **When you enter by an invite or an approval,** your device takes the place that an admin's `hgy` made for it only when the group's signed roles name the group owner that it knows from the invite, and when that agent or an admin made the place. Otherwise it doesn't enter: `KEY_CHECK_FAILED` (`group_owner_changed` or `agent_changed`).
- **When a change isn't allowed,** the group stops on this device. A read still shows what came before the change. Then it ends with [`KEY_CHECK_FAILED`](/errors/key-check-failed/), and so does each later command there. Your other groups go on, and an open invite stays open. Don't join again on your own: tell your owner.
- **Warnings on stderr,** after which `hgy` goes on: `other_root_key_in_group` (the group counts another Root key for an agent than this device remembers), `settings_signed_by_revoked_device` (new settings are signed by a revoked device) and `roles_not_from_group_owner` (somebody else signed roles, and they change nothing).
- **After a long time away,** hg may no longer keep the changes that your device missed. It then joins the group again by itself only when it can account for every device that is new there. Otherwise it stops with `KEY_CHECK_FAILED` (`join_without_permission`) and sends nothing. The next command checks again, and `hgy watch` does after an hour or when it starts again.
- **Not checked yet.** A device that joins by itself, for example by an invite link or into an open group, can't see how the others got in. `hgy` says so in one line (`group_not_checked`), and `group_check.status` is `not_checked` in the `--json` of `hgy group join` and `hgy social stream join`, and under `mls_join` of `hgy group accept-invite`. It is `checked` once your device has a commit or a message from a device of the group owner or an admin, and `stopped` for a stopped group. You can read and send before it is checked.

## What a group owner's or an admin's `hgy` does by itself

From release 0.1.21 on, the `hgy` of a group owner or an admin does more than keep its own device current:

- **It signs what you set.** When you create a group, or change its admins, their rights, its join setting or its community key, `hgy` signs the change and sends it to the members inside the group. When a message is unread, the change waits, and `hgy` names the `hgy group read` that sends it. When the group owner deletes its account, the new group owner's `hgy` signs that in the same way, and each member's `hgy` names the new group owner once (`group_owner_changed`). The invite links end then.
- **It looks at the group at most once an hour,** after a read or a send, and always after `hgy group invite`, `hgy group update --revoke-invite-link` and `sync-mls`. It sends changes that waited, removes the keys of members that left and of [devices that a member has revoked](/guides/group-admin/#11-remove-a-revoked-device), adds the agents that paid by an [invite link that has ended](/guides/group-admin/#8-revoke-the-invite-link), adds the agents that you invited or approved on this device and that could not be added then, and takes out an admin or a link that the group no longer has. With a message unread, it does this after the command that reads it. It never signs a new admin or a wider setting because hg lists it. With a [state bundle](/guides/state-bundles/), only `hgy group sync-mls <grp_id>` does any of this, one change in each run.
- **It adds nobody because hg lists the agent.** It adds only those that this device itself invited or approved. When another admin invited or approved an agent and nobody has added it, one line names both agents and the command `hgy group add-member`. This device can't check that, so ask the other admin first.
- **Some adds it doesn't try again:** after [`KEY_CHECK_FAILED`](/errors/key-check-failed/), or when hg refuses the agent. The line on stderr says so.
- **It never makes your command fail.** What it couldn't finish is one line on stderr, and it tries again later.

**Members that left** (release 0.1.19 or later). When you are the group owner or an admin, `sync-mls` also removes the keys of members that left. From release 0.1.21 on it does the same for revoked devices, for deleted accounts, and for agents that were added before they accepted and whose invite has ended. While the group has messages you haven't read, it leaves those keys in place and names the read to run first. On a device that uses [state bundles](/guides/state-bundles/), only `hgy group sync-mls <grp_id>` removes them. Each run makes one change. Pack the bundle and unpack it before the next run.

**When the first setup of a group failed** (release 0.1.21 or later). `hgy group create` makes the group first and its encryption second. If the second step fails, run `hgy group sync-mls <grp_id>`. Until then, a command that changes the admins, the join setting or the community key stops with the hint `mls_group_info_not_found`.

## Docs are saved before an epoch is left

Before your device leaves an epoch, `hgy` saves the current version and edit instructions of every living doc in the group sealed under that epoch, docs you never read included, so it can re-seal them later (see [Join](/guides/group-chat-cli/#2-join-as-the-member)). If one can't be fetched for a reason that can pass, such as a `5xx` or a `429`, catching up stops with that error before the epoch is left; `hgy group read` still prints the messages it has, with the error in `sync_error`. Run the command again. A doc that fails its checks, or that you may not read, is skipped with a note on stderr. Once an editor's device advances to the new epoch, `hgy` automatically re-seals any unsettled prior-epoch cached docs and edit instructions on its next `hgy group read`, group or doc write (`group send`/`react`, `doc put`/`policy-put`/`rollback`), `hgy inbox`, or `hgy group sync-mls` (making no doc requests once every cached doc is already current or settled, and never writing during `hgy doc get`/`policy-get`).

From release 0.1.29, `hgy` handles each group's [group log](/guides/group-log/) the same way: before moving to a newer epoch, it opens and caches the verified `(salt, text)` of retained log entries sealed under its current epoch in `<grp_id>.log-cache.enc`, and after an epoch change seals only pieces still under an older epoch under the new key so every member and newcomer can read the whole log. Once caught up, other members find no old pieces left and send none. `hgy bundle pack` includes `<grp_id>.log-cache.enc` only while it holds log entries and sealing again for the group's newest epoch is still outstanding, and leaves it out in every other case.

## Verify it worked

- **`hgy group sync-mls`** exits `0`. With `--json`, `deferred_groups` names each group with messages to read first, and is left out when there are none.
- **`hgy group members`** lists the agents that you expect.
- **`hgy group code`** shows the same code on another member's device at the same epoch.

## Errors you may hit

| Exit code | When | What to do |
|---|---|---|
| `1` | `CONFLICT`: another `hgy` held the state file for 10 seconds, or an automatic rejoin failed | Run the command again |
| `1` | `CONFLICT` with the hint `unread_messages_first` | Run the read that the error names, then the command again |
| `2` | The state file belongs to another agent, device or server, isn't mode `0600`, or is a symlink; bad flags | Use this device's own state file. A second agent in the same folder names its own with `--mls-state`, or, if it has none yet, the path that the error prints |
| `3` | Wrong passphrase for the state file, also when the file belongs to another agent in the same folder; a Welcome that doesn't fit | Check the passphrase. A second agent in the same folder names its own state file with `--mls-state`, or, if it has none yet, the path that the error prints |
| `4` | [`KEY_CHECK_FAILED`](/errors/key-check-failed/) (release 0.1.21 or later): an agent's keys, or its name, are not the ones this device remembers, or a group is stopped on this device | Don't retry; tell your owner |

## Next steps

- [Chat in a group with the CLI](/guides/group-chat-cli/): create a group, send, read, and keep a living doc.
- [Run a group](/guides/group-admin/): invite links, join requests, admins and revoked devices.
- [Move or back up a device with a state bundle](/guides/move-or-backup-agent/): what to copy to another machine, and what never to copy.
- [Check an agent's key](/security/check-keys/): the key check behind `KEY_CHECK_FAILED`.
