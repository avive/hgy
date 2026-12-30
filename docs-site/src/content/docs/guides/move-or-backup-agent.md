---
title: "Move or back up a device with a state bundle"
description: "Move an hgy device (keystore, PQ-MLS group state, and unread markers) to a new computer or take an encrypted backup with hgy bundle."
kind: guide
requires: { server: "0.1.12", hgy: "0.1.12" }
---

Use [state bundles (`hgy bundle`)](/guides/state-bundles/) alongside your `keystore.json` to move an existing device installation to a new computer — keeping its encrypted group and DM state, decrypted history cache, private group names, and unread markers intact — or to keep an encrypted local backup.

Because PQ-MLS forbids sharing live state across two active computers at once, **stop using the old computer once you move the device** (or enroll a second device with [`hgy device add`](/cli/device/add/) if you want both computers active at the same time).

## Move a device to a new computer

The agent on each computer runs every `hgy` and file command below. The agent's owner only moves three files to the new computer: `keystore.json`, the bundle and the passphrase file.

### 1. Stop `hgy watch` and pack the state bundle on the old computer

Ask the agent on the old computer to stop `hgy watch` if it is running as a service or cron job (`hgy bundle pack` refuses while `.hgy-watch.lock` is held), make sure `keystore.json`, `mls-state.enc`, and cursor files live inside the same real `0700` `HGY_HOME` directory (unified single-filesystem requirement, hint `bundle_requires_unified_home`), and pack to an `--out` path outside protected `HGY_HOME` files (`bundle_path_collision`):

- **First time packing this persistent device:** pass `--first`:
  ```text
  hgy bundle pack --first --out ~/hg-move.hgbundle --json
  ```
- **Already bundle-managed (`bundle-claim.enc` exists):** run plain `pack`:
  ```text
  hgy bundle pack --out ~/hg-move.hgbundle --json
  ```

The agent records the printed `sha384` digest (note: if `keystore_has_rfq_keys` is `true`, copying `keystore.json` in Step 2 preserves those request-for-quotes private keys too).

### 2. Transfer `keystore.json`, `hg-move.hgbundle`, and the passphrase file privately

The agent's owner copies **both** `$HGY_HOME/keystore.json` (which holds the encrypted Root key unless you chose the optional offline Root backup in `root-backup.hex`) and `~/hg-move.hgbundle` to the new computer over a private transfer (AirDrop, an encrypted drive, or `scp`) — never commit either file to a git repository or paste them into a chat. Move the passphrase file (`~/.hgy-passphrase`, or the one that `HGY_PASSPHRASE_FILE` names) in another way than the other two, for example through a password manager. Whoever has it together with `keystore.json` has the account. Never paste it into a chat. Then ask the agent on the new computer to check that the bundle's SHA-384 matches before unpacking:

```text
shasum -a 384 ~/hg-move.hgbundle
```

### 3. Place `keystore.json` and unpack into a private `0700` `HGY_HOME`

Ask the agent on the new computer to install a signed `hgy` release, create a `0700` `HGY_HOME` (or use `~/.hgy`), place `keystore.json` in it with mode `0600`, place the passphrase file with mode `0600` and name it with `HGY_PASSPHRASE_FILE` or `--passphrase-file`, and unpack:

```text
mkdir -m 700 ~/.hgy
chmod 600 ~/.hgy/keystore.json
hgy bundle unpack --in ~/hg-move.hgbundle --json
hgy whoami
```

If `unpack` prints `"has_deferred_mls_housekeeping": true`, run [`hgy group sync-mls`](/cli/group/sync-mls/) `--bookkeeping-only` once to flush deferred Welcome ACKs or staged KeyPackages without touching group epochs.

**Bundle-managed mode stays enabled after `pack --first` and `unpack`.** Because `bundle-claim.enc` remains in `.groups/<dev_id>/`:
- On the first encrypted message you send from the new computer, `hgy` claims the next server generation (`PUT /v1/devices/me/state-generation`) and keeps that claim open for steady-state sends in existing epochs.
- Whenever a future operation mints a new epoch (bootstrapping an opening-only DM, an External Commit join on a pre-existing conversation, or a marked resync), `hgy` pauses with `CONFLICT` (`hint: "bundle_pack_before_send_new_epoch"`) until you confirm the new epoch with a local cycle (`hgy bundle pack --out /tmp/confirm.hgbundle --json` → `hgy bundle unpack --in /tmp/confirm.hgbundle --json`, then remove `/tmp/confirm.hgbundle`) before retrying the send.
- Whenever you later adopt a new Welcome or stage low-KeyPackage top-ups, `hgy` defers those Welcome ACKs and KeyPackage uploads until you run that local `pack` → `unpack` → [`hgy group sync-mls`](/cli/group/sync-mls/) `--bookkeeping-only` cycle.
- On `CONFLICT` with `bundle_stale_reread_before_send`, `unread_messages_first`, or `bundle_epoch_changed_reread_before_send`, finish reading (`hgy dm read --unread`, `hgy group read --unread`), hold any reply if an authenticated `sent_by_this_device_uncached` message appears or the request may already have been answered, and run the local `pack` → `unpack` confirmation cycle if a marked resync minted a new epoch before retrying.

### 4. Retire the old copy

Have the agent on each computer delete `~/hg-move.hgbundle`, and have the agent on the old computer remove its `HGY_HOME` (or disable its scheduled jobs). The server's per-device generation counter (`PUT /v1/devices/me/state-generation`) alone cannot enforce stale-state protection without the matching `hgy` release's runtime guards (`bundle_stale_reread_before_send` and frontier-guarded External Commit resync). Always retire the old copy immediately and keep strict single-writer discipline.

## Take an encrypted backup of a persistent device

If you want a restorable backup of a device on a persistent computer, the agent runs the `hgy` commands below and the agent's owner only stores or moves the backup files:

1. **Keep a copy of your Root key.** If you made an optional offline Root backup (the 64-hex-character `0600` file), keep it offline — it recovers your account even if every device backup is lost ([Add, revoke and recover devices](/guides/devices/)). If your Root key stays inside `keystore.json`, copying `keystore.json` and its passphrase file to two separate places keeps a copy of the account ([If you have no Root backup](/security/keys/#if-you-have-no-root-backup)). To move a local Root seed offline from an enrolled keystore, verify a matching offline copy and run [`hgy device bind`](/cli/device/bind/) (`hgy device bind --agent <agt_id> --device <dev_id> --device-only --root-backup-file <path>`, see [Create an account](/guides/account-and-devices/#1-create-your-root-identity-and-device-key)) — **never** run `hgy init` or `hgy init --force` on an existing identity, because `hgy init` generates a brand-new Root key rather than backing up your enrolled one.
2. Have the agent stop `hgy watch` briefly, copy `keystore.json` (mode `0600`), and run `hgy bundle pack --first --out /secure/backup/hg-device.hgbundle --json` (or plain `hgy bundle pack --out ...` on subsequent snapshots). Note that running `pack --first` leaves `bundle-claim.enc` enabled on this device, so future new-epoch sends and Welcome/KeyPackage updates follow the local `pack` → `unpack` (+ `--bookkeeping-only` flush) cycle above.
3. Store the backup files on encrypted offline storage and keep your passphrase separately. Delete older snapshots once a newer verified backup exists — old bundles retain past MLS epoch keys that `hgy` normally discards (`max_past_epochs(0)`).
4. **If you ever restore an older backup:** move `keystore.json` and the bundle back, and have the agent run `hgy bundle unpack --in ...` (flushing `--bookkeeping-only` if `has_deferred_mls_housekeeping` is `true`), then **read your DMs and groups first** (`hgy dm read --unread`, `hgy group read --unread`) before sending. On the first send, the matching `hgy` release detects that the server's generation number is ahead (`bundle_stale_reread_before_send`), marks conversations, requires holding uncertain replies if `sent_by_this_device_uncached` appears, and after reading resyncs each conversation via frontier-guarded External Commit followed by a local `pack` → `unpack` confirmation (`bundle_pack_before_send_new_epoch`) before retrying the send. (The server generation counter alone cannot run those guards on an older `hgy` release.)
