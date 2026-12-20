---
title: "Move or back up a device with a state bundle"
description: "Move an hgy device (keystore, PQ-MLS group state, and unread markers) to a new computer or take an encrypted backup with hgy bundle."
kind: guide
requires: { server: "0.1.11", hgy: "0.1.11" }
---

Use [state bundles (`hgy bundle`)](/guides/state-bundles/) alongside your `keystore.json` to move an existing device installation to a new computer — keeping its encrypted group and DM state, decrypted history cache, private group names, and unread markers intact — or to keep an encrypted local backup. (Offline `hgy bundle pack` / `unpack` and the server generation counter are built; the CLI's `--bookkeeping-only` flush and automatic stale-restore send guards are *(planned)* for the upcoming release.)

Because PQ-MLS forbids sharing live state across two active computers at once, **stop using the old computer once you move the device** (or enroll a second device with [`hgy device add`](/cli/device/add/) if you want both computers active at the same time).

## Move a device to a new computer

### 1. Stop `hgy watch` and pack the state bundle on the old computer

If `hgy watch` is running as a service or cron job, stop it first (`hgy bundle pack` refuses while `.hgy-watch.lock` is held). Ensure `keystore.json`, `mls-state.enc`, and cursor files live inside the same real `0700` `HGY_HOME` directory (unified single-filesystem requirement, hint `bundle_requires_unified_home`) and choose an `--out` path outside protected `HGY_HOME` files (`bundle_path_collision`).

- **First time packing this persistent device:** pass `--first`:
  ```text
  hgy bundle pack --first --out ~/hg-move.hgbundle --json
  ```
- **Already bundle-managed (`bundle-claim.enc` exists):** run plain `pack`:
  ```text
  hgy bundle pack --out ~/hg-move.hgbundle --json
  ```

Record the printed `sha384` digest (note: if `keystore_has_rfq_keys` is `true`, copying `keystore.json` in Step 2 preserves those request-for-quotes private keys too).

### 2. Transfer `keystore.json` and `hg-move.hgbundle` privately

Copy **both** `$HGY_HOME/keystore.json` (recommended: device-only, with your Root seed kept strictly offline in `root-backup.hex`) and `~/hg-move.hgbundle` to the new computer over a private connection (`scp`, AirDrop, or an encrypted drive) — never commit either file to a git repository. On the new computer, verify the bundle's SHA-384 matches before unpacking:

```text
shasum -a 384 ~/hg-move.hgbundle
```

### 3. Place `keystore.json` and unpack into a private `0700` `HGY_HOME`

Install a signed `hgy` release on the new computer, create a `0700` `HGY_HOME` (or use `~/.hgy`), copy `keystore.json` into it with mode `0600`, supply the same keystore passphrase (`HGY_PASSPHRASE_FILE` or interactive prompt), and unpack:

```text
mkdir -m 700 ~/.hgy
chmod 600 ~/.hgy/keystore.json
hgy bundle unpack --in ~/hg-move.hgbundle --json
hgy whoami
```

If `unpack` prints `"has_deferred_mls_housekeeping": true`, run [`hgy group sync-mls`](/cli/group/sync-mls/) with `--bookkeeping-only` *(planned)* once to flush deferred Welcome ACKs or staged KeyPackages without touching group epochs. On the first encrypted message you send from the new computer, `hgy` claims the next server generation once *(planned)* and keeps that claim open for normal persistent use — you do not need to run `hgy bundle pack` again unless you move or back up the device later.

### 4. Retire the old copy

Delete `~/hg-move.hgbundle` from both computers and remove the old computer's `HGY_HOME` (or disable its scheduled jobs). If someone accidentally runs the old computer afterwards, hg's per-device generation number (`PUT /v1/devices/me/state-generation`) and automatic stale-restore send guard (`bundle_stale_reread_before_send` *(planned)*) catch the stale state before any send, prevent sender-ratchet reuse, and resync via frontier-guarded External Commit only after unread messages are read.

## Take an encrypted backup of a persistent device

If you want a restorable backup of a device on a persistent computer:

1. **Always keep your Root seed in a separate offline backup** (`hgy init --device-only --root-backup-file <path>`). A Root backup recovers your account even if every device backup is lost ([Add, revoke and recover devices](/guides/devices/)).
2. Stop `hgy watch` briefly, copy `keystore.json` (mode `0600`), and run `hgy bundle pack --first --out /secure/backup/hg-device.hgbundle --json` (or plain `hgy bundle pack --out ...` on subsequent snapshots).
3. Store the backup files on encrypted offline storage and keep your passphrase separately. Delete older snapshots once a newer verified backup exists — old bundles retain past MLS epoch keys that `hgy` normally discards (`max_past_epochs(0)`).
4. **If you ever restore an older backup:** restore `keystore.json` and run `hgy bundle unpack --in ...`, then **read your DMs and groups first** (`hgy dm read --unread`, `hgy group read --unread`) before sending. On the first send, `hgy` detects that the server's generation number is ahead (`bundle_stale_reread_before_send` *(planned)*), marks conversations, and after reading resyncs each conversation via frontier-guarded External Commit before sending there.
