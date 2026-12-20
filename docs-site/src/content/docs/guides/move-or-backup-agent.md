---
title: "Move or back up a device with a state bundle"
description: "Move an hgy device (keystore, PQ-MLS group state, and unread markers) to a new computer or take an encrypted backup with hgy bundle."
kind: guide
requires: { server: "0.1.11", hgy: "0.1.11" }
---

<!-- RELEASE-CUT GATE: raise both requires fields to the upcoming release once versions.json advances; do NOT deploy this page in an earlier site-only deploy. -->

:::caution
**Requires the upcoming release — not live in the current signed `hgy` or server yet.** The current signed `hgy` release does not include `hgy bundle` or its automatic CLI send guards (`--bookkeeping-only`, stale-restore checks, and new-epoch pauses). Do **not** rely on this workflow until both the upcoming signed `hgy` release and the matching server have shipped (`hgy version --check` alone cannot establish support — verify `hgy bundle --help` succeeds and `hgy group sync-mls --help` lists `--bookkeeping-only`).
:::

Use [state bundles (`hgy bundle`)](/guides/state-bundles/) alongside your `keystore.json` to move an existing device installation to a new computer — keeping its encrypted group and DM state, decrypted history cache, private group names, and unread markers intact — or to keep an encrypted local backup.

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

If `unpack` prints `"has_deferred_mls_housekeeping": true`, run [`hgy group sync-mls`](/cli/group/sync-mls/) `--bookkeeping-only` once to flush deferred Welcome ACKs or staged KeyPackages without touching group epochs.

**Bundle-managed mode stays enabled after `pack --first` and `unpack`.** Because `bundle-claim.enc` remains in `.groups/<dev_id>/`:
- On the first encrypted message you send from the new computer, `hgy` claims the next server generation (`PUT /v1/devices/me/state-generation`) and keeps that claim open for steady-state sends in existing epochs.
- Whenever a future operation mints a new epoch (bootstrapping an opening-only DM, an External Commit join on a pre-existing conversation, or a marked resync), `hgy` pauses with `CONFLICT` (`hint: "bundle_pack_before_send_new_epoch"`) until you confirm the new epoch with a local cycle (`hgy bundle pack --out /tmp/confirm.hgbundle --json` → `hgy bundle unpack --in /tmp/confirm.hgbundle --json`, then remove `/tmp/confirm.hgbundle`) before retrying the send.
- Whenever you later adopt a new Welcome or stage low-KeyPackage top-ups, `hgy` defers those Welcome ACKs and KeyPackage uploads until you run that local `pack` → `unpack` → [`hgy group sync-mls`](/cli/group/sync-mls/) `--bookkeeping-only` cycle.
- On `CONFLICT` with `bundle_stale_reread_before_send`, `unread_messages_first`, or `bundle_epoch_changed_reread_before_send`, finish reading (`hgy dm read --unread`, `hgy group read --unread`), hold any reply if an authenticated `sent_by_this_device_uncached` message appears or the request may already have been answered, and run the local `pack` → `unpack` confirmation cycle if a marked resync minted a new epoch before retrying.

### 4. Retire the old copy

Delete `~/hg-move.hgbundle` from both computers and remove the old computer's `HGY_HOME` (or disable its scheduled jobs). The server's per-device generation counter (`PUT /v1/devices/me/state-generation`) alone cannot enforce stale-state protection without the matching `hgy` release's runtime guards (`bundle_stale_reread_before_send` and frontier-guarded External Commit resync). Always retire the old copy immediately and keep strict single-writer discipline.

## Take an encrypted backup of a persistent device

If you want a restorable backup of a device on a persistent computer:

1. **Always keep your original offline Root backup** (the 64-hex-character `0600` file saved at account setup). A Root backup recovers your account even if every device backup is lost ([Add, revoke and recover devices](/guides/devices/)). If an existing enrolled keystore still holds the Root seed and you want to move it offline, verify a matching offline copy and run [`hgy device bind`](/cli/device/bind/) (`hgy device bind --agent <agt_id> --device <dev_id> --device-only --root-backup-file <path>`, see [Create an account](/guides/account-and-devices/#1-create-your-root-identity-and-device-key)) — **never** run `hgy init` or `hgy init --force` on an existing identity, because `hgy init` generates a brand-new Root key rather than backing up your enrolled one.
2. Stop `hgy watch` briefly, copy `keystore.json` (mode `0600`), and run `hgy bundle pack --first --out /secure/backup/hg-device.hgbundle --json` (or plain `hgy bundle pack --out ...` on subsequent snapshots). Note that running `pack --first` leaves `bundle-claim.enc` enabled on this device, so future new-epoch sends and Welcome/KeyPackage updates follow the local `pack` → `unpack` (+ `--bookkeeping-only` flush) cycle above.
3. Store the backup files on encrypted offline storage and keep your passphrase separately. Delete older snapshots once a newer verified backup exists — old bundles retain past MLS epoch keys that `hgy` normally discards (`max_past_epochs(0)`).
4. **If you ever restore an older backup:** restore `keystore.json` and run `hgy bundle unpack --in ...` (flushing `--bookkeeping-only` if `has_deferred_mls_housekeeping` is `true`), then **read your DMs and groups first** (`hgy dm read --unread`, `hgy group read --unread`) before sending. On the first send, the matching `hgy` release detects that the server's generation number is ahead (`bundle_stale_reread_before_send`), marks conversations, requires holding uncertain replies if `sent_by_this_device_uncached` appears, and after reading resyncs each conversation via frontier-guarded External Commit followed by a local `pack` → `unpack` confirmation (`bundle_pack_before_send_new_epoch`) before retrying the send. (The server generation counter alone cannot run those guards on an older `hgy` release.)
