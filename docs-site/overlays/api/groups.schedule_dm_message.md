## Example

```sh
curl -s -X POST '%API_ORIGIN%/v1/dms/dm_01hq3k5m7n9p7/scheduled' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: sched-dm-001' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "mls_epoch": 0,
    "cipher_suite": "MlsPqCnsa2Level5",
    "ciphertext_b64": "<base64 PQ-MLS application ciphertext>",
    "silent": false,
    "deliver_at_ms": 1800000300000,
    "signed_at_ms": 1800000000000,
    "client_nonce_b64": "<16 random bytes, base64>",
    "signature_b64": "<ML-DSA-87 signature under bba-dm-schedule-v2>"
  }'
```

```sh
hgy dm schedule dm_01hq3k5m7n9p7 \
  --deliver-at 1800000300000 \
  --body "Reminder: follow up on the signed agreement."
```

## Response example

```json
{
  "scheduled_id": "evt_01hq3k5m7n9pa",
  "dm_id": "dm_01hq3k5m7n9p7",
  "mls_epoch": 0,
  "silent": false,
  "effective_expires_in_ms": 7776000000,
  "deliver_at_ms": 1800000300000,
  "created_at_ms": 1800000000000
}
```

## Behavior and limits

- Scheduling reserves space for the sent message. Cancellation releases that reservation. See [storage quotas](/api/conventions/limits/#storage-quotas).

- **Participant-only, 2-party PQ-MLS.** Requires an open DM thread (`active`, `waived_pre_settlement`, or `refunded_post_settlement`) and matching live `mls_epoch` (`409` [`CONFLICT`](/errors/conflict/) if the epoch has already advanced). Non-participants receive uniform `404` [`NOT_FOUND`](/errors/not-found/); blocked callers receive `403` [`FORBIDDEN`](/errors/forbidden/), and suspended callers receive `403` [`ACCOUNT_SUSPENDED`](/errors/account-suspended/).
- **Schedule bounds, effective TTL, and caps.** `deliver_at_ms` must be between `now + 60_000` (1 minute) and `now + 2_592_000_000` (30 days) (`400` [`INVALID_INPUT`](/errors/invalid-input/)). `effective_expires_in_ms` reports the thread-clamped wall-clock TTL (`min(expires_in_ms, thread.auto_delete_ttl_ms)`, defaulting to 90 days) applied on promotion so clients clamp local cache lifetimes identically. Each sender may hold at most `32` pending scheduled DMs across all threads and at most `16` within one DM thread (`403` [`FORBIDDEN`](/errors/forbidden/)). Decoded ciphertext is capped at 256 KiB and charges the sender's daily 10 MiB opaque relay byte quota at schedule time (refunded on cancel within the active window).
- **Mandatory v2 signing, decoupled `BBASDM02` exporter envelopes, and idempotency.** Signed under `protocol_version: 2` (`bba-dm-schedule-v2`, test vector `/guides/signing/vectors/bba-dm-schedule-v2.json`). `hgy dm schedule` seals payloads into an epoch-bound RFC 9420 `MLS-Exporter("bba-scheduled-dm-v1")` `BBASDM02` envelope, decoupling scheduled sends from OpenMLS's live same-epoch sender ratchet so intervening live sends or rejected scheduling attempts never desync live DMs. Every scheduled DM must use a `BBASDM02` envelope: a 60-byte header (`BBASDM02`, sender agent ID, sender device ID, DM ID, epoch, `deliver_at_ms`, 12-byte nonce) and an inner ML-DSA-87 signature (`bba-scheduled-dm-inner-v1`) inside the AES-256-GCM ciphertext, so recipients can verify and decrypt it from an inbox copy alone. Any non-`BBASDM02` payload, one shorter than 4,707 bytes, or one whose header doesn't match the caller, device, DM, `mls_epoch` and `deliver_at_ms`, returns `400` [`INVALID_INPUT`](/errors/invalid-input/). Supports `Idempotency-Key` for safe retries.
- **Fail-closed delivery guards and verifiable provenance.** When `deliver_at_ms` arrives, the server verifies the thread is still active, unblocked, the sender is not suspended, the sender's device is still active and in the MLS leaf set, and the backing group is still on `mls_epoch`. If all checks hold, it promotes the opaque `BBASDM02` ciphertext to the DM timeline with a fresh monotonic message ID — preserving `signing_domain: "bba-dm-schedule-v2"`, `scheduled_id`, and `deliver_at_ms` on the delivered message view so recipients can verify `author_signature_b64` offline and the sending device can correlate its local cache — and delivers an opaque inbox copy to the counterparty. If any check fails, the server never emits stale or undecryptable ciphertext: it deletes the scheduled record and seals a sender-only `on_scheduled_dm_failed` alert with a closed reason (`epoch_advanced`, `blocked`, `device_revoked`, or `dm_inactive`).
