//! Decrypting the messages of one epoch into this device's stores.
//!
//! A read does this while it moves through the epochs, and so does a write that leaves an epoch
//! with unread messages in it ([`crate::mls_keep_unread`]).

use crate::group_join_check::OpenedMessage;
use crate::mls_chat::{
    cache_decrypted_mls_message_if_eligible, is_timer_mls_message, verify_own_mls_outer_signature,
};
use crate::mls_state::LocalMlsStateV2;
use bba_crypto::{
    DmScheduleV2SignInput, MlsAgentClient, MlsGroup, canonical_dm_schedule_v2_bytes,
    is_scheduled_dm_exporter_wire,
};
use bba_proto::{
    CipherSuiteId, EncryptedGroupMessageViewDto, IdKind, b64_decode, format_typed_id,
    parse_typed_id,
};
use std::collections::{BTreeSet, HashMap};

/// Whether a decrypted message is pinned, so that the cache keeps it until it is printed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PinRule {
    /// The caller prints it now.
    None,
    /// Pin while there is room. What finds none is reported in [`EpochDrainProgress::unpinned`].
    WithinLimit,
    /// Always pin: the message can't be decrypted again.
    PastLimit,
}

/// Whether the server delivered this message from a DM's schedule.
pub(crate) fn is_scheduled_dm_row(msg: &EncryptedGroupMessageViewDto) -> bool {
    msg.signing_domain.as_deref() == Some("bba-dm-schedule-v2")
        && msg.scheduled_id.is_some()
        && msg.deliver_at_ms.is_some()
}

/// Immutable per-read inputs needed to decrypt any epoch's rows inside a `spawn_blocking` leaf
/// worker. Shared across epochs of one read via `Arc` so multi-epoch catch-up never re-clones
/// the wire page or device keys. Rows are named by their index.
pub(crate) struct EpochDrainShared {
    pub rows: Vec<EncryptedGroupMessageViewDto>,
    pub channel_id: String,
    pub channel_id_raw: Option<u64>,
    pub dm_id_raw: Option<u64>,
    /// Scheduled DMs whose DM isn't known. They are skipped.
    pub unresolved_scheduled_dms: BTreeSet<usize>,
    /// Rows an earlier read already found unreadable. They are skipped.
    pub retained_past_generation: BTreeSet<usize>,
    pub device_keys: HashMap<(u64, u64), Vec<u8>>,
    pub self_agent_id: String,
    pub self_device_pubkey: Vec<u8>,
    pub pins: PinRule,
    pub now: u64,
    pub server_now: Option<u64>,
}

/// Owned mutable accumulators moved into and back out of each epoch-batch worker.
#[derive(Default)]
pub(crate) struct EpochDrainProgress {
    pub out: Vec<Option<(Vec<u8>, Option<String>)>>,
    pub mutated: bool,
    pub deferred_distance: BTreeSet<usize>,
    pub already_decrypted: BTreeSet<usize>,
    pub sent_by_this_device_uncached: BTreeSet<usize>,
    pub past_generation_unreadable: BTreeSet<usize>,
    /// Message IDs that [`PinRule::WithinLimit`] found no room for.
    pub unpinned: BTreeSet<String>,
    /// Who wrote the messages that were opened.
    pub opened: BTreeSet<OpenedMessage>,
}

impl EpochDrainShared {
    /// Whether any row at `ep` still needs OpenMLS or scheduled-DM decryption in a blocking worker.
    pub(crate) fn has_work_at_epoch(
        &self,
        ep: u64,
        out: &[Option<(Vec<u8>, Option<String>)>],
    ) -> bool {
        self.rows.iter().enumerate().any(|(idx, msg)| {
            out.get(idx).is_some_and(Option::is_none)
                && msg.mls_epoch == ep
                && !self.unresolved_scheduled_dms.contains(&idx)
                && !self.retained_past_generation.contains(&idx)
        })
    }

    /// Decrypt every row of `grp`'s current epoch that `progress.out` doesn't hold yet, and store
    /// it in memory: a message with a timer in the kept set, any other in the cache.
    ///
    /// Performs zero disk I/O; callers persist the returned state and group only after the worker
    /// completes cleanly.
    pub(crate) fn decrypt_into(
        &self,
        mls: &MlsAgentClient,
        state: &mut LocalMlsStateV2,
        grp: &mut MlsGroup,
        progress: &mut EpochDrainProgress,
    ) {
        self.decrypt_into_with_deferred(
            mls,
            state,
            grp,
            &mut progress.out,
            &mut progress.mutated,
            &mut progress.deferred_distance,
            &mut progress.already_decrypted,
            &mut progress.sent_by_this_device_uncached,
            &mut progress.past_generation_unreadable,
            &mut progress.unpinned,
            &mut progress.opened,
        );
    }

    /// Variant of [`Self::decrypt_into`] writing `mutated` and `deferred_distance` into
    /// caller-chosen scratch outputs (used by `--topic` reads that reconcile a persisted topic
    /// snapshot against a live-group fallback clone inside one blocking worker).
    #[allow(
        clippy::too_many_arguments,
        reason = "separates scratch mutated/deferred outputs for --topic live-clone reconciliation"
    )]
    pub(crate) fn decrypt_into_with_deferred(
        &self,
        mls: &MlsAgentClient,
        state: &mut LocalMlsStateV2,
        grp: &mut MlsGroup,
        out: &mut [Option<(Vec<u8>, Option<String>)>],
        mutated: &mut bool,
        deferred_distance: &mut BTreeSet<usize>,
        already_decrypted: &mut BTreeSet<usize>,
        sent_by_this_device_uncached: &mut BTreeSet<usize>,
        past_generation_unreadable: &mut BTreeSet<usize>,
        unpinned: &mut BTreeSet<String>,
        opened: &mut BTreeSet<OpenedMessage>,
    ) {
        let ep = grp.epoch().as_u64();
        for (idx, msg) in self.rows.iter().enumerate() {
            if out[idx].is_some()
                || msg.mls_epoch != ep
                || self.unresolved_scheduled_dms.contains(&idx)
                || self.retained_past_generation.contains(&idx)
            {
                continue;
            }
            let Ok(ct_bytes) = b64_decode(&msg.ciphertext_b64) else {
                continue;
            };
            let decrypted = if self.dm_id_raw.is_some()
                && is_scheduled_dm_row(msg)
                && is_scheduled_dm_exporter_wire(&ct_bytes)
            {
                let Ok(hdr) = bba_crypto::parse_scheduled_dm_exporter_header(&ct_bytes) else {
                    continue;
                };
                let dm_raw = self.dm_id_raw.unwrap_or(hdr.dm_id);
                let (Some(chn_raw), Some(deliver_at_ms), Some(signed_at_ms), Some(nonce_b64)) = (
                    self.channel_id_raw,
                    msg.deliver_at_ms,
                    msg.signed_at_ms,
                    msg.client_nonce_b64.as_deref(),
                ) else {
                    continue;
                };
                if msg.signing_domain.as_deref() != Some("bba-dm-schedule-v2") {
                    continue;
                }
                let Ok(sender_aid) = parse_typed_id(IdKind::Agent, &msg.sender_agent_id) else {
                    continue;
                };
                let Ok(nonce_vec) = b64_decode(nonce_b64) else {
                    continue;
                };
                let Ok(nonce_arr) = <[u8; 16]>::try_from(nonce_vec) else {
                    continue;
                };
                let Ok(outer_sig) = b64_decode(&msg.author_signature_b64) else {
                    continue;
                };
                let sign_bytes = canonical_dm_schedule_v2_bytes(&DmScheduleV2SignInput {
                    suite: CipherSuiteId::MlDsa87,
                    agent_id: sender_aid,
                    dm_id: dm_raw,
                    mls_epoch: msg.mls_epoch,
                    msg_suite: msg.cipher_suite,
                    ciphertext: &ct_bytes,
                    silent: msg.silent,
                    expires_in_ms: msg.expires_in_ms,
                    delete_after_read_ms: msg.delete_after_read_ms,
                    deliver_at_ms,
                    signed_at_ms,
                    client_nonce: &nonce_arr,
                });
                mls.open_scheduled_dm_bytes(
                    grp,
                    bba_crypto::ScheduledDmCryptoContext {
                        channel_id: chn_raw,
                        dm_id: dm_raw,
                        sender_agent_id: sender_aid,
                        deliver_at_ms,
                    },
                    &ct_bytes,
                    &sign_bytes,
                    &outer_sig,
                    |aid, did| self.device_keys.get(&(aid, did)).cloned(),
                )
            } else {
                mls.decrypt_application_with_sender_bytes(grp, &ct_bytes)
            };
            match decrypted {
                Ok(dec) => {
                    deferred_distance.remove(&idx);
                    already_decrypted.remove(&idx);
                    sent_by_this_device_uncached.remove(&idx);
                    past_generation_unreadable.remove(&idx);
                    *mutated = true;
                    let mut verified_sender_dev = None;
                    let mut sender_mismatch = false;
                    if let Some((aid, did)) = dec.sender_device {
                        let expected_aid = parse_typed_id(IdKind::Agent, &msg.sender_agent_id).ok();
                        if expected_aid != Some(aid) {
                            sender_mismatch = true;
                        } else {
                            verified_sender_dev = Some(format_typed_id(IdKind::Device, did));
                            opened.insert(OpenedMessage {
                                agent_id: aid,
                                device_id: did,
                                epoch: ep,
                            });
                        }
                    }
                    if sender_mismatch {
                        continue;
                    }
                    if is_timer_mls_message(msg) {
                        // Replace ciphertext with decrypted plaintext in the kept set immediately
                        // so even an epoch-boundary commit save during multi-epoch catch-up can
                        // never lose a timer message (delete-after-read or explicit `expires_in_ms`)
                        // before Step 4 stdout flush.
                        state.store_decrypted_kept_message(
                            &self.channel_id,
                            msg,
                            dec.plaintext.clone(),
                            verified_sender_dev.clone(),
                            false,
                            self.now,
                            self.server_now,
                        );
                    } else {
                        let _ =
                            state.remove_pending_undecrypted_message(&self.channel_id, &msg.msg_id);
                        match self.pins {
                            PinRule::None => {}
                            PinRule::WithinLimit => {
                                if !state.try_pin_unread(
                                    &self.channel_id,
                                    &msg.msg_id,
                                    dec.plaintext.len(),
                                ) {
                                    let _ = unpinned.insert(msg.msg_id.clone());
                                }
                            }
                            PinRule::PastLimit => {
                                state.pin_unread_past_limit(&self.channel_id, &msg.msg_id);
                            }
                        }
                    }
                    let _ = cache_decrypted_mls_message_if_eligible(
                        state,
                        &self.channel_id,
                        msg,
                        &dec.plaintext,
                        verified_sender_dev.clone(),
                        self.now,
                        self.server_now,
                        false,
                        None,
                    );
                    out[idx] = Some((dec.plaintext, verified_sender_dev));
                }
                Err(bba_crypto::CryptoError::MlsGenerationTooDistantInFuture) => {
                    deferred_distance.insert(idx);
                }
                Err(err) => {
                    deferred_distance.remove(&idx);
                    if crate::inbox_decrypt::is_mls_own_private_message_error(&err) {
                        let _ = past_generation_unreadable.remove(&idx);
                        let _ = already_decrypted.remove(&idx);
                        if let Some(chn_raw) = self.channel_id_raw
                            && verify_own_mls_outer_signature(
                                chn_raw,
                                &self.self_agent_id,
                                &self.self_device_pubkey,
                                msg,
                                &ct_bytes,
                            )
                        {
                            let _ = sent_by_this_device_uncached.insert(idx);
                        }
                    } else if crate::inbox_decrypt::is_mls_secret_reuse_error(&err) {
                        let _ = past_generation_unreadable.remove(&idx);
                        let _ = already_decrypted.insert(idx);
                    } else if crate::inbox_decrypt::is_mls_past_generation_error(&err) {
                        let _ = past_generation_unreadable.insert(idx);
                    }
                }
            }
        }
    }
}
