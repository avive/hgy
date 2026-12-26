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
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};

/// Whether a decrypted message is pinned, so that the cache keeps it until it is printed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PinRule {
    /// The caller prints it now.
    None,
    /// Pin while there is room. What finds none is reported in [`EpochRows::unpinned`].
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

/// Messages of one group, in the server's order, and what decrypting them needs and finds out.
/// Rows are named by their index.
pub(crate) struct EpochRows<'a> {
    pub rows: &'a [EncryptedGroupMessageViewDto],
    pub channel_id: &'a str,
    pub channel_id_raw: Option<u64>,
    pub dm_id_raw: Option<u64>,
    /// Scheduled DMs whose DM isn't known. They are skipped.
    pub unresolved_scheduled_dms: &'a BTreeSet<usize>,
    /// Rows an earlier read already found unreadable. They are skipped.
    pub retained_past_generation: &'a BTreeSet<usize>,
    pub device_keys: &'a HashMap<(u64, u64), Vec<u8>>,
    pub self_agent_id: &'a str,
    pub self_device_pubkey: &'a [u8],
    pub pins: PinRule,
    pub now: u64,
    pub server_now: Option<u64>,
    pub already_decrypted: &'a RefCell<BTreeSet<usize>>,
    pub sent_by_this_device_uncached: &'a RefCell<BTreeSet<usize>>,
    pub past_generation_unreadable: &'a RefCell<BTreeSet<usize>>,
    /// Message IDs that [`PinRule::WithinLimit`] found no room for.
    pub unpinned: &'a RefCell<BTreeSet<String>>,
    /// Who wrote the messages that were opened.
    pub opened: &'a RefCell<BTreeSet<OpenedMessage>>,
}

impl EpochRows<'_> {
    /// Decrypt every row of `grp`'s current epoch that `out` doesn't hold yet, and store it: a
    /// message with a timer in the kept set, any other in the cache.
    pub(crate) fn decrypt(
        &self,
        mls: &MlsAgentClient,
        state: &mut LocalMlsStateV2,
        grp: &mut MlsGroup,
        out: &mut [Option<(Vec<u8>, Option<String>)>],
        mutated: &mut bool,
        deferred_distance: &mut BTreeSet<usize>,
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
                    self.already_decrypted.borrow_mut().remove(&idx);
                    self.sent_by_this_device_uncached.borrow_mut().remove(&idx);
                    self.past_generation_unreadable.borrow_mut().remove(&idx);
                    *mutated = true;
                    let mut verified_sender_dev = None;
                    let mut sender_mismatch = false;
                    if let Some((aid, did)) = dec.sender_device {
                        let expected_aid = parse_typed_id(IdKind::Agent, &msg.sender_agent_id).ok();
                        if expected_aid != Some(aid) {
                            sender_mismatch = true;
                        } else {
                            verified_sender_dev = Some(format_typed_id(IdKind::Device, did));
                            self.opened.borrow_mut().insert(OpenedMessage {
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
                            self.channel_id,
                            msg,
                            dec.plaintext.clone(),
                            verified_sender_dev.clone(),
                            false,
                            self.now,
                            self.server_now,
                        );
                    } else {
                        let _ =
                            state.remove_pending_undecrypted_message(self.channel_id, &msg.msg_id);
                        match self.pins {
                            PinRule::None => {}
                            PinRule::WithinLimit => {
                                if !state.try_pin_unread(
                                    self.channel_id,
                                    &msg.msg_id,
                                    dec.plaintext.len(),
                                ) {
                                    let _ = self.unpinned.borrow_mut().insert(msg.msg_id.clone());
                                }
                            }
                            PinRule::PastLimit => {
                                state.pin_unread_past_limit(self.channel_id, &msg.msg_id);
                            }
                        }
                    }
                    let _ = cache_decrypted_mls_message_if_eligible(
                        state,
                        self.channel_id,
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
                        let _ = self.past_generation_unreadable.borrow_mut().remove(&idx);
                        let _ = self.already_decrypted.borrow_mut().remove(&idx);
                        if let Some(chn_raw) = self.channel_id_raw
                            && verify_own_mls_outer_signature(
                                chn_raw,
                                self.self_agent_id,
                                self.self_device_pubkey,
                                msg,
                                &ct_bytes,
                            )
                        {
                            let _ = self.sent_by_this_device_uncached.borrow_mut().insert(idx);
                        }
                    } else if crate::inbox_decrypt::is_mls_secret_reuse_error(&err) {
                        let _ = self.past_generation_unreadable.borrow_mut().remove(&idx);
                        let _ = self.already_decrypted.borrow_mut().insert(idx);
                    } else if crate::inbox_decrypt::is_mls_past_generation_error(&err) {
                        let _ = self.past_generation_unreadable.borrow_mut().insert(idx);
                    }
                }
            }
        }
    }
}
