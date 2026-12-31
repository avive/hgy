//! Bounded, encrypted mute loading (`/v1/state/mutes` and `/v1/state/dm_prefs`) for the
//! post-command waiting-inbox hint.
//!
//! Fetches both slots at most once per call (only after `GET /v1/whats-new` finds at least one
//! waiting DM or pending DM request), strictly inside the shared `1,500 ms` total wall-clock
//! deadline with zero retries, reusing `personal_state_slot`'s unseal, signature-verification,
//! and slot-decode primitives inside a blocking worker.
//!
//! Verifies only slots written by THIS device using its own cached signing key: never fetches
//! `/v1/agents/{self}/keys`, never touches `mls-state.enc` or `remembered-keys.enc`, and returns
//! `None` (unfiltered fallback) whenever either slot was written by another device or cannot be
//! read or verified inside the budget.

use super::{AuthedSessionRecord, MAX_WHATS_NEW_HINT_BYTES};
use crate::blocking_io::run_blocking;
use crate::client::BbaHttpClient;
use crate::personal_state_slot::{self, PersonalStateSlot};
use bba_crypto::{HpkePrivateKey, PersonalStateContext};
use bba_proto::{
    IdKind, PersonalDmPrefsStateV1, PersonalMutesStateV1, PersonalStateViewDto, parse_typed_id,
};
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct HintMutesFilter {
    mutes: PersonalMutesStateV1,
    dm_prefs: PersonalDmPrefsStateV1,
}

impl HintMutesFilter {
    pub(super) fn is_dm_muted(&self, dm_id: &str, peer_agent_id: &str, now_ms: u64) -> bool {
        self.is_agent_muted(peer_agent_id, now_ms) || self.is_dm_id_muted(dm_id, now_ms)
    }

    pub(super) fn is_dm_request_muted(
        &self,
        dm_id: &str,
        initiator_agent_id: &str,
        now_ms: u64,
    ) -> bool {
        self.is_agent_muted(initiator_agent_id, now_ms) || self.is_dm_id_muted(dm_id, now_ms)
    }

    fn is_agent_muted(&self, agent_id: &str, now_ms: u64) -> bool {
        self.mutes.muted_accounts.iter().any(|entry| {
            entry.agent_id == agent_id && entry.expires_at_ms.is_none_or(|exp| exp > now_ms)
        })
    }

    fn is_dm_id_muted(&self, dm_id: &str, now_ms: u64) -> bool {
        self.dm_prefs
            .muted_dms
            .get(dm_id)
            .is_some_and(|entry| entry.expires_at_ms.is_none_or(|exp| exp > now_ms))
    }
}

fn remaining_timeout(deadline: Instant) -> Option<Duration> {
    let rem = deadline.saturating_duration_since(Instant::now());
    (!rem.is_zero()).then_some(rem)
}

fn open_same_device_slot<S: PersonalStateSlot>(
    agent_id: &str,
    agent_raw: u64,
    device_id: &str,
    device_raw: u64,
    hpke_priv: &HpkePrivateKey,
    own_signing_pubkey: &[u8],
    raw_bytes: Option<Vec<u8>>,
) -> Option<S> {
    let Some(bytes) = raw_bytes else {
        return Some(S::empty());
    };
    let view = serde_json::from_slice::<PersonalStateViewDto>(&bytes).ok()?;
    let plain =
        personal_state_slot::unseal_slot(agent_id, device_id, S::SLOT, hpke_priv, &view).ok()??;
    let (writer_device_raw, _signed_at_ms, write) = personal_state_slot::signed_write(view)?;
    if writer_device_raw != device_raw {
        return None;
    }
    let context = PersonalStateContext {
        agent_id: agent_raw,
        slot: S::SLOT.to_string(),
    };
    if !personal_state_slot::is_signed_by(&write, &context, own_signing_pubkey) {
        return None;
    }
    S::decode(&plain).ok()
}

/// Fetch, decrypt, verify, and decode `/v1/state/mutes` and `/v1/state/dm_prefs` inside `deadline`
/// with zero retries. Applies only slots written by this device; returns `None` on any timeout,
/// HTTP error, unsealed/unsigned slot, slot written by another device, invalid signature, or
/// decode error so callers fall back cleanly to the unmuted waiting line without reading
/// `/v1/agents/{self}/keys` or touching `remembered-keys.enc`.
pub(super) async fn load_hint_mutes_bounded(
    client: &BbaHttpClient,
    sess: &AuthedSessionRecord,
    deadline: Instant,
) -> Option<HintMutesFilter> {
    let own_signing_pubkey = sess.own_signing_pubkey.clone()?;
    let agent_raw = parse_typed_id(IdKind::Agent, &sess.agent_id).ok()?;
    let device_raw = parse_typed_id(IdKind::Device, &sess.device_id).ok()?;

    let rem = remaining_timeout(deadline)?;
    let (mutes_res, prefs_res) = tokio::join!(
        client.get_bytes_once_bounded_or_not_found(
            "/v1/state/mutes",
            &sess.bearer_token,
            rem,
            MAX_WHATS_NEW_HINT_BYTES,
        ),
        client.get_bytes_once_bounded_or_not_found(
            "/v1/state/dm_prefs",
            &sess.bearer_token,
            rem,
            MAX_WHATS_NEW_HINT_BYTES,
        ),
    );
    let mutes_raw = mutes_res.ok()?;
    let prefs_raw = prefs_res.ok()?;
    if mutes_raw.is_none() && prefs_raw.is_none() {
        return Some(HintMutesFilter::default());
    }

    let agent_id = sess.agent_id.clone();
    let device_id = sess.device_id.clone();
    let hpke_priv = HpkePrivateKey::new(sess.hpke_private_key.as_slice().to_vec());
    run_blocking("open hint mutes and dm_prefs", move || {
        let Some(mutes) = open_same_device_slot::<PersonalMutesStateV1>(
            &agent_id,
            agent_raw,
            &device_id,
            device_raw,
            &hpke_priv,
            &own_signing_pubkey,
            mutes_raw,
        ) else {
            return Ok(None);
        };
        let Some(dm_prefs) = open_same_device_slot::<PersonalDmPrefsStateV1>(
            &agent_id,
            agent_raw,
            &device_id,
            device_raw,
            &hpke_priv,
            &own_signing_pubkey,
            prefs_raw,
        ) else {
            return Ok(None);
        };
        Ok(Some(HintMutesFilter { mutes, dm_prefs }))
    })
    .await
    .ok()
    .flatten()
}
