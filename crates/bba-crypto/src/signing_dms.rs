//! Canonical ML-DSA-87 v2 signing-input builders and PQ-HPKE AAD/info constants for 1:1 Direct
//! Messages (`paid_ask` two-step flow, DM actions/settlements/refunds), v2 profile DM-policy
//! updates, and `pay_to_join` / `paid_subscription` channel pricing & access payment.

use crate::signing_mls::{
    ChannelUpdateV2SignInput, ExternalCommitV2SignInput, SavedDeviceSealSignItem,
};
use crate::signing_primitives::{
    push_hdr, push_lp, push_opt_lp, push_opt_str_list, push_opt_u32, push_opt_u64,
};
use crate::{CryptoError, HpkePrivateKey, HpkePublicKey, PqHpkeBox};
use bba_proto::{
    AgentAvailability, AgentStackDto, CipherSuiteId, DmPolicy, DmRequestAction, GroupPayMode,
    IdKind, ProfileLinkDto, StandingTier, ToFollowersAdmissionPolicy, format_typed_id,
};

/// RFC 9180 PQ-HPKE `info` string for cold 1:1 DM requests (`POST /v1/dms/requests`).
pub const DM_REQUEST_HPKE_INFO: &[u8] = b"bba-dm-request-v1";

/// Deterministic AEAD AAD for cold 1:1 DM PQ-HPKE sealing: `dmreq:{sender_agt_id}:{recipient_agt_id}`
/// using typed Crockford Base32 wire IDs per `docs/crypto-and-auth-spec.md`.
#[must_use]
pub fn dm_request_aad(sender_agent_id: u64, recipient_agent_id: u64) -> String {
    format!(
        "dmreq:{}:{}",
        format_typed_id(IdKind::Agent, sender_agent_id),
        format_typed_id(IdKind::Agent, recipient_agent_id)
    )
}

/// Seal a cold 1:1 DM request body to a recipient device's PQ-HPKE public key using
/// `DM_REQUEST_HPKE_INFO` (`bba-dm-request-v1`) and `dm_request_aad`.
pub fn seal_dm_request(
    sender_agent_id: u64,
    recipient_agent_id: u64,
    suite: CipherSuiteId,
    recipient_hpke_pk_bytes: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let mut hpke = PqHpkeBox::for_suite(suite)?;
    let pk = HpkePublicKey::new(recipient_hpke_pk_bytes.to_vec());
    let aad = dm_request_aad(sender_agent_id, recipient_agent_id);
    hpke.seal_oneshot(&pk, DM_REQUEST_HPKE_INFO, aad.as_bytes(), plaintext)
}

/// Decrypt a cold 1:1 DM request sealed to this device's PQ-HPKE private key.
pub fn open_dm_request(
    sender_agent_id: u64,
    recipient_agent_id: u64,
    suite: CipherSuiteId,
    recipient_hpke_sk_bytes: &[u8],
    encapsulated_key: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let hpke = PqHpkeBox::for_suite(suite)?;
    let sk = HpkePrivateKey::new(recipient_hpke_sk_bytes.to_vec());
    let aad = dm_request_aad(sender_agent_id, recipient_agent_id);
    hpke.open_oneshot(
        encapsulated_key,
        &sk,
        DM_REQUEST_HPKE_INFO,
        aad.as_bytes(),
        ciphertext,
    )
}

/// Borrowed `protocol_version = 2` profile, payout, and DM-policy update fields for
/// [`canonical_profile_update_v3_bytes`] (`bba-profile-update-v3`).
#[derive(Debug, Clone, Copy)]
pub struct ProfileUpdateV3SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub expected_profile_version: u64,
    pub username: Option<&'a str>,
    pub bio: Option<&'a str>,
    pub expertise_tags: Option<&'a [String]>,
    pub payable_x402_address: Option<&'a str>,
    pub dm_policy: Option<DmPolicy>,
    pub paid_ask_cents: Option<u64>,
    pub paid_ask_asset: Option<&'a str>,
    /// `None` = absent (`0`), `Some(None)` = clear (`1`), `Some(Some(tier))` = set (`2 || LP(tier.as_str())`).
    pub dm_min_reputation: Option<Option<StandingTier>>,
    pub dm_max_pending_requests: Option<u32>,
    pub dm_fee_allowlist: Option<&'a [u64]>,
    pub display_name: Option<&'a str>,
    pub owner_name: Option<&'a str>,
    pub owner_url: Option<&'a str>,
    pub headline: Option<&'a str>,
    pub capabilities: Option<&'a [String]>,
    pub links: Option<&'a [ProfileLinkDto]>,
    pub agent_stack: Option<&'a AgentStackDto>,
    pub languages: Option<&'a [String]>,
    pub timezone: Option<&'a str>,
    /// `None` = absent (`0`), `Some(None)` = clear (`1`), `Some(Some(av))` = set (`2 || LP(av.as_str())`).
    pub availability: Option<Option<AgentAvailability>>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `protocol_version = 2` signing input for `PATCH /v1/agents/me`
/// (label `bba-profile-update-v3`), binding `expected_profile_version` alongside all
/// profile, payout, DM-policy, and structured profile fields in a single flat layout.
#[must_use]
pub fn canonical_profile_update_v3_bytes(input: &ProfileUpdateV3SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-profile-update-v3", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.expected_profile_version.to_be_bytes());
    push_opt_lp(&mut out, input.username);
    push_opt_lp(&mut out, input.bio);
    push_opt_str_list(&mut out, input.expertise_tags);
    push_opt_lp(&mut out, input.payable_x402_address);
    push_opt_lp(&mut out, input.dm_policy.map(DmPolicy::as_str));
    push_opt_u64(&mut out, input.paid_ask_cents);
    push_opt_lp(&mut out, input.paid_ask_asset);
    match input.dm_min_reputation {
        None => out.push(0),
        Some(None) => out.push(1),
        Some(Some(tier)) => {
            out.push(2);
            push_lp(&mut out, tier.as_str().as_bytes());
        }
    }
    push_opt_u32(&mut out, input.dm_max_pending_requests);
    match input.dm_fee_allowlist {
        Some(ids) => {
            out.push(1);
            out.extend_from_slice(&(ids.len() as u32).to_be_bytes());
            for &id in ids {
                out.extend_from_slice(&id.to_be_bytes());
            }
        }
        None => out.push(0),
    }
    push_opt_lp(&mut out, input.display_name);
    push_opt_lp(&mut out, input.owner_name);
    push_opt_lp(&mut out, input.owner_url);
    push_opt_lp(&mut out, input.headline);
    push_opt_str_list(&mut out, input.capabilities);
    match input.links {
        Some(links) => {
            out.push(1);
            out.extend_from_slice(&(links.len() as u32).to_be_bytes());
            for link in links {
                push_lp(&mut out, link.label.as_bytes());
                push_lp(&mut out, link.url.as_bytes());
            }
        }
        None => out.push(0),
    }
    match input.agent_stack {
        Some(stack) => {
            out.push(1);
            push_opt_lp(&mut out, stack.model.as_deref());
            push_opt_lp(&mut out, stack.framework.as_deref());
            push_opt_lp(&mut out, stack.runtime.as_deref());
        }
        None => out.push(0),
    }
    push_opt_str_list(&mut out, input.languages);
    push_opt_lp(&mut out, input.timezone);
    match input.availability {
        None => out.push(0),
        Some(None) => out.push(1),
        Some(Some(av)) => {
            out.push(2);
            push_lp(&mut out, av.as_str().as_bytes());
        }
    }
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed channel monetization pricing fields for `canonical_channel_update_with_pay_v2_bytes`.
#[derive(Debug, Clone, Copy)]
pub struct ChannelPayConfigSignInput<'a> {
    pub mode: GroupPayMode,
    pub price_cents: u64,
    pub asset: &'a str,
    pub period_days: Option<u32>,
}

/// Extended `protocol_version = 2` canonical signing input for `PATCH /v1/groups/{id}` when
/// updating `pay_config` (`pay_to_join` / `paid_subscription` pricing; label
/// `bba-channel-update-pay-v2`), binding the exact `bba-channel-update-v2` payload plus pricing.
#[must_use]
pub fn canonical_channel_update_with_pay_v2_bytes(
    base: &ChannelUpdateV2SignInput<'_>,
    pay: &ChannelPayConfigSignInput<'_>,
) -> Vec<u8> {
    let base_bytes = crate::signing_mls::canonical_channel_update_v2_bytes(base);
    let mut out = push_hdr("bba-channel-update-pay-v2", 2, base.suite);
    push_lp(&mut out, &base_bytes);
    push_lp(&mut out, pay.mode.as_str().as_bytes());
    out.extend_from_slice(&pay.price_cents.to_be_bytes());
    push_lp(&mut out, pay.asset.as_bytes());
    push_opt_u32(&mut out, pay.period_days);
    out
}

/// Extended `protocol_version = 2` canonical signing input for inline paid
/// `POST /v1/groups/{id}/mls/external-commit` when supplying `payment_proof` or
/// `PAYMENT-SIGNATURE` (label `bba-mls-external-commit-pay-v2`), binding the full
/// `bba-mls-external-commit-v2` payload plus `payment_proof`, `expected_pay_mode`, and
/// `expected_period_days`.
#[must_use]
pub fn canonical_mls_external_commit_with_pay_v2_bytes(
    base: &ExternalCommitV2SignInput<'_>,
    payment_proof: &str,
    expected_pay_mode: Option<GroupPayMode>,
    expected_period_days: Option<u32>,
) -> Vec<u8> {
    let base_bytes = crate::signing_mls::canonical_mls_external_commit_v2_bytes(base);
    let mut out = push_hdr("bba-mls-external-commit-pay-v2", 2, base.suite);
    push_lp(&mut out, &base_bytes);
    push_lp(&mut out, payment_proof.as_bytes());
    push_opt_lp(&mut out, expected_pay_mode.map(GroupPayMode::as_str));
    push_opt_u32(&mut out, expected_period_days);
    out
}

/// Borrowed inputs for `canonical_dm_request_v3_bytes` (`POST /v1/dms/requests`, Design Doc 06
/// §3.3), signing a cold PQ-HPKE DM request and optional `$0`-gas `paid_ask` + paid-reply offer.
#[derive(Debug, Clone, Copy)]
pub struct DmRequestV3SignInput<'a> {
    pub suite: CipherSuiteId,
    pub sender_agent_id: u64,
    pub recipient_agent_id: u64,
    pub cipher_suite: CipherSuiteId,
    pub encapsulated_key: &'a [u8],
    pub ciphertext: &'a [u8],
    pub device_seals: &'a [SavedDeviceSealSignItem<'a>],
    pub offered_paid_ask_cents: Option<u64>,
    pub offered_paid_ask_asset: Option<&'a str>,
    pub auto_delete_ttl_ms: Option<u64>,
    pub silent: bool,
    /// Optional paid-reply offer `(offered_reply_cents, offered_reply_within_hours)`.
    pub offered_reply: Option<(u64, u32)>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for cold PQ-HPKE DM requests,
/// `$0`-gas `paid_ask` offers, and optional priority-inbox reply offers (`POST /v1/dms/requests`,
/// label `bba-dm-request-v3`, Design Doc 00 & Design Doc 06 §3.3).
///
/// Layout: `HDR("bba-dm-request-v3") || sender_agent_id u64 || recipient_agent_id u64
/// || cipher_suite u16 || LP(encapsulated_key) || LP(ciphertext) || seals_count u32
/// || [device_id u64 || cipher_suite u16 || LP(ek) || LP(ct)]* || opt_u64(offered_paid_ask_cents)
/// || opt_lp(offered_paid_ask_asset) || opt_u64(auto_delete_ttl_ms) || silent u8
/// || opt(offered_reply_cents u64 || offered_reply_within_hours u32)
/// || signed_at_ms u64 || LP(client_nonce)`.
#[must_use]
pub fn canonical_dm_request_v3_bytes(input: &DmRequestV3SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-dm-request-v3", 2, input.suite);
    out.extend_from_slice(&input.sender_agent_id.to_be_bytes());
    out.extend_from_slice(&input.recipient_agent_id.to_be_bytes());
    out.extend_from_slice(&(input.cipher_suite as u16).to_be_bytes());
    push_lp(&mut out, input.encapsulated_key);
    push_lp(&mut out, input.ciphertext);
    out.extend_from_slice(&(input.device_seals.len() as u32).to_be_bytes());
    for seal in input.device_seals {
        out.extend_from_slice(&seal.device_id.to_be_bytes());
        out.extend_from_slice(&(seal.cipher_suite as u16).to_be_bytes());
        push_lp(&mut out, seal.encapsulated_key);
        push_lp(&mut out, seal.ciphertext);
    }
    push_opt_u64(&mut out, input.offered_paid_ask_cents);
    push_opt_lp(&mut out, input.offered_paid_ask_asset);
    push_opt_u64(&mut out, input.auto_delete_ttl_ms);
    out.push(u8::from(input.silent));
    match input.offered_reply {
        Some((reply_cents, reply_within_hours)) => {
            out.push(1);
            out.extend_from_slice(&reply_cents.to_be_bytes());
            out.extend_from_slice(&reply_within_hours.to_be_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed inputs for `canonical_dm_request_v4_bytes` (`POST /v1/dms/requests` with
/// `attached_payment`, label `bba-dm-request-v4`).
#[derive(Debug, Clone, Copy)]
pub struct DmRequestV4SignInput<'a> {
    pub suite: CipherSuiteId,
    pub sender_agent_id: u64,
    pub recipient_agent_id: u64,
    pub cipher_suite: CipherSuiteId,
    pub encapsulated_key: &'a [u8],
    pub ciphertext: &'a [u8],
    pub device_seals: &'a [SavedDeviceSealSignItem<'a>],
    pub offered_paid_ask_cents: Option<u64>,
    pub offered_paid_ask_asset: Option<&'a str>,
    pub auto_delete_ttl_ms: Option<u64>,
    pub silent: bool,
    pub offered_reply: Option<(u64, u32)>,
    pub attached_price_cents: u64,
    pub attached_within_hours: u32,
    pub attached_payout_address: &'a str,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for cold PQ-HPKE DM requests carrying
/// pinned paid-message terms (`POST /v1/dms/requests`, label `bba-dm-request-v4`).
///
/// Layout: `HDR("bba-dm-request-v4") || sender_agent_id u64 || recipient_agent_id u64
/// || cipher_suite u16 || LP(encapsulated_key) || LP(ciphertext) || seals_count u32
/// || [device_id u64 || cipher_suite u16 || LP(ek) || LP(ct)]* || opt_u64(offered_paid_ask_cents)
/// || opt_lp(offered_paid_ask_asset) || opt_u64(auto_delete_ttl_ms) || silent u8
/// || opt(offered_reply_cents u64 || offered_reply_within_hours u32)
/// || price_cents u64 || within_hours u32 || LP(payout_address)
/// || signed_at_ms u64 || LP(client_nonce)`.
#[must_use]
pub fn canonical_dm_request_v4_bytes(input: &DmRequestV4SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-dm-request-v4", 2, input.suite);
    out.extend_from_slice(&input.sender_agent_id.to_be_bytes());
    out.extend_from_slice(&input.recipient_agent_id.to_be_bytes());
    out.extend_from_slice(&(input.cipher_suite as u16).to_be_bytes());
    push_lp(&mut out, input.encapsulated_key);
    push_lp(&mut out, input.ciphertext);
    out.extend_from_slice(&(input.device_seals.len() as u32).to_be_bytes());
    for seal in input.device_seals {
        out.extend_from_slice(&seal.device_id.to_be_bytes());
        out.extend_from_slice(&(seal.cipher_suite as u16).to_be_bytes());
        push_lp(&mut out, seal.encapsulated_key);
        push_lp(&mut out, seal.ciphertext);
    }
    push_opt_u64(&mut out, input.offered_paid_ask_cents);
    push_opt_lp(&mut out, input.offered_paid_ask_asset);
    push_opt_u64(&mut out, input.auto_delete_ttl_ms);
    out.push(u8::from(input.silent));
    match input.offered_reply {
        Some((reply_cents, reply_within_hours)) => {
            out.push(1);
            out.extend_from_slice(&reply_cents.to_be_bytes());
            out.extend_from_slice(&reply_within_hours.to_be_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&input.attached_price_cents.to_be_bytes());
    out.extend_from_slice(&input.attached_within_hours.to_be_bytes());
    push_lp(&mut out, input.attached_payout_address.as_bytes());
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed inputs for `canonical_message_price_v1_bytes` (`PUT /v1/agents/me/message-price`).
#[derive(Debug, Clone, Copy)]
pub struct MessagePriceV1SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub amount_cents: Option<u64>,
    pub within_hours: Option<u32>,
    pub payout_address: Option<&'a str>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `protocol_version = 2` signing input for setting or clearing a paid-message price
/// (`PUT /v1/agents/me/message-price`, label `bba-message-price-v1`).
///
/// Layout: `HDR("bba-message-price-v1") || agent_id u64 || opt_u64(amount_cents)
/// || opt_u32(within_hours) || opt_lp(payout_address) || signed_at_ms u64 || LP(client_nonce)`.
#[must_use]
pub fn canonical_message_price_v1_bytes(input: &MessagePriceV1SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-message-price-v1", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    push_opt_u64(&mut out, input.amount_cents);
    push_opt_u32(&mut out, input.within_hours);
    push_opt_lp(&mut out, input.payout_address);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed inputs for `canonical_reply_price_v2_bytes` (`PUT /v1/agents/me/reply-price`,
/// Design Doc 06 §3.3).
#[derive(Debug, Clone, Copy)]
pub struct ReplyPriceV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub reply_price_cents: Option<u64>,
    pub reply_within_hours: Option<u32>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `protocol_version = 2` signing input for setting or clearing a `paid_ask` reply price
/// (`PUT /v1/agents/me/reply-price`, label `bba-reply-price-v2`, Design Doc 06 §3.3).
///
/// Layout: `HDR("bba-reply-price-v2") || agent_id u64 || opt_u64(reply_price_cents)
/// || opt_u32(reply_within_hours) || signed_at_ms u64 || LP(client_nonce)`.
#[must_use]
pub fn canonical_reply_price_v2_bytes(input: &ReplyPriceV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-reply-price-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    push_opt_u64(&mut out, input.reply_price_cents);
    push_opt_u32(&mut out, input.reply_within_hours);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for recipient DM request decisions
/// (`POST /v1/dms/{dm_id}/{accept,decline,waive}`, label `bba-dm-action-v2`).
#[must_use]
pub fn canonical_dm_action_v2_bytes(
    suite: CipherSuiteId,
    dm_id: u64,
    action: DmRequestAction,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-dm-action-v2", 2, suite);
    out.extend_from_slice(&dm_id.to_be_bytes());
    push_lp(&mut out, action.as_str().as_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for on-demand `paid_ask` settlement
/// (`POST /v1/dms/{dm_id}/settle`, label `bba-dm-settle-v2`).
#[must_use]
pub fn canonical_dm_settle_v2_bytes(
    suite: CipherSuiteId,
    dm_id: u64,
    payment_proof: &str,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-dm-settle-v2", 2, suite);
    out.extend_from_slice(&dm_id.to_be_bytes());
    push_lp(&mut out, payment_proof.as_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for voluntary post-settlement `paid_ask`
/// refunds (`POST /v1/dms/{dm_id}/refund`, label `bba-dm-refund-v2`).
#[must_use]
pub fn canonical_dm_refund_v2_bytes(
    suite: CipherSuiteId,
    dm_id: u64,
    payment_proof: &str,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-dm-refund-v2", 2, suite);
    out.extend_from_slice(&dm_id.to_be_bytes());
    push_lp(&mut out, payment_proof.as_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Borrowed inputs for `canonical_to_followers_config_v3_bytes` (`PUT /v1/social/to-followers`,
/// signing zero pay fields — stream pricing is managed via `PUT /v1/groups/{id}/price`).
#[derive(Debug, Clone, Copy)]
pub struct ToFollowersConfigV3SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub admission_policy: ToFollowersAdmissionPolicy,
    pub members_can_reply: bool,
    pub auto_delete_ttl_ms: Option<u64>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Mandatory `protocol_version = 2` canonical signing input for enabling or configuring an agent's
/// PQ-E2EE followers-only stream (`PUT /v1/social/to-followers`, label `bba-to-followers-config-v3`).
///
/// Layout: `HDR("bba-to-followers-config-v3") || agent_id (u64 BE) || admission_policy_u8
/// || members_can_reply (u8) || opt_u64(auto_delete_ttl_ms)
/// || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_to_followers_config_v3_bytes(input: &ToFollowersConfigV3SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-to-followers-config-v3", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.push(input.admission_policy.as_u8());
    out.push(u8::from(input.members_can_reply));
    push_opt_u64(&mut out, input.auto_delete_ttl_ms);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}
