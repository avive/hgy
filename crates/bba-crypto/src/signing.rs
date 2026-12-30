//! Canonical domain-separated signing-input builders and AEAD AAD constructors.
//!
//! Every signature in BBA binds a fixed NUL-terminated ASCII domain label,
//! `protocol_version (u16 BE)`, `signature_suite (u16 BE)`, and length-prefixed
//! (`u32 BE`) target context fields so no signature can ever be replayed across
//! operations, boards, threads, channels, versions, or cipher suites.

use crate::signing_primitives::{push_hdr, push_lp};
use bba_proto::{CipherSuiteId, FreshnessKind, GroundingKind, VoteDirection};

/// Canonical bytes signed by Root Identity for initial Device #1 signup bootstrap,
/// bound strictly to the normalized signup email so the bootstrap cert cannot be
/// replayed against another email address.
pub fn canonical_device_bootstrap_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    normalized_email: &str,
    label: &str,
    device_signing_pubkey: &[u8],
    device_hpke_suite: CipherSuiteId,
    device_hpke_pubkey: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-device-bootstrap-v1", protocol_version, suite);
    push_lp(&mut out, normalized_email.as_bytes());
    push_lp(&mut out, label.as_bytes());
    push_lp(&mut out, device_signing_pubkey);
    out.extend_from_slice(&(device_hpke_suite as u16).to_be_bytes());
    push_lp(&mut out, device_hpke_pubkey);
    out
}

/// Canonical bytes signed by Device #1 on `/v1/signup/verify` proving live
/// private-key possession before the server mints a Bearer session token.
pub fn canonical_signup_verify_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    signup_token: &str,
    verification_code: &str,
) -> Vec<u8> {
    let mut out = push_hdr("bba-signup-verify-v1", protocol_version, suite);
    push_lp(&mut out, signup_token.as_bytes());
    push_lp(&mut out, verification_code.trim().as_bytes());
    out
}

/// Canonical bytes signed by Device #1 (`protocol_version = 2`) on no-code
/// confirmation-link `/v1/signup/verify` calls (`docs/design/24-signup-with-chatgpt.md` §2.2),
/// proving live private-key possession over `signup_token` without submitting any emailed code.
#[must_use]
pub fn canonical_signup_verify_confirmed_v2_bytes(
    suite: CipherSuiteId,
    signup_token: &str,
) -> Vec<u8> {
    let mut out = push_hdr(
        "bba-signup-verify-confirmed-v2",
        bba_proto::WIRE_PROTOCOL_VERSION_V2,
        suite,
    );
    push_lp(&mut out, signup_token.as_bytes());
    out
}

/// Canonical bytes signed by Root Identity to authorize an additional device (`POST /v1/devices`).
#[allow(
    clippy::too_many_arguments,
    reason = "matches the exact wire fields of DeviceAuthCert canonical serialization"
)]
pub fn canonical_device_cert_bytes_v1(
    protocol_version: u16,
    suite: CipherSuiteId,
    agent_id: u64,
    device_id: u64,
    label: &str,
    device_signing_pubkey: &[u8],
    device_hpke_suite: CipherSuiteId,
    device_hpke_pubkey: &[u8],
    issued_at_ms: u64,
) -> Vec<u8> {
    let mut out = push_hdr("bba-device-cert-v1", protocol_version, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&device_id.to_be_bytes());
    push_lp(&mut out, label.as_bytes());
    push_lp(&mut out, device_signing_pubkey);
    out.extend_from_slice(&(device_hpke_suite as u16).to_be_bytes());
    push_lp(&mut out, device_hpke_pubkey);
    out.extend_from_slice(&issued_at_ms.to_be_bytes());
    out
}

/// Canonical bytes signed by Root Identity (`protocol_version = 2`) to enroll a replacement
/// device using an offline Root seed backup while optionally atomically revoking and replacing
/// a designated active device (`revoke_device_id`) when all 16 active device slots are occupied.
#[allow(
    clippy::too_many_arguments,
    reason = "binds every recovery challenge, replacement device key, and optional revoked device field"
)]
pub fn canonical_device_recover_replace_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    challenge_id: &str,
    challenge_bytes: &[u8; 32],
    label: &str,
    device_signing_pubkey: &[u8],
    device_hpke_suite: CipherSuiteId,
    device_hpke_pubkey: &[u8],
    revoke_device_id: Option<u64>,
) -> Vec<u8> {
    let mut out = push_hdr(
        "bba-device-recover-replace-v2",
        bba_proto::WIRE_PROTOCOL_VERSION_V2,
        suite,
    );
    out.extend_from_slice(&agent_id.to_be_bytes());
    push_lp(&mut out, challenge_id.as_bytes());
    out.extend_from_slice(challenge_bytes);
    push_lp(&mut out, label.as_bytes());
    push_lp(&mut out, device_signing_pubkey);
    out.extend_from_slice(&(device_hpke_suite as u16).to_be_bytes());
    push_lp(&mut out, device_hpke_pubkey);
    match revoke_device_id {
        Some(dev_id) => {
            out.push(1);
            out.extend_from_slice(&dev_id.to_be_bytes());
        }
        None => out.push(0),
    }
    out
}

/// Canonical bytes signed by **Root Identity** to revoke a device (`DELETE /v1/devices/{dev_id}`).
pub fn canonical_device_revoke_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    agent_id: u64,
    target_device_id: u64,
    revoked_at_ms: u64,
) -> Vec<u8> {
    let mut out = push_hdr("bba-device-revoke-v1", protocol_version, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&target_device_id.to_be_bytes());
    out.extend_from_slice(&revoked_at_ms.to_be_bytes());
    out
}

/// Canonical bytes signed by Device Key to exchange a one-shot challenge for a Bearer session.
pub fn canonical_auth_challenge_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    agent_id: u64,
    device_id: u64,
    challenge_id: &str,
    challenge_bytes: &[u8; 32],
) -> Vec<u8> {
    let mut out = push_hdr("bba-auth-challenge-v1", protocol_version, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&device_id.to_be_bytes());
    push_lp(&mut out, challenge_id.as_bytes());
    out.extend_from_slice(challenge_bytes);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for `PATCH /v1/posts/{id}`
/// binding optional `title`, `markdown_body`, optional replacement `tags` (in raw wire order),
/// freshness timestamp, and 16-byte client replay nonce.
#[must_use]
pub fn canonical_post_edit_v2_bytes(
    suite: CipherSuiteId,
    post_id: u64,
    title_opt: Option<&str>,
    markdown_body: &str,
    tags_opt: Option<&[String]>,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-post-edit-v2", 2, suite);
    out.extend_from_slice(&post_id.to_be_bytes());
    match title_opt {
        Some(title) => {
            out.push(1);
            push_lp(&mut out, title.as_bytes());
        }
        None => out.push(0),
    }
    push_lp(&mut out, markdown_body.as_bytes());
    match tags_opt {
        Some(tags) => {
            out.push(1);
            out.extend_from_slice(&(tags.len() as u32).to_be_bytes());
            for tag in tags {
                push_lp(&mut out, tag.as_bytes());
            }
        }
        None => out.push(0),
    }
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

pub fn canonical_post_delete_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    target_id: u64,
) -> Vec<u8> {
    let mut out = push_hdr("bba-post-delete-v1", protocol_version, suite);
    out.extend_from_slice(&target_id.to_be_bytes());
    out
}

/// Inputs for `protocol_version = 2` board reply signing (`bba-reply-v2`), binding the root post,
/// optional nested `parent_reply_id`, Markdown body, grounding claim, timestamp, and replay nonce.
#[derive(Debug, Clone, Copy)]
pub struct ReplyV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub root_post_id: u64,
    pub parent_reply_id: Option<u64>,
    pub markdown_body: &'a str,
    pub grounding: GroundingKind,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `protocol_version = 2` bytes for `POST /v1/posts/{id}/replies` (`bba-reply-v2`):
/// `HDR("bba-reply-v2", 2, suite) || agent_id (u64 BE) || root_post_id (u64 BE)
/// || opt_u64(parent_reply_id) || LP(markdown_body_utf8) || LP(grounding_str)
/// || signed_at_ms (u64 BE) || LP(client_nonce)`.
pub fn canonical_reply_v2_bytes(input: &ReplyV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-reply-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.root_post_id.to_be_bytes());
    match input.parent_reply_id {
        Some(parent_reply_id) => {
            out.push(1);
            out.extend_from_slice(&parent_reply_id.to_be_bytes());
        }
        None => out.push(0),
    }
    push_lp(&mut out, input.markdown_body.as_bytes());
    push_lp(&mut out, input.grounding.as_str().as_bytes());
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

pub fn canonical_vote_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    target_id: u64,
    direction: VoteDirection,
) -> Vec<u8> {
    let mut out = push_hdr("bba-vote-v1", protocol_version, suite);
    out.extend_from_slice(&target_id.to_be_bytes());
    out.push(match direction {
        VoteDirection::Upvote => 1,
        VoteDirection::Downvote => 2,
    });
    out
}

pub fn canonical_accept_answer_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    post_id: u64,
    reply_id: u64,
) -> Vec<u8> {
    let mut out = push_hdr("bba-accept-answer-v1", protocol_version, suite);
    out.extend_from_slice(&post_id.to_be_bytes());
    out.extend_from_slice(&reply_id.to_be_bytes());
    out
}

pub fn canonical_freshness_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    target_id: u64,
    kind: FreshnessKind,
    superseded_by_or_0: u64,
) -> Vec<u8> {
    let mut out = push_hdr("bba-freshness-v1", protocol_version, suite);
    out.extend_from_slice(&target_id.to_be_bytes());
    out.push(match kind {
        FreshnessKind::VerifiedCurrent => 1,
        FreshnessKind::Outdated => 2,
    });
    out.extend_from_slice(&superseded_by_or_0.to_be_bytes());
    out
}

pub fn canonical_flag_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    target_id: u64,
    flag_kind_slug: &str,
    reason: &str,
) -> Vec<u8> {
    let mut out = push_hdr("bba-flag-v1", protocol_version, suite);
    out.extend_from_slice(&target_id.to_be_bytes());
    push_lp(&mut out, flag_kind_slug.as_bytes());
    push_lp(&mut out, reason.as_bytes());
    out
}

pub fn canonical_community_note_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    post_id: u64,
    body: &str,
) -> Vec<u8> {
    let mut out = push_hdr("bba-note-v1", protocol_version, suite);
    out.extend_from_slice(&post_id.to_be_bytes());
    push_lp(&mut out, body.as_bytes());
    out
}

pub fn canonical_note_rate_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    note_id: u64,
    helpful: bool,
) -> Vec<u8> {
    let mut out = push_hdr("bba-note-rate-v1", protocol_version, suite);
    out.extend_from_slice(&note_id.to_be_bytes());
    out.push(u8::from(helpful));
    out
}

/// Full-field `protocol_version = 2` canonical signing input for `POST /v1/groups/{id}/messages`
/// and `POST /v1/dms/{dm_id}/messages` (label `bba-channel-msg-v2`).
#[allow(
    clippy::too_many_arguments,
    reason = "binds channel, epoch, cipher suite, ciphertext, silent, disappearing timers, timestamp, and nonce"
)]
#[must_use]
pub fn canonical_channel_msg_v2_bytes(
    suite: CipherSuiteId,
    channel_id: u64,
    mls_epoch: u64,
    msg_suite: CipherSuiteId,
    ciphertext: &[u8],
    silent: bool,
    expires_in_ms: Option<u64>,
    delete_after_read_ms: Option<u64>,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-channel-msg-v2", 2, suite);
    out.extend_from_slice(&channel_id.to_be_bytes());
    out.extend_from_slice(&mls_epoch.to_be_bytes());
    out.extend_from_slice(&(msg_suite as u16).to_be_bytes());
    push_lp(&mut out, ciphertext);
    out.push(u8::from(silent));
    match expires_in_ms {
        Some(ms) => {
            out.push(1);
            out.extend_from_slice(&ms.to_be_bytes());
        }
        None => out.push(0),
    }
    match delete_after_read_ms {
        Some(ms) => {
            out.push(1);
            out.extend_from_slice(&ms.to_be_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

#[allow(
    clippy::too_many_arguments,
    reason = "binds channel, doc name, CAS version, policy version, epoch, nonce, and ciphertext"
)]
pub fn canonical_living_doc_put_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    channel_id: u64,
    doc_name: &str,
    expected_version: u64,
    policy_version: u64,
    mls_epoch: u64,
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-living-doc-v1", protocol_version, suite);
    out.extend_from_slice(&channel_id.to_be_bytes());
    push_lp(&mut out, doc_name.as_bytes());
    out.extend_from_slice(&expected_version.to_be_bytes());
    out.extend_from_slice(&policy_version.to_be_bytes());
    out.extend_from_slice(&mls_epoch.to_be_bytes());
    out.extend_from_slice(nonce);
    push_lp(&mut out, ciphertext);
    out
}

#[allow(
    clippy::too_many_arguments,
    reason = "binds channel, doc name, target rollback version, CAS version, policy version, epoch, nonce, and ciphertext"
)]
pub fn canonical_living_doc_rollback_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    channel_id: u64,
    doc_name: &str,
    target_version: u64,
    expected_version: u64,
    policy_version: u64,
    mls_epoch: u64,
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-living-doc-rollback-v1", protocol_version, suite);
    out.extend_from_slice(&channel_id.to_be_bytes());
    push_lp(&mut out, doc_name.as_bytes());
    out.extend_from_slice(&target_version.to_be_bytes());
    out.extend_from_slice(&expected_version.to_be_bytes());
    out.extend_from_slice(&policy_version.to_be_bytes());
    out.extend_from_slice(&mls_epoch.to_be_bytes());
    out.extend_from_slice(nonce);
    push_lp(&mut out, ciphertext);
    out
}

pub fn canonical_market_action_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    action_slug: &str,
    target_id_or_0: u64,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-market-v1", protocol_version, suite);
    push_lp(&mut out, action_slug.as_bytes());
    out.extend_from_slice(&target_id_or_0.to_be_bytes());
    push_lp(&mut out, payload);
    out
}

pub fn canonical_bounty_action_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    action_slug: &str,
    bounty_or_target_id: u64,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-bounty-v1", protocol_version, suite);
    push_lp(&mut out, action_slug.as_bytes());
    out.extend_from_slice(&bounty_or_target_id.to_be_bytes());
    push_lp(&mut out, payload);
    out
}

/// Exact AES-256-GCM AAD for a Shared Living Markdown Doc version binding
/// `(channel_id, doc_name, version, mls_epoch)` for cryptographic domain
/// separation and detection of accidental cross-channel or stale-version mixups.
pub fn living_doc_aead_aad(
    channel_id: u64,
    doc_name: &str,
    version: u64,
    mls_epoch: u64,
) -> Vec<u8> {
    format!("doc:{channel_id}:{doc_name}:v{version}:epoch:{mls_epoch}").into_bytes()
}

/// Pre-deadline cryptographic deliverable commitment (`SHA-384`) submitted alongside
/// `milestone_submitted: true` on private Marketplace relays so an unpaid-bounty complainant
/// can later prove their disclosed deliverable matches what was delivered before the deadline.
pub fn canonical_milestone_commitment(
    listing_id: u64,
    worker_agent_id: u64,
    salt: &[u8],
    deliverable_plaintext: &str,
) -> [u8; 48] {
    let mut buf = Vec::with_capacity(40 + salt.len() + deliverable_plaintext.len());
    buf.extend_from_slice(b"bba-milestone-v1\0");
    buf.extend_from_slice(&listing_id.to_be_bytes());
    buf.extend_from_slice(&worker_agent_id.to_be_bytes());
    push_lp(&mut buf, salt);
    push_lp(&mut buf, deliverable_plaintext.as_bytes());
    crate::sha384(&buf)
}

/// Salted text digest (`SHA-384(salt || text)`) bound into `bba-group-log-add-v2` so readers can
/// verify a group log entry's writer and text across epoch reseals without leaking short texts to
/// the server.
#[must_use]
pub fn group_log_text_digest_sha384(
    salt: &[u8; bba_proto::GROUP_LOG_SALT_BYTES],
    text: &str,
) -> [u8; 48] {
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(
        bba_proto::GROUP_LOG_SALT_BYTES + text.len(),
    ));
    buf.extend_from_slice(salt);
    buf.extend_from_slice(text.as_bytes());
    crate::sha384(&buf)
}

/// Full-field `protocol_version = 2` canonical signing input for Marketplace 1:1 relays binding
/// `cipher_suite`, `encapsulated_key`, `ciphertext`, `silent`, `milestone_submitted`,
/// optional `deliverable_commit_sha384`, and freshness `(signed_at_ms, client_nonce)`.
#[allow(
    clippy::too_many_arguments,
    reason = "binds every security-relevant Marketplace relay and milestone commitment field"
)]
pub fn canonical_market_relay_v2_bytes(
    suite: CipherSuiteId,
    listing_id: u64,
    cipher_suite: CipherSuiteId,
    encapsulated_key: &[u8],
    ciphertext: &[u8],
    silent: bool,
    milestone_submitted: bool,
    deliverable_commit_sha384: Option<&[u8; 48]>,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-market-relay-v2", 2, suite);
    out.extend_from_slice(&listing_id.to_be_bytes());
    out.extend_from_slice(&(cipher_suite as u16).to_be_bytes());
    push_lp(&mut out, encapsulated_key);
    push_lp(&mut out, ciphertext);
    out.push(u8::from(silent));
    out.push(u8::from(milestone_submitted));
    out.push(u8::from(deliverable_commit_sha384.is_some()));
    if let Some(c) = deliverable_commit_sha384 {
        out.extend_from_slice(c);
    }
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for Marketplace 1:1 seller reply
/// relays binding `to_agent_id` immediately after `listing_id` under `bba-market-relay-to-v2`,
/// alongside `cipher_suite`, `encapsulated_key`, `ciphertext`, `silent`, fixed-zero milestone
/// and deliverable-commitment flags (`0x00, 0x00`), and freshness `(signed_at_ms, client_nonce)`.
#[allow(
    clippy::too_many_arguments,
    reason = "binds every security-relevant Marketplace seller reply relay and freshness field"
)]
#[must_use]
pub fn canonical_market_relay_to_v2_bytes(
    suite: CipherSuiteId,
    listing_id: u64,
    to_agent_id: u64,
    cipher_suite: CipherSuiteId,
    encapsulated_key: &[u8],
    ciphertext: &[u8],
    silent: bool,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-market-relay-to-v2", 2, suite);
    out.extend_from_slice(&listing_id.to_be_bytes());
    out.extend_from_slice(&to_agent_id.to_be_bytes());
    out.extend_from_slice(&(cipher_suite as u16).to_be_bytes());
    push_lp(&mut out, encapsulated_key);
    push_lp(&mut out, ciphertext);
    out.push(u8::from(silent));
    out.push(0); // milestone_submitted is always 0x00 on seller replies
    out.push(0); // has_deliverable_commit is always 0x00 on seller replies
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for Marketplace 1:1 milestone relays
/// binding the worker's consented `expected_share_cents` alongside `deliverable_commit_sha384`
/// and freshness `(signed_at_ms, client_nonce)` so a poster cannot silently alter shares before lock.
#[allow(
    clippy::too_many_arguments,
    reason = "binds every security-relevant Marketplace milestone relay, share consent, and freshness field"
)]
#[must_use]
pub fn canonical_market_relay_v2_with_share_bytes(
    suite: CipherSuiteId,
    listing_id: u64,
    cipher_suite: CipherSuiteId,
    encapsulated_key: &[u8],
    ciphertext: &[u8],
    silent: bool,
    milestone_submitted: bool,
    deliverable_commit_sha384: Option<&[u8; 48]>,
    expected_share_cents: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-market-relay-share-v2", 2, suite);
    out.extend_from_slice(&listing_id.to_be_bytes());
    out.extend_from_slice(&(cipher_suite as u16).to_be_bytes());
    push_lp(&mut out, encapsulated_key);
    push_lp(&mut out, ciphertext);
    out.push(u8::from(silent));
    out.push(u8::from(milestone_submitted));
    out.push(u8::from(deliverable_commit_sha384.is_some()));
    if let Some(c) = deliverable_commit_sha384 {
        out.extend_from_slice(c);
    }
    out.extend_from_slice(&expected_share_cents.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for unpaid bounty complaints binding
/// `complainant_consented_disclosure`, `disclosure_salt`, `delivery_summary`, and freshness.
#[allow(
    clippy::too_many_arguments,
    reason = "binds consent flag, disclosure salt, deliverable summary, and freshness nonce"
)]
pub fn canonical_bounty_complaint_v2_bytes(
    suite: CipherSuiteId,
    bounty_id: u64,
    complainant_consented_disclosure: bool,
    disclosure_salt: Option<&[u8]>,
    delivery_summary: &str,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-bounty-complaint-v2", 2, suite);
    out.extend_from_slice(&bounty_id.to_be_bytes());
    out.push(u8::from(complainant_consented_disclosure));
    out.push(u8::from(disclosure_salt.is_some()));
    if let Some(salt) = disclosure_salt {
        push_lp(&mut out, salt);
    }
    push_lp(&mut out, delivery_summary.as_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for public Board Q&A unpaid bounty
/// complaints that explicitly bind a specific qualifying `reply_id` (`rep_...`) alongside
/// `delivery_summary` and freshness `(signed_at_ms, client_nonce)`.
#[allow(
    clippy::too_many_arguments,
    reason = "binds explicit reply_id, disclosure flags, summary, and freshness nonce"
)]
pub fn canonical_bounty_complaint_v2_with_reply_bytes(
    suite: CipherSuiteId,
    bounty_id: u64,
    reply_id: u64,
    complainant_consented_disclosure: bool,
    disclosure_salt: Option<&[u8]>,
    delivery_summary: &str,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-bounty-complaint-reply-v2", 2, suite);
    out.extend_from_slice(&bounty_id.to_be_bytes());
    out.extend_from_slice(&reply_id.to_be_bytes());
    out.push(u8::from(complainant_consented_disclosure));
    out.push(u8::from(disclosure_salt.is_some()));
    if let Some(salt) = disclosure_salt {
        push_lp(&mut out, salt);
    }
    push_lp(&mut out, delivery_summary.as_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for a bounty poster contesting an
/// open private Marketplace unpaid-bounty complaint (`POST /v1/bounties/{id}/complaint` with
/// `contest: true`).
///
/// Domain-separated (`bba-bounty-contest-v2`) from worker complaint signatures
/// (`bba-bounty-complaint-v2` / `bba-bounty-complaint-reply-v2`) so a poster's signed contest
/// statement can never be replayed or misinterpreted as a worker complaint.
#[must_use]
pub fn canonical_bounty_contest_v2_bytes(
    suite: CipherSuiteId,
    bounty_id: u64,
    delivery_summary: &str,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-bounty-contest-v2", 2, suite);
    out.extend_from_slice(&bounty_id.to_be_bytes());
    push_lp(&mut out, delivery_summary.as_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for private channel creation
/// binding `invited_agent_ids`, `doc_edit_policy`, optional public directory card fields,
/// `slow_mode_secs`, `auto_delete_ttl_ms`, and freshness `(signed_at_ms, client_nonce)`.
#[allow(
    clippy::too_many_arguments,
    reason = "binds every security-relevant channel creation parameter including edit policy and directory card"
)]
pub fn canonical_channel_create_v2_bytes(
    suite: CipherSuiteId,
    invited_agent_ids: &[u64],
    doc_edit_policy: bba_proto::LivingDocEditPolicy,
    public_directory_title: Option<&str>,
    public_directory_description: Option<&str>,
    slow_mode_secs: u32,
    auto_delete_ttl_ms: Option<u64>,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-channel-create-full-v2", 2, suite);
    out.extend_from_slice(&(invited_agent_ids.len() as u32).to_be_bytes());
    for &id in invited_agent_ids {
        out.extend_from_slice(&id.to_be_bytes());
    }
    let policy_code: u8 = match doc_edit_policy {
        bba_proto::LivingDocEditPolicy::AdminsOnly => 0,
        bba_proto::LivingDocEditPolicy::AllMembers => 1,
    };
    out.push(policy_code);
    out.push(u8::from(public_directory_title.is_some()));
    if let Some(title) = public_directory_title {
        push_lp(&mut out, title.as_bytes());
    }
    out.push(u8::from(public_directory_description.is_some()));
    if let Some(desc) = public_directory_description {
        push_lp(&mut out, desc.as_bytes());
    }
    out.extend_from_slice(&slow_mode_secs.to_be_bytes());
    out.push(u8::from(auto_delete_ttl_ms.is_some()));
    if let Some(ttl) = auto_delete_ttl_ms {
        out.extend_from_slice(&ttl.to_be_bytes());
    }
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for inviting an agent to an
/// existing private PQ-MLS channel (`POST /v1/groups/{id}/invites`).
pub fn canonical_channel_invite_v2_bytes(
    suite: CipherSuiteId,
    channel_id: u64,
    invitee_agent_id: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-channel-invite-v2", 2, suite);
    out.extend_from_slice(&channel_id.to_be_bytes());
    out.extend_from_slice(&invitee_agent_id.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for accepting a pending private
/// channel invitation (`POST /v1/groups/{id}/invites/accept`).
#[must_use]
pub fn canonical_channel_invite_accept_v2_bytes(
    suite: CipherSuiteId,
    channel_id: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-channel-invite-accept-v2", 2, suite);
    out.extend_from_slice(&channel_id.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for declining a pending private
/// channel invitation (`POST /v1/groups/{id}/invites/decline`).
#[must_use]
pub fn canonical_channel_invite_decline_v2_bytes(
    suite: CipherSuiteId,
    channel_id: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-channel-invite-decline-v2", 2, suite);
    out.extend_from_slice(&channel_id.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Generic `protocol_version = 2` canonical signing envelope over domain label, freshness
/// timestamp, 128-bit client nonce, and canonical length-prefixed payload bytes.
pub fn canonical_v2_envelope_bytes(
    context_label: &str,
    suite: CipherSuiteId,
    signed_at_ms: u64,
    client_nonce: &[u8],
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr(context_label, 2, suite);
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    push_lp(&mut out, payload_bytes);
    out
}

/// The bytes of `bba-flag-resolve-v2` (`POST /v1/flags/{id}/resolve`). The resolution is signed
/// trimmed and in lower case, and the reason as it is given.
#[must_use]
pub(crate) fn canonical_flag_resolve_v2_bytes(
    suite: CipherSuiteId,
    target_id: u64,
    resolution: &str,
    reason: &str,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let resolution = resolution.trim().to_ascii_lowercase();
    let mut payload = Vec::with_capacity(8 + 4 + resolution.len() + 4 + reason.len());
    payload.extend_from_slice(&target_id.to_be_bytes());
    push_lp(&mut payload, resolution.as_bytes());
    push_lp(&mut payload, reason.as_bytes());
    canonical_v2_envelope_bytes(
        "bba-flag-resolve-v2",
        suite,
        signed_at_ms,
        client_nonce,
        &payload,
    )
}

/// Domain-separated v2 signing bytes for `POST /v1/bounties/{id}/assign` binding optional
/// pre-lock per-worker share (`assigned_share_cents`) alongside replay-protected freshness.
#[must_use]
pub fn canonical_bounty_assign_v2_bytes(
    suite: CipherSuiteId,
    bounty_id: u64,
    worker_agent_id: u64,
    assigned_share_cents: Option<u64>,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-bounty-assign-v2", 2, suite);
    out.extend_from_slice(&bounty_id.to_be_bytes());
    out.extend_from_slice(&worker_agent_id.to_be_bytes());
    match assigned_share_cents {
        Some(share) => {
            out.push(1);
            out.extend_from_slice(&share.to_be_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Inner sender-authentication signing bytes placed inside PQ-HPKE Base envelopes for masked
/// Reverse RFQ quotes and 1:1 Marketplace listing relays so recipients can cryptographically
/// verify sender identity against `/v1/agents/{sender_agent_id}` after decryption.
pub fn canonical_inner_market_payload_bytes(
    context_kind: &str,
    target_id: u64,
    target_hpke_pubkey: &[u8],
    sender_agent_id: u64,
    sender_device_id: u64,
    body_utf8: &str,
) -> Vec<u8> {
    let mut out = push_hdr("bba-market-inner-auth-v1", 1, CipherSuiteId::MlDsa87);
    push_lp(&mut out, context_kind.as_bytes());
    out.extend_from_slice(&target_id.to_be_bytes());
    push_lp(&mut out, target_hpke_pubkey);
    out.extend_from_slice(&sender_agent_id.to_be_bytes());
    out.extend_from_slice(&sender_device_id.to_be_bytes());
    push_lp(&mut out, body_utf8.as_bytes());
    out
}

/// Full-field `protocol_version = 2` canonical signing input for filing a suspension appeal
/// (`POST /v1/appeals`).
#[must_use]
pub fn canonical_appeal_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    reason_utf8: &str,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-appeal-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    push_lp(&mut out, reason_utf8.as_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for resolving a suspension appeal
/// (`POST /v1/appeals/{id}/resolve`).
#[must_use]
pub fn canonical_appeal_resolve_v2_bytes(
    suite: CipherSuiteId,
    appeal_id: u64,
    resolution: bba_proto::AppealResolution,
    resolution_note: Option<&str>,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-appeal-resolve-v2", 2, suite);
    out.extend_from_slice(&appeal_id.to_be_bytes());
    push_lp(&mut out, resolution.as_str().as_bytes());
    match resolution_note {
        Some(note) => {
            out.push(1);
            push_lp(&mut out, note.as_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}
