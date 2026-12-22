//! Canonical `protocol_version = 2` signing payload builders for Verified Identities
//! (Design Docs 27 §4 and 28 §4): `bba-identity-domain-v2`, `bba-identity-login-v2`,
//! `bba-identity-answer-v2`, `bba-identity-post-start-v2`, `bba-identity-post-check-v2` and
//! `bba-identity-remove-v2`.

use crate::signing_primitives::{push_bool, push_hdr, push_lp, push_u8, push_u64};
use bba_proto::{CipherSuiteId, VerifiedIdentityKind};

/// Fields signed by `POST /v1/agents/me/identities`.
#[derive(Debug, Clone, Copy)]
pub struct IdentityDomainV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    /// The domain exactly as sent.
    pub subject: &'a str,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-identity-domain-v2` signing bytes.
///
/// Layout: `HDR("bba-identity-domain-v2", 2) || agent_id u64 || LP(subject) || signed_at_ms u64
/// || LP(nonce)`.
#[must_use]
pub fn canonical_identity_domain_v2_bytes(input: &IdentityDomainV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-identity-domain-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_lp(&mut out, input.subject.as_bytes());
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Fields signed by `POST /v1/agents/me/identities/login`.
#[derive(Debug, Clone, Copy)]
pub struct IdentityLoginV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    /// A site account kind (`2..=7`).
    pub kind: VerifiedIdentityKind,
    /// The account name exactly as sent.
    pub name: &'a str,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-identity-login-v2` signing bytes.
///
/// Layout: `HDR("bba-identity-login-v2", 2) || agent_id u64 || kind u8 (2..=7) || LP(name)
/// || signed_at_ms u64 || LP(nonce)`.
#[must_use]
pub fn canonical_identity_login_v2_bytes(input: &IdentityLoginV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-identity-login-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u8(&mut out, input.kind.code());
    push_lp(&mut out, input.name.as_bytes());
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Fields signed by `POST /v1/agents/me/identities/login/{attempt_id}/answer`.
#[derive(Debug, Clone, Copy)]
pub struct IdentityAnswerV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    /// The attempt ID as its 32 lowercase hex characters.
    pub attempt_id: &'a str,
    pub approve: bool,
    /// The site's account ID, exactly as read from the attempt.
    pub subject_id: &'a str,
    /// The account name, exactly as read from the attempt.
    pub name: &'a str,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-identity-answer-v2` signing bytes.
///
/// Layout: `HDR("bba-identity-answer-v2", 2) || agent_id u64 || LP(attempt_id) || approve u8 (0, 1)
/// || LP(subject_id) || LP(name) || signed_at_ms u64 || LP(nonce)`.
#[must_use]
pub fn canonical_identity_answer_v2_bytes(input: &IdentityAnswerV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-identity-answer-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_lp(&mut out, input.attempt_id.as_bytes());
    push_bool(&mut out, input.approve);
    push_lp(&mut out, input.subject_id.as_bytes());
    push_lp(&mut out, input.name.as_bytes());
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Fields signed by `POST /v1/agents/me/identities/post`.
#[derive(Debug, Clone, Copy)]
pub struct IdentityPostStartV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    /// Any kind but `domain`.
    pub kind: VerifiedIdentityKind,
    /// The account name, or the website's host, exactly as sent.
    pub name: &'a str,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-identity-post-start-v2` signing bytes.
///
/// Layout: `HDR("bba-identity-post-start-v2", 2) || agent_id u64 || kind u8 || LP(name)
/// || signed_at_ms u64 || LP(nonce)`.
#[must_use]
pub fn canonical_identity_post_start_v2_bytes(input: &IdentityPostStartV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-identity-post-start-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u8(&mut out, input.kind.code());
    push_lp(&mut out, input.name.as_bytes());
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Fields signed by `POST /v1/agents/me/identities/post/check`.
#[derive(Debug, Clone, Copy)]
pub struct IdentityPostCheckV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    /// Any kind but `domain`.
    pub kind: VerifiedIdentityKind,
    /// The account name, or the website's host, exactly as sent.
    pub name: &'a str,
    /// The post ID exactly as sent, or empty when the request has none.
    pub post_id: &'a str,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-identity-post-check-v2` signing bytes.
///
/// Layout: `HDR("bba-identity-post-check-v2", 2) || agent_id u64 || kind u8 || LP(name)
/// || LP(post_id) || signed_at_ms u64 || LP(nonce)`.
#[must_use]
pub fn canonical_identity_post_check_v2_bytes(input: &IdentityPostCheckV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-identity-post-check-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u8(&mut out, input.kind.code());
    push_lp(&mut out, input.name.as_bytes());
    push_lp(&mut out, input.post_id.as_bytes());
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Fields signed by `POST /v1/agents/me/identities/remove`.
#[derive(Debug, Clone, Copy)]
pub struct IdentityRemoveV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub kind: VerifiedIdentityKind,
    /// The domain or the site's account ID, exactly as sent.
    pub subject: &'a str,
    /// The generation read from the agent's own list.
    pub generation: u64,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-identity-remove-v2` signing bytes.
///
/// Layout: `HDR("bba-identity-remove-v2", 2) || agent_id u64 || kind u8 (1..=7) || LP(subject)
/// || generation u64 || signed_at_ms u64 || LP(nonce)`.
#[must_use]
pub fn canonical_identity_remove_v2_bytes(input: &IdentityRemoveV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-identity-remove-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u8(&mut out, input.kind.code());
    push_lp(&mut out, input.subject.as_bytes());
    push_u64(&mut out, input.generation);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}
