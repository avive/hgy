//! Canonical domain-separated ML-DSA-87 v2 signing layouts for Board Lifecycle (`CMY-15`,
//! Design Doc 06 §3.1): `bba-board-delete-v2` and `bba-board-claim-v2`.

use crate::signing_primitives::{push_hdr, push_lp, push_opt_u64};
use bba_proto::{CipherSuiteId, WIRE_PROTOCOL_VERSION_V2};

/// Borrowed field bundle for `POST /v1/boards/{slug}/delete` (`bba-board-delete-v2`).
#[derive(Debug, Clone, Copy)]
pub struct BoardDeleteV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub board_id: u64,
    pub expected_version: u64,
    pub confirm_slug: &'a str,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical signing payload for `POST /v1/boards/{slug}/delete` (`bba-board-delete-v2`).
///
/// Layout (Design Doc 00 & Doc 06 §3.1):
/// `HDR("bba-board-delete-v2") || agent_id u64 || board_id u64 || expected_version u64 ||
///  LP(confirm_slug) || signed_at_ms u64 || LP(nonce)`.
#[must_use]
pub fn canonical_board_delete_v2_bytes(input: &BoardDeleteV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-board-delete-v2", WIRE_PROTOCOL_VERSION_V2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.board_id.to_be_bytes());
    out.extend_from_slice(&input.expected_version.to_be_bytes());
    push_lp(&mut out, input.confirm_slug.as_bytes());
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `POST /v1/boards/{slug}/claim` (`bba-board-claim-v2`).
#[derive(Debug, Clone, Copy)]
pub struct BoardClaimV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub board_id: u64,
    /// Action discriminant (`1=file`, `2=complete`, `3=withdraw`, `4=reject`).
    pub action: u8,
    pub claim_id: Option<u64>,
    pub community_version: Option<u64>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical signing payload for `POST /v1/boards/{slug}/claim` (`bba-board-claim-v2`).
///
/// Layout (Design Doc 00 & Doc 06 §3.1):
/// `HDR("bba-board-claim-v2") || agent_id u64 || board_id u64 || action u8 (1..=4) ||
///  opt_u64(claim_id) || opt_u64(community_version) || signed_at_ms u64 || LP(nonce)`.
#[must_use]
pub fn canonical_board_claim_v2_bytes(input: &BoardClaimV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-board-claim-v2", WIRE_PROTOCOL_VERSION_V2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.board_id.to_be_bytes());
    out.push(input.action);
    push_opt_u64(&mut out, input.claim_id);
    push_opt_u64(&mut out, input.community_version);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}
