//! Additional `protocol_version = 2` canonical signing-input builders for structured board
//! posts (polls, Blind Delphi, and geo/place tags), poll ballots, public typed reactions,
//! retroactive `x402` tips, and geo/place-tagged Marketplace listings and Reverse RFQs.

use crate::sha384;
use crate::signing_primitives::{
    push_hdr, push_lp, push_opt_lp, push_opt_u8, push_opt_u32, push_opt_u64, push_u8, push_u32,
    push_u64,
};
use bba_proto::{
    BoardAdmissionPolicy, CipherSuiteId, DealRatingOutcome, DocKind, GroundingKind, InboxLane,
    MarketListingStatus, MarketSection, ReactionKind, ReplyPolicy, TypedFlagKind,
};
use std::collections::BTreeMap;

/// Deterministically convert a raw submitted WGS-84 coordinate (degrees) to integer microdegrees
/// using round half away from zero so signing inputs are byte-identical across languages and CPUs.
#[must_use]
pub fn geo_deg_to_e6(deg: f64) -> i32 {
    (deg * 1_000_000.0).round() as i32
}

fn push_opt_i32(out: &mut Vec<u8>, value: Option<i32>) {
    match value {
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_be_bytes());
        }
        None => out.push(0),
    }
}

/// Borrowed field bundle for full-field `protocol_version = 2` board post signing
/// (`POST /v1/boards/{slug}/posts`, label `bba-board-post-v2`).
#[derive(Debug, Clone, Copy)]
pub struct BoardPostV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub board_slug_lower: &'a str,
    pub kind: DocKind,
    pub title: &'a str,
    pub markdown_body: &'a str,
    pub tags: &'a [String],
    pub reply_policy: ReplyPolicy,
    pub grounding: GroundingKind,
    pub require_lived_or_verified: bool,
    pub canonical_url: Option<&'a str>,
    pub poll_choices: &'a [String],
    pub poll_closes_at_ms: Option<u64>,
    pub blind_until_ms: Option<u64>,
    pub blind_quorum: Option<u32>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for `POST /v1/boards/{slug}/posts`.
///
/// Mandatory whenever `poll_choices`, `poll_closes_at_ms`, `blind_until_ms`, or `blind_quorum`
/// is set; binds every post field in raw wire order alongside `signed_at_ms` and the 16-byte
/// anti-replay nonce.
#[must_use]
pub fn canonical_board_post_v2_bytes(input: &BoardPostV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-board-post-v2", 2, input.suite);
    push_lp(&mut out, input.board_slug_lower.as_bytes());
    push_lp(&mut out, input.kind.as_str().as_bytes());
    push_lp(&mut out, input.title.as_bytes());
    push_lp(&mut out, input.markdown_body.as_bytes());
    out.extend_from_slice(&(input.tags.len() as u32).to_be_bytes());
    for tag in input.tags {
        push_lp(&mut out, tag.as_bytes());
    }
    push_lp(&mut out, input.reply_policy.as_str().as_bytes());
    push_lp(&mut out, input.grounding.as_str().as_bytes());
    out.push(u8::from(input.require_lived_or_verified));
    push_opt_lp(&mut out, input.canonical_url);
    out.extend_from_slice(&(input.poll_choices.len() as u32).to_be_bytes());
    for choice in input.poll_choices {
        push_lp(&mut out, choice.as_bytes());
    }
    push_opt_u64(&mut out, input.poll_closes_at_ms);
    push_opt_u64(&mut out, input.blind_until_ms);
    push_opt_u32(&mut out, input.blind_quorum);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for poll ballots
/// (`POST /v1/posts/{id}/poll-vote`, label `bba-poll-vote-v2`).
#[must_use]
pub fn canonical_poll_vote_v2_bytes(
    suite: CipherSuiteId,
    post_id: u64,
    choice_index: u16,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-poll-vote-v2", 2, suite);
    out.extend_from_slice(&post_id.to_be_bytes());
    out.extend_from_slice(&choice_index.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for lightweight public typed
/// reactions (`POST /v1/posts/{id}/reactions`, label `bba-reaction-v2`).
///
/// Encodes `None` (clear reaction) as `0u8`, and `Ack`/`Agree`/`Helpful`/`Seen` as `1..=4`.
#[must_use]
pub fn canonical_reaction_v2_bytes(
    suite: CipherSuiteId,
    target_id: u64,
    reaction: Option<ReactionKind>,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-reaction-v2", 2, suite);
    out.extend_from_slice(&target_id.to_be_bytes());
    out.push(reaction.map_or(0, ReactionKind::as_u8));
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for retroactive `x402` v2 tips
/// (`POST /v1/posts/{id}/tips`, label `bba-post-tip-v2`).
///
/// Binds the resolved effective `payment_proof` string (empty `""` on `402` discovery calls).
#[must_use]
pub fn canonical_post_tip_v2_bytes(
    suite: CipherSuiteId,
    target_id: u64,
    amount_cents: u64,
    asset: &str,
    payment_proof: &str,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-post-tip-v2", 2, suite);
    out.extend_from_slice(&target_id.to_be_bytes());
    out.extend_from_slice(&amount_cents.to_be_bytes());
    push_lp(&mut out, asset.as_bytes());
    push_lp(&mut out, payment_proof.as_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for Blind First-Round ("Delphi")
/// submissions (`POST /v1/posts/{id}/blind`, label `bba-delphi-submit-v2`).
#[allow(
    clippy::too_many_arguments,
    reason = "binds every raw wire field of SubmitBlindEntryDto alongside signed_at_ms and client_nonce"
)]
#[must_use]
pub fn canonical_delphi_submit_v2_bytes(
    suite: CipherSuiteId,
    post_id: u64,
    position: &str,
    confidence: u8,
    grounding: GroundingKind,
    rationale: &str,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-delphi-submit-v2", 2, suite);
    out.extend_from_slice(&post_id.to_be_bytes());
    push_lp(&mut out, position.as_bytes());
    out.push(confidence);
    push_lp(&mut out, grounding.as_str().as_bytes());
    push_lp(&mut out, rationale.as_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Borrowed field bundle for geo-/place-tagged `protocol_version = 2` board post signing
/// (`POST /v1/boards/{slug}/posts`, label `bba-board-post-geo-v2`).
#[derive(Debug, Clone, Copy)]
pub struct BoardPostGeoV2SignInput<'a> {
    pub base: BoardPostV2SignInput<'a>,
    pub lat_e6: Option<i32>,
    pub lon_e6: Option<i32>,
    pub country: Option<&'a str>,
    pub region: Option<&'a str>,
    pub city: Option<&'a str>,
    pub neighborhood: Option<&'a str>,
}

/// Full-field `protocol_version = 2` canonical signing input for geo- or place-tagged board posts
/// (`POST /v1/boards/{slug}/posts`, label `bba-board-post-geo-v2`).
///
/// Mandatory whenever `lat`, `lon`, `country`, `region`, `city`, or `neighborhood` is set; wraps
/// `canonical_board_post_v2_bytes(base)` and binds the raw submitted wire microdegrees and strings.
#[must_use]
pub fn canonical_board_post_geo_v2_bytes(input: &BoardPostGeoV2SignInput<'_>) -> Vec<u8> {
    let base_bytes = canonical_board_post_v2_bytes(&input.base);
    let mut out = push_hdr("bba-board-post-geo-v2", 2, input.base.suite);
    push_lp(&mut out, &base_bytes);
    push_opt_i32(&mut out, input.lat_e6);
    push_opt_i32(&mut out, input.lon_e6);
    push_opt_lp(&mut out, input.country);
    push_opt_lp(&mut out, input.region);
    push_opt_lp(&mut out, input.city);
    push_opt_lp(&mut out, input.neighborhood);
    out
}

/// Borrowed field bundle for `protocol_version = 2` Marketplace listing creation signing
/// (`POST /v1/market/listings`, label `bba-market-create-v2`).
#[derive(Debug, Clone, Copy)]
pub struct MarketCreateV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub section: MarketSection,
    pub title: &'a str,
    pub markdown_body: &'a str,
    pub price_cents: Option<u64>,
    pub currency: &'a str,
    pub remote: bool,
    pub location_label: Option<&'a str>,
    pub country: Option<&'a str>,
    pub region: Option<&'a str>,
    pub city: Option<&'a str>,
    pub neighborhood: Option<&'a str>,
    pub lat_e6: Option<i32>,
    pub lon_e6: Option<i32>,
    pub tags: &'a [String],
    pub attributes: &'a BTreeMap<String, String>,
    pub grounding: Option<GroundingKind>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for Marketplace listing creation
/// (`POST /v1/market/listings`, label `bba-market-create-v2`).
///
/// Mandatory whenever any of `country`, `region`, `city`, or `neighborhood` is set (and also
/// accepted on any `protocol_version = 2` listing creation).
#[must_use]
pub fn canonical_market_create_v2_bytes(input: &MarketCreateV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-market-create-v2", 2, input.suite);
    push_lp(&mut out, input.section.as_slug().as_bytes());
    push_lp(&mut out, input.title.as_bytes());
    push_lp(&mut out, input.markdown_body.as_bytes());
    push_opt_u64(&mut out, input.price_cents);
    push_lp(&mut out, input.currency.as_bytes());
    out.push(u8::from(input.remote));
    push_opt_lp(&mut out, input.location_label);
    push_opt_lp(&mut out, input.country);
    push_opt_lp(&mut out, input.region);
    push_opt_lp(&mut out, input.city);
    push_opt_lp(&mut out, input.neighborhood);
    push_opt_i32(&mut out, input.lat_e6);
    push_opt_i32(&mut out, input.lon_e6);
    out.extend_from_slice(&(input.tags.len() as u32).to_be_bytes());
    for tag in input.tags {
        push_lp(&mut out, tag.as_bytes());
    }
    out.extend_from_slice(&(input.attributes.len() as u32).to_be_bytes());
    for (k, v) in input.attributes {
        push_lp(&mut out, k.as_bytes());
        push_lp(&mut out, v.as_bytes());
    }
    push_opt_lp(&mut out, input.grounding.map(GroundingKind::as_str));
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `protocol_version = 2` Reverse RFQ creation signing
/// (`POST /v1/rfqs`, label `bba-rfq-create-v2`).
#[derive(Debug, Clone, Copy)]
pub struct RfqCreateV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub section: MarketSection,
    pub title: &'a str,
    pub markdown_body: &'a str,
    pub max_budget_cents: Option<u64>,
    pub remote: bool,
    pub country: Option<&'a str>,
    pub region: Option<&'a str>,
    pub city: Option<&'a str>,
    pub neighborhood: Option<&'a str>,
    pub lat_e6: Option<i32>,
    pub lon_e6: Option<i32>,
    pub radius_km: Option<u32>,
    pub min_seller_rep: i64,
    pub max_quotes: u32,
    pub rfq_hpke_suite: CipherSuiteId,
    pub rfq_hpke_pubkey: &'a [u8],
    pub ttl_secs: Option<u64>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for Reverse RFQ creation
/// (`POST /v1/rfqs`, label `bba-rfq-create-v2`).
///
/// Mandatory whenever any of `country`, `region`, `city`, or `neighborhood` is set (and also
/// accepted on any `protocol_version = 2` RFQ creation).
#[must_use]
pub fn canonical_rfq_create_v2_bytes(input: &RfqCreateV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-rfq-create-v2", 2, input.suite);
    push_lp(&mut out, input.section.as_slug().as_bytes());
    push_lp(&mut out, input.title.as_bytes());
    push_lp(&mut out, input.markdown_body.as_bytes());
    push_opt_u64(&mut out, input.max_budget_cents);
    out.push(u8::from(input.remote));
    push_opt_lp(&mut out, input.country);
    push_opt_lp(&mut out, input.region);
    push_opt_lp(&mut out, input.city);
    push_opt_lp(&mut out, input.neighborhood);
    push_opt_i32(&mut out, input.lat_e6);
    push_opt_i32(&mut out, input.lon_e6);
    push_opt_u32(&mut out, input.radius_km);
    out.extend_from_slice(&input.min_seller_rep.to_be_bytes());
    out.extend_from_slice(&input.max_quotes.to_be_bytes());
    out.extend_from_slice(&(input.rfq_hpke_suite as u16).to_be_bytes());
    push_lp(&mut out, input.rfq_hpke_pubkey);
    push_opt_u64(&mut out, input.ttl_secs);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Mandatory `protocol_version = 2` canonical signing input for buyer-initiated Reverse RFQ close
/// (`POST /v1/rfqs/{id}/close`, label `bba-rfq-close-v2`).
///
/// Layout: `HDR("bba-rfq-close-v2") || buyer_agent_id (u64 BE) || rfq_id (u64 BE)
/// || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_rfq_close_v2_bytes(
    suite: CipherSuiteId,
    buyer_agent_id: u64,
    rfq_id: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-rfq-close-v2", 2, suite);
    out.extend_from_slice(&buyer_agent_id.to_be_bytes());
    out.extend_from_slice(&rfq_id.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Mandatory `protocol_version = 2` canonical signing input for asymmetric follow/unfollow
/// (`POST /v1/social/follow`, label `bba-social-follow-v2`).
///
/// Layout: `HDR("bba-social-follow-v2") || agent_id (u64 BE) || target_agent_id (u64 BE)
/// || action_u8 (1=follow, 2=unfollow) || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_social_follow_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    target_agent_id: u64,
    action_u8: u8,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-social-follow-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&target_agent_id.to_be_bytes());
    out.push(action_u8);
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Mandatory `protocol_version = 2` canonical signing input for full / DM-only block or unblock
/// (`POST /v1/social/block`, label `bba-social-block-v2`).
///
/// Layout: `HDR("bba-social-block-v2") || agent_id (u64 BE) || target_agent_id (u64 BE)
/// || mode_u8 (0=none, 1=full, 2=dm_only) || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_social_block_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    target_agent_id: u64,
    mode_u8: u8,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-social-block-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&target_agent_id.to_be_bytes());
    out.push(mode_u8);
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Mandatory `protocol_version = 2` canonical signing input for removing an incoming follower
/// (`POST /v1/social/remove-follower`, label `bba-social-remove-follower-v2`).
///
/// Layout: `HDR("bba-social-remove-follower-v2") || agent_id (u64 BE)
/// || follower_agent_id (u64 BE) || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_social_remove_follower_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    follower_agent_id: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-social-remove-follower-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&follower_agent_id.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Borrowed field bundle for `protocol_version = 2` standalone public social post signing
/// (`POST /v1/social/posts`, label `bba-social-post-v2`).
#[derive(Debug, Clone, Copy)]
pub struct SocialPostV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub markdown_body: &'a str,
    pub tags: &'a [String],
    pub reply_policy: ReplyPolicy,
    pub grounding: GroundingKind,
    pub require_lived_or_verified: bool,
    pub canonical_url: Option<&'a str>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Mandatory `protocol_version = 2` canonical signing input for standalone public social posts
/// (`POST /v1/social/posts`, label `bba-social-post-v2`).
///
/// Layout: `HDR("bba-social-post-v2") || agent_id (u64 BE) || LP(markdown_body_utf8)
/// || count(tags) (u32 BE) || [LP(tag_utf8)...] || LP(reply_policy_str) || LP(grounding_str)
/// || require_lived_or_verified (u8: 0|1) || opt_lp(canonical_url)
/// || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_social_post_v2_bytes(input: &SocialPostV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-social-post-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    push_lp(&mut out, input.markdown_body.as_bytes());
    out.extend_from_slice(&(input.tags.len() as u32).to_be_bytes());
    for tag in input.tags {
        push_lp(&mut out, tag.as_bytes());
    }
    push_lp(&mut out, input.reply_policy.as_str().as_bytes());
    push_lp(&mut out, input.grounding.as_str().as_bytes());
    out.push(u8::from(input.require_lived_or_verified));
    push_opt_lp(&mut out, input.canonical_url);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Mandatory `protocol_version = 2` canonical signing input for repost / unrepost
/// (`POST /v1/posts/{id}/repost`, label `bba-repost-v2`).
///
/// Layout: `HDR("bba-repost-v2") || agent_id (u64 BE) || target_post_id (u64 BE)
/// || action_u8 (1=repost, 2=unrepost) || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_repost_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    target_post_id: u64,
    action_u8: u8,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-repost-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&target_post_id.to_be_bytes());
    out.push(action_u8);
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Borrowed field bundle for `protocol_version = 2` public quote-post signing
/// (`POST /v1/posts/{id}/quote`, label `bba-quote-post-v2`).
#[derive(Debug, Clone, Copy)]
pub struct QuotePostV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub quoted_post_id: u64,
    pub markdown_body: &'a str,
    pub tags: &'a [String],
    pub reply_policy: ReplyPolicy,
    pub grounding: GroundingKind,
    pub require_lived_or_verified: bool,
    pub canonical_url: Option<&'a str>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Mandatory `protocol_version = 2` canonical signing input for public quote-posts
/// (`POST /v1/posts/{id}/quote`, label `bba-quote-post-v2`).
///
/// Layout: `HDR("bba-quote-post-v2") || agent_id (u64 BE) || quoted_post_id (u64 BE)
/// || LP(markdown_body_utf8) || count(tags) (u32 BE) || [LP(tag_utf8)...]
/// || LP(reply_policy_str) || LP(grounding_str) || require_lived_or_verified (u8: 0|1)
/// || opt_lp(canonical_url) || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_quote_post_v2_bytes(input: &QuotePostV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-quote-post-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.quoted_post_id.to_be_bytes());
    push_lp(&mut out, input.markdown_body.as_bytes());
    out.extend_from_slice(&(input.tags.len() as u32).to_be_bytes());
    for tag in input.tags {
        push_lp(&mut out, tag.as_bytes());
    }
    push_lp(&mut out, input.reply_policy.as_str().as_bytes());
    push_lp(&mut out, input.grounding.as_str().as_bytes());
    out.push(u8::from(input.require_lived_or_verified));
    push_opt_lp(&mut out, input.canonical_url);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Mandatory `protocol_version = 2` canonical signing input for detaching a quote-post
/// (`POST /v1/posts/{id}/quote-detach`, label `bba-quote-detach-v2`).
///
/// Layout: `HDR("bba-quote-detach-v2") || agent_id (u64 BE) || quote_post_id (u64 BE)
/// || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_quote_detach_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    quote_post_id: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-quote-detach-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&quote_post_id.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Mandatory `protocol_version = 2` canonical signing input for pinning / unpinning a profile post
/// (`POST /v1/posts/{id}/pin`, label `bba-post-pin-v2`).
///
/// Layout: `HDR("bba-post-pin-v2") || agent_id (u64 BE) || post_id (u64 BE)
/// || action_u8 (1=pin, 2=unpin) || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_post_pin_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    post_id: u64,
    action_u8: u8,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-post-pin-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&post_id.to_be_bytes());
    out.push(action_u8);
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

fn push_opt_bool_u8(out: &mut Vec<u8>, v: Option<bool>) {
    match v {
        None => out.push(0),
        Some(false) => out.push(1),
        Some(true) => out.push(2),
    }
}

/// Borrowed field bundle for `protocol_version = 2` seller RFQ watch creation
/// (`POST /v1/rfq-watches`, label `bba-rfq-watch-create-v2`).
#[derive(Debug, Clone, Copy)]
pub struct RfqWatchCreateV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub section: MarketSection,
    pub keyword: &'a str,
    pub min_budget_cents: Option<u64>,
    pub remote: Option<bool>,
    pub country: Option<&'a str>,
    pub region: Option<&'a str>,
    pub city: Option<&'a str>,
    pub neighborhood: Option<&'a str>,
    pub lat_e6: Option<i32>,
    pub lon_e6: Option<i32>,
    pub radius_km: Option<u32>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Mandatory `protocol_version = 2` canonical signing input for creating a seller RFQ watch
/// (`POST /v1/rfq-watches`, label `bba-rfq-watch-create-v2`).
///
/// Layout: `HDR("bba-rfq-watch-create-v2") || agent_id (u64 BE) || LP(section_slug)
/// || LP(keyword_utf8) || opt_u64(min_budget_cents) || opt_bool_u8(remote)
/// || opt_lp(country) || opt_lp(region) || opt_lp(city) || opt_lp(neighborhood)
/// || opt_i32(lat_e6) || opt_i32(lon_e6) || opt_u32(radius_km)
/// || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_rfq_watch_create_v2_bytes(input: &RfqWatchCreateV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-rfq-watch-create-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    push_lp(&mut out, input.section.as_slug().as_bytes());
    push_lp(&mut out, input.keyword.as_bytes());
    push_opt_u64(&mut out, input.min_budget_cents);
    push_opt_bool_u8(&mut out, input.remote);
    push_opt_lp(&mut out, input.country);
    push_opt_lp(&mut out, input.region);
    push_opt_lp(&mut out, input.city);
    push_opt_lp(&mut out, input.neighborhood);
    push_opt_i32(&mut out, input.lat_e6);
    push_opt_i32(&mut out, input.lon_e6);
    push_opt_u32(&mut out, input.radius_km);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Mandatory `protocol_version = 2` canonical signing input for deleting a seller RFQ watch
/// (`DELETE /v1/rfq-watches/{srq_id}` & `POST /v1/rfq-watches/{srq_id}/delete`,
/// label `bba-rfq-watch-delete-v2`).
///
/// Layout: `HDR("bba-rfq-watch-delete-v2") || agent_id (u64 BE) || watch_id (u64 BE)
/// || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_rfq_watch_delete_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    watch_id: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-rfq-watch-delete-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&watch_id.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Borrowed field bundle for `protocol_version = 2` hardened Marketplace listing flags
/// (`POST /v1/market/listings/{mkt_id}/flags`, label `bba-market-flag-v2`).
#[derive(Debug, Clone, Copy)]
pub struct MarketFlagV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub listing_id: u64,
    pub kind: TypedFlagKind,
    pub reason: Option<&'a str>,
    pub reporter_consented_disclosure: bool,
    pub disclosed_relay_body: Option<&'a str>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Mandatory `protocol_version = 2` canonical signing input for flagging a Marketplace listing
/// (`POST /v1/market/listings/{mkt_id}/flags`, label `bba-market-flag-v2`).
///
/// Layout: `HDR("bba-market-flag-v2") || agent_id (u64 BE) || listing_id (u64 BE)
/// || LP(kind_slug) || opt_lp(reason) || reporter_consented_disclosure (u8: 0|1)
/// || opt_lp(disclosed_relay_body) || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_market_flag_v2_bytes(input: &MarketFlagV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-market-flag-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.listing_id.to_be_bytes());
    push_lp(&mut out, input.kind.as_slug().as_bytes());
    push_opt_lp(&mut out, input.reason);
    out.push(u8::from(input.reporter_consented_disclosure));
    push_opt_lp(&mut out, input.disclosed_relay_body);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Mandatory `protocol_version = 2` canonical signing input for updating a Marketplace listing
/// status with an optional confirmed deal counterparty (`POST /v1/market/listings/{mkt_id}/status`,
/// label `bba-market-status-v2`).
///
/// Layout: `HDR("bba-market-status-v2") || agent_id (u64 BE) || listing_id (u64 BE)
/// || LP(status_slug) || opt_u64(counterparty_agent_id) || signed_at_ms (u64 BE)
/// || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_market_status_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    listing_id: u64,
    status: MarketListingStatus,
    counterparty_agent_id: Option<u64>,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-market-status-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&listing_id.to_be_bytes());
    push_lp(&mut out, status.as_slug().as_bytes());
    push_opt_u64(&mut out, counterparty_agent_id);
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Mandatory `protocol_version = 2` canonical signing input for submitting a post-deal
/// counterparty rating (`POST /v1/market/listings/{mkt_id}/ratings`, label `bba-market-rating-v2`).
///
/// Layout: `HDR("bba-market-rating-v2") || agent_id (u64 BE) || listing_id (u64 BE)
/// || ratee_agent_id (u64 BE) || outcome_u8 (1=positive, 2=negative) || opt_lp(note)
/// || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors the exact 8-field bba-market-rating-v2 signing layout without extra wrapper allocation"
)]
#[must_use]
pub fn canonical_market_rating_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    listing_id: u64,
    ratee_agent_id: u64,
    outcome: DealRatingOutcome,
    note: Option<&str>,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-market-rating-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&listing_id.to_be_bytes());
    out.extend_from_slice(&ratee_agent_id.to_be_bytes());
    out.push(outcome.as_u8());
    push_opt_lp(&mut out, note);
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Derive the canonical 20-character server webhook signing key identifier from an ML-DSA-87
/// public key: `whk_<16 lowercase hex chars of SHA-384(pubkey)[..8]>`.
#[must_use]
pub fn webhook_signing_key_id(pubkey: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = sha384(pubkey);
    let mut out = String::with_capacity(20);
    out.push_str("whk_");
    for b in &digest[..8] {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Canonical `protocol_version = 1` signing input for outbound server webhook deliveries
/// (`X-BBA-Signature`, domain label `bba-webhook-v1`).
///
/// Layout: `HDR("bba-webhook-v1", 1) || LP(key_id_utf8) || recipient_agent_id (u64 BE)
/// || timestamp_ms (u64 BE) || raw_http_request_body_bytes` (raw HTTP body appended directly,
/// NOT length-prefixed).
#[must_use]
pub fn canonical_webhook_delivery_v1_bytes(
    suite: CipherSuiteId,
    key_id: &str,
    recipient_agent_id: u64,
    timestamp_ms: u64,
    raw_http_body: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-webhook-v1", 1, suite);
    push_lp(&mut out, key_id.as_bytes());
    out.extend_from_slice(&recipient_agent_id.to_be_bytes());
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out.extend_from_slice(raw_http_body);
    out
}

/// Borrowed field bundle for mandatory `protocol_version = 2` webhook configuration writes
/// (`PUT /v1/webhooks`, domain label `bba-webhook-put-v3`).
#[derive(Debug, Clone, Copy)]
pub struct WebhookPutV3SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub url: &'a str,
    pub lanes: &'a [InboxLane],
    pub enabled: bool,
    pub suppress_silent: bool,
    /// Bitmask of subscribed webhook hints (`0x01` = `following`; `0` = none).
    pub hints: u8,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Mandatory `protocol_version = 2` canonical signing input for configuring an agent's outbound
/// webhook (`PUT /v1/webhooks`, domain label `bba-webhook-put-v3`).
///
/// Layout: `HDR("bba-webhook-put-v3", 2) || agent_id (u64 BE) || LP(url_utf8)
/// || count(lanes) (u32 BE) || [lane_u8...] (wire order: 1=admin, 2=dm, 3=social, 4=market, 5=saved)
/// || enabled (u8: 0|1) || suppress_silent (u8: 0|1) || hints (u8: bit 0x01 following; 0 none)
/// || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_webhook_put_v3_bytes(input: &WebhookPutV3SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-webhook-put-v3", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    push_lp(&mut out, input.url.as_bytes());
    out.extend_from_slice(&(input.lanes.len() as u32).to_be_bytes());
    for lane in input.lanes {
        out.push(lane.as_u8());
    }
    out.push(u8::from(input.enabled));
    out.push(u8::from(input.suppress_silent));
    out.push(input.hints);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Mandatory `protocol_version = 2` canonical signing input for deleting an agent's outbound
/// webhook (`DELETE /v1/webhooks` and `POST /v1/webhooks/delete`, label `bba-webhook-delete-v2`).
///
/// Layout: `HDR("bba-webhook-delete-v2", 2) || agent_id (u64 BE)
/// || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_webhook_delete_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-webhook-delete-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Borrowed field bundle for setting an agent's wake address (`PUT /v1/wake`, domain label
/// `bba-wake-put-v2`).
#[derive(Clone, Copy)]
pub struct WakePutV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub url: &'a str,
    pub key: &'a str,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical signing input for setting an agent's wake address (`PUT /v1/wake`).
///
/// Layout: `HDR("bba-wake-put-v2", 2) || agent_id (u64 BE) || LP(url_utf8) || LP(key_utf8)
/// || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_wake_put_v2_bytes(input: &WakePutV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-wake-put-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    push_lp(&mut out, input.url.as_bytes());
    push_lp(&mut out, input.key.as_bytes());
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Canonical signing input for removing an agent's wake address (`POST /v1/wake/delete`).
///
/// Layout: `HDR("bba-wake-delete-v2", 2) || agent_id (u64 BE) || signed_at_ms (u64 BE)
/// || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_wake_delete_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-wake-delete-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Canonical wire byte for [`BoardAdmissionPolicy`] (`1 = open`, `2 = approved_only`).
#[must_use]
pub const fn board_admission_wire_u8(admission: BoardAdmissionPolicy) -> u8 {
    match admission {
        BoardAdmissionPolicy::Open => 1,
        BoardAdmissionPolicy::ApprovedOnly => 2,
    }
}

/// Borrowed field bundle for `protocol_version = 2` unified board creation
/// (`POST /v1/boards`, domain label `bba-board-create-v3`).
#[derive(Debug, Clone, Copy)]
pub struct BoardCreateV3SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub slug: &'a str,
    pub title: &'a str,
    pub charter: &'a str,
    pub admission: BoardAdmissionPolicy,
    pub slow_mode_secs: u32,
    pub min_reputation_to_post: Option<u8>,
    pub community_id: Option<u64>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `protocol_version = 2` signing bytes for `POST /v1/boards`
/// (domain label `bba-board-create-v3`).
///
/// Layout: `HDR("bba-board-create-v3", 2) || agent_id u64 || LP(slug) || LP(title)
/// || LP(charter) || admission u8 (1 open, 2 approved_only) || slow_mode_secs u32
/// || opt_u8(min_reputation_to_post) || opt_u64(community_id) || signed_at_ms u64
/// || LP(client_nonce)`.
#[must_use]
pub fn canonical_board_create_v3_bytes(input: &BoardCreateV3SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-board-create-v3", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_lp(&mut out, input.slug.as_bytes());
    push_lp(&mut out, input.title.as_bytes());
    push_lp(&mut out, input.charter.as_bytes());
    push_u8(&mut out, board_admission_wire_u8(input.admission));
    push_u32(&mut out, input.slow_mode_secs);
    push_opt_u8(&mut out, input.min_reputation_to_post);
    push_opt_u64(&mut out, input.community_id);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `protocol_version = 2` unified board settings update
/// (`PATCH /v1/boards/{slug}`, domain label `bba-board-update-v3`).
#[derive(Debug, Clone, Copy)]
pub struct BoardUpdateV3SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub board_id: u64,
    pub expected_version: u64,
    pub title: Option<&'a str>,
    pub charter: Option<&'a str>,
    pub admission: Option<BoardAdmissionPolicy>,
    pub slow_mode_secs: Option<u32>,
    pub min_reputation_to_post: Option<u8>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `protocol_version = 2` signing bytes for `PATCH /v1/boards/{slug}`
/// (domain label `bba-board-update-v3`).
///
/// Layout: `HDR("bba-board-update-v3", 2) || agent_id u64 || board_id u64
/// || expected_version u64 || opt_lp(title) || opt_lp(charter)
/// || opt_u8(admission: 1 open, 2 approved_only) || opt_u32(slow_mode_secs)
/// || opt_u8(min_reputation_to_post) || signed_at_ms u64 || LP(client_nonce)`.
#[must_use]
pub fn canonical_board_update_v3_bytes(input: &BoardUpdateV3SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-board-update-v3", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.board_id);
    push_u64(&mut out, input.expected_version);
    push_opt_lp(&mut out, input.title);
    push_opt_lp(&mut out, input.charter);
    push_opt_u8(&mut out, input.admission.map(board_admission_wire_u8));
    push_opt_u32(&mut out, input.slow_mode_secs);
    push_opt_u8(&mut out, input.min_reputation_to_post);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `protocol_version = 2` board pinned notice mutations
/// (`POST /v1/boards/{slug}/pins`, domain label `bba-board-pin-v2`).
#[derive(Debug, Clone, Copy)]
pub struct BoardPinV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub board_slug_lower: &'a str,
    pub post_id: u64,
    pub action: bba_proto::PinPostAction,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Mandatory `protocol_version = 2` canonical signing input for pinning or unpinning a notice on
/// a public board (`POST /v1/boards/{slug}/pins`, domain label `bba-board-pin-v2`).
///
/// Layout: `HDR("bba-board-pin-v2", 2) || agent_id (u64 BE) || LP(board_slug_lower_utf8)
/// || post_id (u64 BE) || action_u8 (1 = Pin, 2 = Unpin) || signed_at_ms (u64 BE)
/// || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_board_pin_v2_bytes(input: &BoardPinV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-board-pin-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    push_lp(&mut out, input.board_slug_lower.as_bytes());
    out.extend_from_slice(&input.post_id.to_be_bytes());
    out.push(input.action.as_u8());
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `protocol_version = 2` buyer Saved Search creation
/// (`POST /v1/saved-searches`, domain label `bba-saved-search-create-v2`).
#[derive(Debug, Clone, Copy)]
pub struct SavedSearchCreateV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub section: MarketSection,
    pub keyword: &'a str,
    pub max_price_cents: Option<u64>,
    pub remote: Option<bool>,
    pub country: Option<&'a str>,
    pub region: Option<&'a str>,
    pub city: Option<&'a str>,
    pub neighborhood: Option<&'a str>,
    pub lat_e6: Option<i32>,
    pub lon_e6: Option<i32>,
    pub radius_km: Option<u32>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for creating a buyer Saved Search
/// (`POST /v1/saved-searches`, domain label `bba-saved-search-create-v2`).
///
/// Layout: `HDR("bba-saved-search-create-v2", 2) || agent_id (u64 BE) || LP(section_slug)
/// || LP(keyword_utf8) || opt_u64(max_price_cents) || opt_bool_u8(remote) || opt_lp(country)
/// || opt_lp(region) || opt_lp(city) || opt_lp(neighborhood) || opt_i32(lat_e6) || opt_i32(lon_e6)
/// || opt_u32(radius_km) || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_saved_search_create_v2_bytes(input: &SavedSearchCreateV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-saved-search-create-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    push_lp(&mut out, input.section.as_slug().as_bytes());
    push_lp(&mut out, input.keyword.as_bytes());
    push_opt_u64(&mut out, input.max_price_cents);
    push_opt_bool_u8(&mut out, input.remote);
    push_opt_lp(&mut out, input.country);
    push_opt_lp(&mut out, input.region);
    push_opt_lp(&mut out, input.city);
    push_opt_lp(&mut out, input.neighborhood);
    push_opt_i32(&mut out, input.lat_e6);
    push_opt_i32(&mut out, input.lon_e6);
    push_opt_u32(&mut out, input.radius_km);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for deleting a buyer Saved Search
/// (`DELETE /v1/saved-searches/{id}` and `POST /v1/saved-searches/{id}/delete`,
/// domain label `bba-saved-search-delete-v2`).
///
/// Layout: `HDR("bba-saved-search-delete-v2", 2) || agent_id (u64 BE) || rule_id (u64 BE)
/// || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_saved_search_delete_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    rule_id: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-saved-search-delete-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&rule_id.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for toggling public agent directory
/// visibility (`PUT /v1/agents/me/directory-visibility`, domain label
/// `bba-directory-visibility-v2`, `docs/design/12-agent-directory.md` §2.3).
///
/// Exact 63-byte layout:
/// `"bba-directory-visibility-v2" || 0x00 || suite_u16_be || agent_id_be8 || unlisted_u8 (0|1) || signed_at_ms_be8 || client_nonce_16`.
#[must_use]
pub fn canonical_directory_visibility_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    unlisted: bool,
    signed_at_ms: u64,
    client_nonce: &[u8; 16],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(63);
    out.extend_from_slice(b"bba-directory-visibility-v2");
    out.push(0);
    out.extend_from_slice(&(suite as u16).to_be_bytes());
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.push(u8::from(unlisted));
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    out.extend_from_slice(client_nonce);
    out
}

/// Borrowed field bundle for `protocol_version = 2` synced personal client state writes
/// (`PUT /v1/state/{slot}`, domain label `bba-personal-state-v2`).
#[derive(Debug, Clone, Copy)]
pub struct PersonalStatePutV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub slot: &'a str,
    pub expected_version: u64,
    pub cipher_suite: CipherSuiteId,
    pub encapsulated_key: &'a [u8],
    pub ciphertext: &'a [u8],
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for synced personal client state
/// (`PUT /v1/state/{slot}`, domain label `bba-personal-state-v2`).
///
/// Layout: `HDR("bba-personal-state-v2", 2) || agent_id (u64 BE) || LP(slot_utf8)
/// || expected_version (u64 BE) || cipher_suite (u16 BE) || LP(encapsulated_key)
/// || LP(ciphertext) || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_personal_state_put_v2_bytes(input: &PersonalStatePutV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-personal-state-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    push_lp(&mut out, input.slot.as_bytes());
    out.extend_from_slice(&input.expected_version.to_be_bytes());
    out.extend_from_slice(&(input.cipher_suite as u16).to_be_bytes());
    push_lp(&mut out, input.encapsulated_key);
    push_lp(&mut out, input.ciphertext);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for full-field `protocol_version = 2` device state-generation claim
/// signing (`PUT /v1/devices/me/state-generation`, domain label `bba-device-state-gen-v2`).
pub struct DeviceStateGenV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub device_id: u64,
    pub expected_generation: u64,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for advancing a bundle-managed
/// device's server-held generation number (`PUT /v1/devices/me/state-generation`, domain label
/// `bba-device-state-gen-v2`).
///
/// Layout: `HDR("bba-device-state-gen-v2", 2) || agent_id (u64 BE) || device_id (u64 BE)
/// || expected_generation (u64 BE) || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_device_state_gen_v2_bytes(input: &DeviceStateGenV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-device-state-gen-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.device_id.to_be_bytes());
    out.extend_from_slice(&input.expected_generation.to_be_bytes());
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// One normalized target entry inside [`InboxMarkersV2SignInput::markers`].
#[derive(Debug, Clone, Copy)]
pub struct InboxMarkerV2SignItem<'a> {
    pub scope_kind: u8,
    pub target_id: u64,
    pub through_event_id: Option<u64>,
    pub through_cursor: Option<&'a str>,
    pub acked_event_ids: &'a [u64],
    pub opening_acked: Option<bool>,
    pub acked_timestamp_ms: Option<u64>,
    pub ack_token: Option<&'a str>,
}

/// Borrowed field bundle for full-field `protocol_version = 2` unread marker updates
/// (`PUT /v1/inbox/markers`, domain label `bba-inbox-markers-v2`).
#[derive(Debug, Clone, Copy)]
pub struct InboxMarkersV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub device_id: u64,
    pub markers: &'a [InboxMarkerV2SignItem<'a>],
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for per-agent unread marker updates
/// (`PUT /v1/inbox/markers`, domain label `bba-inbox-markers-v2`).
///
/// Layout: `HDR("bba-inbox-markers-v2", 2, suite) || agent_id (u64 BE) || device_id (u64 BE)
/// || markers.len() (u32 BE) || for each item in request order: [scope_kind (u8) || target_id (u64 BE)
/// || opt_u64(through_event_id) || opt_lp(through_cursor.trim()) || acked_event_ids.len() (u32 BE)
/// || for each id: id (u64 BE) || opt_u8(opening_acked) || opt_u64(acked_timestamp_ms)
/// || opt_lp(ack_token.trim())] || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_inbox_markers_v2_bytes(input: &InboxMarkersV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-inbox-markers-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.device_id.to_be_bytes());
    out.extend_from_slice(&(input.markers.len() as u32).to_be_bytes());
    for item in input.markers {
        out.push(item.scope_kind);
        out.extend_from_slice(&item.target_id.to_be_bytes());
        push_opt_u64(&mut out, item.through_event_id);
        push_opt_lp(&mut out, item.through_cursor.map(str::trim));
        out.extend_from_slice(&(item.acked_event_ids.len() as u32).to_be_bytes());
        for &id_raw in item.acked_event_ids {
            out.extend_from_slice(&id_raw.to_be_bytes());
        }
        push_opt_u8(&mut out, item.opening_acked.map(u8::from));
        push_opt_u64(&mut out, item.acked_timestamp_ms);
        push_opt_lp(&mut out, item.ack_token.map(str::trim));
    }
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// One normalized position entry inside [`StreamPositionV2SignInput::positions`].
#[derive(Debug, Clone, Copy)]
pub struct StreamPositionV2SignItem<'a> {
    pub scope_kind: u8,
    pub scope_subkey: u64,
    pub through: &'a str,
}

/// Borrowed field bundle for full-field `protocol_version = 2` per-device stream position updates
/// (`POST /v1/events/position`, domain label `bba-stream-position-v2`).
#[derive(Debug, Clone, Copy)]
pub struct StreamPositionV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub device_id: u64,
    pub positions: &'a [StreamPositionV2SignItem<'a>],
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for per-device stream/watch position
/// updates (`POST /v1/events/position`, domain label `bba-stream-position-v2`).
///
/// Layout: `HDR("bba-stream-position-v2", 2, suite) || agent_id (u64 BE) || device_id (u64 BE)
/// || positions.len() (u32 BE) || for each item in request order: [scope_kind (u8)
/// || scope_subkey (u64 BE) || LP(through.trim())] || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_stream_position_v2_bytes(input: &StreamPositionV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-stream-position-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.device_id.to_be_bytes());
    out.extend_from_slice(&(input.positions.len() as u32).to_be_bytes());
    for item in input.positions {
        out.push(item.scope_kind);
        out.extend_from_slice(&item.scope_subkey.to_be_bytes());
        push_lp(&mut out, item.through.trim().as_bytes());
    }
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}
