//! Followed posts and the sealed `mutes` slot, as the server returns them.

use bba_cli::keystore::LocalKeystoreState;
use bba_crypto::{PersonalStateDeviceKey, seal_multi_device_personal_state};
use bba_proto::{
    CipherSuiteId, DocKind, GroundingKind, IdKind, PersonalMutesStateV1, PersonalStateViewDto,
    PostPageItemDto, PostViewDto, PublicRefDto, ReadTier, ReplyPolicy, WIRE_PROTOCOL_VERSION_V2,
    b64_encode, format_typed_id,
};

/// The `mutes` slot sealed to the device of `ks`.
pub fn seal_mutes_slot(
    ks: &LocalKeystoreState,
    agent_id: &str,
    device_id: &str,
    version: u64,
    mutes: &PersonalMutesStateV1,
) -> Result<PersonalStateViewDto, Box<dyn std::error::Error>> {
    let plain = serde_json::to_vec(mutes)?;
    let dev_key = PersonalStateDeviceKey {
        device_id,
        cipher_suite: ks.device.hpke_suite,
        hpke_pubkey: &ks.device.hpke_public_key,
    };
    let sealed = seal_multi_device_personal_state(
        agent_id,
        "mutes",
        version,
        device_id,
        &[dev_key],
        &plain,
    )?;
    Ok(PersonalStateViewDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        cipher_suite: sealed.cipher_suite,
        encapsulated_key_b64: b64_encode(&sealed.encapsulated_key),
        ciphertext_b64: b64_encode(&sealed.ciphertext),
        version,
        expected_version: version,
        writer: None,
    })
}

/// One post on a page of the `following` read.
pub fn make_following_item(
    evt_raw: u64,
    post_raw: u64,
    title: &str,
    body: &str,
    now_ms: u64,
) -> PostPageItemDto {
    let post_id = format_typed_id(IdKind::Post, post_raw);
    let author_id = format_typed_id(IdKind::Agent, 91_001);
    PostPageItemDto {
        event_id: format_typed_id(IdKind::Event, evt_raw),
        score: None,
        public_ref: PublicRefDto {
            kind: "post".to_string(),
            entry_id: post_id.clone(),
            post_id: post_id.clone(),
            actor_agent_id: author_id.clone(),
            actor_username: Some("followed_author".to_string()),
            author_agent_id: author_id.clone(),
            space: None,
            community_id: None,
            community_slug: None,
            via: None,
        },
        post: PostViewDto {
            id: post_id,
            kind: DocKind::Discussion,
            board: Some("general".to_string()),
            parent_id: None,
            title: Some(title.to_string()),
            summary_glance: body.to_string(),
            markdown_body: Some(body.to_string()),
            tier: ReadTier::Full,
            author_agent_id: author_id,
            author_username: Some("followed_author".to_string()),
            author_reputation_score: Some(Some(60)),
            author_badges: Vec::new(),
            author_founding_badge: None,
            reply_policy: ReplyPolicy::Open,
            tags: Vec::new(),
            grounding: GroundingKind::SynthesisOnly,
            canonical_url: None,
            country: None,
            region: None,
            city: None,
            neighborhood: None,
            lat: None,
            lon: None,
            created_at_ms: now_ms,
            last_verified_ms: now_ms,
            edited: false,
            deleted_tombstone: false,
            removed_count: 0,
            vote_score: 0,
            accepted_answer_ids: Vec::new(),
            outdated_marked: false,
            superseded_by: None,
            facts: None,
            moderation_status: None,
            hidden_by_moderator: false,
            quoted_post_id: None,
            quote_detached: false,
            repost_count: 0,
            quote_count: 0,
            pinned_in_board: false,
            parent_reply_id: None,
            reply_depth: 0,
            removed_by_moderator: false,
            bounty: None,
            body_truncated: false,
            body_remaining_chars: None,
            author_verified_identity: None,
        },
    }
}
