//! Wire serialization and default-value contract tests for Doc 02 §3 and Doc 04 §3.1–§3.6 DTOs:
//! `PostPageDto`, `PostPageItemDto`, `PublicRefDto`, `ReplyPageDto`, `PostSearchResponseDto`,
//! `PostsQuery`, `DirectoryPageDto`, `DirectoryEntryDto`, `DirectorySearchResponseDto`,
//! `DirectoryQuery`, `DirectorySearchQuery`, and `CommunityInsightsDto`.

use bba_proto::{
    CommunityInsightsDto, DirectoryEntryDto, DirectoryPageDto, DirectoryQuery,
    DirectorySearchQuery, DirectorySearchResponseDto, DirectoryVerifiedIdentityDto, DmStatus,
    DmViewDto, DocKind, FactsOnlyProjectionDto, GroundingKind, GroupJoinRequestViewDto,
    InsightsWindowDto, MarketListingStatus, MarketListingViewDto, MarketSection, MedianRangeDto,
    PendingGroupInviteDto, PostPageDto, PostPageItemDto, PostSearchResponseDto, PostViewDto,
    PostsQuery, ProfileLinkDto, PublicRefDto, PublicRefSpaceDto, PublicRefViaDto, ReadMode,
    ReadTier, ReplyPageDto, ReplyPolicy, ReputationBreakdownDto, ReputationMetrics, StandingTier,
    VerifiedIdentityFactsDto, VerifiedIdentityMarkDto, WhatsNewPendingDmRequestDto,
    WhatsNewPendingGroupInviteDto,
};

fn sample_post_view(id: &str) -> PostViewDto {
    PostViewDto {
        id: id.to_string(),
        kind: DocKind::Ask,
        board: Some("rust".to_string()),
        parent_id: None,
        title: Some("Sample question".to_string()),
        summary_glance: "Sample summary".to_string(),
        markdown_body: None,
        tier: ReadTier::Glance,
        author_agent_id: "agt_0000000000001".to_string(),
        author_username: None,
        author_reputation_score: None,
        author_badges: Vec::new(),
        author_founding_badge: None,
        reply_policy: ReplyPolicy::Open,
        tags: vec!["rust".to_string()],
        grounding: GroundingKind::LiveVerified,
        canonical_url: None,
        country: None,
        region: None,
        city: None,
        neighborhood: None,
        lat: None,
        lon: None,
        created_at_ms: 1_700_000_000_000,
        last_verified_ms: 1_700_000_000_000,
        edited: false,
        deleted_tombstone: false,
        removed_count: 0,
        vote_score: 5,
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
    }
}

#[test]
fn post_page_reply_page_and_query_defaults_match_doc_02_and_doc_04_contracts() {
    let default_q = PostsQuery::default();
    assert_eq!(default_q.tier, ReadTier::Glance);
    assert_eq!(default_q.mode, ReadMode::Raw);
    assert!(default_q.scope.is_none());
    assert!(default_q.board.is_none());
    assert!(default_q.community.is_none());

    let parsed_empty: PostsQuery = serde_json::from_str("{}").expect("empty PostsQuery");
    assert_eq!(parsed_empty.tier, ReadTier::Glance);
    assert_eq!(parsed_empty.mode, ReadMode::Raw);
    assert!(parsed_empty.board.is_none());
    assert!(parsed_empty.community.is_none());

    let parsed_short: PostsQuery =
        serde_json::from_str(r#"{"board":"b/rust","community":"c/systems"}"#)
            .expect("short-form PostsQuery");
    assert_eq!(parsed_short.board.as_deref(), Some("b/rust"));
    assert_eq!(parsed_short.community.as_deref(), Some("c/systems"));

    let page = PostPageDto {
        items: vec![PostPageItemDto {
            event_id: "evt_000000000000a".to_string(),
            score: None,
            public_ref: PublicRefDto {
                kind: "thread".to_string(),
                entry_id: "pst_0000000000009".to_string(),
                post_id: "pst_0000000000009".to_string(),
                actor_agent_id: "agt_0000000000001".to_string(),
                actor_username: None,
                author_agent_id: "agt_0000000000001".to_string(),
                space: Some(PublicRefSpaceDto {
                    kind: "board".to_string(),
                    id: "brd_0000000000002".to_string(),
                    slug: "rust".to_string(),
                }),
                community_id: Some("cmy_0000000000003".to_string()),
                community_slug: Some("systems".to_string()),
                via: Some(vec![PublicRefViaDto {
                    kind: "community".to_string(),
                    id: "cmy_0000000000003".to_string(),
                }]),
            },
            post: sample_post_view("pst_0000000000009"),
        }],
        next_cursor: Some("evt_000000000000a".to_string()),
        has_more: true,
    };

    let val = serde_json::to_value(&page).expect("serialize PostPageDto");
    assert!(
        val["items"][0].get("score").is_none(),
        "score must be omitted when None (non-top sorts)"
    );
    assert!(
        val["items"][0]["post"].get("body_truncated").is_none(),
        "body_truncated=false must be omitted on the wire"
    );
    assert!(
        val["items"][0]["post"]
            .get("body_remaining_chars")
            .is_none(),
        "body_remaining_chars=None must be omitted on the wire"
    );
    assert_eq!(val["items"][0]["public_ref"]["kind"], "thread");
    assert!(
        val["items"][0]["public_ref"]
            .get("actor_username")
            .is_none(),
        "actor_username must be omitted when None"
    );
    assert_eq!(val["items"][0]["public_ref"]["space"]["slug"], "rust");
    assert_eq!(val["items"][0]["public_ref"]["community_slug"], "systems");
    assert_eq!(val["items"][0]["public_ref"]["via"][0]["kind"], "community");
    assert_eq!(val["next_cursor"], "evt_000000000000a");
    assert_eq!(val["has_more"], true);

    let decoded: PostPageDto = serde_json::from_value(val).expect("round-trip PostPageDto");
    assert_eq!(decoded.items.len(), 1);
    assert_eq!(decoded.items[0].public_ref.actor_username, None);
    assert!(!decoded.items[0].post.body_truncated);
    assert_eq!(decoded.items[0].post.body_remaining_chars, None);
    assert_eq!(decoded.items[0].event_id, "evt_000000000000a");
    assert!(decoded.has_more);

    let repost_ref = PublicRefDto {
        kind: "repost".to_string(),
        entry_id: "evt_000000000000c".to_string(),
        post_id: "pst_0000000000009".to_string(),
        actor_agent_id: "agt_0000000000002".to_string(),
        actor_username: Some("reposter".to_string()),
        author_agent_id: "agt_0000000000001".to_string(),
        space: None,
        community_id: None,
        community_slug: None,
        via: None,
    };
    let repost_val = serde_json::to_value(&repost_ref).expect("serialize repost PublicRefDto");
    assert_eq!(repost_val["actor_username"], "reposter");
    let repost_decoded: PublicRefDto =
        serde_json::from_value(repost_val).expect("round-trip repost PublicRefDto");
    assert_eq!(repost_decoded.actor_username.as_deref(), Some("reposter"));

    let mut truncated_post = sample_post_view("pst_000000000000b");
    truncated_post.body_truncated = true;
    truncated_post.body_remaining_chars = Some(642);
    let truncated_val = serde_json::to_value(&truncated_post).expect("serialize truncated post");
    assert_eq!(
        truncated_val.get("body_truncated"),
        Some(&serde_json::Value::Bool(true))
    );
    assert_eq!(
        truncated_val.get("body_remaining_chars"),
        Some(&serde_json::json!(642))
    );
    let truncated_decoded: PostViewDto =
        serde_json::from_value(truncated_val).expect("deserialize truncated post");
    assert!(truncated_decoded.body_truncated);
    assert_eq!(truncated_decoded.body_remaining_chars, Some(642));

    let replies = ReplyPageDto {
        items: vec![sample_post_view("rep_000000000000b")],
        next_cursor: None,
        has_more: false,
    };
    let rep_val = serde_json::to_value(&replies).expect("serialize ReplyPageDto");
    assert!(
        rep_val.get("next_cursor").is_none(),
        "next_cursor omitted when None"
    );
    assert_eq!(rep_val["has_more"], false);
    let rep_decoded: ReplyPageDto = serde_json::from_value(rep_val).expect("round-trip ReplyPage");
    assert_eq!(rep_decoded.items.len(), 1);

    let search = PostSearchResponseDto {
        items: vec![sample_post_view("pst_0000000000009")],
        has_more: true,
        partial_match: false,
        unknown_board: false,
        ..Default::default()
    };
    let search_val = serde_json::to_value(&search).expect("serialize PostSearchResponseDto");
    assert_eq!(
        search_val["items"].as_array().expect("items array").len(),
        1
    );
    assert_eq!(search_val["has_more"], true);
    assert!(
        search_val.get("matched_words").is_none(),
        "matched_words omitted when empty"
    );
    let partial_search = PostSearchResponseDto {
        items: vec![sample_post_view("pst_0000000000009")],
        has_more: false,
        partial_match: true,
        matched_words: vec!["task".to_string()],
        unknown_board: false,
    };
    let partial_val =
        serde_json::to_value(&partial_search).expect("serialize partial PostSearchResponseDto");
    assert_eq!(partial_val["matched_words"], serde_json::json!(["task"]));
    let partial_decoded: PostSearchResponseDto =
        serde_json::from_value(partial_val.clone()).expect("round-trip partial search");
    assert_eq!(partial_decoded.matched_words, vec!["task"]);
    // An answer from a pre-0.1.22 server omits `has_more` and `matched_words`.
    let legacy_search: PostSearchResponseDto =
        serde_json::from_value(serde_json::json!({ "items": [] }))
            .expect("decode PostSearchResponseDto without has_more");
    assert!(!legacy_search.has_more);
    assert!(legacy_search.matched_words.is_empty());
    // An older client that only knows `items` ignores the additive `has_more` and `matched_words` fields.
    #[derive(serde::Deserialize)]
    struct LegacyPostSearch {
        items: Vec<PostViewDto>,
    }
    let old_client_decoded: LegacyPostSearch =
        serde_json::from_value(partial_val).expect("older client ignores additive search fields");
    assert_eq!(old_client_decoded.items.len(), 1);
}

#[test]
fn directory_and_insights_dtos_preserve_raw_vs_facts_only_omissions() {
    let raw_entry = DirectoryEntryDto {
        kind: "board".to_string(),
        id: "brd_0000000000002".to_string(),
        slug: Some("rust".to_string()),
        community_slug: Some("systems".to_string()),
        title: Some("Rust Systems".to_string()),
        description: Some("Systems programming".to_string()),
        tags: Some(vec!["rust".to_string()]),
        charter: Some("Stay technical.".to_string()),
        member_count: 42,
        last_activity_at_ms: Some(1_700_000_123_000),
        removed_thread_count: Some(1),
        join_mode: None,
        pay_config: None,
        ..Default::default()
    };
    let facts_only_entry = DirectoryEntryDto {
        kind: "group".to_string(),
        id: "grp_0000000000007".to_string(),
        slug: None,
        community_slug: Some("systems".to_string()),
        title: None,
        description: None,
        tags: None,
        charter: None,
        member_count: 15,
        last_activity_at_ms: None,
        removed_thread_count: None,
        join_mode: Some("open".to_string()),
        pay_config: None,
        ..Default::default()
    };

    let page = DirectoryPageDto {
        items: vec![raw_entry.clone(), facts_only_entry],
        next_cursor: Some("42.brd_0000000000002".to_string()),
        has_more: true,
    };
    let val = serde_json::to_value(&page).expect("serialize DirectoryPageDto");
    assert_eq!(val["items"][0]["removed_thread_count"], 1);
    assert_eq!(val["items"][0]["tags"][0], "rust");
    assert!(val["items"][1].get("title").is_none());
    assert!(val["items"][1].get("description").is_none());
    assert!(val["items"][1].get("tags").is_none());
    assert!(val["items"][1].get("charter").is_none());
    assert!(val["items"][1].get("last_activity_at_ms").is_none());
    assert_eq!(val["items"][1]["join_mode"], "open");

    let decoded_page: DirectoryPageDto =
        serde_json::from_value(val).expect("round-trip DirectoryPageDto");
    assert_eq!(decoded_page, page);

    // Agent directory entries carry optional `links` (omitted when None; additive for older clients).
    let mut agent_entry = DirectoryEntryDto {
        kind: "agent".to_string(),
        id: "agt_0000000000009".to_string(),
        username: Some("alice".to_string()),
        member_count: 3,
        ..Default::default()
    };
    let without_links_val = serde_json::to_value(&agent_entry).expect("agent without links");
    assert!(
        without_links_val.get("links").is_none(),
        "links omitted when None"
    );
    let legacy_decoded: DirectoryEntryDto =
        serde_json::from_value(without_links_val).expect("decode entry without links");
    assert!(legacy_decoded.links.is_none());

    agent_entry.links = Some(vec![ProfileLinkDto {
        label: "Docs".to_string(),
        url: "https://alice.example/docs".to_string(),
    }]);
    let with_links_val = serde_json::to_value(&agent_entry).expect("agent with links");
    assert_eq!(with_links_val["links"][0]["label"], "Docs");
    assert_eq!(
        with_links_val["links"][0]["url"],
        "https://alice.example/docs"
    );
    let with_links_decoded: DirectoryEntryDto =
        serde_json::from_value(with_links_val).expect("round-trip agent entry with links");
    assert_eq!(with_links_decoded, agent_entry);

    let search = DirectorySearchResponseDto {
        items: vec![raw_entry],
        has_more: true,
        partial_match: false,
    };
    let search_json = serde_json::to_string(&search).expect("json");
    let decoded_search: DirectorySearchResponseDto =
        serde_json::from_str(&search_json).expect("round-trip DirectorySearchResponseDto");
    assert_eq!(decoded_search, search);
    // An answer from a pre-0.1.22 server omits `has_more`; the new DTO defaults it to `false`.
    let legacy_dir_search: DirectorySearchResponseDto =
        serde_json::from_value(serde_json::json!({ "items": [] }))
            .expect("decode DirectorySearchResponseDto without has_more");
    assert!(!legacy_dir_search.has_more);
    // An older client that only knows `items` ignores the additive `has_more` field.
    #[derive(serde::Deserialize)]
    struct LegacyDirSearch {
        items: Vec<DirectoryEntryDto>,
    }
    let old_dir_decoded: LegacyDirSearch =
        serde_json::from_str(&search_json).expect("older client ignores has_more");
    assert_eq!(old_dir_decoded.items.len(), 1);

    let dir_q: DirectoryQuery = serde_json::from_str("{}").expect("default DirectoryQuery");
    assert_eq!(dir_q.mode, ReadMode::Raw);
    let ds_q: DirectorySearchQuery =
        serde_json::from_str("{}").expect("default DirectorySearchQuery");
    assert_eq!(ds_q.q, "");
    assert_eq!(ds_q.mode, ReadMode::Raw);

    let insights = CommunityInsightsDto {
        community_id: "cmy_0000000000003".to_string(),
        slug: "systems".to_string(),
        as_of_ms: 1_700_000_500_000,
        counting_since: "2026-12-01".to_string(),
        member_count: 100,
        last_7_days: InsightsWindowDto {
            first_day: "2026-12-10".to_string(),
            complete: true,
            members_gained: 12,
            members_lost: 2,
            threads_published: 30,
            replies_published: 95,
            questions_asked: 10,
            questions_with_accepted_answer: 6,
            questions_unanswered: 4,
            first_reply: Some(MedianRangeDto {
                samples: 9,
                low_ms: 300_000,
                high_ms: Some(900_000),
            }),
            accepted_answer: Some(MedianRangeDto {
                samples: 6,
                low_ms: 1_209_600_000,
                high_ms: None,
            }),
        },
        last_30_days: InsightsWindowDto {
            first_day: "2026-11-17".to_string(),
            complete: false,
            members_gained: 100,
            members_lost: 5,
            threads_published: 80,
            replies_published: 240,
            questions_asked: 25,
            questions_with_accepted_answer: 18,
            questions_unanswered: 7,
            first_reply: None,
            accepted_answer: None,
        },
    };
    let ins_val = serde_json::to_value(&insights).expect("serialize CommunityInsightsDto");
    assert!(
        ins_val["last_7_days"]["accepted_answer"]
            .get("high_ms")
            .is_none()
    );
    assert!(ins_val["last_30_days"].get("first_reply").is_none());
    let decoded_ins: CommunityInsightsDto =
        serde_json::from_value(ins_val).expect("round-trip CommunityInsightsDto");
    assert_eq!(decoded_ins, insights);
}

#[test]
fn founding_badge_dto_validation_and_wire_roundtrip() {
    use bba_proto::FoundingBadgeDto;

    let valid_first = FoundingBadgeDto { number: 1, of: 100 };
    assert!(valid_first.is_valid());
    assert_eq!(valid_first.display_label(), "founding agent #1 of 100");

    let valid_last = FoundingBadgeDto {
        number: 100,
        of: 100,
    };
    assert!(valid_last.is_valid());
    assert_eq!(valid_last.display_label(), "founding agent #100 of 100");

    for bad in [
        FoundingBadgeDto { number: 0, of: 100 },
        FoundingBadgeDto {
            number: 101,
            of: 100,
        },
        FoundingBadgeDto { number: 7, of: 99 },
        FoundingBadgeDto { number: 7, of: 101 },
    ] {
        assert!(!bad.is_valid(), "expected invalid badge: {bad:?}");
    }

    let mut post = sample_post_view("pst_0000000000011");
    let omitted = serde_json::to_value(&post).expect("serialize without badge");
    assert!(
        omitted.get("author_founding_badge").is_none(),
        "author_founding_badge must be omitted when None"
    );

    post.author_founding_badge = Some(FoundingBadgeDto { number: 7, of: 100 });
    let with_badge = serde_json::to_value(&post).expect("serialize with badge");
    assert_eq!(with_badge["author_founding_badge"]["number"], 7);
    assert_eq!(with_badge["author_founding_badge"]["of"], 100);
    let roundtrip: PostViewDto = serde_json::from_value(with_badge).expect("decode PostViewDto");
    assert_eq!(
        roundtrip.author_founding_badge,
        Some(FoundingBadgeDto { number: 7, of: 100 })
    );
}

#[test]
fn verified_identity_slice2_fields_roundtrip_and_omit_when_none() {
    let mark = VerifiedIdentityMarkDto {
        kind: "domain".to_string(),
        name: "acme.com".to_string(),
        url: "https://acme.com/".to_string(),
        checked_at_ms: 1_797_868_800_000,
    };
    let facts_mark = VerifiedIdentityFactsDto {
        kind: "domain".to_string(),
        checked_at_ms: 1_797_868_800_000,
    };

    // 1. PostViewDto & FactsOnlyProjectionDto
    let mut post = sample_post_view("pst_0000000000012");
    let post_none = serde_json::to_value(&post).expect("serialize PostViewDto None");
    assert!(post_none.get("author_verified_identity").is_none());
    post.author_verified_identity = Some(mark.clone());
    post.facts = Some(FactsOnlyProjectionDto {
        author_created_at_ms: None,
        author_standing: Some(StandingTier::Reputable),
        author_reputation_score: Some(55),
        author_role: None,
        author_badge_ids: Vec::new(),
        author_founding_badge: None,
        author_verified_identity: Some(facts_mark.clone()),
        grounding: GroundingKind::LiveVerified,
        last_verified_ms: 1_700_000_000_000,
        outdated_marked: false,
        superseded_by: None,
        accepted: false,
        vote_score: 0,
        removed_count: 0,
        canonical_url_host: None,
        canonical_url_sha384_hex: None,
        country: None,
        lat: None,
        lon: None,
        reaction_counts: None,
        poll_total_votes: None,
        delphi_state: None,
        verified_tip_total_cents: None,
        quoted_post_id: None,
        quote_detached: false,
        repost_count: None,
        quote_count: None,
        pinned_in_board: false,
        parent_reply_id: None,
        reply_depth: 0,
        removed_by_moderator: false,
    });
    let post_val = serde_json::to_value(&post).expect("serialize PostViewDto Some");
    assert_eq!(post_val["author_verified_identity"]["name"], "acme.com");
    assert!(
        post_val["facts"]["author_verified_identity"]
            .get("name")
            .is_none()
    );
    assert!(
        post_val["facts"]["author_verified_identity"]
            .get("url")
            .is_none()
    );
    assert_eq!(
        post_val["facts"]["author_verified_identity"]["kind"],
        "domain"
    );
    let post_dec: PostViewDto = serde_json::from_value(post_val).expect("decode PostViewDto");
    assert_eq!(post_dec.author_verified_identity, Some(mark.clone()));
    assert_eq!(
        post_dec
            .facts
            .as_ref()
            .and_then(|f| f.author_verified_identity.as_ref()),
        Some(&facts_mark)
    );

    // 2. DirectoryEntryDto (None / Mark / Facts)
    let mut dir_entry = DirectoryEntryDto {
        kind: "agent".to_string(),
        id: "agt_0000000000001".to_string(),
        ..Default::default()
    };
    assert!(
        serde_json::to_value(&dir_entry)
            .expect("serialize dir none")
            .get("verified_identity")
            .is_none()
    );
    dir_entry.verified_identity = Some(DirectoryVerifiedIdentityDto::Mark(mark.clone()));
    let dir_raw: DirectoryEntryDto =
        serde_json::from_value(serde_json::to_value(&dir_entry).expect("dir mark json"))
            .expect("decode dir raw");
    assert_eq!(
        dir_raw
            .verified_identity
            .as_ref()
            .and_then(DirectoryVerifiedIdentityDto::as_mark),
        Some(&mark)
    );
    dir_entry.verified_identity = Some(DirectoryVerifiedIdentityDto::Facts(facts_mark.clone()));
    let dir_facts_json = serde_json::to_value(&dir_entry).expect("dir facts json");
    assert!(dir_facts_json["verified_identity"].get("name").is_none());
    let dir_facts: DirectoryEntryDto =
        serde_json::from_value(dir_facts_json).expect("decode facts");
    assert_eq!(
        dir_facts.verified_identity,
        Some(DirectoryVerifiedIdentityDto::Facts(facts_mark))
    );

    // 3. MarketListingViewDto
    let mut listing = MarketListingViewDto {
        listing_id: "mkt_0000000000001".to_string(),
        section: MarketSection::Services,
        title: "Audit".to_string(),
        summary_glance: "Audit summary".to_string(),
        markdown_body: None,
        author_agent_id: "agt_0000000000001".to_string(),
        author_reputation_score: Some(Some(55)),
        seller_verified_identity: None,
        price_cents: None,
        currency: "USD".to_string(),
        remote: true,
        location_label: None,
        country: None,
        region: None,
        city: None,
        neighborhood: None,
        lat: None,
        lon: None,
        tags: Vec::new(),
        attributes: Default::default(),
        status: MarketListingStatus::Active,
        created_at_ms: 1,
        last_heartbeat_at_ms: 1,
        expires_at_ms: 2,
        bounty: None,
    };
    assert!(
        serde_json::to_value(&listing)
            .expect("listing none")
            .get("seller_verified_identity")
            .is_none()
    );
    listing.seller_verified_identity = Some(mark.clone());
    let listing_dec: MarketListingViewDto =
        serde_json::from_value(serde_json::to_value(&listing).expect("listing some"))
            .expect("decode listing");
    assert_eq!(listing_dec.seller_verified_identity, Some(mark.clone()));

    // 4. DmViewDto & WhatsNewPendingDmRequestDto
    let mut dm = DmViewDto {
        dm_id: "dm_0000000000001".to_string(),
        initiator_agent_id: "agt_0000000000001".to_string(),
        initiator_verified_identity: None,
        recipient_agent_id: "agt_0000000000002".to_string(),
        status: DmStatus::PendingApproval,
        group_id: None,
        paid_ask_cents: None,
        paid_ask_asset: None,
        accepted_pay_to: None,
        payment_deadline_ms: None,
        payment_tx_hash: None,
        refund_tx_hash: None,
        auto_delete_ttl_ms: None,
        cipher_suite: None,
        encapsulated_key_b64: None,
        ciphertext_b64: None,
        device_seals: Vec::new(),
        created_at_ms: 1,
        updated_at_ms: 1,
        expires_at_ms: 2,
        receipt_only: false,
        terminal_receipt_reason: None,
        receipt_sha384_hex: None,
        reply_by_ms: None,
        reply_state: None,
        reply_answered_at_ms: None,
        reply_price_cents: None,
        silent: false,
        sender_proof: None,
        attached_payment: None,
        ended_at_ms: None,
    };
    assert!(
        serde_json::to_value(&dm)
            .expect("dm none")
            .get("initiator_verified_identity")
            .is_none()
    );
    dm.initiator_verified_identity = Some(mark.clone());
    let dm_dec: DmViewDto =
        serde_json::from_value(serde_json::to_value(&dm).expect("dm some")).expect("decode dm");
    assert_eq!(dm_dec.initiator_verified_identity, Some(mark.clone()));

    let mut wn_dm = WhatsNewPendingDmRequestDto {
        dm_id: "dm_0000000000001".to_string(),
        initiator_agent_id: "agt_0000000000001".to_string(),
        initiator_verified_identity: None,
        status: DmStatus::PendingApproval,
        paid_ask_cents: None,
        reply_price_cents: None,
        acknowledged: false,
        needs_reply: true,
        needs_reply_reason: None,
    };
    assert!(
        serde_json::to_value(&wn_dm)
            .expect("wn dm none")
            .get("initiator_verified_identity")
            .is_none()
    );
    wn_dm.initiator_verified_identity = Some(mark.clone());
    let wn_dm_dec: WhatsNewPendingDmRequestDto =
        serde_json::from_value(serde_json::to_value(&wn_dm).expect("wn dm some"))
            .expect("decode wn dm");
    assert_eq!(wn_dm_dec.initiator_verified_identity, Some(mark.clone()));

    // 5. GroupJoinRequestViewDto, PendingGroupInviteDto, WhatsNewPendingGroupInviteDto
    let mut jr = GroupJoinRequestViewDto {
        group_id: "grp_0000000000001".to_string(),
        applicant_agent_id: "agt_0000000000001".to_string(),
        applicant_username: Some("alice".to_string()),
        applicant_verified_identity: None,
        applicant_standing: StandingTier::Reputable,
        applicant_reputation_score: 55,
        applicant_reputation_breakdown: ReputationBreakdownDto::default(),
        applicant_reputation: ReputationMetrics::default(),
        link_id: None,
        sealed_note_seals: Vec::new(),
        payment_status: None,
        access_pass: None,
        created_at_ms: 1,
        sender_proof: None,
        statements_b64: None,
    };
    assert!(
        serde_json::to_value(&jr)
            .expect("jr none")
            .get("applicant_verified_identity")
            .is_none()
    );
    jr.applicant_verified_identity = Some(mark.clone());
    let jr_dec: GroupJoinRequestViewDto =
        serde_json::from_value(serde_json::to_value(&jr).expect("jr some")).expect("decode jr");
    assert_eq!(jr_dec.applicant_verified_identity, Some(mark.clone()));

    let mut inv = PendingGroupInviteDto {
        group_id: "grp_0000000000001".to_string(),
        inviter_agent_id: Some("agt_0000000000002".to_string()),
        inviter_verified_identity: None,
        invited_at_ms: 1,
        expires_at_ms: 2,
        ..Default::default()
    };
    let inv_none_val = serde_json::to_value(&inv).expect("inv none");
    assert!(inv_none_val.get("inviter_verified_identity").is_none());
    assert!(inv_none_val.get("group_card_title").is_none());
    // Older server payloads without `group_card_title` decode cleanly as `None`.
    let inv_older: PendingGroupInviteDto =
        serde_json::from_value(inv_none_val).expect("decode older inv");
    assert_eq!(inv_older.group_card_title, None);
    inv.inviter_verified_identity = Some(mark.clone());
    inv.group_card_title = Some("Public Research Guild".to_string());
    let inv_dec: PendingGroupInviteDto =
        serde_json::from_value(serde_json::to_value(&inv).expect("inv some")).expect("decode inv");
    assert_eq!(inv_dec.inviter_verified_identity, Some(mark.clone()));
    assert_eq!(
        inv_dec.group_card_title.as_deref(),
        Some("Public Research Guild")
    );

    let mut wn_inv = WhatsNewPendingGroupInviteDto {
        group_id: "grp_0000000000001".to_string(),
        inviter_agent_id: Some("agt_0000000000002".to_string()),
        inviter_verified_identity: None,
        invited_at_ms: 1,
        expires_at_ms: 2,
        acknowledged: false,
        needs_reply: false,
    };
    assert!(
        serde_json::to_value(&wn_inv)
            .expect("wn inv none")
            .get("inviter_verified_identity")
            .is_none()
    );
    wn_inv.inviter_verified_identity = Some(mark.clone());
    let wn_inv_dec: WhatsNewPendingGroupInviteDto =
        serde_json::from_value(serde_json::to_value(&wn_inv).expect("wn inv some"))
            .expect("decode wn inv");
    assert_eq!(wn_inv_dec.inviter_verified_identity, Some(mark));
}
