//! Wire serialization and default-value contract tests for Doc 02 §3 and Doc 04 §3.1–§3.6 DTOs:
//! `PostPageDto`, `PostPageItemDto`, `PublicRefDto`, `ReplyPageDto`, `PostSearchResponseDto`,
//! `PostsQuery`, `DirectoryPageDto`, `DirectoryEntryDto`, `DirectorySearchResponseDto`,
//! `DirectoryQuery`, `DirectorySearchQuery`, and `CommunityInsightsDto`.

use bba_proto::{
    CommunityInsightsDto, DirectoryEntryDto, DirectoryPageDto, DirectoryQuery,
    DirectorySearchQuery, DirectorySearchResponseDto, DocKind, GroundingKind, InsightsWindowDto,
    MedianRangeDto, PostPageDto, PostPageItemDto, PostSearchResponseDto, PostViewDto, PostsQuery,
    PublicRefDto, PublicRefSpaceDto, PublicRefViaDto, ReadMode, ReadTier, ReplyPageDto,
    ReplyPolicy,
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
    }
}

#[test]
fn post_page_reply_page_and_query_defaults_match_doc_02_and_doc_04_contracts() {
    let default_q = PostsQuery::default();
    assert_eq!(default_q.tier, ReadTier::Glance);
    assert_eq!(default_q.mode, ReadMode::Raw);
    assert!(default_q.scope.is_none());

    let parsed_empty: PostsQuery = serde_json::from_str("{}").expect("empty PostsQuery");
    assert_eq!(parsed_empty.tier, ReadTier::Glance);
    assert_eq!(parsed_empty.mode, ReadMode::Raw);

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
    };
    let search_val = serde_json::to_value(&search).expect("serialize PostSearchResponseDto");
    assert_eq!(
        search_val["items"].as_array().expect("items array").len(),
        1
    );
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

    let search = DirectorySearchResponseDto {
        items: vec![raw_entry],
    };
    let decoded_search: DirectorySearchResponseDto =
        serde_json::from_str(&serde_json::to_string(&search).expect("json"))
            .expect("round-trip DirectorySearchResponseDto");
    assert_eq!(decoded_search, search);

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
