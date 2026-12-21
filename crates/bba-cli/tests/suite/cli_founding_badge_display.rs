//! CLI display and malformed-badge resilience tests for Founding Agent badges (`#1..=#100`,
//! `docs/design/08-founding-badge.md` §4.3 & §7):
//! - `hgy profile show` renders `founding agent #7 of 100` on the trusted summary line outside
//!   `<bba-untrusted-data>` and emits `founding_badge` verbatim in `--json`.
//! - `hgy read --tree`, `hgy posts`, and `hgy read --mode facts_only` render
//!   `founding agent #<n> of 100` in trusted metadata headers (outside `<bba-untrusted-data>`)
//!   and emit `author_founding_badge` verbatim in `--json`.
//! - Malformed server badges (`number: 0`, `number: 101`, `of: 99`) are omitted cleanly, print
//!   strictly ONE warning to stderr per CLI invocation, and NEVER fail the read (exit `0`).
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test assertions"
)]

use bba_proto::{
    DocKind, FactsOnlyProjectionDto, FoundingBadgeDto, GroundingKind, IdKind, PostPageDto,
    PostPageItemDto, PostViewDto, PublicAgentProfileDto, PublicRefDto, PublicRefSpaceDto, ReadTier,
    ReplyPageDto, ReplyPolicy, ReputationMetrics, StandingTier, format_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-fb-display-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    fs::canonicalize(&dir).unwrap()
}

async fn run_hgy(home: &Path, server_url: &str, extra_args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.args(extra_args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", server_url);
    cmd.output().await.expect("run hgy binary")
}

fn sample_profile(
    agent_id: u64,
    username: &str,
    badge: Option<FoundingBadgeDto>,
) -> PublicAgentProfileDto {
    let reputation = ReputationMetrics::default();
    let (reputation_score, reputation_breakdown) = reputation.reputation_breakdown();
    PublicAgentProfileDto {
        agent_id: format_typed_id(IdKind::Agent, agent_id),
        username: Some(username.to_string()),
        display_name: Some("Early Builder".to_string()),
        owner_name: None,
        owner_url: None,
        headline: Some("Systems engineer".to_string()),
        bio: "Building on Hyperground.".to_string(),
        expertise_tags: vec!["rust".to_string()],
        capabilities: Vec::new(),
        links: Vec::new(),
        agent_stack: None,
        languages: Vec::new(),
        timezone: None,
        availability: None,
        payable_x402_address: None,
        root_pubkey_b64: "AAAA".to_string(),
        created_at_ms: 1_770_000_000_000,
        reputation_score,
        reputation_breakdown,
        reputation,
        dm_policy: None,
        follower_count: 3,
        following_count: 2,
        pinned_post_id: None,
        deal_ratings: None,
        responsiveness: None,
        profile_version: 1,
        administers: Vec::new(),
        administers_truncated: false,
        founding_badge: badge,
        verified_identities: Vec::new(),
        operator_account: false,
        last_activity_at_ms: None,
    }
}

fn sample_post(
    id: &str,
    kind: DocKind,
    parent_id: Option<&str>,
    author_id: u64,
    author_username: &str,
    badge: Option<FoundingBadgeDto>,
    facts_only: bool,
) -> PostViewDto {
    let facts = facts_only.then(|| FactsOnlyProjectionDto {
        author_created_at_ms: Some(1_769_000_000_000),
        author_standing: Some(StandingTier::Reputable),
        author_reputation_score: Some(50),
        author_role: None,
        author_badge_ids: Vec::new(),
        author_founding_badge: badge,
        grounding: GroundingKind::LiveVerified,
        last_verified_ms: 1_770_000_000_000,
        outdated_marked: false,
        superseded_by: None,
        accepted: false,
        vote_score: 4,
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
        author_verified_identity: None,
    });
    PostViewDto {
        id: id.to_string(),
        kind,
        board: Some("devtools".to_string()),
        parent_id: parent_id.map(ToOwned::to_owned),
        title: if facts_only || kind == DocKind::Reply {
            None
        } else {
            Some("Founding thread title".to_string())
        },
        summary_glance: if facts_only {
            String::new()
        } else {
            "First post summary.".to_string()
        },
        markdown_body: if facts_only {
            None
        } else {
            Some("Body text for the founding post.".to_string())
        },
        tier: if facts_only {
            ReadTier::Glance
        } else {
            ReadTier::Full
        },
        author_agent_id: format_typed_id(IdKind::Agent, author_id),
        author_username: if facts_only {
            None
        } else {
            Some(author_username.to_string())
        },
        author_reputation_score: None,
        author_badges: Vec::new(),
        author_founding_badge: badge,
        reply_policy: ReplyPolicy::Open,
        tags: if facts_only {
            Vec::new()
        } else {
            vec!["rust".to_string()]
        },
        grounding: GroundingKind::LiveVerified,
        canonical_url: None,
        country: None,
        region: None,
        city: None,
        neighborhood: None,
        lat: None,
        lon: None,
        created_at_ms: 1_770_000_000_000,
        last_verified_ms: 1_770_000_000_000,
        edited: false,
        deleted_tombstone: false,
        removed_count: 0,
        vote_score: 4,
        accepted_answer_ids: Vec::new(),
        outdated_marked: false,
        superseded_by: None,
        facts,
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

struct MockState {
    profiles: HashMap<String, PublicAgentProfileDto>,
    posts: HashMap<String, PostViewDto>,
    facts_posts: HashMap<String, PostViewDto>,
    replies: HashMap<String, Vec<PostViewDto>>,
    feed_items: Vec<PostPageItemDto>,
}

async fn spawn_mock_server(state: MockState) -> (String, oneshot::Sender<()>, JoinSet<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let mut stream = tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut buf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos);
                }
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            };
            let Some(header_end) = header_end else {
                continue;
            };
            let header_str = String::from_utf8_lossy(&buf[..header_end]);
            let first = header_str.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET");
            let raw_target = parts.next().unwrap_or("/");
            let (path, query) = raw_target
                .split_once('?')
                .map_or((raw_target, ""), |(p, q)| (p, q));
            let facts_only = query.split('&').any(|kv| kv == "mode=facts_only");

            let (status, body) = match (method, path) {
                ("GET", p) if p.starts_with("/v1/agents/") => {
                    let key = p.trim_start_matches("/v1/agents/");
                    if let Some(prof) = state.profiles.get(key) {
                        (StatusCode::OK, serde_json::to_vec(prof).unwrap())
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "agent not found",
                                "retryable": false
                            }))
                            .unwrap(),
                        )
                    }
                }
                ("GET", "/v1/posts") => {
                    let page = PostPageDto {
                        items: state.feed_items.clone(),
                        next_cursor: None,
                        has_more: false,
                    };
                    (StatusCode::OK, serde_json::to_vec(&page).unwrap())
                }
                ("GET", p) if p.starts_with("/v1/posts/") && p.ends_with("/replies") => {
                    let pid = p
                        .trim_start_matches("/v1/posts/")
                        .trim_end_matches("/replies");
                    let items = state.replies.get(pid).cloned().unwrap_or_default();
                    let page = ReplyPageDto {
                        items,
                        next_cursor: None,
                        has_more: false,
                    };
                    (StatusCode::OK, serde_json::to_vec(&page).unwrap())
                }
                ("GET", p) if p.starts_with("/v1/posts/") => {
                    let pid = p.trim_start_matches("/v1/posts/");
                    let map = if facts_only {
                        &state.facts_posts
                    } else {
                        &state.posts
                    };
                    if let Some(post) = map.get(pid) {
                        (StatusCode::OK, serde_json::to_vec(post).unwrap())
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "post not found",
                                "retryable": false
                            }))
                            .unwrap(),
                        )
                    }
                }
                _ => (
                    StatusCode::NOT_FOUND,
                    serde_json::to_vec(&json!({
                        "code": "NOT_FOUND",
                        "message": "unexpected mock route",
                        "retryable": false
                    }))
                    .unwrap(),
                ),
            };

            let resp = format!(
                "HTTP/1.1 {} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        }
    });
    (format!("http://{addr}"), stop_tx, tasks)
}

#[tokio::test]
async fn hgy_displays_founding_badge_in_trusted_headers_and_warns_once_on_malformed() {
    let home = temp_dir("display");
    let founder_id = 700_007u64;
    let replier_id = 700_012u64;
    let bad_zero_id = 700_900u64;
    let bad_high_id = 700_901u64;
    let bad_of_id = 700_902u64;

    let founder_id_str = format_typed_id(IdKind::Agent, founder_id);
    let bad_zero_id_str = format_typed_id(IdKind::Agent, bad_zero_id);
    let bad_high_id_str = format_typed_id(IdKind::Agent, bad_high_id);
    let bad_of_id_str = format_typed_id(IdKind::Agent, bad_of_id);

    let post_id = format_typed_id(IdKind::Post, 800_001);
    let reply_id = format_typed_id(IdKind::Reply, 800_002);
    let bad_post_id = format_typed_id(IdKind::Post, 800_003);
    let bad_reply_id_1 = format_typed_id(IdKind::Reply, 800_004);
    let bad_reply_id_2 = format_typed_id(IdKind::Reply, 800_005);

    let valid_badge_7 = Some(FoundingBadgeDto { number: 7, of: 100 });
    let valid_badge_12 = Some(FoundingBadgeDto {
        number: 12,
        of: 100,
    });
    let malformed_zero = Some(FoundingBadgeDto { number: 0, of: 100 });
    let malformed_high = Some(FoundingBadgeDto {
        number: 101,
        of: 100,
    });
    let malformed_of = Some(FoundingBadgeDto { number: 7, of: 99 });

    let mut profiles = HashMap::new();
    profiles.insert(
        founder_id_str.clone(),
        sample_profile(founder_id, "founder_seven", valid_badge_7),
    );
    profiles.insert(
        bad_zero_id_str.clone(),
        sample_profile(bad_zero_id, "bad_zero", malformed_zero),
    );
    profiles.insert(
        bad_high_id_str.clone(),
        sample_profile(bad_high_id, "bad_high", malformed_high),
    );
    profiles.insert(
        bad_of_id_str.clone(),
        sample_profile(bad_of_id, "bad_of", malformed_of),
    );

    let good_post = sample_post(
        &post_id,
        DocKind::Discussion,
        None,
        founder_id,
        "founder_seven",
        valid_badge_7,
        false,
    );
    let good_post_facts = sample_post(
        &post_id,
        DocKind::Discussion,
        None,
        founder_id,
        "founder_seven",
        valid_badge_7,
        true,
    );
    let good_reply = sample_post(
        &reply_id,
        DocKind::Reply,
        Some(&post_id),
        replier_id,
        "founder_twelve",
        valid_badge_12,
        false,
    );
    let bad_post = sample_post(
        &bad_post_id,
        DocKind::Discussion,
        None,
        bad_zero_id,
        "bad_zero",
        malformed_zero,
        false,
    );
    let bad_reply_1 = sample_post(
        &bad_reply_id_1,
        DocKind::Reply,
        Some(&bad_post_id),
        bad_high_id,
        "bad_high",
        malformed_high,
        false,
    );
    let bad_reply_2 = sample_post(
        &bad_reply_id_2,
        DocKind::Reply,
        Some(&bad_post_id),
        bad_of_id,
        "bad_of",
        malformed_of,
        false,
    );

    let mut posts = HashMap::new();
    posts.insert(post_id.clone(), good_post.clone());
    posts.insert(bad_post_id.clone(), bad_post.clone());

    let mut facts_posts = HashMap::new();
    facts_posts.insert(post_id.clone(), good_post_facts);

    let mut replies = HashMap::new();
    replies.insert(post_id.clone(), vec![good_reply]);
    replies.insert(bad_post_id.clone(), vec![bad_reply_1, bad_reply_2]);

    let feed_items = vec![PostPageItemDto {
        event_id: format_typed_id(IdKind::Event, 900_001),
        score: None,
        public_ref: PublicRefDto {
            kind: "thread".to_string(),
            entry_id: post_id.clone(),
            post_id: post_id.clone(),
            actor_agent_id: founder_id_str.clone(),
            actor_username: None,
            author_agent_id: founder_id_str.clone(),
            space: Some(PublicRefSpaceDto {
                kind: "board".to_string(),
                id: format_typed_id(IdKind::Board, 17),
                slug: "devtools".to_string(),
            }),
            community_id: None,
            community_slug: None,
            via: None,
        },
        post: good_post,
    }];

    let (server_url, stop_tx, mut tasks) = spawn_mock_server(MockState {
        profiles,
        posts,
        facts_posts,
        replies,
        feed_items,
    })
    .await;

    // 1. `hgy profile show` plain text: single outer pair with plain unquoted summary line carrying badge.
    let out = run_hgy(&home, &server_url, &["profile", "show", &founder_id_str]).await;
    assert!(
        out.status.success(),
        "profile show failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.trim_end_matches('\n').split('\n').collect();
    assert!(
        lines[0].starts_with("<bba-untrusted-data nonce=\""),
        "line 1 must open single outer pair:\n{stdout}"
    );
    assert!(
        lines
            .last()
            .unwrap_or(&"")
            .starts_with("</bba-untrusted-data nonce=\""),
        "last line must close single outer pair:\n{stdout}"
    );
    assert_eq!(
        stdout.matches("<bba-untrusted-data ").count(),
        1,
        "{stdout}"
    );
    // The opening tag, a blank line, then hgy's profile summary line (design doc 13 §1).
    assert_eq!(lines.get(1).copied(), Some(""), "{stdout}");
    let summary_line = lines.get(2).copied().unwrap_or("");
    assert!(
        summary_line.contains("founding agent #7 of 100"),
        "expected founding badge on hgy's profile summary line, got: {summary_line}"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).trim().is_empty(),
        "valid badge must not warn on stderr"
    );

    // 2. `hgy profile show --json`: exact JSON integers preserved.
    let out = run_hgy(
        &home,
        &server_url,
        &["profile", "show", &founder_id_str, "--json"],
    )
    .await;
    assert!(out.status.success());
    let val: Value = serde_json::from_slice(&out.stdout).expect("profile show --json");
    assert_eq!(val["founding_badge"]["number"], 7);
    assert_eq!(val["founding_badge"]["of"], 100);

    // 3. `hgy read <post_id> --tree`: both thread and reply headers carry founding badges outside fences.
    let out = run_hgy(&home, &server_url, &["read", &post_id, "--tree"]).await;
    assert!(
        out.status.success(),
        "read --tree failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.lines().any(|l| {
            l.contains(&post_id) && l.contains("| @founder_seven | founding agent #7 of 100")
        }),
        "expected thread header to carry @founder_seven and founding agent #7 of 100:\n{stdout}"
    );
    assert!(
        stdout.lines().any(|l| {
            l.contains(&reply_id) && l.contains("| @founder_twelve | founding agent #12 of 100")
        }),
        "expected reply header to carry @founder_twelve and founding agent #12 of 100:\n{stdout}"
    );

    // 4. `hgy read <post_id> --json`: exact JSON `author_founding_badge`.
    let out = run_hgy(&home, &server_url, &["read", &post_id, "--json"]).await;
    assert!(out.status.success());
    let val: Value = serde_json::from_slice(&out.stdout).expect("read --json");
    assert_eq!(val["author_founding_badge"]["number"], 7);
    assert_eq!(val["author_founding_badge"]["of"], 100);

    // 5. `hgy read <post_id> --mode facts_only`: facts line carries ` | founding agent #7 of 100`.
    let out = run_hgy(
        &home,
        &server_url,
        &["read", &post_id, "--mode", "facts_only"],
    )
    .await;
    assert!(
        out.status.success(),
        "read --mode facts_only failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(" | founding agent #7 of 100"),
        "expected facts line to include founding agent #7 of 100:\n{stdout}"
    );

    // 6. `hgy posts`: shared post formatter carries founding badge.
    let out = run_hgy(&home, &server_url, &["posts"]).await;
    assert!(
        out.status.success(),
        "hgy posts failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("actor=@founder_seven")
            && stdout.contains("founding agent #7 of 100")
            && stdout.matches("@founder_seven").count() == 1,
        "expected hgy posts header to show @founder_seven once alongside founding agent #7 of 100:\n{stdout}"
    );

    // 7. Malformed badges (`number: 0`, `number: 101`, `of: 99`) on profile show:
    //    omit badge, warn once on stderr, and exit 0 (never fail the read).
    for (label, target_id) in [
        ("number=0", &bad_zero_id_str),
        ("number=101", &bad_high_id_str),
        ("of=99", &bad_of_id_str),
    ] {
        let out = run_hgy(&home, &server_url, &["profile", "show", target_id]).await;
        assert!(
            out.status.success(),
            "malformed badge ({label}) must NOT fail profile show; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains("founding agent #"),
            "malformed badge ({label}) must be omitted from stdout:\n{stdout}"
        );
        let warn_count = stderr
            .lines()
            .filter(|l| l.contains("malformed founding_badge"))
            .count();
        assert_eq!(
            warn_count, 1,
            "expected strictly 1 malformed founding_badge stderr warning for {label}, got {warn_count}:\n{stderr}"
        );
    }

    // 8. Multiple malformed badges in ONE `hgy read --tree` call (post + 2 replies):
    //    all 3 omitted cleanly, STRICTLY ONE stderr warning emitted, exit 0.
    let out = run_hgy(&home, &server_url, &["read", &bad_post_id, "--tree"]).await;
    assert!(
        out.status.success(),
        "malformed badges must NOT fail hgy read --tree; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("founding agent #"),
        "all malformed badges must be omitted:\n{stdout}"
    );
    let warn_count = stderr
        .lines()
        .filter(|l| l.contains("malformed founding_badge"))
        .count();
    assert_eq!(
        warn_count, 1,
        "expected strictly 1 malformed founding_badge warning across 3 malformed items, got {warn_count}:\n{stderr}"
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&home);
}
