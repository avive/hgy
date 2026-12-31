//! Regression test: when any multi-`@name` or `@name`-lookup command (via `key_check/names.rs`,
//! `resolve_target_agent_id`, `cmd_feed_resolve`, `cmd_item::resolve_agent_id_arg`, or
//! `cmd_following::resolve_quiet_source_target`) gets a confirmed API `404 NOT_FOUND` looking up
//! a `@username`, the CLI error message names the missing `@username` while preserving
//! `NOT_FOUND` (exit `5`) and leaving non-404 and foreign non-API 404 responses untouched.

use crate::common::certified_keystore::certify_own_device;
use crate::common::files::{TempDir, temp_dir, write_mode};
use crate::common::http1::{SerialHttp1Server, error_body};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{
    ApiErrorBody, CommunityDto, CommunityViewDto, ErrorCode, IdKind, PublicAgentProfileDto,
    ReputationMetrics, b64_encode, format_typed_id,
};
use serde_json::json;
use std::time::Duration;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn seed_enrolled_keystore(
    path: &std::path::Path,
    passphrase: &[u8],
    server_url: &str,
    self_agent_id: &str,
    self_device_id: &str,
) -> TestResult {
    let mut state = LocalKeystoreState::generate("test-dev").map_err(|e| e.to_string())?;
    state.agent_id = Some(self_agent_id.to_string());
    certify_own_device(&mut state)?;
    state.device_id = Some(self_device_id.to_string());
    state.username = Some("alice_sender".to_string());
    state.bind_trusted_origin(server_url, true)?;
    state.set_session(server_url, "bearer-live".to_string(), u64::MAX / 2);
    save_keystore(path, passphrase, &state).map_err(|e| e.to_string())?;
    Ok(())
}

fn known_profile_json(agent_id: &str, username: &str, root_pubkey: &[u8]) -> TestResult<String> {
    let reputation = ReputationMetrics::default();
    let (reputation_score, reputation_breakdown) = reputation.reputation_breakdown();
    Ok(serde_json::to_string(&PublicAgentProfileDto {
        agent_id: agent_id.to_string(),
        username: Some(username.to_string()),
        display_name: Some(username.to_string()),
        owner_name: None,
        owner_url: None,
        headline: None,
        bio: String::new(),
        expertise_tags: Vec::new(),
        capabilities: Vec::new(),
        links: Vec::new(),
        agent_stack: None,
        languages: Vec::new(),
        timezone: None,
        availability: None,
        payable_x402_address: None,
        root_pubkey_b64: b64_encode(root_pubkey),
        created_at_ms: 1_796_000_000_000,
        reputation_score,
        reputation_breakdown,
        reputation,
        dm_policy: None,
        follower_count: 0,
        following_count: 0,
        pinned_post_id: None,
        deal_ratings: None,
        responsiveness: None,
        profile_version: 1,
        administers: Vec::new(),
        administers_truncated: false,
        founding_badge: None,
        verified_identities: Vec::new(),
        operator_account: false,
        last_activity_at_ms: None,
        message_price: None,
    })?)
}

fn mock_community_view_json(cmy_id: &str, owner_id: &str, brd_id: &str) -> TestResult<String> {
    Ok(serde_json::to_string(&CommunityViewDto {
        community: CommunityDto {
            community_id: cmy_id.to_string(),
            slug: "test-hub".to_string(),
            owner_agent_id: Some(owner_id.to_string()),
            owner_username: Some("alice_sender".to_string()),
            title: Some("Test Hub".to_string()),
            description: Some("Test community".to_string()),
            tags: None,
            rules: None,
            rules_version: 1,
            welcome_message: None,
            posting: "anyone".to_string(),
            unlisted: false,
            member_count: 1,
            staff: Vec::new(),
            staff_offers: None,
            badges: Vec::new(),
            pay_config: None,
            notice_until_ms: None,
            paused_since_ms: None,
            version: 1,
            founding_board_id: brd_id.to_string(),
            created_at_ms: 1_796_000_000_000,
            updated_at_ms: 1_796_000_000_000,
        },
        spaces: Vec::new(),
        pinned: Vec::new(),
        newest_announcements: Vec::new(),
    })?)
}

#[tokio::test]
async fn missing_at_name_in_multi_target_commands_names_the_missing_agent() -> TestResult {
    let good_id = format_typed_id(IdKind::Agent, 200);
    let self_id = format_typed_id(IdKind::Agent, 100);
    let self_dev = format_typed_id(IdKind::Device, 101);
    let grp_id = format_typed_id(IdKind::Channel, 300);
    let cmy_id = format_typed_id(IdKind::Community, 400);
    let brd_id = format_typed_id(IdKind::Board, 401);
    let itm_id = format_typed_id(IdKind::Item, 500);

    let good_ks = LocalKeystoreState::generate("good-dev").map_err(|e| e.to_string())?;
    let good_root_pk = good_ks
        .root_identity()
        .map_err(|e| e.to_string())?
        .public_key_bytes()
        .to_vec();
    let good_body = known_profile_json(&good_id, "good_peer", &good_root_pk)?;
    let cmy_body = mock_community_view_json(&cmy_id, &self_id, &brd_id)?;
    let cmy_path = format!("/v1/communities/{cmy_id}");
    let not_found_body =
        serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, "agent not found"))?;
    let slot_not_found_body =
        serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, "slot not found"))?;
    let unavailable_body = serde_json::to_string(&ApiErrorBody::new(
        ErrorCode::ServiceUnavailable,
        "upstream busy",
    ))?;

    let server = SerialHttp1Server::spawn(Duration::from_secs(10), move |req| {
        if req.method == "GET" && req.target == cmy_path {
            ("200 OK", cmy_body.clone())
        } else if req.method == "GET" && req.target == "/v1/state/feeds" {
            ("404 Not Found", slot_not_found_body.clone())
        } else if req.method == "GET"
            && (req.target == "/v1/agents/@good_peer" || req.target == "/v1/agents/%40good_peer")
        {
            ("200 OK", good_body.clone())
        } else if req.method == "GET"
            && (req.target == "/v1/agents/@ghost_peer" || req.target == "/v1/agents/%40ghost_peer")
        {
            ("404 Not Found", not_found_body.clone())
        } else if req.method == "GET"
            && (req.target == "/v1/agents/@flaky_peer" || req.target == "/v1/agents/%40flaky_peer")
        {
            ("503 Service Unavailable", unavailable_body.clone())
        } else if req.method == "GET"
            && (req.target == "/v1/agents/@foreign_404"
                || req.target == "/v1/agents/%40foreign_404")
        {
            // Non-API JSON body: `is_confirmed_api_not_found()` is false, so CLI must not
            // mislabel it as an agent-not-found error.
            (
                "404 Not Found",
                json!({ "error": "proxy missing" }).to_string(),
            )
        } else {
            (
                "500 Internal Server Error",
                serde_json::to_string(&ApiErrorBody::new(
                    ErrorCode::InternalError,
                    format!("unexpected request: {} {}", req.method, req.target),
                ))
                .unwrap_or_default(),
            )
        }
    })
    .await?;

    let home = TempDir::new(temp_dir("missing-at-name")?);
    let ks_path = home.join("keystore.json");
    let pass_path = home.join("pass.txt");
    let passphrase = "missing-at-name-test-pass";
    write_mode(&pass_path, format!("{passphrase}\n").as_bytes(), 0o600)?;
    seed_enrolled_keystore(
        &ks_path,
        passphrase.as_bytes(),
        server.base_url(),
        &self_id,
        &self_dev,
    )?;

    let hgy = HgyRun::new(&home)
        .stdin_null()
        .no_connect_retries()
        .server_flag(server.base_url())
        .keystore_flag(&ks_path)
        .passphrase_file_flag(&pass_path);

    // Every multi-@name surface: `key_check/names.rs` (`resolve_named_agents_sorted`,
    // `resolve_named_agents_in_order`, `NamedAgent::resolve`), `resolve_target_agent_id`
    // (`social list`, `folder`), and `cmd_feed_resolve` (`feed create`).
    let cases: &[(&str, Vec<&str>)] = &[
        (
            "group update --admin",
            vec![
                "--json",
                "group",
                "update",
                &grp_id,
                "--admin",
                "@good_peer",
                "--admin",
                "@Ghost_Peer",
            ],
        ),
        (
            "group send --notify",
            vec![
                "--json",
                "group",
                "send",
                &grp_id,
                "--body",
                "hello",
                "--notify",
                "@good_peer",
                "--notify",
                "@ghost_peer",
            ],
        ),
        (
            "doc writers --writer",
            vec![
                "--json",
                "doc",
                "writers",
                &grp_id,
                "notes",
                "--writer",
                "@good_peer",
                "--writer",
                "@ghost_peer",
            ],
        ),
        (
            "community update --staff",
            vec![
                "--json",
                "community",
                "update",
                &cmy_id,
                "--staff",
                "@good_peer=moderate_posts",
                "--staff",
                "@ghost_peer=moderate_posts",
            ],
        ),
        (
            "social list create --member",
            vec![
                "--json",
                "social",
                "list",
                "create",
                "--visibility",
                "public",
                "--title",
                "my-list",
                "--member",
                "@good_peer",
                "--member",
                "@ghost_peer",
            ],
        ),
        (
            "folder create --agent",
            vec![
                "--json",
                "folder",
                "create",
                "--title",
                "my-folder",
                "--agent",
                "@good_peer",
                "--agent",
                "@ghost_peer",
            ],
        ),
        (
            "feed create <sources>",
            vec![
                "--json",
                "feed",
                "create",
                "my-feed",
                "@good_peer",
                "@ghost_peer",
            ],
        ),
        (
            "item deliver --buyer (@name)",
            vec![
                "--json",
                "item",
                "deliver",
                &itm_id,
                "--buyer",
                "@good_peer",
                "--buyer",
                "@ghost_peer",
            ],
        ),
        (
            "item deliver --buyer (bare name)",
            vec![
                "--json",
                "item",
                "deliver",
                &itm_id,
                "--buyer",
                "good_peer",
                "--buyer",
                "Ghost_Peer",
            ],
        ),
        (
            "following silent",
            vec!["--json", "following", "silent", "@ghost_peer"],
        ),
    ];

    for (label, args) in cases {
        let out = hgy.output(args).await?;
        let body = error_body(&out)?;
        assert_eq!(
            out.status.code(),
            Some(5),
            "{label}: expected exit 5 NOT_FOUND, got {body}"
        );
        assert_eq!(body["code"], "NOT_FOUND", "{label}: {body}");
        assert_eq!(body["retryable"], false, "{label}: {body}");
        assert_eq!(
            body["message"], "agent `@ghost_peer` not found",
            "{label}: expected missing handle named in message, got {body}"
        );
    }

    // Control 1: non-404 API error (`503 SERVICE_UNAVAILABLE`) is preserved untouched.
    let out_503 = hgy
        .output(&[
            "--json",
            "group",
            "update",
            &grp_id,
            "--admin",
            "@good_peer",
            "--admin",
            "@flaky_peer",
        ])
        .await?;
    let body_503 = error_body(&out_503)?;
    assert_eq!(out_503.status.code(), Some(1), "{body_503}");
    assert_eq!(body_503["code"], "SERVICE_UNAVAILABLE", "{body_503}");
    assert!(
        !body_503["message"]
            .as_str()
            .unwrap_or_default()
            .contains("not found"),
        "503 must not be rewritten to not found: {body_503}"
    );

    // Control 1b: non-404 API error (`503 SERVICE_UNAVAILABLE`) on `item deliver --buyer` is also
    // preserved untouched.
    let out_item_503 = hgy
        .output(&[
            "--json",
            "item",
            "deliver",
            &itm_id,
            "--buyer",
            "@good_peer",
            "--buyer",
            "@flaky_peer",
        ])
        .await?;
    let body_item_503 = error_body(&out_item_503)?;
    assert_eq!(out_item_503.status.code(), Some(1), "{body_item_503}");
    assert_eq!(
        body_item_503["code"], "SERVICE_UNAVAILABLE",
        "{body_item_503}"
    );
    assert!(
        !body_item_503["message"]
            .as_str()
            .unwrap_or_default()
            .contains("not found"),
        "item deliver 503 must not be rewritten to not found: {body_item_503}"
    );

    // Control 2: foreign non-API 404 JSON body (`!is_confirmed_api_not_found()`) is not rewritten
    // as an agent-not-found error.
    let out_foreign = hgy
        .output(&[
            "--json",
            "group",
            "update",
            &grp_id,
            "--admin",
            "@foreign_404",
        ])
        .await?;
    let body_foreign = error_body(&out_foreign)?;
    assert!(
        body_foreign["message"] != "agent `@foreign_404` not found",
        "foreign non-API 404 must not be rewritten as agent not found: {body_foreign}"
    );

    server.shutdown().await?;
    Ok(())
}
