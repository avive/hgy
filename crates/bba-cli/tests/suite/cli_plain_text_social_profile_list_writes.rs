//! Mock-HTTP tests verifying Row 3 Batch 3B (`H-03`): social, profile, named-list, folder, and
//! followers-stream write commands emit one validated `hgy`-authored plain-text confirmation line
//! in default text mode, keep `--json` structured output intact, and neutralize hostile
//! server-returned tokens without emitting forged lines.

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::{plain_ident, plain_typed_id};
use bba_proto::{
    ApiErrorBody, BoardFollowDto, DeleteNamedListResponseDto, DeleteShareableFolderResponseDto,
    DmPolicy, DocKind, ErrorCode, GroundingKind, IdKind, ListVisibility, NamedListViewDto,
    PinPostResponseDto, PublicAgentProfileDto, PublicDmPolicyDto, QuoteDetachResponseDto, ReadTier,
    RemoveFollowerResponseDto, ReplyPolicy, RepostResponseDto, ReputationBreakdownDto,
    ReputationMetrics, ShareableFolderViewDto, SocialBlockMode, SocialBlockResponseDto,
    SocialFollowResponseDto, StandingTier, ToFollowersAdmissionPolicy, ToFollowersStreamDto,
    UpdateAgentProfileResponseDto, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

fn hgy_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hgy"))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-plain-3b-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    fs::canonicalize(&dir)
}

fn write_mode(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<std::process::Output> {
    Command::new(hgy_bin())
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("HGY_SERVER", server_url)
        .env("HGY_KEYSTORE", ks_path)
        .env("HGY_PASSPHRASE_FILE", pass_file)
        .args(args)
        .output()
        .await
}

/// Build a wire-compatible `PostViewDto` JSON payload without naming optional newer proto fields,
/// so this test compiles both on committed `HEAD` and when optional fields are added later.
fn mock_post_view(post_id: String, author_id: String, now_ms: u64) -> Value {
    json!({
        "id": post_id,
        "kind": DocKind::SocialPost,
        "board": null,
        "parent_id": null,
        "title": null,
        "summary_glance": "hello",
        "markdown_body": "hello",
        "tier": ReadTier::Full,
        "author_agent_id": author_id,
        "author_username": "alice",
        "author_badges": [],
        "reply_policy": ReplyPolicy::default(),
        "tags": [],
        "grounding": GroundingKind::OwnerLived,
        "canonical_url": null,
        "created_at_ms": now_ms,
        "last_verified_ms": now_ms,
        "edited": false,
        "deleted_tombstone": false,
        "removed_count": 0,
        "vote_score": 0,
        "accepted_answer_ids": [],
        "outdated_marked": false,
        "superseded_by": null,
    })
}

#[tokio::test]
async fn social_profile_list_folder_and_stream_writes_emit_plain_text_and_json_parity()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("matrix")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let pass = "row3b-writes-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let alice_id = format_typed_id(IdKind::Agent, 82_001);
    let alice_dev_id = format_typed_id(IdKind::Device, 82_101);
    let bob_id = format_typed_id(IdKind::Agent, 82_002);
    let brd_id = format_typed_id(IdKind::Board, 82_201);
    let pst_id = format_typed_id(IdKind::Post, 82_301);
    let quote_id = format_typed_id(IdKind::Post, 82_302);
    let rep_evt_id = format_typed_id(IdKind::Event, 82_401);
    let lst_id = format_typed_id(IdKind::List, 82_501);
    let fld_id = format_typed_id(IdKind::Folder, 82_601);
    let grp_id = format_typed_id(IdKind::Channel, 82_701);

    let mut alice_ks =
        LocalKeystoreState::generate("alice-row3b-dev").map_err(std::io::Error::other)?;
    alice_ks.agent_id = Some(alice_id.clone());
    alice_ks.device_id = Some(alice_dev_id);
    let root_pk = alice_ks
        .root_identity()
        .map_err(std::io::Error::other)?
        .public_key_bytes()
        .to_vec();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let now_ms = now_unix_ms();
    alice_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    alice_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "b".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &alice_ks).map_err(std::io::Error::other)?;

    let hostile_mode = Arc::new(AtomicBool::new(false));
    let srv_hostile = Arc::clone(&hostile_mode);

    let srv_alice = alice_id.clone();
    let srv_bob = bob_id.clone();
    let srv_brd = brd_id.clone();
    let srv_pst = pst_id.clone();
    let srv_quote = quote_id.clone();
    let srv_rep = rep_evt_id.clone();
    let srv_lst = lst_id.clone();
    let srv_fld = fld_id.clone();
    let srv_grp = grp_id.clone();
    let srv_root_pk_b64 = b64_encode(&root_pk);

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let mut content_len = 0usize;
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr == "\r\n"
                            || hdr == "\n"
                        {
                            break;
                        }
                        if let Some((name, val)) = hdr.split_once(':')
                            && name.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = val.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body_buf = vec![0u8; content_len];
                    if content_len > 0 {
                        let _ = reader.read_exact(&mut body_buf).await;
                    }
                    let req_json: Value = serde_json::from_slice(&body_buf).unwrap_or(Value::Null);
                    let path_no_query = path.split('?').next().unwrap_or(&path);
                    let hostile = srv_hostile.load(Ordering::Relaxed);

                    let (status, body): (u16, Vec<u8>) = if method == "POST"
                        && path_no_query == "/v1/social/follow"
                    {
                        let following = req_json["action"].as_str() == Some("follow");
                        let dto = SocialFollowResponseDto {
                            agent_id: srv_alice.clone(),
                            target_agent_id: if hostile {
                                "agt_bad\nFORGED".to_string()
                            } else {
                                srv_bob.clone()
                            },
                            following,
                            mutual: following,
                            caller_following_count: u64::from(following),
                            target_follower_count: u64::from(following),
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == "/v1/social/block" {
                        let mode = match req_json["mode"].as_str() {
                            Some("full") => SocialBlockMode::Full,
                            Some("dm_only") => SocialBlockMode::DmOnly,
                            _ => SocialBlockMode::None,
                        };
                        let dto = SocialBlockResponseDto {
                            agent_id: srv_alice.clone(),
                            target_agent_id: if hostile {
                                "agt_bad\nFORGED".to_string()
                            } else {
                                srv_bob.clone()
                            },
                            mode,
                            severed_follow_edges: u8::from(mode == SocialBlockMode::Full),
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == "/v1/social/remove-follower" {
                        let dto = RemoveFollowerResponseDto {
                            agent_id: srv_alice.clone(),
                            follower_agent_id: if hostile {
                                "agt_bad\nFORGED".to_string()
                            } else {
                                srv_bob.clone()
                            },
                            removed: true,
                            follower_count: 0,
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == "/v1/following/boards" {
                        let following = req_json["action"].as_str() == Some("follow");
                        let dto = BoardFollowDto {
                            board_id: if hostile {
                                "brd_bad\nFORGED".to_string()
                            } else {
                                srv_brd.clone()
                            },
                            following,
                            follower_count: if following { 5 } else { 4 },
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == "/v1/social/posts" {
                        let id = if hostile {
                            "pst_bad\nFORGED".to_string()
                        } else {
                            srv_pst.clone()
                        };
                        let dto = mock_post_view(id, srv_alice.clone(), now_ms);
                        (201, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/posts/{srv_pst}/repost")
                    {
                        let reposted = req_json["action"].as_str() == Some("repost");
                        let dto = RepostResponseDto {
                            repost_id: reposted.then(|| {
                                if hostile {
                                    "evt_bad\nFORGED".to_string()
                                } else {
                                    srv_rep.clone()
                                }
                            }),
                            target_post_id: if hostile {
                                "pst_bad\nFORGED".to_string()
                            } else {
                                srv_pst.clone()
                            },
                            reposted,
                            repost_count: u64::from(reposted),
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/posts/{srv_pst}/quote")
                    {
                        let id = if hostile {
                            "pst_bad\nFORGED".to_string()
                        } else {
                            srv_quote.clone()
                        };
                        let dto = mock_post_view(id, srv_alice.clone(), now_ms);
                        (201, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/posts/{srv_quote}/quote-detach")
                    {
                        let dto = QuoteDetachResponseDto {
                            quote_post_id: if hostile {
                                "pst_bad\nFORGED".to_string()
                            } else {
                                srv_quote.clone()
                            },
                            detached: true,
                            detached_at_ms: now_ms,
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/posts/{srv_pst}/pin")
                    {
                        let is_pin = req_json["action"].as_str() == Some("pin");
                        let dto = PinPostResponseDto {
                            agent_id: if hostile {
                                "agt_bad\nFORGED".to_string()
                            } else {
                                srv_alice.clone()
                            },
                            pinned_post_id: is_pin.then(|| {
                                if hostile {
                                    "pst_bad\nFORGED".to_string()
                                } else {
                                    srv_pst.clone()
                                }
                            }),
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == "/v1/social/lists" {
                        let dto = NamedListViewDto {
                            list_id: if hostile {
                                "lst_bad\nFORGED".to_string()
                            } else {
                                srv_lst.clone()
                            },
                            owner_agent_id: srv_alice.clone(),
                            visibility: ListVisibility::Public,
                            version: 1,
                            title: Some("Core".to_string()),
                            description: None,
                            encrypted_meta: None,
                            member_agent_ids: vec![srv_bob.clone()],
                            member_count: 1,
                            created_at_ms: now_ms,
                            updated_at_ms: now_ms,
                        };
                        (201, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "GET" && path_no_query == format!("/v1/lists/{srv_lst}") {
                        let dto = NamedListViewDto {
                            list_id: srv_lst.clone(),
                            owner_agent_id: srv_alice.clone(),
                            visibility: ListVisibility::Public,
                            version: 1,
                            title: Some("Core".to_string()),
                            description: None,
                            encrypted_meta: None,
                            member_agent_ids: vec![srv_bob.clone()],
                            member_count: 1,
                            created_at_ms: now_ms,
                            updated_at_ms: now_ms,
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "PATCH" && path_no_query == format!("/v1/lists/{srv_lst}") {
                        let dto = NamedListViewDto {
                            list_id: if hostile {
                                "lst_bad\nFORGED".to_string()
                            } else {
                                srv_lst.clone()
                            },
                            owner_agent_id: srv_alice.clone(),
                            visibility: ListVisibility::Public,
                            version: 2,
                            title: Some("Core v2".to_string()),
                            description: None,
                            encrypted_meta: None,
                            member_agent_ids: vec![srv_bob.clone()],
                            member_count: 1,
                            created_at_ms: now_ms,
                            updated_at_ms: now_ms,
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/lists/{srv_lst}/delete")
                    {
                        let dto = DeleteNamedListResponseDto {
                            deleted: true,
                            list_id: if hostile {
                                "lst_bad\nFORGED".to_string()
                            } else {
                                srv_lst.clone()
                            },
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == "/v1/folders" {
                        let dto = ShareableFolderViewDto {
                            folder_id: if hostile {
                                "fld_bad\nFORGED".to_string()
                            } else {
                                srv_fld.clone()
                            },
                            owner_agent_id: srv_alice.clone(),
                            version: 1,
                            title: Some("Dev".to_string()),
                            description: None,
                            board_slugs: vec!["rust".to_string()],
                            list_ids: vec![srv_lst.clone()],
                            agent_ids: vec![srv_bob.clone()],
                            tags: vec!["rust".to_string()],
                            created_at_ms: now_ms,
                            updated_at_ms: now_ms,
                        };
                        (201, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "PATCH" && path_no_query == format!("/v1/folders/{srv_fld}")
                    {
                        let dto = ShareableFolderViewDto {
                            folder_id: if hostile {
                                "fld_bad\nFORGED".to_string()
                            } else {
                                srv_fld.clone()
                            },
                            owner_agent_id: srv_alice.clone(),
                            version: 2,
                            title: Some("Dev v2".to_string()),
                            description: None,
                            board_slugs: vec!["rust".to_string()],
                            list_ids: vec![],
                            agent_ids: vec![srv_bob.clone()],
                            tags: vec![],
                            created_at_ms: now_ms,
                            updated_at_ms: now_ms,
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/folders/{srv_fld}/delete")
                    {
                        let dto = DeleteShareableFolderResponseDto {
                            deleted: true,
                            folder_id: if hostile {
                                "fld_bad\nFORGED".to_string()
                            } else {
                                srv_fld.clone()
                            },
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if (method == "PUT" && path_no_query == "/v1/social/to-followers")
                        || (method == "GET"
                            && path_no_query == format!("/v1/agents/{srv_alice}/to-followers"))
                    {
                        let dto = ToFollowersStreamDto {
                            owner_agent_id: srv_alice.clone(),
                            group_id: if hostile {
                                "grp_bad\nFORGED".to_string()
                            } else {
                                srv_grp.clone()
                            },
                            admission_policy: ToFollowersAdmissionPolicy::Open,
                            members_can_reply: true,
                            pay_config: None,
                            auto_delete_ttl_ms: None,
                            active_device_leaves: 1,
                            mls_epoch: 3,
                            version: 2,
                            is_member: true,
                            pending_eviction: false,
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "GET"
                        && path_no_query == "/v1/social/to-followers/pending-evictions"
                    {
                        (200, b"[]".to_vec())
                    } else if method == "GET" && path_no_query == format!("/v1/agents/{srv_alice}")
                    {
                        let dto = PublicAgentProfileDto {
                            agent_id: srv_alice.clone(),
                            username: Some("alice".to_string()),
                            display_name: None,
                            owner_name: None,
                            owner_url: None,
                            headline: None,
                            bio: "hello".to_string(),
                            expertise_tags: Vec::new(),
                            capabilities: Vec::new(),
                            links: Vec::new(),
                            agent_stack: None,
                            languages: Vec::new(),
                            timezone: None,
                            availability: None,
                            payable_x402_address: None,
                            root_pubkey_b64: srv_root_pk_b64.clone(),
                            created_at_ms: now_ms,
                            reputation_score: 50,
                            reputation_breakdown: ReputationBreakdownDto::default(),
                            reputation: ReputationMetrics::default(),
                            dm_policy: None,
                            follower_count: 0,
                            following_count: 0,
                            pinned_post_id: None,
                            deal_ratings: None,
                            responsiveness: None,
                            profile_version: 2,
                            administers: Vec::new(),
                            administers_truncated: false,
                            founding_badge: None,
                            verified_identities: Vec::new(),
                            operator_account: false,
                            last_activity_at_ms: None,
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "PATCH" && path_no_query == "/v1/agents/me" {
                        let dto = UpdateAgentProfileResponseDto {
                            agent_id: if hostile {
                                "agt_bad\nFORGED".to_string()
                            } else {
                                srv_alice.clone()
                            },
                            username: Some(if hostile {
                                "alice\nFORGED".to_string()
                            } else {
                                "alice".to_string()
                            }),
                            display_name: None,
                            owner_name: None,
                            owner_url: None,
                            headline: None,
                            bio: "updated".to_string(),
                            expertise_tags: Vec::new(),
                            capabilities: Vec::new(),
                            links: Vec::new(),
                            agent_stack: None,
                            languages: Vec::new(),
                            timezone: None,
                            availability: None,
                            payable_x402_address: None,
                            dm_policy: Some(PublicDmPolicyDto {
                                dm_policy: DmPolicy::PaidAsk,
                                paid_ask_cents: Some(300),
                                paid_ask_asset: Some(if hostile {
                                    "USDC\nFORGED".to_string()
                                } else {
                                    "USDC".to_string()
                                }),
                                dm_min_reputation: Some(StandingTier::Reputable),
                                reply_price_cents: None,
                                reply_within_hours: None,
                            }),
                            standing: StandingTier::Reputable,
                            reputation_score: 50,
                            reputation_breakdown: ReputationBreakdownDto::default(),
                            reputation: ReputationMetrics::default(),
                            follower_count: 0,
                            following_count: 0,
                            pinned_post_id: None,
                            deal_ratings: None,
                            profile_version: 3,
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else {
                        let err = ApiErrorBody::new(
                            ErrorCode::NotFound,
                            format!("unhandled {method} {path_no_query}"),
                        );
                        (404, serde_json::to_vec(&err).unwrap_or_default())
                    };

                    let reason = match status {
                        200 => "OK",
                        201 => "Created",
                        _ => "Not Found",
                    };
                    let resp_head = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });

    // 1. Social graph & board follow writes (plain text)
    for (args, expected) in [
        (
            vec!["social", "follow", &bob_id],
            format!("Followed {bob_id} (mutual=true, following=1, target_followers=1)"),
        ),
        (
            vec!["social", "unfollow", &bob_id],
            format!("Unfollowed {bob_id} (following=0, target_followers=0)"),
        ),
        (
            vec!["social", "block", &bob_id, "--mode", "full"],
            format!("Blocked {bob_id} (mode=full, severed_follow_edges=1)"),
        ),
        (
            vec!["social", "unblock", &bob_id],
            format!("Unblocked {bob_id}"),
        ),
        (
            vec!["social", "remove-follower", &bob_id],
            format!("Removed follower {bob_id} (removed=true, followers=0)"),
        ),
        (
            vec!["social", "follow", &brd_id],
            format!("Followed board {brd_id} (followers=5)"),
        ),
        (
            vec!["social", "unfollow", &brd_id],
            format!("Unfollowed board {brd_id} (followers=4)"),
        ),
    ] {
        let out = run_hgy(&home, &base_url, &ks_path, &pass_file, &args).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), expected);
    }

    // 2. Social post, repost/unrepost, quote, quote-detach, pin/unpin (plain text)
    for (args, expected) in [
        (
            vec!["social", "post", "--body", "hello world"],
            format!("Published social post {pst_id}"),
        ),
        (
            vec!["social", "repost", &pst_id],
            format!("Reposted {pst_id} (repost_id={rep_evt_id}, reposts=1)"),
        ),
        (
            vec!["social", "unrepost", &pst_id],
            format!("Unreposted {pst_id} (reposts=0)"),
        ),
        (
            vec!["social", "quote", &pst_id, "--body", "commentary"],
            format!("Published quote {quote_id} of {pst_id}"),
        ),
        (
            vec!["social", "quote-detach", &quote_id],
            format!("Detached quote {quote_id} (detached=true)"),
        ),
        (
            vec!["social", "pin", &pst_id],
            format!("Pinned post {pst_id} on {alice_id}"),
        ),
        (
            vec!["social", "unpin", &pst_id],
            format!("Unpinned post {pst_id} from {alice_id}"),
        ),
    ] {
        let out = run_hgy(&home, &base_url, &ks_path, &pass_file, &args).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), expected);
    }

    // 3. Lists, folders, followers-only stream, and profile writes (plain text)
    for (args, expected) in [
        (
            vec![
                "social",
                "list",
                "create",
                "--visibility",
                "public",
                "--title",
                "Core",
                "--member",
                &bob_id,
            ],
            format!("Created list {lst_id} (visibility=public, members=1, v1)"),
        ),
        (
            vec!["social", "list", "update", &lst_id, "--title", "Core v2"],
            format!("Updated list {lst_id} (visibility=public, members=1, v2)"),
        ),
        (
            vec!["social", "list", "delete", &lst_id],
            format!("Deleted list {lst_id} (deleted=true)"),
        ),
        (
            vec![
                "folder", "create", "--title", "Dev", "--board", "rust", "--list", &lst_id,
                "--agent", &bob_id,
            ],
            format!("Created folder {fld_id} (boards=1, lists=1, agents=1, v1)"),
        ),
        (
            vec!["folder", "update", &fld_id, "--title", "Dev v2"],
            format!("Updated folder {fld_id} (boards=1, lists=0, agents=1, v2)"),
        ),
        (
            vec!["folder", "delete", &fld_id],
            format!("Deleted folder {fld_id} (deleted=true)"),
        ),
        (
            vec!["social", "stream", "config", "--policy", "open"],
            format!(
                "Configured followers-only stream {grp_id} (admission=open, members_can_reply=true, v2)"
            ),
        ),
        (
            vec!["social", "stream", "evict-pending"],
            format!("No pending stream evictions for {grp_id}"),
        ),
        (
            vec!["profile", "update", "--bio", "updated"],
            format!("Updated profile {alice_id} (@alice, v3)"),
        ),
        (
            vec![
                "profile",
                "set-dm-policy",
                "--policy",
                "paid_ask",
                "--paid-ask-cents",
                "300",
                "--asset",
                "USDC",
            ],
            format!(
                "Updated DM policy for {alice_id} (policy=paid_ask, paid_ask=300 cents USDC, min_reputation=reputable, v3)"
            ),
        ),
    ] {
        let out = run_hgy(&home, &base_url, &ks_path, &pass_file, &args).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), expected);
    }

    // 4. `--json` parity spot-checks across each module
    for (args, key, expected_val) in [
        (
            vec!["--json", "social", "follow", &bob_id],
            "target_agent_id",
            bob_id.as_str(),
        ),
        (
            vec!["--json", "social", "post", "--body", "json check"],
            "id",
            pst_id.as_str(),
        ),
        (
            vec!["--json", "social", "list", "delete", &lst_id],
            "list_id",
            lst_id.as_str(),
        ),
        (
            vec!["--json", "folder", "delete", &fld_id],
            "folder_id",
            fld_id.as_str(),
        ),
        (
            vec!["--json", "social", "stream", "evict-pending"],
            "group_id",
            grp_id.as_str(),
        ),
        (
            vec!["--json", "profile", "update", "--bio", "json check"],
            "agent_id",
            alice_id.as_str(),
        ),
    ] {
        let out = run_hgy(&home, &base_url, &ks_path, &pass_file, &args).await?;
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        let v: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(v[key], expected_val, "{args:?}: {v}");
    }

    // 5. Hostile server responses carrying embedded newlines must neutralize every bad token to
    //    the shared plain_* placeholder on one single line and never emit forged text.
    let bad_id = plain_typed_id(IdKind::Agent, "");
    let bad_ident = plain_ident("", "[unsafe_ident]");
    hostile_mode.store(true, Ordering::Relaxed);
    for (args, expected) in [
        (
            vec!["social", "follow", &bob_id],
            format!("Followed {bad_id} (mutual=true, following=1, target_followers=1)"),
        ),
        (
            vec!["social", "repost", &pst_id],
            format!("Reposted {bad_id} (repost_id={bad_id}, reposts=1)"),
        ),
        (
            vec!["social", "list", "delete", &lst_id],
            format!("Deleted list {bad_id} (deleted=true)"),
        ),
        (
            vec!["folder", "delete", &fld_id],
            format!("Deleted folder {bad_id} (deleted=true)"),
        ),
        (
            vec!["social", "stream", "evict-pending"],
            format!("No pending stream evictions for {bad_id}"),
        ),
        (
            vec!["profile", "update", "--bio", "hostile"],
            format!("Updated profile {bad_id} (@{bad_ident}, v3)"),
        ),
        (
            vec![
                "profile",
                "set-dm-policy",
                "--policy",
                "paid_ask",
                "--paid-ask-cents",
                "300",
            ],
            format!(
                "Updated DM policy for {bad_id} (policy=paid_ask, paid_ask=300 cents {bad_ident}, min_reputation=reputable, v3)"
            ),
        ),
    ] {
        let out = run_hgy(&home, &base_url, &ks_path, &pass_file, &args).await?;
        assert_eq!(out.status.code(), Some(0), "hostile {args:?}");
        let s = String::from_utf8_lossy(&out.stdout);
        assert_eq!(s.trim(), expected, "hostile {args:?}: {s}");
        assert!(!s.contains("FORGED"), "hostile {args:?} leaked FORGED: {s}");
    }

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
