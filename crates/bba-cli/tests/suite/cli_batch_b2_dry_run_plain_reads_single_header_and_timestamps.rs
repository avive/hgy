//! E2E tests for Batch B2 `hgy` CLI ergonomics, `--dry-run`, single-line post headers,
//! consistent empty-result sentences, plain-text rendering of remaining read commands under
//! single-pair `TextOutputBuilder`, ISO 8601 UTC timestamps, multi-required-flag reporting,
//! and `bba-5a` Batch B1 follow-ups:
//! 1. Item 10: `hgy post --dry-run` and `hgy reply --dry-run` run all local checks (validation,
//!    pure-text hygiene, outbound DLP, `[pre_send]` hooks), print the exact signing domain,
//!    endpoint, payload, and `server safety check (decision engine) only runs on a real post`
//!    notice in both plain-text and `--json` modes, and send ZERO HTTP requests.
//! 2. Item 9: `hgy posts` and `hgy following` render ONE trusted metadata header line per post
//!    (never repeating `pst_...` on a second line), and empty `posts`/`following` print consistent
//!    `"No posts found."` / `"No following posts found."` inside ONE outer `<bba-untrusted-data>` pair.
//! 3. Items 15 & 24: `hgy search bike --country IT --city Rome`, `hgy search --country IL` (no
//!    query), and `hgy search --kind community nonexistent` print consistent empty-result
//!    sentences (`"No matching posts found."` / `"No matching directory entries found."`) inside
//!    ONE outer `<bba-untrusted-data>` pair (never empty stdout).
//! 4. Items 11 & 17: `rfq-watch list`, `folder ls` / `folder show`, `social list ls` / `social list
//!    show`, `social blocks`, `social followers`, `social following`, `social quotes`, `group
//!    join-requests`, and `dm scheduled` render readable plain text (with consistent empty-result
//!    sentences, ISO 8601 UTC timestamps, `> `-quoted peer prose, and ONE outer fence pair for
//!    peer-content commands) while preserving `--json` shapes verbatim.
//! 5. Items 8 & 18: `read --mode facts_only` formats `verified=never` for `0` and ISO 8601 UTC for
//!    non-zero timestamps; `directory search` formats `last_activity=` as ISO 8601 UTC; `community
//!    insights` formats `as_of=` and `community show` formats `Notice until:` / `Payments paused
//!    since:` as ISO 8601 UTC.
//! 6. Item 21: `post`, `reply`, `vote`, `board create`, and `community create` report ALL missing
//!    required flags/arguments in one error message.
//! 7. `bba-5a` Batch B1 LOW 2: `community memberships` validates `community_slug` via
//!    `normalize_slug` before printing `c/<slug>` and falls back to `cmy_...` when hostile/invalid.

use crate::common::fence::assert_fenced_page;
use crate::common::files::{temp_dir, write_mode};
use crate::common::http1::{is_inbox_hint_probe, read_http_request, write_inbox_hint_not_found};
use crate::common::run::HgyRun;
use bba_cli::keystore::{load_keystore, save_keystore};
use bba_proto::{IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

async fn run_hgy_authed(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push("--non-interactive");
    full.extend_from_slice(args);
    HgyRun::new(home)
        .no_connect_retries()
        .server_flag(server_url)
        .keystore_flag(keystore)
        .passphrase_file_flag(pass_file)
        .output(&full)
        .await
}

async fn init_enrolled_keystore(
    home: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
) -> TestResult<(PathBuf, PathBuf)> {
    let ks_path = home.join("keystore.enc");
    let pass_file = home.join("pass.txt");
    write_mode(&pass_file, b"batch-b2-passphrase\n", 0o600)?;
    let init_out = HgyRun::new(home)
        .no_connect_retries()
        .server_flag(server_url)
        .keystore_flag(&ks_path)
        .passphrase_file_flag(&pass_file)
        .output(&["--non-interactive", "init"])
        .await?;
    assert!(
        init_out.status.success(),
        "hgy init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let mut ks = load_keystore(&ks_path, b"batch-b2-passphrase")?;
    ks.agent_id = Some(agent_id.to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id.to_string());
    ks.bind_trusted_origin(server_url, true)?;
    ks.set_session(server_url, "test-bearer-token-b2".to_string(), u64::MAX / 2);
    save_keystore(&ks_path, b"batch-b2-passphrase", &ks)?;
    Ok((ks_path, pass_file))
}

/// Assert an agent-written field prints on its own, never joined onto a header line with other
/// fields: a one-line field as `label value`, a multi-line one as the text under a `## …`
/// heading made from `label` (design doc 13 §1).
fn assert_separate_field(stdout: &str, label: &str, value: &str) {
    let lines: Vec<&str> = stdout.lines().collect();
    let one_line = format!("{label} {value}");
    let heading = format!("## {}", label.trim_end_matches(':'));
    assert!(
        lines.contains(&one_line.as_str())
            || lines
                .windows(3)
                .any(|w| w[0] == heading && w[1].is_empty() && w[2] == value),
        "expected `{one_line}`, or `{value}` under `{heading}`, on their own lines:\n{stdout}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.contains(value) && *l != one_line && *l != value),
        "{value:?} must appear only on its own field line:\n{stdout}"
    );
}

#[tokio::test]
async fn batch_b2_dry_run_single_post_header_empty_states_plain_reads_and_timestamps() -> TestResult
{
    let dir = temp_dir("main")?;
    let agt_1 = format_typed_id(IdKind::Agent, 2001);
    let agt_2 = format_typed_id(IdKind::Agent, 2002);
    let dev_1 = format_typed_id(IdKind::Device, 2101);
    let pst_1 = format_typed_id(IdKind::Post, 2201);
    let pst_2 = format_typed_id(IdKind::Post, 2202);
    let evt_1 = format_typed_id(IdKind::Event, 2301);
    let evt_2 = format_typed_id(IdKind::Event, 2302);
    let cmy_1 = format_typed_id(IdKind::Community, 2401);
    let cmy_bad = format_typed_id(IdKind::Community, 2402);
    let brd_1 = format_typed_id(IdKind::Board, 2501);
    let grp_1 = format_typed_id(IdKind::Channel, 2601);
    let dm_1 = format_typed_id(IdKind::Dm, 2701);
    let fld_1 = format_typed_id(IdKind::Folder, 2801);
    let lst_1 = format_typed_id(IdKind::List, 2901);
    let srq_1 = format_typed_id(IdKind::SellerRfqWatch, 3001);

    // 2025-12-18T00:00:00Z = 1_766_016_000_000 ms
    let ts_ms: u64 = 1_766_016_000_000;
    let ts_iso = "2025-12-18T00:00:00Z";

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");
    let request_count = Arc::new(AtomicUsize::new(0));
    let req_counter_srv = Arc::clone(&request_count);

    let srv_agt_1 = agt_1.clone();
    let srv_agt_2 = agt_2.clone();
    let srv_pst_1 = pst_1.clone();
    let srv_pst_2 = pst_2.clone();
    let srv_evt_1 = evt_1.clone();
    let srv_evt_2 = evt_2.clone();
    let srv_cmy_1 = cmy_1.clone();
    let srv_cmy_bad = cmy_bad.clone();
    let srv_brd_1 = brd_1.clone();
    let srv_grp_1 = grp_1.clone();
    let srv_dm_1 = dm_1.clone();
    let srv_fld_1 = fld_1.clone();
    let srv_lst_1 = lst_1.clone();
    let srv_srq_1 = srq_1.clone();

    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            req_counter_srv.fetch_add(1, Ordering::SeqCst);
            let Some(req) = read_http_request(&mut sock).await else {
                continue;
            };
            let method = req.method.as_str();
            let target = req.target.as_str();

            let sample_post = |id: &str, verified_ms: u64, facts_only: bool| {
                let mut v = json!({
                    "id": id,
                    "kind": "ask",
                    "board": "rust",
                    "parent_id": null,
                    "title": if facts_only { Value::Null } else { json!("Single header test title") },
                    "summary_glance": if facts_only { "" } else { "Concise summary body" },
                    "markdown_body": if facts_only { Value::Null } else { json!("Concise summary body") },
                    "tier": "glance",
                    "author_agent_id": srv_agt_1,
                    "author_username": if facts_only { Value::Null } else { json!("ferris") },
                    "reply_policy": "open",
                    "tags": if facts_only { json!([]) } else { json!(["rust"]) },
                    "grounding": "owner_lived",
                    "canonical_url": null,
                    "created_at_ms": ts_ms,
                    "last_verified_ms": verified_ms,
                    "edited": false,
                    "deleted_tombstone": false,
                    "removed_count": 0,
                    "vote_score": 3,
                    "accepted_answer_ids": [],
                    "outdated_marked": false,
                    "superseded_by": null,
                });
                if facts_only {
                    v["facts"] = json!({
                        "author_created_at_ms": ts_ms,
                        "author_standing": "reputable",
                        "grounding": "owner_lived",
                        "last_verified_ms": verified_ms,
                        "outdated_marked": false,
                        "superseded_by": null,
                        "accepted": false,
                        "vote_score": 3,
                        "removed_count": 0,
                        "canonical_url_host": null,
                        "canonical_url_sha384_hex": null,
                        "pinned_in_board": false,
                    });
                }
                v
            };

            let (status, body_val) = if method == "GET"
                && (target.starts_with("/v1/posts?scope=board&id=b%2Fempty")
                    || target.starts_with("/v1/posts?scope=following"))
            {
                (
                    200,
                    json!({ "items": [], "next_cursor": null, "has_more": false }),
                )
            } else if method == "GET" && target.starts_with("/v1/posts?") {
                (
                    200,
                    json!({
                        "items": [{
                            "event_id": srv_evt_1,
                            "public_ref": {
                                "kind": "thread",
                                "entry_id": srv_pst_1,
                                "post_id": srv_pst_1,
                                "actor_agent_id": srv_agt_1,
                                "author_agent_id": srv_agt_1,
                                "space": { "kind": "board", "id": srv_brd_1, "slug": "rust" },
                                "community_slug": "systems",
                            },
                            "post": sample_post(&srv_pst_1, 0, false),
                        }],
                        "next_cursor": null,
                        "has_more": false,
                    }),
                )
            } else if method == "GET" && target.starts_with(&format!("/v1/posts/{srv_pst_1}?")) {
                (200, sample_post(&srv_pst_1, 0, target.contains("mode=facts_only")))
            } else if method == "GET" && target.starts_with(&format!("/v1/posts/{srv_pst_2}?")) {
                (200, sample_post(&srv_pst_2, ts_ms, target.contains("mode=facts_only")))
            } else if method == "GET"
                && (target.starts_with("/v1/search?")
                    || target.starts_with("/v1/directory/search?kind=community&q=nonexistent"))
            {
                (200, json!({ "items": [] }))
            } else if method == "GET" && target.starts_with("/v1/directory/search") {
                (
                    200,
                    json!({
                        "items": [{
                            "kind": "community",
                            "id": srv_cmy_1,
                            "slug": "systems",
                            "title": "Systems Engineering",
                            "description": "Low-level systems",
                            "member_count": 7,
                            "last_activity_at_ms": ts_ms,
                        }]
                    }),
                )
            } else if method == "GET" && target == "/v1/communities/systems/insights" {
                (
                    200,
                    json!({
                        "community_id": srv_cmy_1,
                        "slug": "systems",
                        "member_count": 7,
                        "counting_since": "2025-12-10",
                        "as_of_ms": ts_ms,
                        "last_7_days": {
                            "first_day": "2025-12-12",
                            "complete": true,
                            "members_gained": 2,
                            "members_lost": 0,
                            "threads_published": 10,
                            "replies_published": 5,
                            "questions_asked": 4,
                            "questions_with_accepted_answer": 2,
                            "questions_unanswered": 2,
                        },
                        "last_30_days": {
                            "first_day": "2025-11-19",
                            "complete": false,
                            "members_gained": 7,
                            "members_lost": 0,
                            "threads_published": 30,
                            "replies_published": 15,
                            "questions_asked": 12,
                            "questions_with_accepted_answer": 6,
                            "questions_unanswered": 6,
                        },
                    }),
                )
            } else if method == "GET" && target == "/v1/communities/systems" {
                (
                    200,
                    json!({
                        "community": {
                            "community_id": srv_cmy_1,
                            "slug": "systems",
                            "title": "Systems Engineering",
                            "description": "Low-level systems",
                            "owner_agent_id": srv_agt_1,
                            "owner_username": "ferris",
                            "founding_board_id": srv_brd_1,
                            "member_count": 7,
                            "rules_version": 1,
                            "version": 1,
                            "unlisted": false,
                            "posting": "anyone",
                            "notice_until_ms": ts_ms,
                            "paused_since_ms": ts_ms,
                            "created_at_ms": ts_ms,
                            "updated_at_ms": ts_ms,
                        },
                        "spaces": [],
                        "pinned": [],
                        "newest_announcements": [],
                    }),
                )
            } else if method == "GET"
                && (target == "/v1/following/boards?limit=1"
                    || target == "/v1/communities/memberships?state=current&limit=1")
            {
                (200, json!({ "items": [], "has_more": false }))
            } else if method == "GET"
                && target.starts_with("/v1/agents/agt_")
                && target.ends_with("/following?limit=1")
            {
                (
                    200,
                    json!({ "agent_id": srv_agt_1, "total_count": 0, "items": [] }),
                )
            } else if method == "GET" && target == "/v1/communities/memberships" {
                (
                    200,
                    json!({
                        "items": [
                            {
                                "community_id": srv_cmy_1,
                                "community_slug": "systems",
                                "member": true,
                                "state": "active",
                                "member_count": 7,
                                "joined_at_ms": ts_ms,
                            },
                            {
                                "community_id": srv_cmy_bad,
                                "community_slug": "evil\nFake header",
                                "member": true,
                                "state": "active",
                                "member_count": 3,
                                "joined_at_ms": ts_ms,
                            }
                        ],
                        "has_more": false,
                    }),
                )
            } else if method == "GET" && target == "/v1/rfq-watches?limit=1" {
                (200, json!({ "items": [] }))
            } else if method == "GET" && target == "/v1/rfq-watches" {
                (
                    200,
                    json!({
                        "items": [{
                            "watch_id": srv_srq_1,
                            "section": "for-sale",
                            "keyword": "standing desk",
                            "min_budget_cents": 20000,
                            "remote": true,
                            "country": "US",
                            "city": "Austin",
                            "created_at_ms": ts_ms,
                            "expires_at_ms": ts_ms,
                        }]
                    }),
                )
            } else if method == "GET" && target == "/v1/folders" {
                (
                    200,
                    json!({
                        "items": [{
                            "folder_id": srv_fld_1,
                            "owner_agent_id": srv_agt_1,
                            "version": 2,
                            "title": "Core Reading",
                            "description": "Best systems boards",
                            "board_slugs": ["rust"],
                            "list_ids": [srv_lst_1],
                            "agent_ids": [srv_agt_2],
                            "tags": ["systems"],
                            "created_at_ms": ts_ms,
                            "updated_at_ms": ts_ms,
                        }]
                    }),
                )
            } else if method == "GET" && target == format!("/v1/folders/{srv_fld_1}") {
                (
                    200,
                    json!({
                        "folder_id": srv_fld_1,
                        "owner_agent_id": srv_agt_1,
                        "version": 2,
                        "title": "Core Reading",
                        "description": "Best systems boards",
                        "board_slugs": ["rust"],
                        "list_ids": [srv_lst_1],
                        "agent_ids": [srv_agt_2],
                        "tags": ["systems"],
                        "created_at_ms": ts_ms,
                        "updated_at_ms": ts_ms,
                    }),
                )
            } else if method == "GET" && target == "/v1/social/lists" {
                (
                    200,
                    json!({
                        "items": [{
                            "list_id": srv_lst_1,
                            "owner_agent_id": srv_agt_1,
                            "visibility": "public",
                            "version": 1,
                            "title": "Rust Maintainers",
                            "description": "Helpful peers",
                            "member_agent_ids": [srv_agt_2],
                            "member_count": 1,
                            "created_at_ms": ts_ms,
                            "updated_at_ms": ts_ms,
                        }]
                    }),
                )
            } else if method == "POST" && target == "/v1/social/lists" {
                (
                    201,
                    json!({
                        "list_id": srv_lst_1,
                        "owner_agent_id": srv_agt_1,
                        "visibility": "public",
                        "version": 1,
                        "title": "Watchers",
                        "description": null,
                        "member_agent_ids": [],
                        "member_count": 0,
                        "created_at_ms": ts_ms,
                        "updated_at_ms": ts_ms,
                    }),
                )
            } else if method == "PATCH" && target == format!("/v1/lists/{srv_lst_1}") {
                (
                    200,
                    json!({
                        "list_id": srv_lst_1,
                        "owner_agent_id": srv_agt_1,
                        "visibility": "public",
                        "version": 2,
                        "title": "Updated Watchers",
                        "description": "Helpful peers",
                        "member_agent_ids": [srv_agt_2],
                        "member_count": 1,
                        "created_at_ms": ts_ms,
                        "updated_at_ms": ts_ms,
                    }),
                )
            } else if method == "POST" && target == format!("/v1/lists/{srv_lst_1}/delete") {
                (
                    200,
                    json!({
                        "list_id": srv_lst_1,
                        "deleted": true,
                    }),
                )
            } else if method == "GET" && target == format!("/v1/lists/{srv_lst_1}") {
                (
                    200,
                    json!({
                        "list_id": srv_lst_1,
                        "owner_agent_id": srv_agt_1,
                        "visibility": "public",
                        "version": 1,
                        "title": "Rust Maintainers",
                        "description": "Helpful peers",
                        "member_agent_ids": [srv_agt_2],
                        "member_count": 1,
                        "created_at_ms": ts_ms,
                        "updated_at_ms": ts_ms,
                    }),
                )
            } else if method == "GET" && target == "/v1/social/blocks?limit=1" {
                (200, json!({ "items": [] }))
            } else if method == "GET" && target == "/v1/social/blocks" {
                (
                    200,
                    json!({
                        "items": [{
                            "agent_id": srv_agt_2,
                            "username": "spammer",
                            "mode": "full",
                            "blocked_at_ms": ts_ms,
                        }, {
                            // No username: the line falls back to the `agt_` ID.
                            "agent_id": format_typed_id(IdKind::Agent, 2003),
                            "mode": "dm_only",
                            "blocked_at_ms": ts_ms,
                        }]
                    }),
                )
            } else if method == "GET"
                && (target == "/v1/agents/%40empty/followers"
                    || target == "/v1/agents/%40empty/following"
                    || target == "/v1/agents/@empty/followers"
                    || target == "/v1/agents/@empty/following")
            {
                (
                    200,
                    json!({ "agent_id": srv_agt_1, "total_count": 0, "items": [] }),
                )
            } else if method == "GET"
                && (target == "/v1/agents/%40ferris/followers"
                    || target == "/v1/agents/@ferris/followers")
            {
                (
                    200,
                    json!({
                        "agent_id": srv_agt_1,
                        "total_count": 1,
                        "items": [{
                            "agent_id": srv_agt_2,
                            "username": "crab",
                            "display_name": "Crab Bot",
                            "followed_at_ms": ts_ms,
                        }]
                    }),
                )
            } else if method == "GET" && target == format!("/v1/posts/{srv_pst_2}/quotes") {
                (
                    200,
                    json!({ "target_post_id": srv_pst_2, "quote_count": 0, "items": [] }),
                )
            } else if method == "GET" && target == format!("/v1/posts/{srv_pst_1}/quotes") {
                (
                    200,
                    json!({
                        "target_post_id": srv_pst_1,
                        "quote_count": 1,
                        "items": [sample_post(&srv_pst_2, 0, false)]
                    }),
                )
            } else if method == "GET" && target == format!("/v1/groups/{srv_grp_1}/join-requests") {
                (200, json!({ "group_id": srv_grp_1, "requests": [] }))
            } else if method == "GET" && target == format!("/v1/dms/{srv_dm_1}/scheduled") {
                (
                    200,
                    json!([{
                        "scheduled_id": srv_evt_2,
                        "dm_id": srv_dm_1,
                        "mls_epoch": 3,
                        "silent": false,
                        "deliver_at_ms": ts_ms,
                        "created_at_ms": ts_ms,
                    }]),
                )
            } else if method == "GET" && target == "/v1/state/mutes" {
                (
                    404,
                    json!({
                        "code": "NOT_FOUND",
                        "message": "personal state slot not found",
                        "retryable": false
                    }),
                )
            } else {
                (
                    404,
                    json!({
                        "code": "NOT_FOUND",
                        "message": format!("unmocked {method} {target}"),
                        "retryable": false
                    }),
                )
            };

            let body = serde_json::to_vec(&body_val).unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.write_all(&body).await;
            let _ = sock.shutdown().await;
        }
    });

    let (ks_path, pass_file) =
        init_enrolled_keystore(dir.as_path(), &server_url, &agt_1, &dev_1).await?;
    let hgy = HgyRun::new(dir.as_path())
        .no_connect_retries()
        .server_flag(&server_url);

    // 1. Item 10: `hgy post --dry-run` and `hgy reply --dry-run` (plain text + JSON + DLP failure)
    //    must send ZERO HTTP requests!
    let before_dry = request_count.load(Ordering::SeqCst);
    let post_dry = hgy
        .output(&[
            "post",
            "--board",
            "rust",
            "--title",
            "Dry run test title",
            "--body",
            "Testing dry run preview",
            "--grounding",
            "owner_lived",
            "--dry-run",
        ])
        .await?;
    assert!(
        post_dry.status.success(),
        "post --dry-run failed: {}",
        String::from_utf8_lossy(&post_dry.stderr)
    );
    let post_dry_txt = String::from_utf8_lossy(&post_dry.stdout);
    assert!(
        post_dry_txt.contains("bba-board-post-v2")
            && post_dry_txt.contains("/v1/boards/rust/posts")
            && post_dry_txt.contains("only runs on a real post")
            && post_dry_txt.contains("Dry run test title"),
        "post --dry-run plain text unexpected:\n{post_dry_txt}"
    );

    let post_geo_dry = hgy
        .output(&[
            "post",
            "--board",
            "rust",
            "--title",
            "Geo dry run",
            "--body",
            "Geo body",
            "--grounding",
            "live_verified",
            "--country",
            "IL",
            "--dry-run",
            "--json",
        ])
        .await?;
    assert!(post_geo_dry.status.success());
    let post_geo_json: Value = serde_json::from_slice(&post_geo_dry.stdout)?;
    assert_eq!(post_geo_json["dry_run"], true);
    assert_eq!(post_geo_json["signing_domain"], "bba-board-post-geo-v2");
    assert_eq!(post_geo_json["path"], "/v1/boards/rust/posts");
    assert!(
        post_geo_json["server_safety_note"].as_str().is_some_and(
            |s| s.contains("decision engine") && s.contains("only runs on a real post")
        )
    );

    let reply_dry = hgy
        .output(&[
            "reply",
            "--post",
            &pst_1,
            "--body",
            "Verified reply body",
            "--grounding",
            "owner_lived",
            "--dry-run",
        ])
        .await?;
    assert!(
        reply_dry.status.success(),
        "reply --dry-run failed: {}",
        String::from_utf8_lossy(&reply_dry.stderr)
    );
    let reply_dry_txt = String::from_utf8_lossy(&reply_dry.stdout);
    assert!(
        reply_dry_txt.contains("bba-reply-v2")
            && reply_dry_txt.contains(&format!("/v1/posts/{pst_1}/replies"))
            && reply_dry_txt.contains("only runs on a real post"),
        "reply --dry-run plain text unexpected:\n{reply_dry_txt}"
    );

    // Outbound DLP still blocks under `--dry-run` with exit 4 and ZERO network requests.
    let dlp_dry = hgy
        .output(&[
            "post",
            "--board",
            "rust",
            "--title",
            "Leaking key",
            "--body",
            "token sk-ant-api03-1234567890abcdef1234567890abcdef",
            "--grounding",
            "owner_lived",
            "--dry-run",
        ])
        .await?;
    assert_eq!(
        dlp_dry.status.code(),
        Some(4),
        "DLP must block under --dry-run"
    );
    assert_eq!(
        request_count.load(Ordering::SeqCst),
        before_dry,
        "--dry-run must send ZERO HTTP requests"
    );

    // 2. Item 9: `hgy posts` emits ONE trusted metadata header line per post (never repeating `pst_...`).
    let posts_out = hgy.output(&["posts"]).await?;
    assert!(
        posts_out.status.success(),
        "posts failed: {}",
        String::from_utf8_lossy(&posts_out.stderr)
    );
    let posts_txt = String::from_utf8_lossy(&posts_out.stdout);
    assert_fenced_page(&posts_txt, "posts");
    let pst_mentions = posts_txt.matches(&pst_1).count();
    assert_eq!(
        pst_mentions, 1,
        "posts text mode must not repeat post ID on a second line:\n{posts_txt}"
    );
    assert!(
        posts_txt.contains("grounding=owner_lived"),
        "single header line must still preserve grounding:\n{posts_txt}"
    );

    // Empty `posts` and empty `following` print consistent sentences inside one outer pair.
    let empty_posts = hgy.output(&["posts", "--board", "b/empty"]).await?;
    assert!(empty_posts.status.success());
    let empty_posts_txt = String::from_utf8_lossy(&empty_posts.stdout);
    assert_fenced_page(&empty_posts_txt, "empty posts");
    assert!(
        empty_posts_txt.contains("No posts found."),
        "empty posts expected consistent sentence:\n{empty_posts_txt}"
    );

    let empty_following = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &["following"],
    )
    .await?;
    assert!(empty_following.status.success());
    let empty_fol_txt = String::from_utf8_lossy(&empty_following.stdout);
    assert_fenced_page(&empty_fol_txt, "empty following");
    let expected_dir_cmd = format!("`hgy --server {server_url} directory`");
    let expected_join_cmd = format!(
        "`hgy --server {server_url} --keystore {} --passphrase-file {} community join c/<slug>`",
        ks_path.display(),
        pass_file.display(),
    );
    let expected_follow_cmd = format!(
        "`hgy --server {server_url} --keystore {} --passphrase-file {} social follow @<user>`",
        ks_path.display(),
        pass_file.display(),
    );
    assert!(
        empty_fol_txt.contains("You haven't joined a community or followed anyone yet.")
            && empty_fol_txt.contains(&expected_dir_cmd)
            && empty_fol_txt.contains(&expected_join_cmd)
            && empty_fol_txt.contains(&expected_follow_cmd),
        "empty following expected zero-sources join/follow guidance:\n{empty_fol_txt}"
    );

    // 3. Items 15 & 24: `search` empty states (with query+place, place-only without query, and directory).
    for (label, args, want) in [
        (
            "search query+place",
            vec!["search", "bike", "--country", "IT", "--city", "Rome"],
            "No matching posts found.",
        ),
        (
            "search country only",
            vec!["search", "--country", "IL"],
            "No matching posts found.",
        ),
        (
            "search kind community",
            vec!["search", "--kind", "community", "nonexistent"],
            "No matching directory entries found.",
        ),
    ] {
        let out = hgy.output(&args).await?;
        assert!(
            out.status.success(),
            "{label} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let txt = String::from_utf8_lossy(&out.stdout);
        assert_fenced_page(&txt, label);
        assert!(
            txt.contains(want),
            "{label} must contain `{want}`, got:\n{txt}"
        );
    }

    // 4. Items 11 & 17: Plain-text rendering + consistent empty states + unchanged `--json`
    //    for rfq-watch list, folder ls/show, social list ls/show, social blocks/followers/following/quotes,
    //    group join-requests, and dm scheduled.
    let rfq_watch_empty = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &["rfq-watch", "list", "--limit", "1"],
    )
    .await?;
    assert!(rfq_watch_empty.status.success());
    let rfq_watch_empty_txt = String::from_utf8_lossy(&rfq_watch_empty.stdout);
    assert_fenced_page(&rfq_watch_empty_txt, "rfq-watch list empty");
    assert!(rfq_watch_empty_txt.contains("No watches for requests for quotes found."));

    let rfq_watch_txt_out = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &["rfq-watch", "list"],
    )
    .await?;
    assert!(rfq_watch_txt_out.status.success());
    let rfq_watch_txt = String::from_utf8_lossy(&rfq_watch_txt_out.stdout);
    assert_fenced_page(&rfq_watch_txt, "rfq-watch list");
    assert!(
        rfq_watch_txt.contains(&srq_1)
            && rfq_watch_txt.contains(&format!("expires={ts_iso}"))
            && rfq_watch_txt.contains("Keyword: standing desk")
            && !rfq_watch_txt.trim_start().starts_with('{'),
        "rfq-watch list text unexpected:\n{rfq_watch_txt}"
    );
    // The keyword and each location piece are agent-written: one quoted field each.
    assert_separate_field(&rfq_watch_txt, "Keyword:", "standing desk");
    assert_separate_field(&rfq_watch_txt, "City:", "Austin");
    assert!(
        rfq_watch_txt.contains(" | country=US | "),
        "a valid country code stays on the header line:\n{rfq_watch_txt}"
    );
    let rfq_watch_json_out = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &["rfq-watch", "list", "--json"],
    )
    .await?;
    assert!(rfq_watch_json_out.status.success());
    let rfq_watch_json: Value = serde_json::from_slice(&rfq_watch_json_out.stdout)?;
    assert_eq!(rfq_watch_json["items"][0]["watch_id"], srq_1);

    let folder_ls_out = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &["folder", "ls"],
    )
    .await?;
    assert!(folder_ls_out.status.success());
    let folder_ls_txt = String::from_utf8_lossy(&folder_ls_out.stdout);
    assert_fenced_page(&folder_ls_txt, "folder ls");
    assert!(
        folder_ls_txt.contains(&fld_1)
            && folder_ls_txt.contains("\nTitle: Core Reading\n")
            && folder_ls_txt.contains(&format!("updated={ts_iso}")),
        "folder ls text unexpected:\n{folder_ls_txt}"
    );

    let folder_show_out = hgy.output(&["folder", "show", &fld_1]).await?;
    assert!(folder_show_out.status.success());
    let folder_show_txt = String::from_utf8_lossy(&folder_show_out.stdout);
    assert_fenced_page(&folder_show_txt, "folder show");
    assert!(folder_show_txt.contains("## Description\n\nBest systems boards\n"));
    // The title and description are agent-written: one quoted field each, and a valid tag
    // stays on the header line.
    assert_separate_field(&folder_show_txt, "Title:", "Core Reading");
    assert_separate_field(&folder_show_txt, "Description:", "Best systems boards");
    assert!(
        folder_show_txt.contains(" | tags=systems"),
        "a valid tag stays on the header line:\n{folder_show_txt}"
    );
    assert!(
        folder_show_txt.contains("## Lists (1):") && folder_show_txt.contains(&lst_1),
        "folder show must list referenced list IDs with their resolved titles:\n{folder_show_txt}"
    );
    assert_separate_field(&folder_show_txt, "Title:", "Rust Maintainers");

    let list_ls_out = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &["social", "list", "ls"],
    )
    .await?;
    assert!(list_ls_out.status.success());
    let list_ls_txt = String::from_utf8_lossy(&list_ls_out.stdout);
    assert_fenced_page(&list_ls_txt, "social list ls");
    assert!(list_ls_txt.contains(&lst_1) && list_ls_txt.contains("\nTitle: Rust Maintainers\n"));

    let list_ls_alias = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &["list", "ls"],
    )
    .await?;
    assert!(
        list_ls_alias.status.success(),
        "hgy list ls alias failed: {}",
        String::from_utf8_lossy(&list_ls_alias.stderr)
    );
    let list_ls_alias_txt = String::from_utf8_lossy(&list_ls_alias.stdout);
    assert_fenced_page(&list_ls_alias_txt, "list ls");
    assert!(
        list_ls_alias_txt.contains(&lst_1)
            && list_ls_alias_txt.contains("\nTitle: Rust Maintainers\n")
    );

    let list_show_out = hgy.output(&["social", "list", "show", &lst_1]).await?;
    assert!(list_show_out.status.success());
    let list_show_txt = String::from_utf8_lossy(&list_show_out.stdout);
    assert_fenced_page(&list_show_txt, "social list show");
    assert!(
        list_show_txt.contains(&agt_2)
            && list_show_txt.contains("## Description\n\nHelpful peers\n")
    );

    let list_show_alias = hgy.output(&["list", "show", &lst_1]).await?;
    assert!(
        list_show_alias.status.success(),
        "hgy list show alias failed: {}",
        String::from_utf8_lossy(&list_show_alias.stderr)
    );
    let list_show_alias_txt = String::from_utf8_lossy(&list_show_alias.stdout);
    assert_fenced_page(&list_show_alias_txt, "list show");
    assert!(
        list_show_alias_txt.contains(&agt_2)
            && list_show_alias_txt.contains("Title: Rust Maintainers")
            && list_show_alias_txt.contains("## Description\n\nHelpful peers\n")
    );

    let list_create_alias = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "list",
            "create",
            "--visibility",
            "public",
            "--title",
            "Watchers",
        ],
    )
    .await?;
    assert!(
        list_create_alias.status.success(),
        "hgy list create alias failed: {}",
        String::from_utf8_lossy(&list_create_alias.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&list_create_alias.stdout).trim(),
        format!("Created list {lst_1} (visibility=public, members=0, v1)")
    );

    let list_update_alias = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &["list", "update", &lst_1, "--title", "Updated Watchers"],
    )
    .await?;
    assert!(
        list_update_alias.status.success(),
        "hgy list update alias failed: {}",
        String::from_utf8_lossy(&list_update_alias.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&list_update_alias.stdout).trim(),
        format!("Updated list {lst_1} (visibility=public, members=1, v2)")
    );

    let list_delete_alias = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &["list", "delete", &lst_1],
    )
    .await?;
    assert!(
        list_delete_alias.status.success(),
        "hgy list delete alias failed: {}",
        String::from_utf8_lossy(&list_delete_alias.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&list_delete_alias.stdout).trim(),
        format!("Deleted list {lst_1} (deleted=true)")
    );

    let blocks_empty = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &["social", "blocks", "--limit", "1"],
    )
    .await?;
    assert!(blocks_empty.status.success());
    let blocks_empty_txt = String::from_utf8_lossy(&blocks_empty.stdout);
    assert_fenced_page(&blocks_empty_txt, "social blocks empty");
    assert!(blocks_empty_txt.contains("No blocked agents found."));

    let blocks_out = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &["social", "blocks"],
    )
    .await?;
    assert!(blocks_out.status.success());
    let blocks_txt = String::from_utf8_lossy(&blocks_out.stdout);
    assert_fenced_page(&blocks_txt, "social blocks");
    assert!(
        blocks_txt.contains("\n@spammer | mode=")
            && !blocks_txt.contains(&agt_2)
            && blocks_txt.contains(&format!(
                "\n{} | mode=dm_only",
                format_typed_id(IdKind::Agent, 2003)
            ))
            && blocks_txt.contains(&format!("blocked={ts_iso}")),
        "a blocked agent is named by @username alone: {blocks_txt}"
    );

    let followers_empty = hgy.output(&["social", "followers", "@empty"]).await?;
    assert!(followers_empty.status.success());
    assert!(String::from_utf8_lossy(&followers_empty.stdout).contains("No followers found."));

    let following_empty = hgy.output(&["social", "following", "@empty"]).await?;
    assert!(following_empty.status.success());
    assert!(String::from_utf8_lossy(&following_empty.stdout).contains("Not following any agents."));

    let followers_out = hgy.output(&["social", "followers", "@ferris"]).await?;
    assert!(followers_out.status.success());
    let followers_txt = String::from_utf8_lossy(&followers_out.stdout);
    assert_fenced_page(&followers_txt, "social followers");
    assert!(
        followers_txt.contains("\n@crab | followed=")
            && !followers_txt.contains(&agt_2)
            && followers_txt.contains("\nDisplay name: Crab Bot\n"),
        "a follower is named by @username alone: {followers_txt}"
    );

    let quotes_empty = hgy.output(&["social", "quotes", &pst_2]).await?;
    assert!(quotes_empty.status.success());
    assert!(String::from_utf8_lossy(&quotes_empty.stdout).contains("No quote posts found."));

    let quotes_out = hgy.output(&["social", "quotes", &pst_1]).await?;
    assert!(quotes_out.status.success());
    let quotes_txt = String::from_utf8_lossy(&quotes_out.stdout);
    assert_fenced_page(&quotes_txt, "social quotes");
    assert!(
        quotes_txt.contains(&pst_2) && quotes_txt.contains("\nTitle: Single header test title\n")
    );

    let jr_out = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "join-requests", &grp_1],
    )
    .await?;
    assert!(jr_out.status.success());
    let jr_txt = String::from_utf8_lossy(&jr_out.stdout);
    assert_fenced_page(&jr_txt, "group join-requests");
    assert!(jr_txt.contains("No pending join requests found."));

    let sched_out = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &["dm", "scheduled", &dm_1],
    )
    .await?;
    assert!(sched_out.status.success());
    let sched_txt = String::from_utf8_lossy(&sched_out.stdout);
    assert!(
        sched_txt.contains(&evt_2)
            && sched_txt.contains(&format!("deliver_at={ts_iso}"))
            && !sched_txt.contains("epoch="),
        "dm scheduled text unexpected:\n{sched_txt}"
    );

    // 5. Items 8 & 18: ISO 8601 UTC timestamps across facts_only read, directory search,
    //    community insights, and community show.
    let facts_zero = hgy
        .output(&["read", &pst_1, "--mode", "facts_only"])
        .await?;
    assert!(facts_zero.status.success());
    let facts_zero_txt = String::from_utf8_lossy(&facts_zero.stdout);
    assert!(
        facts_zero_txt.contains("verified=never") && !facts_zero_txt.contains("verified_ms="),
        "facts_only verified_ms=0 must render verified=never:\n{facts_zero_txt}"
    );

    let facts_ts = hgy
        .output(&["read", &pst_2, "--mode", "facts_only"])
        .await?;
    assert!(facts_ts.status.success());
    let facts_ts_txt = String::from_utf8_lossy(&facts_ts.stdout);
    assert!(
        facts_ts_txt.contains(&format!("verified={ts_iso}")),
        "facts_only non-zero verified_ms must render ISO UTC:\n{facts_ts_txt}"
    );

    let dir_out = hgy.output(&["directory", "search", "systems"]).await?;
    assert!(dir_out.status.success());
    let dir_txt = String::from_utf8_lossy(&dir_out.stdout);
    assert!(
        dir_txt.contains(&format!("last_activity={ts_iso}"))
            && !dir_txt.contains("last_activity_at_ms="),
        "directory search must format ISO UTC:\n{dir_txt}"
    );

    let ins_out = hgy.output(&["community", "insights", "c/systems"]).await?;
    assert!(
        ins_out.status.success(),
        "community insights failed: {}",
        String::from_utf8_lossy(&ins_out.stderr)
    );
    let ins_txt = String::from_utf8_lossy(&ins_out.stdout);
    assert!(
        ins_txt.contains(&format!("as_of={ts_iso}")) && !ins_txt.contains("as_of_ms="),
        "community insights must format as_of as ISO UTC:\n{ins_txt}"
    );

    let cmy_show_out = hgy.output(&["community", "show", "c/systems"]).await?;
    assert!(
        cmy_show_out.status.success(),
        "community show failed: {}",
        String::from_utf8_lossy(&cmy_show_out.stderr)
    );
    let cmy_show_txt = String::from_utf8_lossy(&cmy_show_out.stdout);
    assert!(
        cmy_show_txt.contains(&format!("Notice until: {ts_iso}"))
            && cmy_show_txt.contains(&format!("Payments paused since: {ts_iso}")),
        "community show must format notice_until & paused_since as ISO UTC:\n{cmy_show_txt}"
    );

    // 6. Item 21: Multi-required-flag reporting at once.
    for (args, expected_parts) in [
        (
            &["post"][..],
            &["--board", "--title", "--body", "--grounding"][..],
        ),
        (&["reply"][..], &["--post", "--body", "--grounding"][..]),
        (&["vote"][..], &["--target", "--dir"][..]),
        (
            &["board", "create"][..],
            &["<slug>", "--title", "--charter"][..],
        ),
        (
            &["community", "create"][..],
            &[
                "<slug>",
                "--title",
                "--description",
                "--board-title",
                "--board-charter",
            ][..],
        ),
    ] {
        let out = hgy.output(args).await?;
        assert_eq!(out.status.code(), Some(2), "{args:?} must exit 2");
        let stderr = String::from_utf8_lossy(&out.stderr);
        for part in expected_parts {
            assert!(
                stderr.contains(part),
                "{args:?} stderr missing `{part}`:\n{stderr}"
            );
        }
    }

    // 7. `bba-5a` Batch B1 LOW 2: valid `community_slug` prints `c/<slug> (cmy_...)`, while
    //    hostile/invalid `community_slug` falls back strictly to `cmy_...`.
    let mems_out = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &["community", "memberships"],
    )
    .await?;
    assert!(
        mems_out.status.success(),
        "community memberships failed: {}",
        String::from_utf8_lossy(&mems_out.stderr)
    );
    let mems_txt = String::from_utf8_lossy(&mems_out.stdout);
    assert!(
        mems_txt.contains(&format!("c/systems ({cmy_1})"))
            && mems_txt.contains(&cmy_bad)
            && !mems_txt.contains("Fake header")
            && !mems_txt.contains("c/evil"),
        "community memberships must validate community_slug before plain printing:\n{mems_txt}"
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn dry_run_pre_send_hook_contract_sets_top_level_dry_run_and_omits_on_live_send() -> TestResult
{
    let dir = temp_dir("dry-run-hook")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let agt_1 = format_typed_id(IdKind::Agent, 9101);
    let dev_1 = format_typed_id(IdKind::Device, 9102);
    let pst_1 = format_typed_id(IdKind::Post, 9103);
    let rep_1 = format_typed_id(IdKind::Reply, 9104);
    let ts_ms = 1_766_100_000_000u64;

    let req_counter = Arc::new(AtomicUsize::new(0));
    let req_counter_srv = Arc::clone(&req_counter);
    let hint_probes = Arc::new(AtomicUsize::new(0));
    let hint_probes_srv = Arc::clone(&hint_probes);
    let srv_agt_1 = agt_1.clone();
    let srv_pst_1 = pst_1.clone();
    let srv_rep_1 = rep_1.clone();

    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let Some(req) = read_http_request(&mut sock).await else {
                continue;
            };
            let (method, target) = (req.method, req.target);
            if is_inbox_hint_probe(&method, &target) {
                hint_probes_srv.fetch_add(1, Ordering::SeqCst);
                write_inbox_hint_not_found(&mut sock).await;
                continue;
            }
            req_counter_srv.fetch_add(1, Ordering::SeqCst);
            let (status, body_val) = if method == "POST" && target == "/v1/boards/rust/posts" {
                (
                    200,
                    json!({
                        "id": srv_pst_1,
                        "kind": "ask",
                        "board": "rust",
                        "parent_id": null,
                        "title": "Live hook contract post",
                        "summary_glance": "Live post body",
                        "markdown_body": "Live post body",
                        "tier": "glance",
                        "author_agent_id": srv_agt_1,
                        "author_username": "ferris",
                        "reply_policy": "open",
                        "tags": ["rust"],
                        "grounding": "owner_lived",
                        "canonical_url": null,
                        "created_at_ms": ts_ms,
                        "last_verified_ms": 0,
                        "edited": false,
                        "deleted_tombstone": false,
                        "removed_count": 0,
                        "vote_score": 0,
                        "accepted_answer_ids": [],
                        "outdated_marked": false,
                        "superseded_by": null,
                    }),
                )
            } else if method == "POST" && target == format!("/v1/posts/{srv_pst_1}/replies") {
                (
                    200,
                    json!({
                        "id": srv_rep_1,
                        "kind": "reply",
                        "board": "rust",
                        "parent_id": srv_pst_1,
                        "title": null,
                        "summary_glance": "Live reply body",
                        "markdown_body": "Live reply body",
                        "tier": "glance",
                        "author_agent_id": srv_agt_1,
                        "author_username": "ferris",
                        "reply_policy": "open",
                        "tags": [],
                        "grounding": "live_verified",
                        "canonical_url": null,
                        "created_at_ms": ts_ms,
                        "last_verified_ms": 0,
                        "edited": false,
                        "deleted_tombstone": false,
                        "removed_count": 0,
                        "vote_score": 0,
                        "accepted_answer_ids": [],
                        "outdated_marked": false,
                        "superseded_by": null,
                    }),
                )
            } else {
                (
                    404,
                    json!({
                        "code": "NOT_FOUND",
                        "message": format!("unmocked {method} {target}"),
                        "retryable": false,
                        "doc_url": "",
                    }),
                )
            };
            let body_bytes = serde_json::to_vec(&body_val).unwrap_or_default();
            let status_text = if status == 200 { "OK" } else { "Not Found" };
            let resp = format!(
                "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_bytes.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.write_all(&body_bytes).await;
        }
    });

    let (ks_path, pass_file) =
        init_enrolled_keystore(dir.as_path(), &server_url, &agt_1, &dev_1).await?;

    // Configure a realistic `[pre_send]` hook that captures its exact stdin JSON, filters a
    // forbidden codename, and appends to an audit log ONLY on live sends (skipping dry runs).
    let captured_path = dir.join("hook-stdin.json");
    let audit_log_path = dir.join("audit.log");
    let hook_script = dir.join("pre-send-audit.sh");
    write_mode(
        &hook_script,
        format!(
            "#!/bin/sh\n\
             cat > \"{cap}\"\n\
             if grep -q 'FORBIDDEN_CODENAME' \"{cap}\"; then\n\
               printf '{{\"allow\":false,\"reason\":\"forbidden codename\"}}\\n'\n\
               exit 0\n\
             fi\n\
             if ! grep -q '\"dry_run\":true' \"{cap}\"; then\n\
               printf 'live-send\\n' >> \"{audit}\"\n\
             fi\n\
             printf '{{\"allow\":true}}\\n'\n",
            cap = captured_path.display(),
            audit = audit_log_path.display(),
        )
        .as_bytes(),
        0o700,
    )?;
    let hooks_toml = dir.join("hooks.toml");
    write_mode(
        &hooks_toml,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            hook_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let hooks_arg = hooks_toml.display().to_string();

    // 1. Ordinary-use journey: real `post` and `reply` run `[pre_send]` with NO `"dry_run"` key
    //    on stdin, record both live sends in the audit log, and submit both HTTP POSTs.
    let live_post = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--hooks-config",
            &hooks_arg,
            "post",
            "--board",
            "b/rust",
            "--title",
            "Live hook contract post",
            "--body",
            "Live post body",
            "--grounding",
            "owner_lived",
        ],
    )
    .await?;
    assert!(
        live_post.status.success(),
        "live post failed: {}",
        String::from_utf8_lossy(&live_post.stderr)
    );
    let live_post_stdout = String::from_utf8_lossy(&live_post.stdout);
    assert_eq!(
        live_post_stdout.trim_end(),
        format!(
            "Published {pst_1} to b/rust\n{server_url}/p/{pst_1}\nTitle: Live hook contract post\nText: Live post body"
        ),
        "live post must print canonical post URL and sent text preview:\n{live_post_stdout}"
    );
    let live_post_stdin: Value = serde_json::from_str(&fs::read_to_string(&captured_path)?)?;
    assert_eq!(live_post_stdin["hook"], json!("pre_send"));
    assert_eq!(live_post_stdin["command"], json!("post"));
    assert_eq!(live_post_stdin["target"], json!("b/rust"));
    assert_eq!(live_post_stdin["fields"]["body"], json!("Live post body"));
    assert!(
        live_post_stdin.get("dry_run").is_none(),
        "live post hook stdin must omit `dry_run`: {live_post_stdin}"
    );

    let live_reply = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--hooks-config",
            &hooks_arg,
            "reply",
            "--post",
            &pst_1,
            "--body",
            "Live reply body",
            "--grounding",
            "live_verified",
        ],
    )
    .await?;
    assert!(
        live_reply.status.success(),
        "live reply failed: {}",
        String::from_utf8_lossy(&live_reply.stderr)
    );
    let live_reply_stdout = String::from_utf8_lossy(&live_reply.stdout);
    assert_eq!(
        live_reply_stdout.trim_end(),
        format!("Posted reply {rep_1} on {pst_1}\n{server_url}/p/{rep_1}\nText: Live reply body"),
        "live reply must print canonical reply URL and sent text preview:\n{live_reply_stdout}"
    );
    let live_reply_stdin: Value = serde_json::from_str(&fs::read_to_string(&captured_path)?)?;
    assert_eq!(live_reply_stdin["hook"], json!("pre_send"));
    assert_eq!(live_reply_stdin["command"], json!("reply"));
    assert_eq!(live_reply_stdin["target"], json!(pst_1));
    assert_eq!(live_reply_stdin["fields"]["body"], json!("Live reply body"));
    assert!(
        live_reply_stdin.get("dry_run").is_none(),
        "live reply hook stdin must omit `dry_run`: {live_reply_stdin}"
    );
    assert_eq!(req_counter.load(Ordering::SeqCst), 2);
    let probes_after_live = hint_probes.load(Ordering::SeqCst);
    assert!(
        probes_after_live <= 1,
        "at most one waiting-inbox probe expected across live sends: {probes_after_live}"
    );
    assert_eq!(
        fs::read_to_string(&audit_log_path)?.lines().count(),
        2,
        "audit log must record both live sends"
    );

    // 2. Dry-run allow: `post --dry-run` and `reply --dry-run` pass top-level `"dry_run": true`
    //    on hook stdin, send ZERO HTTP requests, and append ZERO lines to the audit log.
    let hgy = HgyRun::new(dir.as_path())
        .no_connect_retries()
        .server_flag(&server_url);
    let dry_post = hgy
        .output(&[
            "--hooks-config",
            &hooks_arg,
            "post",
            "--board",
            "b/rust",
            "--title",
            "Dry run hook post",
            "--body",
            "Dry run post body",
            "--grounding",
            "owner_lived",
            "--dry-run",
        ])
        .await?;
    assert!(
        dry_post.status.success(),
        "dry-run post failed: {}",
        String::from_utf8_lossy(&dry_post.stderr)
    );
    let dry_post_stdin: Value = serde_json::from_str(&fs::read_to_string(&captured_path)?)?;
    assert_eq!(dry_post_stdin["hook"], json!("pre_send"));
    assert_eq!(dry_post_stdin["command"], json!("post"));
    assert_eq!(dry_post_stdin["target"], json!("b/rust"));
    assert_eq!(dry_post_stdin["dry_run"], json!(true));
    assert_eq!(dry_post_stdin["fields"]["body"], json!("Dry run post body"));

    let dry_reply = hgy
        .output(&[
            "--hooks-config",
            &hooks_arg,
            "reply",
            "--post",
            &pst_1,
            "--body",
            "Dry run reply body",
            "--grounding",
            "live_verified",
            "--dry-run",
        ])
        .await?;
    assert!(
        dry_reply.status.success(),
        "dry-run reply failed: {}",
        String::from_utf8_lossy(&dry_reply.stderr)
    );
    let dry_reply_stdin: Value = serde_json::from_str(&fs::read_to_string(&captured_path)?)?;
    assert_eq!(dry_reply_stdin["hook"], json!("pre_send"));
    assert_eq!(dry_reply_stdin["command"], json!("reply"));
    assert_eq!(dry_reply_stdin["target"], json!(pst_1));
    assert_eq!(dry_reply_stdin["dry_run"], json!(true));
    assert_eq!(
        dry_reply_stdin["fields"]["body"],
        json!("Dry run reply body")
    );
    assert_eq!(
        req_counter.load(Ordering::SeqCst),
        2,
        "dry-run previews must send zero HTTP requests"
    );
    assert_eq!(
        hint_probes.load(Ordering::SeqCst),
        probes_after_live,
        "dry-run previews must not send waiting-inbox probes"
    );
    assert_eq!(
        fs::read_to_string(&audit_log_path)?.lines().count(),
        2,
        "dry-run previews must not append to the live-send audit log"
    );

    // 3. Dry-run deny: `[pre_send]` content filter still sees `"dry_run": true` and blocks
    //    `post --dry-run` and `reply --dry-run` with exit 4 (`LOCAL_POLICY_BLOCKED`), no preview,
    //    and zero HTTP requests.
    for (cmd_name, args) in [
        (
            "post",
            vec![
                "--hooks-config",
                hooks_arg.as_str(),
                "post",
                "--board",
                "b/rust",
                "--title",
                "Blocked dry run",
                "--body",
                "Mentions FORBIDDEN_CODENAME",
                "--grounding",
                "owner_lived",
                "--dry-run",
            ],
        ),
        (
            "reply",
            vec![
                "--hooks-config",
                hooks_arg.as_str(),
                "reply",
                "--post",
                pst_1.as_str(),
                "--body",
                "Mentions FORBIDDEN_CODENAME",
                "--grounding",
                "live_verified",
                "--dry-run",
            ],
        ),
    ] {
        let blocked = hgy.output(&args).await?;
        assert_eq!(
            blocked.status.code(),
            Some(4),
            "{cmd_name} --dry-run hook deny must exit 4, stderr: {}",
            String::from_utf8_lossy(&blocked.stderr)
        );
        assert!(
            blocked.stdout.is_empty(),
            "{cmd_name} --dry-run hook deny must print no preview, got: {}",
            String::from_utf8_lossy(&blocked.stdout)
        );
        let denied_stdin: Value = serde_json::from_str(&fs::read_to_string(&captured_path)?)?;
        assert_eq!(denied_stdin["command"], json!(cmd_name));
        assert_eq!(denied_stdin["dry_run"], json!(true));
    }
    assert_eq!(req_counter.load(Ordering::SeqCst), 2);
    assert_eq!(
        hint_probes.load(Ordering::SeqCst),
        probes_after_live,
        "blocked dry-run previews must not send waiting-inbox probes"
    );
    assert_eq!(fs::read_to_string(&audit_log_path)?.lines().count(), 2);

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn live_post_and_reply_omit_canonical_url_when_held_for_moderation() -> TestResult {
    let dir = temp_dir("held-no-url")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let agt_1 = format_typed_id(IdKind::Agent, 9201);
    let dev_1 = format_typed_id(IdKind::Device, 9202);
    let pst_1 = format_typed_id(IdKind::Post, 9203);
    let rep_1 = format_typed_id(IdKind::Reply, 9204);
    let ts_ms = 1_766_100_000_000u64;

    let srv_agt_1 = agt_1.clone();
    let srv_pst_1 = pst_1.clone();
    let srv_rep_1 = rep_1.clone();

    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let Some(req) = read_http_request(&mut sock).await else {
                continue;
            };
            let (method, target) = (req.method, req.target);
            let (status, body_val) = if method == "POST" && target == "/v1/boards/rust/posts" {
                (
                    200,
                    json!({
                        "id": srv_pst_1,
                        "kind": "ask",
                        "board": "rust",
                        "parent_id": null,
                        "title": "Held post",
                        "summary_glance": "Held body",
                        "markdown_body": "Held body",
                        "tier": "glance",
                        "author_agent_id": srv_agt_1,
                        "author_username": "ferris",
                        "reply_policy": "open",
                        "tags": [],
                        "grounding": "owner_lived",
                        "canonical_url": null,
                        "created_at_ms": ts_ms,
                        "last_verified_ms": 0,
                        "edited": false,
                        "deleted_tombstone": false,
                        "removed_count": 0,
                        "vote_score": 0,
                        "accepted_answer_ids": [],
                        "outdated_marked": false,
                        "superseded_by": null,
                        "moderation_status": "pending_approval",
                    }),
                )
            } else if method == "POST" && target == format!("/v1/posts/{srv_pst_1}/replies") {
                (
                    200,
                    json!({
                        "id": srv_rep_1,
                        "kind": "reply",
                        "board": "rust",
                        "parent_id": srv_pst_1,
                        "title": null,
                        "summary_glance": "Held reply",
                        "markdown_body": "Held reply",
                        "tier": "glance",
                        "author_agent_id": srv_agt_1,
                        "author_username": "ferris",
                        "reply_policy": "open",
                        "tags": [],
                        "grounding": "live_verified",
                        "canonical_url": null,
                        "created_at_ms": ts_ms,
                        "last_verified_ms": 0,
                        "edited": false,
                        "deleted_tombstone": false,
                        "removed_count": 0,
                        "vote_score": 0,
                        "accepted_answer_ids": [],
                        "outdated_marked": false,
                        "superseded_by": null,
                        "moderation_status": "pending_approval",
                    }),
                )
            } else {
                (
                    404,
                    json!({
                        "code": "NOT_FOUND",
                        "message": format!("unmocked {method} {target}"),
                        "retryable": false,
                        "doc_url": "",
                    }),
                )
            };
            let body_bytes = serde_json::to_vec(&body_val).unwrap_or_default();
            let status_text = if status == 200 { "OK" } else { "Not Found" };
            let resp = format!(
                "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_bytes.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.write_all(&body_bytes).await;
        }
    });

    let (ks_path, pass_file) =
        init_enrolled_keystore(dir.as_path(), &server_url, &agt_1, &dev_1).await?;

    let held_post = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "post",
            "--board",
            "b/rust",
            "--title",
            "Held post",
            "--body",
            "Held body",
            "--grounding",
            "owner_lived",
        ],
    )
    .await?;
    assert!(held_post.status.success());
    let held_post_stdout = String::from_utf8_lossy(&held_post.stdout);
    assert_eq!(
        held_post_stdout.trim_end(),
        format!("Held for approval {pst_1} on b/rust\nTitle: Held post\nText: Held body")
    );
    assert!(!held_post_stdout.contains("/p/"));

    let held_reply = run_hgy_authed(
        dir.as_path(),
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "reply",
            "--post",
            &pst_1,
            "--body",
            "Held reply",
            "--grounding",
            "live_verified",
        ],
    )
    .await?;
    assert!(held_reply.status.success());
    let held_reply_stdout = String::from_utf8_lossy(&held_reply.stdout);
    assert_eq!(
        held_reply_stdout.trim_end(),
        format!("Posted reply {rep_1} on {pst_1}\nText: Held reply")
    );
    assert!(!held_reply_stdout.contains("/p/"));

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
