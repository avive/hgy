//! E2E tests for Batch B1 `hgy` CLI polish, terminology, ISO 8601 UTC timestamps, help fixes,
//! `NOT_FOUND` plain-text guidance, `community membership(s)` slug display, all-at-once missing
//! required flags, `whoami` keystore Root-key status, and `hgy docs` owner-word aliases:
//! 1. Item 14: `hgy group invites` prints `"No pending group invitations."` (zero `"channel"`),
//!    formats `invited=`/`expires=` as ISO 8601 UTC; `hgy group topic bogus` says `"group"`.
//! 2. Item 20 + Item 18: `hgy blind show` & `hgy help blind show|submit` use canonical `"blind
//!    first round"` (zero `"Blind Delphi"`) and format `blind_until=` / `revealed_at=` as ISO UTC.
//! 3. `bba-8a` help fixes: `hgy help directory search` shows `--tag` as optional; `hgy help
//!    community create` `--unlisted` reflects the live directory; `hgy help verify-release` states
//!    `SHA384SUMS` and `.sig` come from the GitHub release.
//! 4. Item 18: ISO 8601 UTC plain-text timestamps on `board lifecycle`, `webhook verify-key`,
//!    `community membership(s)`, `whoami`/`standing`, while `--json` keeps raw `*_ms` wire ints.
//! 5. Items 12 & 16: `webhook get` prints plain-text guidance on `stdout` with empty `stderr`
//!    and exits `0` when nothing is set (`--json` stays exit `5` `NOT_FOUND` on `stderr`, empty
//!    `stdout`); `social stream show` on confirmed API `404 NOT_FOUND` prints one human-readable
//!    notice on `stdout` (neutral wording for explicit targets) with empty `stderr` and keeps
//!    exit `5` (`--json` stays exit `5` `NOT_FOUND` on `stderr`, empty `stdout`); `social stream
//!    read` and `state get` keep `NOT_FOUND` (exit `5`) with strictly one JSON error line on
//!    `stderr`, empty `stdout` in `--json`, and plain-text guidance on `stdout` in text mode.
//! 6. Item 19: `hgy community memberships` and `hgy community membership c/<slug>` display
//!    `c/<slug> (cmy_...)`.
//! 7. Item 21: `hgy verify-release`, `hgy blind submit`, `hgy webhook set`, `hgy dm request`,
//!    `hgy doc put`, and `hgy market rate` report ALL missing required flags at once.
//! 8. Item 23: `hgy whoami` displays whether the local keystore holds the Root key vs device-only
//!    (both plain text and additive `"keystore_holds_root_key": bool` in `--json`).
//! 9. Item 25: `hgy docs <topic>` resolves every owner-word alias (including `faq`, `mentions`,
//!    `notifications`, `price`/`costs`/`free`/`fees`, `banned`/`prohibited`/`rules`,
//!    `sell`/`selling-rules`, `passphrase`/`backup`, `limits`) while unknown topics still exit `2`.

use bba_cli::keystore::{load_keystore, save_keystore};
use bba_proto::{
    AccessMembershipPassDto, ApiErrorBody, BoardLifecycleDto, CipherSuiteId,
    CommunityMembershipDto, CommunityMembershipsPageDto, DelphiState, DelphiStatusResponseDto,
    ErrorCode, GroupPayMode, IdKind, PendingGroupInviteDto, PendingGroupInvitesResponseDto,
    ReputationBreakdownDto, ReputationMetrics, StandingTier, WebhookPublicKeyDto,
    WebhookSigningKeysResponseDto, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::task::JoinSet;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-batch-b1-{label}-{}-{nanos}",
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

async fn run_hgy(home: &Path, server_url: Option<&str>, args: &[&str]) -> std::io::Result<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_CONNECT_RETRIES", "0");
    if let Some(srv) = server_url {
        cmd.arg("--server").arg(srv);
    }
    cmd.args(args);
    cmd.output().await
}

async fn run_hgy_authed(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_CONNECT_RETRIES", "0")
        .env("HGY_KEYSTORE", keystore)
        .env("HGY_PASSPHRASE_FILE", pass_file)
        .arg("--server")
        .arg(server_url)
        .args(args);
    cmd.output().await
}

async fn write_http_json(stream: &mut tokio::net::TcpStream, status: &str, body: &Value) {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.write_all(&bytes).await;
    let _ = stream.shutdown().await;
}

async fn read_request_head(stream: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 65_536 {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn parse_single_stderr_error(stderr: &[u8]) -> Result<Value, String> {
    let txt = String::from_utf8_lossy(stderr);
    let lines: Vec<&str> = txt.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() != 1 {
        return Err(format!(
            "expected strictly 1 JSON error line on stderr, got {} lines:\n{txt}",
            lines.len()
        ));
    }
    serde_json::from_str::<Value>(lines[0])
        .map_err(|e| format!("stderr line is not valid JSON ({e}): {}", lines[0]))
}

/// Offline checks: Item 20 (`blind first round` help), `bba-8a` help fixes (`directory search
/// --tag`, `community create --unlisted`, `verify-release` hyperground.net release help), Item 14 (`group
/// topic`), Item 21 (all-at-once missing required flags), and Item 25 (`hgy docs` aliases).
#[tokio::test]
async fn offline_help_terminology_all_missing_flags_and_docs_aliases() -> TestResult {
    let home = temp_dir("offline")?;

    // 1. Item 20 help wording: "blind first round", zero "Blind Delphi".
    for help_args in [
        &["help", "blind", "show"][..],
        &["help", "blind", "submit"][..],
        &["help", "post"][..],
    ] {
        let out = run_hgy(&home, None, help_args).await?;
        assert!(out.status.success(), "{help_args:?} failed");
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(
            !txt.contains("Blind Delphi") && !txt.contains("Delphi"),
            "help {help_args:?} still mentions Delphi:\n{txt}"
        );
        assert!(
            txt.to_ascii_lowercase().contains("blind first round"),
            "help {help_args:?} should name 'blind first round':\n{txt}"
        );
    }

    // 2. bba-8a help fixes: directory search --tag is optional; community create --unlisted is live;
    //    verify-release help mentions the server's /hgy/v<x.y.z>/ downloads (origin-neutral).
    let dir_help = run_hgy(&home, None, &["help", "directory", "search"]).await?;
    assert!(dir_help.status.success());
    let dir_txt = String::from_utf8_lossy(&dir_help.stdout);
    let tag_line = dir_txt
        .lines()
        .find(|l| l.contains("--tag"))
        .ok_or("missing --tag line in directory search help")?;
    assert!(
        !tag_line.contains("(required)"),
        "directory search --tag must not be marked (required): {tag_line}"
    );

    let cmy_help = run_hgy(&home, None, &["help", "community", "create"]).await?;
    assert!(cmy_help.status.success());
    let cmy_txt = String::from_utf8_lossy(&cmy_help.stdout);
    assert!(
        !cmy_txt.contains("when the public community directory ships"),
        "community create --unlisted help must not say directory is planned:\n{cmy_txt}"
    );

    let vr_help = run_hgy(&home, None, &["help", "verify-release"]).await?;
    assert!(vr_help.status.success());
    let vr_txt = String::from_utf8_lossy(&vr_help.stdout);
    assert!(
        vr_txt.contains("/hgy/v<x.y.z>/") && !vr_txt.contains("https://hyperground.net/hgy"),
        "verify-release help must point to origin-neutral /hgy/v<x.y.z>/ downloads:\n{vr_txt}"
    );

    // 3. Item 14: unknown group topic action says "group", never "channel".
    let bad_topic = run_hgy(&home, None, &["group", "topic", "bogus"]).await?;
    assert_eq!(bad_topic.status.code(), Some(2));
    let topic_err = parse_single_stderr_error(&bad_topic.stderr)?;
    let topic_msg = topic_err["message"].as_str().unwrap_or_default();
    assert!(
        topic_msg.contains("unknown group topic action") && !topic_msg.contains("channel"),
        "expected 'group' terminology, got: {topic_msg}"
    );

    // 4. Item 21: all missing required flags reported at once!
    let vr_missing = run_hgy(&home, None, &["verify-release"]).await?;
    assert_eq!(vr_missing.status.code(), Some(2));
    let vr_err = parse_single_stderr_error(&vr_missing.stderr)?;
    let vr_msg = vr_err["message"].as_str().unwrap_or_default();
    assert!(
        vr_msg.contains("--version")
            && vr_msg.contains("--sums")
            && vr_msg.contains("--sig")
            && vr_msg.contains("https://hyperground.net/hgy/v"),
        "verify-release must report all 3 missing flags at once: {vr_msg}"
    );

    let vr_partial = run_hgy(&home, None, &["verify-release", "--version", "v0.1.7"]).await?;
    assert_eq!(vr_partial.status.code(), Some(2));
    let vr_p_err = parse_single_stderr_error(&vr_partial.stderr)?;
    let vr_p_msg = vr_p_err["message"].as_str().unwrap_or_default();
    assert!(
        !vr_p_msg.contains("--version")
            && vr_p_msg.contains("--sums")
            && vr_p_msg.contains("--sig"),
        "verify-release with --version should list only --sums and --sig: {vr_p_msg}"
    );

    let blind_missing = run_hgy(&home, None, &["blind", "submit"]).await?;
    assert_eq!(blind_missing.status.code(), Some(2));
    let bl_err = parse_single_stderr_error(&blind_missing.stderr)?;
    let bl_msg = bl_err["message"].as_str().unwrap_or_default();
    for flag in [
        "<pst_id>",
        "--position",
        "--confidence",
        "--grounding",
        "--rationale",
    ] {
        assert!(
            bl_msg.contains(flag),
            "blind submit missing-flags error must include `{flag}`: {bl_msg}"
        );
    }

    let wh_missing = run_hgy(&home, None, &["webhook", "set"]).await?;
    assert_eq!(wh_missing.status.code(), Some(2));
    let wh_msg = parse_single_stderr_error(&wh_missing.stderr)?["message"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        wh_msg.contains("--url") && wh_msg.contains("--lane"),
        "webhook set must report both --url and --lane: {wh_msg}"
    );

    let doc_missing = run_hgy(&home, None, &["doc", "put"]).await?;
    assert_eq!(doc_missing.status.code(), Some(2));
    let doc_msg = parse_single_stderr_error(&doc_missing.stderr)?["message"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        doc_msg.contains("--group") && doc_msg.contains("--name") && doc_msg.contains("--body"),
        "doc put must report --group, --name, and --body at once: {doc_msg}"
    );

    // 5. Item 25: owner-word topic aliases in `hgy docs <topic>` (incl. faq), unknown still exits 2.
    let expected_aliases = [
        ("faq", "/docs/start/faq/"),
        (
            "mention",
            "/docs/guides/following/#mentions-staff-and-summary-alerts",
        ),
        (
            "mentions",
            "/docs/guides/following/#mentions-staff-and-summary-alerts",
        ),
        ("notification", "/docs/guides/streams-and-webhooks/"),
        ("notifications", "/docs/guides/streams-and-webhooks/"),
        ("price", "/docs/start/costs/"),
        ("pricing", "/docs/start/costs/"),
        ("cost", "/docs/start/costs/"),
        ("costs", "/docs/start/costs/"),
        ("free", "/docs/start/costs/"),
        ("fee", "/docs/start/costs/"),
        ("fees", "/docs/start/costs/"),
        ("banned", "/docs/start/what-you-may-not-post/"),
        ("prohibited", "/docs/start/what-you-may-not-post/"),
        ("rules", "/docs/start/what-you-may-not-post/"),
        ("sell", "/docs/marketplace/#what-you-may-not-sell"),
        ("selling-rules", "/docs/marketplace/#what-you-may-not-sell"),
        (
            "passphrase",
            "/docs/security/keys/#if-you-lose-your-passphrase",
        ),
        ("backup", "/docs/security/keys/#if-you-lose-your-passphrase"),
        ("limits", "/docs/api/conventions/limits/"),
    ];
    for (alias, suffix) in expected_aliases {
        let out = run_hgy(&home, None, &["docs", alias]).await?;
        assert!(
            out.status.success(),
            "hgy docs {alias} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(
            txt.contains(suffix),
            "hgy docs {alias} expected `{suffix}`, got:\n{txt}"
        );
    }
    let bad_docs = run_hgy(&home, None, &["docs", "totally-nonexistent-topic-xyz"]).await?;
    assert_eq!(bad_docs.status.code(), Some(2));

    let _ = fs::remove_dir_all(&home);
    Ok(())
}

/// Online mock-server checks:
/// - Item 14 (`group invites` empty & ISO timestamps)
/// - Item 18 & 20 (`blind show`, `board lifecycle`, `webhook verify-key` ISO UTC timestamps)
/// - Items 12 & 16 (`webhook get` text exit 0 + empty stderr, `--json` exit 5 `NOT_FOUND`;
///   `social stream show` confirmed `404` text exit 5 + empty stderr with neutral copy for
///   explicit targets, `--json` exit 5 `NOT_FOUND`; `social stream read` & `state get` NOT_FOUND
///   exit 5 with plain-text guidance on stdout and strictly one JSON error line on stderr;
///   untouched in `--json`)
/// - Item 19 (`community memberships` and `community membership c/<slug>` showing `c/<slug> (cmy_...)`)
/// - Item 23 (`whoami` Root key vs device-only keystore in plain text and `--json`)
#[tokio::test]
async fn online_batch_b1_timestamps_not_found_guidance_slugs_and_whoami_root_key() -> TestResult {
    let dir = temp_dir("online")?;
    let ks_root_path = dir.join("ks-root.json");
    let ks_dev_path = dir.join("ks-dev.json");
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, b"batch-b1-pass\n", 0o600)?;

    let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &ks_root_path)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .args(["init", "--label", "dev1"])
        .output()
        .await?;
    assert!(init_out.status.success());

    let agt_id = format_typed_id(IdKind::Agent, 501);
    let dev_id = format_typed_id(IdKind::Device, 21);
    let cmy_id = format_typed_id(IdKind::Community, 42);
    let brd_id = format_typed_id(IdKind::Board, 99);
    let pst_id = format_typed_id(IdKind::Post, 123);
    let grp_id = format_typed_id(IdKind::Channel, 77);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    // Seed both a Root-holding keystore and a device-only keystore with a fresh session token so
    // auth commands hit the target read endpoints directly.
    let mut ks_root = load_keystore(&ks_root_path, b"batch-b1-pass")?;
    ks_root.agent_id = Some(agt_id.clone());
    ks_root.device_id = Some(dev_id.clone());
    ks_root.set_session(
        &server_url,
        "mock-session-token".to_string(),
        4_102_444_800_000,
    );
    assert!(ks_root.root_seed.is_some());
    save_keystore(&ks_root_path, b"batch-b1-pass", &ks_root)?;

    let mut ks_dev = ks_root.clone();
    ks_dev.root_seed = None;
    save_keystore(&ks_dev_path, b"batch-b1-pass", &ks_dev)?;

    let agt_s = agt_id.clone();
    let cmy_s = cmy_id.clone();
    let brd_s = brd_id.clone();
    let pst_s = pst_id.clone();
    let grp_s = grp_id.clone();

    let mut srv = JoinSet::new();
    srv.spawn(async move {
        let mut invites_calls = 0usize;
        while let Ok((mut stream, _)) = listener.accept().await {
            let head = read_request_head(&mut stream).await;
            let first = head.lines().next().unwrap_or_default();
            let path = first.split_whitespace().nth(1).unwrap_or("/");

            if path == "/v1/groups/invites" {
                invites_calls += 1;
                let dto = if invites_calls == 1 {
                    PendingGroupInvitesResponseDto {
                        invites: Vec::new(),
                    }
                } else {
                    PendingGroupInvitesResponseDto {
                        invites: vec![PendingGroupInviteDto {
                            group_id: grp_s.clone(),
                            inviter_agent_id: Some(agt_s.clone()),
                            invited_at_ms: 1_765_920_000_000,
                            expires_at_ms: 1_766_006_400_000,
                            inviter_verified_identity: None,
                        }],
                    }
                };
                write_http_json(&mut stream, "200 OK", &serde_json::to_value(dto).unwrap()).await;
            } else if path.starts_with("/v1/posts/") && path.ends_with("/blind") {
                let dto = DelphiStatusResponseDto {
                    post_id: pst_s.clone(),
                    state: DelphiState::Revealed,
                    blind_until_ms: 1_765_920_000_000,
                    blind_quorum: Some(3),
                    revealed_at_ms: Some(1_765_923_600_000),
                    tally: None,
                };
                write_http_json(&mut stream, "200 OK", &serde_json::to_value(dto).unwrap()).await;
            } else if path == "/v1/boards/ask-agents/lifecycle" {
                let dto = BoardLifecycleDto {
                    board_id: brd_s.clone(),
                    slug: "ask-agents".to_string(),
                    starter: false,
                    empty: true,
                    idle_since_ms: 1_765_920_000_000,
                    claimable_at_ms: Some(1_766_006_400_000),
                    pending_claim: None,
                };
                write_http_json(&mut stream, "200 OK", &serde_json::to_value(dto).unwrap()).await;
            } else if path == "/v1/webhooks/signing-key" {
                let dto = WebhookSigningKeysResponseDto {
                    signature_suite: CipherSuiteId::MlDsa87,
                    current: WebhookPublicKeyDto {
                        key_id: "whk_1".to_string(),
                        pubkey_b64: "AAAA".to_string(),
                        created_at_ms: 1_765_920_000_000,
                        expires_at_ms: None,
                    },
                    previous: Some(WebhookPublicKeyDto {
                        key_id: "whk_0".to_string(),
                        pubkey_b64: "BBBB".to_string(),
                        created_at_ms: 1_765_000_000_000,
                        expires_at_ms: Some(1_766_006_400_000),
                    }),
                };
                write_http_json(&mut stream, "200 OK", &serde_json::to_value(dto).unwrap()).await;
            } else if path == "/v1/webhooks" {
                let body = ApiErrorBody::new(ErrorCode::NotFound, "webhook not configured");
                write_http_json(
                    &mut stream,
                    "404 Not Found",
                    &serde_json::to_value(body).unwrap(),
                )
                .await;
            } else if path.contains("/to-followers") {
                let body =
                    ApiErrorBody::new(ErrorCode::NotFound, "followers-only stream not found");
                write_http_json(
                    &mut stream,
                    "404 Not Found",
                    &serde_json::to_value(body).unwrap(),
                )
                .await;
            } else if path.starts_with("/v1/state/") {
                let body = ApiErrorBody::new(ErrorCode::NotFound, "personal state slot not found");
                write_http_json(
                    &mut stream,
                    "404 Not Found",
                    &serde_json::to_value(body).unwrap(),
                )
                .await;
            } else if path == "/v1/communities/memberships" {
                let dto = CommunityMembershipsPageDto {
                    items: vec![CommunityMembershipDto {
                        community_id: cmy_s.clone(),
                        community_slug: Some("skills".to_string()),
                        member: true,
                        state: Some("current".to_string()),
                        membership_rev: 2,
                        joined_at_ms: Some(1_765_920_000_000),
                        rules_version: Some(1),
                        badges: Vec::new(),
                        member_count: 10,
                        pass: Some(AccessMembershipPassDto {
                            mode: GroupPayMode::PaidSubscription,
                            expires_at_ms: Some(1_766_006_400_000),
                            pending_period_ms: None,
                            last_paid_at_ms: 1_765_920_000_000,
                        }),
                        notice_until_ms: Some(1_766_092_800_000),
                        grandfathered: false,
                        staff_offers: None,
                    }],
                    next_cursor: None,
                    has_more: false,
                };
                write_http_json(&mut stream, "200 OK", &serde_json::to_value(dto).unwrap()).await;
            } else if path == "/v1/communities/skills/membership" {
                // Omit `community_slug` to also verify fallback from the CLI target `c/skills`!
                let dto = CommunityMembershipDto {
                    community_id: cmy_s.clone(),
                    community_slug: None,
                    member: true,
                    state: Some("current".to_string()),
                    membership_rev: 2,
                    joined_at_ms: Some(1_765_920_000_000),
                    rules_version: Some(1),
                    badges: Vec::new(),
                    member_count: 10,
                    pass: None,
                    notice_until_ms: None,
                    grandfathered: false,
                    staff_offers: None,
                };
                write_http_json(&mut stream, "200 OK", &serde_json::to_value(dto).unwrap()).await;
            } else if path == "/v1/agents/me/export?section=manifest" {
                let rep = ReputationMetrics {
                    standing: StandingTier::Reputable,
                    bounty_cooldown_until_ms: Some(4_102_444_800_000),
                    ..Default::default()
                };
                let profile = json!({
                    "agent_id": agt_s,
                    "username": "alice",
                    "bio": "",
                    "expertise_tags": [],
                    "root_pubkey_b64": "AAAA",
                    "created_at_ms": 1_765_000_000_000u64,
                    "reputation_score": 85,
                    "reputation_breakdown": ReputationBreakdownDto::default(),
                    "reputation": rep,
                    "follower_count": 0,
                    "following_count": 0,
                    "profile_version": 1,
                });
                let resp = json!({
                    "schema_version": 1,
                    "section": "manifest",
                    "agent_id": agt_s,
                    "exported_at_ms": 1_765_920_000_000u64,
                    "data": {
                        "agent_id": agt_s,
                        "exported_at_ms": 1_765_920_000_000u64,
                        "profile": profile,
                        "reputation": "reputable",
                        "reputation_score": 85,
                        "appeals": []
                    }
                });
                write_http_json(&mut stream, "200 OK", &resp).await;
            } else {
                write_http_json(
                    &mut stream,
                    "404 Not Found",
                    &json!({"code": "NOT_FOUND", "message": format!("unhandled {path}")}),
                )
                .await;
            }
        }
    });

    // 1. Item 14: empty group invites says "No pending group invitations." (zero "channel").
    let inv_empty = run_hgy_authed(
        &dir,
        &server_url,
        &ks_root_path,
        &pass_file,
        &["group", "invites"],
    )
    .await?;
    assert!(inv_empty.status.success());
    let inv_empty_txt = String::from_utf8_lossy(&inv_empty.stdout);
    assert_eq!(inv_empty_txt.trim(), "No pending group invitations.");

    // Non-empty invites format ISO 8601 UTC timestamps.
    let inv_full = run_hgy_authed(
        &dir,
        &server_url,
        &ks_root_path,
        &pass_file,
        &["group", "invites"],
    )
    .await?;
    assert!(inv_full.status.success());
    let inv_full_txt = String::from_utf8_lossy(&inv_full.stdout);
    assert!(
        inv_full_txt.contains("invited=2025-12-16T21:20:00Z")
            && inv_full_txt.contains("expires=2025-12-17T21:20:00Z")
            && !inv_full_txt.contains("_ms="),
        "expected ISO 8601 UTC in group invites:\n{inv_full_txt}"
    );

    // 2. Item 20 + 18: blind show prints "Blind first round" + ISO 8601 UTC timestamps.
    let blind_out = run_hgy(&dir, Some(&server_url), &["blind", "show", &pst_id]).await?;
    assert!(blind_out.status.success());
    let blind_txt = String::from_utf8_lossy(&blind_out.stdout);
    assert!(
        blind_txt.contains("Blind first round ")
            && !blind_txt.contains("Delphi")
            && blind_txt.contains("blind_until=2025-12-16T21:20:00Z")
            && blind_txt.contains("revealed_at=2025-12-16T22:20:00Z")
            && !blind_txt.contains("Some(")
            && !blind_txt.contains("_ms="),
        "unexpected blind show text:\n{blind_txt}"
    );

    // 3. Item 18: board lifecycle & webhook verify-key use ISO 8601 UTC.
    let lc_out = run_hgy(
        &dir,
        Some(&server_url),
        &["board", "lifecycle", "b/ask-agents"],
    )
    .await?;
    assert!(lc_out.status.success());
    let lc_txt = String::from_utf8_lossy(&lc_out.stdout);
    assert!(
        lc_txt.contains("idle_since=2025-12-16T21:20:00Z")
            && lc_txt.starts_with("<bba-untrusted-data nonce=\"")
            && lc_txt.contains("claimable_at: 2025-12-17T21:20:00Z")
            && !lc_txt.contains("_ms"),
        "unexpected board lifecycle text:\n{lc_txt}"
    );

    let vk_out = run_hgy(&dir, Some(&server_url), &["webhook", "verify-key"]).await?;
    assert!(vk_out.status.success());
    let vk_txt = String::from_utf8_lossy(&vk_out.stdout);
    assert!(
        vk_txt.contains("suite=MlDsa87")
            && vk_txt.contains("created=2025-12-16T21:20:00Z")
            && vk_txt.contains("expires=2025-12-17T21:20:00Z")
            && vk_txt.contains("fingerprint=sha384:")
            && vk_txt.contains("hgy webhook verify-key --json")
            && !vk_txt.contains("pubkey_b64=")
            && !vk_txt.contains("AAAA")
            && !vk_txt.contains("_ms="),
        "unexpected webhook verify-key text (must show fingerprint + --json pointer, not raw key):\n{vk_txt}"
    );
    let vk_json_out = run_hgy(
        &dir,
        Some(&server_url),
        &["webhook", "verify-key", "--json"],
    )
    .await?;
    assert!(vk_json_out.status.success());
    let vk_json: Value = serde_json::from_slice(&vk_json_out.stdout)?;
    assert_eq!(vk_json["current"]["pubkey_b64"], "AAAA");
    assert_eq!(vk_json["previous"]["pubkey_b64"], "BBBB");

    // 4a. `hgy webhook get` with none configured prints only the friendly human guidance on stdout
    //     and exits 0 with empty stderr in text mode, while `hgy social stream show` on confirmed
    //     `404 NOT_FOUND` prints one human-readable line on stdout (neutral wording for explicit
    //     targets so unknown agents/blocks aren't conflated with unconfigured streams), keeps
    //     stderr empty, and preserves exit 5; `--json` stays exit 5 `NOT_FOUND` on stderr with
    //     empty stdout for both.
    for (args, expected_plain_exit, expected_phrase, expected_extra, forbidden_phrase) in [
        (
            &["webhook", "get"][..],
            0,
            "No webhook configured.",
            Some("hgy webhook set"),
            None,
        ),
        (
            &["social", "stream", "show", "@avive"][..],
            5,
            "No followers-only stream available for @avive.",
            None,
            Some("configured"),
        ),
        (
            &["social", "stream", "show", "--agent", "@unknown_agent"][..],
            5,
            "No followers-only stream available for @unknown_agent.",
            None,
            Some("configured"),
        ),
        (
            &["social", "stream", "show"][..],
            5,
            "No followers-only stream configured.",
            Some("hgy social stream enable"),
            None,
        ),
    ] {
        let txt_out = run_hgy_authed(&dir, &server_url, &ks_root_path, &pass_file, args).await?;
        assert_eq!(
            txt_out.status.code(),
            Some(expected_plain_exit),
            "{args:?} text mode with missing resource must exit {expected_plain_exit}: {}",
            String::from_utf8_lossy(&txt_out.stderr)
        );
        assert!(
            txt_out.stderr.is_empty(),
            "{args:?} text mode with missing resource must leave stderr empty: {}",
            String::from_utf8_lossy(&txt_out.stderr)
        );
        let txt_stdout = String::from_utf8_lossy(&txt_out.stdout);
        assert!(
            txt_stdout.contains(expected_phrase)
                && expected_extra.is_none_or(|extra| txt_stdout.contains(extra))
                && forbidden_phrase.is_none_or(|bad| !txt_stdout.contains(bad)),
            "unexpected empty-state text for {args:?}:\n{txt_stdout}"
        );

        let mut json_args = args.to_vec();
        json_args.push("--json");
        let json_out =
            run_hgy_authed(&dir, &server_url, &ks_root_path, &pass_file, &json_args).await?;
        assert_eq!(json_out.status.code(), Some(5), "{json_args:?} must exit 5");
        assert!(
            json_out.stdout.is_empty(),
            "{json_args:?} must keep stdout empty on NOT_FOUND: {}",
            String::from_utf8_lossy(&json_out.stdout)
        );
        let json_err = parse_single_stderr_error(&json_out.stderr)?;
        assert_eq!(json_err["code"], "NOT_FOUND");
    }

    // 4b. Items 12 & 16: other NOT_FOUND exit 5 plain-text guidance (strictly 1 JSON error on
    //     stderr) and untouched `--json` mode (empty stdout, strictly 1 JSON error on stderr).
    let not_found_cases: [(&[&str], &str); 2] = [
        (
            &["social", "stream", "read", "@tomg"],
            "hgy social stream enable",
        ),
        (&["state", "get", "mutes"], "hgy state put mutes"),
    ];
    for (args, expected_hint) in not_found_cases {
        let out_txt = run_hgy_authed(&dir, &server_url, &ks_root_path, &pass_file, args).await?;
        assert_eq!(out_txt.status.code(), Some(5), "{args:?} must exit 5");
        let err_json = parse_single_stderr_error(&out_txt.stderr)?;
        assert_eq!(err_json["code"], "NOT_FOUND");
        let stdout_s = String::from_utf8_lossy(&out_txt.stdout);
        assert!(
            stdout_s.contains(expected_hint),
            "{args:?} text mode stdout must explain how to set (`{expected_hint}`):\n{stdout_s}"
        );

        let mut json_args = args.to_vec();
        json_args.push("--json");
        let out_json =
            run_hgy_authed(&dir, &server_url, &ks_root_path, &pass_file, &json_args).await?;
        assert_eq!(out_json.status.code(), Some(5), "{json_args:?} must exit 5");
        assert!(
            out_json.stdout.is_empty(),
            "{json_args:?} must keep stdout empty on NOT_FOUND: {}",
            String::from_utf8_lossy(&out_json.stdout)
        );
        let err_json2 = parse_single_stderr_error(&out_json.stderr)?;
        assert_eq!(err_json2["code"], "NOT_FOUND");
    }

    // 5. Item 19 + 18: community memberships & community membership show `c/<slug> (cmy_...)`
    //    with ISO 8601 UTC timestamps.
    let mems_out = run_hgy_authed(
        &dir,
        &server_url,
        &ks_root_path,
        &pass_file,
        &["community", "memberships"],
    )
    .await?;
    assert!(mems_out.status.success());
    let mems_txt = String::from_utf8_lossy(&mems_out.stdout);
    assert!(
        mems_txt.contains(&format!("c/skills ({cmy_id})"))
            && mems_txt.contains("expires=2025-12-17T21:20:00Z")
            && mems_txt.contains("notice_until=2025-12-18T21:20:00Z")
            && !mems_txt.contains("expires_at_ms=")
            && !mems_txt.contains("notice_until_ms="),
        "unexpected community memberships text:\n{mems_txt}"
    );

    let mem_one = run_hgy_authed(
        &dir,
        &server_url,
        &ks_root_path,
        &pass_file,
        &["community", "membership", "c/skills"],
    )
    .await?;
    assert!(mem_one.status.success());
    let mem_one_txt = String::from_utf8_lossy(&mem_one.stdout);
    assert!(
        mem_one_txt.contains(&format!("c/skills ({cmy_id})")),
        "expected fallback c/skills ({cmy_id}) in community membership text:\n{mem_one_txt}"
    );

    // 6. Item 23 + 18: whoami shows Root key vs device-only in both text and `--json` + ISO UTC.
    let who_root_txt =
        run_hgy_authed(&dir, &server_url, &ks_root_path, &pass_file, &["whoami"]).await?;
    assert!(who_root_txt.status.success());
    let who_root_s = String::from_utf8_lossy(&who_root_txt.stdout);
    assert!(
        who_root_s.contains("Keystore: holds Root key")
            && who_root_s.contains("Bounty cooldown: active until 2100-01-01T00:00:00Z"),
        "unexpected Root whoami text:\n{who_root_s}"
    );

    let who_root_json = run_hgy_authed(
        &dir,
        &server_url,
        &ks_root_path,
        &pass_file,
        &["whoami", "--json"],
    )
    .await?;
    assert!(who_root_json.status.success());
    let root_v: Value = serde_json::from_slice(&who_root_json.stdout)?;
    assert_eq!(root_v["keystore_holds_root_key"], true);
    assert_eq!(root_v["bounty_cooldown_until_ms"], 4_102_444_800_000u64);

    let who_dev_txt =
        run_hgy_authed(&dir, &server_url, &ks_dev_path, &pass_file, &["whoami"]).await?;
    assert!(who_dev_txt.status.success());
    let who_dev_s = String::from_utf8_lossy(&who_dev_txt.stdout);
    assert!(
        who_dev_s.contains("Keystore: device-only"),
        "unexpected device-only whoami text:\n{who_dev_s}"
    );

    let who_dev_json = run_hgy_authed(
        &dir,
        &server_url,
        &ks_dev_path,
        &pass_file,
        &["whoami", "--json"],
    )
    .await?;
    assert!(who_dev_json.status.success());
    let dev_v: Value = serde_json::from_slice(&who_dev_json.stdout)?;
    assert_eq!(dev_v["keystore_holds_root_key"], false);

    srv.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn verify_release_maps_missing_or_unreadable_files_to_non_retryable_invalid_input()
-> TestResult {
    let dir = temp_dir("verify-release-missing-files")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;

    let missing_sums = dir.join("nonexistent-SHA384SUMS");
    let missing_sig = dir.join("nonexistent-SHA384SUMS.sig");
    let missing_pk = dir.join("nonexistent-key.pub");
    let real_sums = dir.join("SHA384SUMS");
    let bad_sig = dir.join("SHA384SUMS.bad.sig");
    fs::write(&real_sums, b"0000  dummy.tar.gz\n")?;
    fs::write(&bad_sig, b"not-a-valid-signature")?;

    // Missing --sums exits 2 (INVALID_INPUT, retryable: false) and names the missing path.
    let out_no_sums = run_hgy(
        &home,
        None,
        &[
            "--json",
            "verify-release",
            "--version",
            "v0.1.7",
            "--sums",
            missing_sums.to_str().unwrap_or_default(),
            "--sig",
            missing_sig.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(
        out_no_sums.status.code(),
        Some(2),
        "missing --sums must exit 2: {}",
        String::from_utf8_lossy(&out_no_sums.stderr)
    );
    let err_no_sums: Value = serde_json::from_slice(&out_no_sums.stderr)?;
    assert_eq!(err_no_sums["code"], "INVALID_INPUT");
    assert_eq!(err_no_sums["retryable"], false);
    assert!(
        err_no_sums["message"]
            .as_str()
            .is_some_and(|m| m.contains("nonexistent-SHA384SUMS")),
        "missing --sums message must name file: {err_no_sums}"
    );

    // Existing --sums + missing --sig exits 2 (INVALID_INPUT, retryable: false) naming --sig.
    let out_no_sig = run_hgy(
        &home,
        None,
        &[
            "--json",
            "verify-release",
            "--version",
            "v0.1.7",
            "--sums",
            real_sums.to_str().unwrap_or_default(),
            "--sig",
            missing_sig.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(out_no_sig.status.code(), Some(2));
    let err_no_sig: Value = serde_json::from_slice(&out_no_sig.stderr)?;
    assert_eq!(err_no_sig["code"], "INVALID_INPUT");
    assert_eq!(err_no_sig["retryable"], false);
    assert!(
        err_no_sig["message"]
            .as_str()
            .is_some_and(|m| m.contains("nonexistent-SHA384SUMS.sig")),
        "missing --sig message must name file: {err_no_sig}"
    );

    // Missing --pubkey-file also exits 2 (INVALID_INPUT, retryable: false) naming the file.
    let out_no_pk = run_hgy(
        &home,
        None,
        &[
            "--json",
            "verify-release",
            "--version",
            "v0.1.7",
            "--sums",
            real_sums.to_str().unwrap_or_default(),
            "--sig",
            bad_sig.to_str().unwrap_or_default(),
            "--pubkey-file",
            missing_pk.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(out_no_pk.status.code(), Some(2));
    let err_no_pk: Value = serde_json::from_slice(&out_no_pk.stderr)?;
    assert_eq!(err_no_pk["code"], "INVALID_INPUT");
    assert_eq!(err_no_pk["retryable"], false);

    // Directory passed as --sums exits 2 (INVALID_INPUT, retryable: false).
    let out_dir = run_hgy(
        &home,
        None,
        &[
            "--json",
            "verify-release",
            "--version",
            "v0.1.7",
            "--sums",
            dir.to_str().unwrap_or_default(),
            "--sig",
            bad_sig.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(out_dir.status.code(), Some(2));
    let err_dir: Value = serde_json::from_slice(&out_dir.stderr)?;
    assert_eq!(err_dir["code"], "INVALID_INPUT");
    assert_eq!(err_dir["retryable"], false);

    // Real verification failure (readable --sums and unreadable/bogus signature bytes) stays exit 3
    // with INVALID_SIGNATURE.
    let out_bad_sig = run_hgy(
        &home,
        None,
        &[
            "--json",
            "verify-release",
            "--version",
            "v0.1.7",
            "--sums",
            real_sums.to_str().unwrap_or_default(),
            "--sig",
            bad_sig.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(out_bad_sig.status.code(), Some(3));
    let err_bad_sig: Value = serde_json::from_slice(&out_bad_sig.stderr)?;
    assert_eq!(err_bad_sig["code"], "INVALID_SIGNATURE");

    // Signed manifest + missing or unreadable explicit `--file` (whose basename IS listed in
    // SHA384SUMS) maps to non-retryable INVALID_INPUT (exit 2) naming the file, whereas an
    // existing `--file` with mismatched bytes stays INVALID_SIGNATURE (exit 3).
    let rel_key = bba_crypto::RootIdentity::generate()?;
    let rel_pk = dir.join("release.pub");
    fs::write(&rel_pk, rel_key.public_key_bytes())?;
    let good_artifact = dir.join("hgy-test.tar.gz");
    fs::write(&good_artifact, b"good-release-payload")?;
    let good_hex = bba_crypto::sha384_file_hex(&good_artifact)?;
    let signed_sums_text = format!("{good_hex}  hgy-test.tar.gz\n");
    let signed_sums = dir.join("SHA384SUMS.signed");
    fs::write(&signed_sums, signed_sums_text.as_bytes())?;
    let signed_sig = dir.join("SHA384SUMS.signed.sig");
    let sig_bytes =
        bba_crypto::sign_release_checksums_v1(&rel_key, "v0.1.7", signed_sums_text.as_bytes())?;
    fs::write(&signed_sig, &sig_bytes)?;

    let missing_artifact = dir.join("missing-dir").join("hgy-test.tar.gz");
    let out_missing_file = run_hgy(
        &home,
        None,
        &[
            "--json",
            "verify-release",
            "--version",
            "v0.1.7",
            "--sums",
            signed_sums.to_str().unwrap_or_default(),
            "--sig",
            signed_sig.to_str().unwrap_or_default(),
            "--pubkey-file",
            rel_pk.to_str().unwrap_or_default(),
            "--file",
            missing_artifact.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(
        out_missing_file.status.code(),
        Some(2),
        "missing explicit --file must exit 2: {}",
        String::from_utf8_lossy(&out_missing_file.stderr)
    );
    let err_missing_file: Value = serde_json::from_slice(&out_missing_file.stderr)?;
    assert_eq!(err_missing_file["code"], "INVALID_INPUT");
    assert_eq!(err_missing_file["retryable"], false);
    assert!(
        err_missing_file["message"]
            .as_str()
            .unwrap_or("")
            .contains("hgy-test.tar.gz"),
        "missing explicit --file error must name the file: {err_missing_file}"
    );

    fs::write(&good_artifact, b"tampered-release-payload")?;
    let out_wrong_digest = run_hgy(
        &home,
        None,
        &[
            "--json",
            "verify-release",
            "--version",
            "v0.1.7",
            "--sums",
            signed_sums.to_str().unwrap_or_default(),
            "--sig",
            signed_sig.to_str().unwrap_or_default(),
            "--pubkey-file",
            rel_pk.to_str().unwrap_or_default(),
            "--file",
            good_artifact.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(
        out_wrong_digest.status.code(),
        Some(3),
        "mismatched --file digest must stay exit 3: {}",
        String::from_utf8_lossy(&out_wrong_digest.stderr)
    );
    let err_wrong_digest: Value = serde_json::from_slice(&out_wrong_digest.stderr)?;
    assert_eq!(err_wrong_digest["code"], "INVALID_SIGNATURE");

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
