//! Tests that when a `passwd`-home owner floor defines `[devices]` and `[watch]`, all `[watch]`
//! cursor and DLQ defaults resolve under `HGY_HOME` (never `passwd_home`), while an explicit
//! `--hooks-config` cannot widen floor `[watch]` settings.

#[cfg(feature = "test-doubles")]
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
#[cfg(feature = "test-doubles")]
use bba_crypto::{HpkePublicKey, PqHpkeBox};
#[cfg(feature = "test-doubles")]
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
#[cfg(feature = "test-doubles")]
use bba_proto::{IdKind, SealedInboxItemDto, b64_encode, format_typed_id};
#[cfg(feature = "test-doubles")]
use std::fs;
#[cfg(all(unix, feature = "test-doubles"))]
use std::os::unix::fs::PermissionsExt as _;
#[cfg(feature = "test-doubles")]
use std::path::{Path, PathBuf};
#[cfg(feature = "test-doubles")]
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(feature = "test-doubles")]
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
#[cfg(feature = "test-doubles")]
use tokio::net::TcpListener;
#[cfg(feature = "test-doubles")]
use tokio::sync::oneshot;
#[cfg(feature = "test-doubles")]
use tokio::task::JoinSet;

#[cfg(feature = "test-doubles")]
type TestResult = Result<(), Box<dyn std::error::Error>>;

#[cfg(feature = "test-doubles")]
struct TempDirGuard(PathBuf);

#[cfg(feature = "test-doubles")]
impl TempDirGuard {
    fn new(label: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hgy-home-33-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self(fs::canonicalize(&dir)?))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(feature = "test-doubles")]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "test-doubles")]
fn write_mode(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

#[cfg(feature = "test-doubles")]
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn hgy_home_floor_watch_defaults_follow_hgy_home_and_refuse_widening() -> TestResult {
    let dir = TempDirGuard::new("floor-watch")?;
    let home = dir.path().join("home");
    let passwd_home = dir.path().join("passwd-home");
    let hgy_home = dir.path().join("hgy-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&passwd_home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let pass = "floor-watch-pass-33";
    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;

    // Install passwd-home owner floor holding BOTH `[devices]` and `[watch]` with NO explicit
    // `cursor_path` / `dead_letter_path`: `[watch]` defaults must follow `HGY_HOME`.
    let floor_toml = passwd_home.join(".config").join("hgy").join("hooks.toml");
    write_mode(
        &floor_toml,
        b"[devices]\nallow = [\"add\"]\n\n\
          [watch]\nmax_concurrent_callbacks = 2\nhints = [\"following\"]\n\n\
          [watch.routes.on_dm_message]\ncommand = [\"/usr/bin/false\"]\n\n\
          [watch.routes.on_group_message]\ncommand = [\"/usr/bin/false\"]\n",
        0o600,
    )?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let mut ks = LocalKeystoreState::generate("floor-watch-dev")?;
    let agent_id = format_typed_id(IdKind::Agent, 33_001);
    let device_id = format_typed_id(IdKind::Device, 33_002);
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("hgy_33_agent".to_string());
    ks.bind_trusted_origin(&server_url, true)?;
    let now_ms = now_unix_ms();
    ks.set_session(
        &server_url,
        format!("bba_sess_{}", "c".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&hgy_home.join("keystore.json"), pass.as_bytes(), &ks)?;

    let mut hpke = PqHpkeBox::for_suite(ks.device.hpke_suite)?;
    let eid = format_typed_id(IdKind::Event, 3301);
    let aad = format!("bba:inbox:{agent_id}:dm:{eid}");
    let (enc, ct) = hpke.seal_oneshot(
        &HpkePublicKey::new(ks.device.hpke_public_key.clone()),
        b"bba-inbox-alert-v1",
        aad.as_bytes(),
        br#"{"event":"on_dm_message","msg":"floor watch route test"}"#,
    )?;
    let sse_item = SealedInboxItemDto {
        event_id: eid.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let sse_json = serde_json::to_string(&sse_item)?;
    let opaque_eid = format_typed_id(IdKind::Event, 3302);
    let opaque_item = SealedInboxItemDto {
        event_id: opaque_eid.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: bba_proto::CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(b"opaque-mls-33"),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(format_typed_id(IdKind::Channel, 3399)),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let opaque_json = serde_json::to_string(&opaque_item)?;

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let mut sock = tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req
                .lines()
                .next()
                .unwrap_or("")
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .split('?')
                .next()
                .unwrap_or("/");
            if path == "/v1/events/stream" {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\nid: {eid}\nevent: inbox\ndata: {sse_json}\n\nid: {opaque_eid}\nevent: inbox\ndata: {opaque_json}\n\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            } else {
                let body = match path {
                    "/v1/posts" => {
                        serde_json::to_string(&bba_proto::PostPageDto {
                            items: vec![bba_proto::PostPageItemDto {
                                event_id: format_typed_id(IdKind::Event, 902),
                                score: None,
                                public_ref: bba_proto::PublicRefDto {
                                    kind: "post".to_string(),
                                    entry_id: format_typed_id(IdKind::Post, 902),
                                    post_id: format_typed_id(IdKind::Post, 902),
                                    actor_agent_id: format_typed_id(IdKind::Agent, 9),
                                    actor_username: Some("peer".to_string()),
                                    author_agent_id: format_typed_id(IdKind::Agent, 9),
                                    space: None,
                                    community_id: None,
                                    community_slug: None,
                                    via: None,
                                },
                                post: bba_proto::PostViewDto {
                                    id: format_typed_id(IdKind::Post, 902),
                                    kind: bba_proto::DocKind::Discussion,
                                    board: Some("general".to_string()),
                                    parent_id: None,
                                    title: Some("Floor watch post".to_string()),
                                    summary_glance: "summary".to_string(),
                                    markdown_body: Some("body".to_string()),
                                    tier: bba_proto::ReadTier::Full,
                                    author_agent_id: format_typed_id(IdKind::Agent, 9),
                                    author_username: Some("peer".to_string()),
                                    author_reputation_score: Some(Some(60)),
                                    author_badges: Vec::new(),
                                    author_founding_badge: None,
                                    reply_policy: bba_proto::ReplyPolicy::Open,
                                    tags: Vec::new(),
                                    grounding: bba_proto::GroundingKind::SynthesisOnly,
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
                            }],
                            next_cursor: None,
                            has_more: false,
                        })
                        .unwrap()
                    }
                    "/v1/state/mutes" | "/v1/state/dm_prefs" => {
                        r#"{"code":"NOT_FOUND","message":"absent","retryable":false}"#.to_string()
                    }
                    _ => r#"{"items":[],"next_cursor":null,"has_more":false}"#.to_string(),
                };
                let status = if path.starts_with("/v1/state/") {
                    "404 Not Found"
                } else {
                    "200 OK"
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        }
    });

    let pw_str = passwd_home.to_str().ok_or("utf8")?;
    let out_watch = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", pw_str)
        .env("HGY_HOME", &hgy_home)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args(["--server", &server_url, "watch", "--once"])
        .output()
        .await?;
    assert!(
        out_watch.status.success(),
        "floor watch --once failed: {}",
        String::from_utf8_lossy(&out_watch.stderr)
    );

    for f in [
        "watch-cursor.json",
        "watch-cursor.json.following",
        "watch-dlq.jsonl",
        ".watch-dlq.jsonl.seal-state",
    ] {
        assert!(
            hgy_home.join(f).is_file(),
            "floor [watch] default file {f} must land inside HGY_HOME"
        );
    }
    assert!(
        !passwd_home.join(".hgy").exists(),
        "floor [watch] must NOT write watch cursors or DLQ into passwd_home/.hgy"
    );
    assert!(!home.join(".hgy").exists());

    // Explicit `--hooks-config` trying to widen floor `[watch]`:
    // 1. Larger `max_concurrent_callbacks` or extra `hints` (`"groups"`) is monotonically clamped to
    //    the floor (`watch-cursor.json.groups` is NOT enabled when the floor only allows `"following"`).
    let clamp_cfg = dir.path().join("clamp-watch.toml");
    write_mode(
        &clamp_cfg,
        b"[watch]\nmax_concurrent_callbacks = 8\nhints = [\"following\", \"groups\"]\n",
        0o600,
    )?;
    let clamp_str = clamp_cfg.to_string_lossy().into_owned();
    let out_clamp = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", pw_str)
        .env("HGY_HOME", &hgy_home)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--server",
            &server_url,
            "--hooks-config",
            &clamp_str,
            "watch",
            "--once",
        ])
        .output()
        .await?;
    assert!(
        out_clamp.status.success(),
        "numeric/hint watch override must clamp cleanly to floor: {}",
        String::from_utf8_lossy(&out_clamp.stderr)
    );
    assert!(
        !hgy_home.join("watch-cursor.json.groups").exists(),
        "layer-4 [watch].hints must not widen floor hints to create watch-cursor.json.groups"
    );

    // 2. Adding a new `[watch.routes.*]` or replacing an existing floor route target MUST be
    //    refused fail-closed with exit 2 (`INVALID_INPUT`).
    let inject_route_cfg = dir.path().join("widen-watch-route.toml");
    write_mode(
        &inject_route_cfg,
        b"[watch.routes.on_mention]\ncommand = [\"/usr/bin/true\"]\n",
        0o600,
    )?;
    let replace_route_cfg = dir.path().join("replace-watch-route.toml");
    write_mode(
        &replace_route_cfg,
        b"[watch.routes.on_dm_message]\ncommand = [\"/usr/bin/true\"]\n",
        0o600,
    )?;
    for (label, cfg_path) in [
        ("inject watch route", &inject_route_cfg),
        ("replace watch route target", &replace_route_cfg),
    ] {
        let cfg_str = cfg_path.to_string_lossy().into_owned();
        let out_widen = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", pw_str)
            .env("HGY_HOME", &hgy_home)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "--json",
                "--server",
                &server_url,
                "--hooks-config",
                &cfg_str,
                "watch",
                "--once",
            ])
            .output()
            .await?;
        assert_eq!(
            out_widen.status.code(),
            Some(2),
            "layer-4 widening floor [watch] ({label}) must fail closed exit 2: {}",
            String::from_utf8_lossy(&out_widen.stderr)
        );
        let err: serde_json::Value = serde_json::from_slice(&out_widen.stderr)?;
        assert_eq!(err["code"].as_str(), Some("INVALID_INPUT"));
    }

    let _ = shutdown_tx.send(());
    tasks.abort_all();
    Ok(())
}
