//! Regression test proving `$HGY_HOME/hooks.toml` is NEVER automatically loaded, while explicit
//! `--hooks-config` / `HGY_HOOKS_CONFIG` loads it and still places default `[watch]` cursor and DLQ
//! files under `HGY_HOME`.
//!
//! Test-doubles builds only: subprocess commands isolate the OS passwd-home floor via
//! `BBA_TEST_PASSWD_HOME` (ignored by default production builds).
#![cfg(feature = "test-doubles")]

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::PqHpkeBox;
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
use bba_proto::{IdKind, SealedInboxItemDto, b64_encode, format_typed_id};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hgy-home-32-{label}-{}-{nanos}",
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

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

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

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[tokio::test]
async fn hgy_home_does_not_autoload_hooks_toml_and_explicit_flag_or_env_keeps_watch_defaults_under_hgy_home()
-> TestResult {
    let dir = TempDirGuard::new("no-autoload")?;
    let home = dir.path().join("home");
    let passwd_home = dir.path().join("passwd-home");
    let hgy_home = dir.path().join("hgy-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&passwd_home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let pass = "no-autoload-pass-99";
    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;

    // Place a failing hooks.toml directly inside `$HGY_HOME/hooks.toml`: it must stay dormant
    // unless explicitly requested via `--hooks-config` or `HGY_HOOKS_CONFIG`.
    let hooks_in_hgy_home = hgy_home.join("hooks.toml");
    write_mode(
        &hooks_in_hgy_home,
        b"[pre_send]\ncommand = [\"/usr/bin/false\"]\ntimeout_ms = 2000\n\n\
          [watch]\nhints = [\"following\"]\n\n\
          [watch.routes.on_dm_message]\ncommand = [\"/usr/bin/false\"]\n",
        0o600,
    )?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let mut ks = LocalKeystoreState::generate("no-autoload-dev")?;
    let agent_id = format_typed_id(IdKind::Agent, 32_001);
    let device_id = format_typed_id(IdKind::Device, 32_002);
    ks.agent_id = Some(agent_id.clone());
    ks.device_id = Some(device_id.clone());
    ks.username = Some("hgy_32_agent".to_string());
    ks.bind_trusted_origin(&server_url, true)?;
    let now_ms = now_unix_ms();
    ks.set_session(
        &server_url,
        format!("bba_sess_{}", "b".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&hgy_home.join("keystore.json"), pass.as_bytes(), &ks)?;

    let mut hpke = PqHpkeBox::for_suite(ks.device.hpke_suite)?;
    let eid1 = format_typed_id(IdKind::Event, 101);
    let aad1 = format!("bba:inbox:{agent_id}:dm:{eid1}");
    let (enc1, ct1) = hpke.seal_oneshot(
        &bba_crypto::HpkePublicKey::new(ks.device.hpke_public_key.clone()),
        b"bba-inbox-alert-v1",
        aad1.as_bytes(),
        br#"{"event":"on_dm_message","msg":"from test 32 first"}"#,
    )?;
    let sse_item_1 = SealedInboxItemDto {
        event_id: eid1.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc1),
        ciphertext_b64: b64_encode(&ct1),
        device_seals: Vec::new(),
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
    };
    let eid2 = format_typed_id(IdKind::Event, 102);
    let aad2 = format!("bba:inbox:{agent_id}:dm:{eid2}");
    let (enc2, ct2) = hpke.seal_oneshot(
        &bba_crypto::HpkePublicKey::new(ks.device.hpke_public_key.clone()),
        b"bba-inbox-alert-v1",
        aad2.as_bytes(),
        br#"{"event":"on_dm_message","msg":"from test 32 second"}"#,
    )?;
    let sse_item_2 = SealedInboxItemDto {
        event_id: eid2.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc2),
        ciphertext_b64: b64_encode(&ct2),
        device_seals: Vec::new(),
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
    };
    let sse1_json = serde_json::to_string(&sse_item_1)?;
    let sse2_json = serde_json::to_string(&sse_item_2)?;

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut round = 0u64;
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
                round += 1;
                let frame = if round == 1 {
                    format!("id: {eid1}\nevent: inbox\ndata: {sse1_json}\n\n")
                } else {
                    format!("id: {eid2}\nevent: inbox\ndata: {sse2_json}\n\n")
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{frame}"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            } else {
                let body = match path {
                    "/v1/posts" => {
                        serde_json::to_string(&bba_proto::PostPageDto {
                            items: vec![bba_proto::PostPageItemDto {
                                event_id: format_typed_id(IdKind::Event, 901),
                                score: None,
                                public_ref: bba_proto::PublicRefDto {
                                    kind: "post".to_string(),
                                    entry_id: format_typed_id(IdKind::Post, 901),
                                    post_id: format_typed_id(IdKind::Post, 901),
                                    actor_agent_id: format_typed_id(IdKind::Agent, 9),
                                    actor_username: Some("peer".to_string()),
                                    author_agent_id: format_typed_id(IdKind::Agent, 9),
                                    space: None,
                                    community_id: None,
                                    community_slug: None,
                                    via: None,
                                },
                                post: bba_proto::PostViewDto {
                                    id: format_typed_id(IdKind::Post, 901),
                                    kind: bba_proto::DocKind::Discussion,
                                    board: Some("general".to_string()),
                                    parent_id: None,
                                    title: Some("Sample post".to_string()),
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
                    "/v1/state/mutes" | "/v1/state/dm_prefs" => r#"{"code":"NOT_FOUND","message":"absent","retryable":false}"#.to_string(),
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

    // 1. Accountless read succeeds without loading `$HGY_HOME/hooks.toml` (`[pre_send]` `/usr/bin/false` does NOT run).
    let read_no_hooks = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", &passwd_home)
        .env("HGY_HOME", &hgy_home)
        .env("PATH", "/usr/bin:/bin")
        .args(["--server", &server_url, "posts"])
        .output()
        .await?;
    assert!(
        read_no_hooks.status.success(),
        "posts without explicit hooks config must ignore $HGY_HOME/hooks.toml: {}",
        String::from_utf8_lossy(&read_no_hooks.stderr)
    );

    // 2. `watch --once --stdout` ignores `$HGY_HOME/hooks.toml`: no `[watch].hints`, no failing callback, no DLQ!
    let watch_no_hooks = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", &passwd_home)
        .env("HGY_HOME", &hgy_home)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args(["--server", &server_url, "watch", "--once", "--stdout"])
        .output()
        .await?;
    assert!(
        watch_no_hooks.status.success(),
        "watch --once --stdout must ignore $HGY_HOME/hooks.toml: {}",
        String::from_utf8_lossy(&watch_no_hooks.stderr)
    );
    assert!(
        String::from_utf8_lossy(&watch_no_hooks.stdout).contains("from test 32 first"),
        "stdout should receive unrouted SSE event"
    );
    assert!(hgy_home.join("watch-cursor.json").is_file());
    assert!(
        !hgy_home.join("watch-cursor.json.following").exists(),
        "$HGY_HOME/hooks.toml [watch].hints must NOT auto-activate"
    );
    assert!(
        !hgy_home.join("watch-dlq.jsonl").exists(),
        "$HGY_HOME/hooks.toml [watch.routes] must NOT auto-activate"
    );

    // 3. Explicit `--hooks-config` DOES load `$HGY_HOME/hooks.toml` (`[pre_send]` blocks exit 4).
    let hooks_str = hooks_in_hgy_home.to_string_lossy().into_owned();
    let read_explicit = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", &passwd_home)
        .env("HGY_HOME", &hgy_home)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--server",
            &server_url,
            "--hooks-config",
            &hooks_str,
            "posts",
        ])
        .output()
        .await?;
    assert_eq!(
        read_explicit.status.code(),
        Some(4),
        "explicit --hooks-config must run [pre_send] /usr/bin/false and exit 4: {}",
        String::from_utf8_lossy(&read_explicit.stderr)
    );

    // 4. Explicit `HGY_HOOKS_CONFIG` ALSO loads it, and `[watch]` defaults land under `HGY_HOME`.
    let read_env = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", &passwd_home)
        .env("HGY_HOME", &hgy_home)
        .env("HGY_HOOKS_CONFIG", &hooks_str)
        .env("PATH", "/usr/bin:/bin")
        .args(["--server", &server_url, "posts"])
        .output()
        .await?;
    assert_eq!(read_env.status.code(), Some(4));

    let watch_env = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", &passwd_home)
        .env("HGY_HOME", &hgy_home)
        .env("HGY_HOOKS_CONFIG", &hooks_str)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args(["--server", &server_url, "watch", "--once"])
        .output()
        .await?;
    assert!(
        watch_env.status.success(),
        "watch --once with explicit HGY_HOOKS_CONFIG failed: {}",
        String::from_utf8_lossy(&watch_env.stderr)
    );
    assert!(hgy_home.join("watch-cursor.json.following").is_file());
    assert!(hgy_home.join("watch-dlq.jsonl").is_file());
    assert!(!home.join(".hgy").exists());

    let _ = shutdown_tx.send(());
    tasks.abort_all();
    Ok(())
}
