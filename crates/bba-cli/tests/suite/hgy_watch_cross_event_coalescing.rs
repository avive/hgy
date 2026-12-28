//! End-to-end and integration tests for `[watch].coalesce_ms` cross-event callback coalescing
//! per hook target (`WatchRouteTarget`) in `hgy watch` and `hgy inbox --run-hooks`.
//!
//! Verifies:
//! 1. Default `coalesce_ms == 0`, upper bound `<= 60_000`, and Layer 1/Layer 2 owner-floor
//!    monotonic tightening (`max(floor, override)`).
//! 2. With `coalesce_ms > 0`, distinct routes (`on_dm_message`, `on_mention`, `on_following_post`)
//!    sharing the same callback target coalesce into ONE callback invocation carrying
//!    `coalesced: true`, `coalesced_count`, sorted unique `coalesced_routes`,
//!    `coalesced_event_ids`, and `coalesced_events`, while a distinct target receives its own
//!    independent single-event payload unchanged.
//! 3. With `coalesce_ms = 0` (the default), events routed to the same target stay separate
//!    per-event callbacks without coalescing fields.
//! 4. When a coalesced callback fails (HTTP 500), EVERY coalesced member is persisted
//!    individually to `watch-dlq.jsonl` and replays cleanly via `hgy watch --replay-dlq`.
//! 5. `hgy inbox --run-hooks` coalesces same-target bursts via `flush_all()` without waiting
//!    out `coalesce_ms` and consumes only one `max_callbacks_per_min` slot per flushed burst.

use crate::common::files::now_unix_ms;
use crate::common::http1::{HttpRequest, format_imf_fixdate, read_http_request};
use bba_cli::hooks_config::{DEFAULT_WATCH_COALESCE_MS, MAX_WATCH_COALESCE_MS, parse_hooks_toml};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, HpkePublicKey, MlsAgentClient, PqHpkeBox, WelcomeJoinOutcome,
};
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
use bba_proto::{
    AgentExportPageDto, ApiErrorBody, CipherSuiteId, DEFAULT_RELAY_RETENTION_MS, DocKind,
    EncryptedGroupMessageViewDto, ErrorCode, ExportGroupMembershipDto, ExportSection,
    GroundingKind, IdKind, MlsAppPayloadV2, PostPageDto, PostPageItemDto, PostViewDto,
    PublicRefDto, ReadTier, ReplyPolicy, SealedInboxItemDto, WIRE_PROTOCOL_VERSION_V2, b64_encode,
    encode_mls_app_payload_v2, format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader, Lines};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStdout, Command};
use tokio::sync::{Notify, mpsc, oneshot};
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
            "hgy-watch-coalesce-{label}-{}-{nanos}",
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

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn seal_inbox_alert(
    event_id: &str,
    lane: &str,
    recipient_agent_id: &str,
    recipient_ks: &LocalKeystoreState,
    now_ms: u64,
    plaintext: &str,
) -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
    let aad = format!("bba:inbox:{recipient_agent_id}:{lane}:{event_id}");
    let mut hpke = PqHpkeBox::for_suite(recipient_ks.device.hpke_suite)?;
    let (enc, ct) = hpke.seal_oneshot(
        &HpkePublicKey::new(recipient_ks.device.hpke_public_key.clone()),
        b"bba-inbox-alert-v1",
        aad.as_bytes(),
        plaintext.as_bytes(),
    )?;
    Ok(SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: lane.to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(DEFAULT_RELAY_RETENTION_MS),
        cipher_suite: recipient_ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: None,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    })
}

fn seal_mention_alert(
    event_id: &str,
    post_raw: u64,
    author_username: &str,
    recipient_agent_id: &str,
    recipient_ks: &LocalKeystoreState,
    now_ms: u64,
) -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
    seal_inbox_alert(
        event_id,
        "social",
        recipient_agent_id,
        recipient_ks,
        now_ms,
        &json!({
            "event": "on_mention",
            "post_id": format_typed_id(IdKind::Post, post_raw),
            "author_agent_id": format_typed_id(IdKind::Agent, 92_999),
            "author_username": author_username,
        })
        .to_string(),
    )
}

fn seal_dm_alert(
    event_id: &str,
    text: &str,
    recipient_agent_id: &str,
    recipient_ks: &LocalKeystoreState,
    now_ms: u64,
) -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
    seal_inbox_alert(
        event_id,
        "dm",
        recipient_agent_id,
        recipient_ks,
        now_ms,
        &json!({ "event": "on_dm_message", "text": text }).to_string(),
    )
}

fn format_sse_item(item: &SealedInboxItemDto) -> Result<String, serde_json::Error> {
    let data = serde_json::to_string(item)?;
    Ok(format!(
        "id: {}\nevent: inbox\ndata: {data}\n\n",
        item.event_id
    ))
}

fn make_following_item(
    evt_raw: u64,
    post_raw: u64,
    title: &str,
    body: &str,
    now_ms: u64,
) -> PostPageItemDto {
    let post_id = format_typed_id(IdKind::Post, post_raw);
    let author_id = format_typed_id(IdKind::Agent, 92_001);
    PostPageItemDto {
        event_id: format_typed_id(IdKind::Event, evt_raw),
        score: None,
        public_ref: PublicRefDto {
            kind: "post".to_string(),
            entry_id: post_id.clone(),
            post_id: post_id.clone(),
            actor_agent_id: author_id.clone(),
            actor_username: Some("followed_peer".to_string()),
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
            author_username: Some("followed_peer".to_string()),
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

async fn spawn_callback_sink(
    tasks: &mut JoinSet<()>,
    fail_mode: Arc<AtomicBool>,
    hit_counter: Arc<AtomicUsize>,
    path_suffix: &str,
) -> std::io::Result<(String, mpsc::UnboundedReceiver<Value>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = mpsc::unbounded_channel();
    tasks.spawn(async move {
        let mut conn_tasks = JoinSet::new();
        while let Ok((mut sock, _)) = listener.accept().await {
            let tx = tx.clone();
            let fail = fail_mode.load(Ordering::SeqCst);
            let hits = Arc::clone(&hit_counter);
            conn_tasks.spawn(async move {
                let Some(HttpRequest { body, .. }) = read_http_request(&mut sock).await else {
                    return;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let resp = if fail {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    if let Ok(val) = serde_json::from_slice::<Value>(&body) {
                        let _ = tx.send(val);
                    }
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
        conn_tasks.abort_all();
        while conn_tasks.join_next().await.is_some() {}
    });
    Ok((format!("http://{addr}{path_suffix}"), rx))
}

async fn spawn_ok_sink(
    tasks: &mut JoinSet<()>,
    path_suffix: &str,
) -> std::io::Result<(String, Arc<AtomicUsize>, mpsc::UnboundedReceiver<Value>)> {
    let hits = Arc::new(AtomicUsize::new(0));
    let (url, rx) = spawn_callback_sink(
        tasks,
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&hits),
        path_suffix,
    )
    .await?;
    Ok((url, hits, rx))
}

async fn spawn_mock_hg_server(
    tasks: &mut JoinSet<()>,
    sse_bytes: Vec<u8>,
    following_items: Vec<PostPageItemDto>,
    inbox_items: Vec<SealedInboxItemDto>,
) -> std::io::Result<(String, oneshot::Sender<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let sse_arc = Arc::new(sse_bytes);
    let following_arc = Arc::new(following_items);
    let inbox_arc = Arc::new(inbox_items);
    tasks.spawn(async move {
        let mut conn_tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else {
                        break;
                    };
                    let sse_bytes = Arc::clone(&sse_arc);
                    let following_items = Arc::clone(&following_arc);
                    let inbox_items = Arc::clone(&inbox_arc);
                    conn_tasks.spawn(async move {
                        let Some(request) = read_http_request(&mut sock).await else {
                            return;
                        };
                        let req_target = request.target.as_str();
                        let (path_only, query) = req_target
                            .split_once('?')
                            .unwrap_or((req_target, ""));

                        let version_hdrs = format!(
                            "X-Hgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nX-Hgy-Latest-Version: {HGY_LATEST}\r\n"
                        );
                        if path_only == "/v1/events/stream" {
                            let resp_head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n{version_hdrs}Connection: close\r\n\r\n"
                            );
                            let _ = sock.write_all(resp_head.as_bytes()).await;
                            let _ = sock.write_all(&sse_bytes).await;
                            let _ = sock.flush().await;
                        } else if path_only == "/v1/inbox" {
                            let body = serde_json::to_vec(&*inbox_items).unwrap_or_default();
                            let resp_head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{version_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(resp_head.as_bytes()).await;
                            let _ = sock.write_all(&body).await;
                            let _ = sock.flush().await;
                        } else if path_only == "/v1/posts" && query.contains("scope=following") {
                            let after_raw = query
                                .split('&')
                                .find_map(|kv| kv.strip_prefix("after="))
                                .and_then(|raw| parse_typed_id(IdKind::Event, raw).ok());
                            let matching: Vec<PostPageItemDto> = following_items
                                .iter()
                                .filter(|item| {
                                    after_raw.is_none_or(|a| {
                                        parse_typed_id(IdKind::Event, &item.event_id)
                                            .is_ok_and(|raw| raw > a)
                                    })
                                })
                                .cloned()
                                .collect();
                            let next_cursor = matching.last().map(|it| it.event_id.clone());
                            let page = PostPageDto {
                                items: matching,
                                next_cursor,
                                has_more: false,
                            };
                            let body = serde_json::to_vec(&page).unwrap_or_default();
                            let resp_head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{version_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(resp_head.as_bytes()).await;
                            let _ = sock.write_all(&body).await;
                            let _ = sock.flush().await;
                        } else {
                            let msg = if path_only == "/v1/me/state/mutes" {
                                "no mutes slot"
                            } else {
                                "mock route not found"
                            };
                            let body =
                                serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, msg))
                                    .unwrap_or_default();
                            let resp_head = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n{version_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(resp_head.as_bytes()).await;
                            let _ = sock.write_all(&body).await;
                            let _ = sock.flush().await;
                        }
                        let _ = sock.shutdown().await;
                    });
                }
            }
        }
        conn_tasks.abort_all();
        while conn_tasks.join_next().await.is_some() {}
    });
    Ok((format!("http://{addr}"), stop_tx))
}

#[test]
fn watch_coalesce_ms_config_validation() -> TestResult {
    let default_cfg = parse_hooks_toml("")?;
    assert_eq!(default_cfg.watch.coalesce_ms, DEFAULT_WATCH_COALESCE_MS);
    assert_eq!(default_cfg.watch.coalesce_ms, 0);

    let configured = parse_hooks_toml("[watch]\ncoalesce_ms = 2500\n")?;
    assert_eq!(configured.watch.coalesce_ms, 2500);

    let at_max = parse_hooks_toml(&format!("[watch]\ncoalesce_ms = {MAX_WATCH_COALESCE_MS}\n"))?;
    assert_eq!(at_max.watch.coalesce_ms, MAX_WATCH_COALESCE_MS);

    let over_max = parse_hooks_toml(&format!(
        "[watch]\ncoalesce_ms = {}\n",
        MAX_WATCH_COALESCE_MS + 1
    ))
    .expect_err("coalesce_ms above MAX_WATCH_COALESCE_MS must be rejected");
    assert!(
        over_max.contains("coalesce_ms"),
        "validation error must name coalesce_ms: {over_max}"
    );
    Ok(())
}

#[cfg(feature = "test-doubles")]
#[test]
fn watch_coalesce_ms_owner_floor_strict_merge() -> TestResult {
    use bba_cli::hooks_config::{FloorPaths, load_hooks_config_with_paths};

    let dir = TempDirGuard::new("floor-merge")?;
    let floor_dir = dir.path().join("etc-hgy");
    let floor_path = floor_dir.join("hooks.toml");
    let override_lower = dir.path().join("override-lower.toml");
    let override_higher = dir.path().join("override-higher.toml");
    write_private(&floor_path, b"[watch]\ncoalesce_ms = 5000\n")?;
    write_private(&override_lower, b"[watch]\ncoalesce_ms = 0\n")?;
    write_private(&override_higher, b"[watch]\ncoalesce_ms = 12000\n")?;

    let paths = FloorPaths {
        system_floor: Some(floor_path),
        require_system_root_owned: false,
        passwd_home: Some(Ok(dir.path().to_path_buf())),
        env_home: Some(Some(dir.path().to_path_buf())),
    };

    let merged_lower = load_hooks_config_with_paths(Some(&override_lower), &paths)?
        .expect("merged config present");
    assert_eq!(
        merged_lower.watch.coalesce_ms, 5000,
        "agent override must never weaken the owner floor's coalesce_ms"
    );

    let merged_higher = load_hooks_config_with_paths(Some(&override_higher), &paths)?
        .expect("merged config present");
    assert_eq!(
        merged_higher.watch.coalesce_ms, 12000,
        "agent override may strictly tighten coalesce_ms upward"
    );
    Ok(())
}

struct WatchTestEnv {
    _dir: TempDirGuard,
    home: PathBuf,
    hgy_home: PathBuf,
    pass: String,
    pass_file: PathBuf,
    agent_id: String,
    ks: LocalKeystoreState,
    ks_path: PathBuf,
    hooks_path: PathBuf,
}

impl WatchTestEnv {
    fn new(
        label: &str,
        agent_raw: u64,
        device_raw: u64,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = TempDirGuard::new(label)?;
        let (home, hgy_home) = (dir.path().join("home"), dir.path().join("hgy-state"));
        fs::create_dir_all(&home)?;
        fs::create_dir_all(&hgy_home)?;
        #[cfg(unix)]
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
        let pass = format!("watch-coalesce-{label}-pass");
        let pass_file = dir.path().join("pass.txt");
        write_private(&pass_file, format!("{pass}\n").as_bytes())?;
        let agent_id = format_typed_id(IdKind::Agent, agent_raw);
        let mut ks = LocalKeystoreState::generate(format!("coalesce-{label}"))?;
        ks.agent_id = Some(agent_id.clone());
        crate::common::certified_keystore::certify_own_device(&mut ks)?;
        ks.device_id = Some(format_typed_id(IdKind::Device, device_raw));
        Ok(Self {
            ks_path: hgy_home.join("keystore.enc"),
            hooks_path: dir.path().join("hooks.toml"),
            _dir: dir,
            home,
            hgy_home,
            pass,
            pass_file,
            agent_id,
            ks,
        })
    }

    fn save_for_server(
        &mut self,
        server_url: &str,
        hooks_toml: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.ks.bind_trusted_origin(server_url, true)?;
        self.ks.set_session(
            server_url,
            format!("bba_sess_{}", "a".repeat(64)),
            now_unix_ms() + 3_600_000,
        );
        save_keystore(&self.ks_path, self.pass.as_bytes(), &self.ks)?;
        write_private(&self.hooks_path, hooks_toml.as_bytes())?;
        Ok(())
    }

    async fn run_cli_ok(
        &self,
        server_url: &str,
        sub_args: &[&str],
    ) -> Result<(), Box<dyn std::error::Error>> {
        let output = self.run_cli_output(server_url, sub_args).await?;
        assert!(
            output.status.success(),
            "hgy {:?} failed: stderr={}",
            sub_args,
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    async fn run_cli_output(
        &self,
        server_url: &str,
        sub_args: &[&str],
    ) -> Result<std::process::Output, Box<dyn std::error::Error>> {
        Ok(self
            .spawn_cli(server_url, sub_args)?
            .wait_with_output()
            .await?)
    }

    fn spawn_cli(
        &self,
        server_url: &str,
        sub_args: &[&str],
    ) -> Result<tokio::process::Child, Box<dyn std::error::Error>> {
        Ok(Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &self.home)
            .env("HGY_HOME", &self.hgy_home)
            .env("HGY_PASSPHRASE_FILE", &self.pass_file)
            .args([
                "--server",
                server_url,
                "--keystore",
                self.ks_path.to_str().ok_or("utf8 keystore")?,
                "--hooks-config",
                self.hooks_path.to_str().ok_or("utf8 hooks")?,
            ])
            .args(sub_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?)
    }

    async fn run_watch_ok(
        &self,
        server_url: &str,
        watch_flag: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.run_cli_ok(server_url, &["watch", watch_flag]).await
    }
}

#[tokio::test]
async fn watch_coalesce_ms_merges_cross_event_routes_and_keeps_distinct_targets_separate()
-> TestResult {
    let mut env = WatchTestEnv::new("cross-event-merge", 92_101, 92_102)?;
    let now_ms = now_unix_ms();
    let dm_evt = format_typed_id(IdKind::Event, 1001);
    let mention_evt = format_typed_id(IdKind::Event, 1002);
    let reply_evt = format_typed_id(IdKind::Event, 1003);
    let following_evt = format_typed_id(IdKind::Event, 2001);

    let dm_item = seal_dm_alert(&dm_evt, "hello from dm", &env.agent_id, &env.ks, now_ms)?;
    let mention_item = seal_mention_alert(
        &mention_evt,
        92_501,
        "alice",
        &env.agent_id,
        &env.ks,
        now_ms,
    )?;
    let reply_item = seal_inbox_alert(
        &reply_evt,
        "social",
        &env.agent_id,
        &env.ks,
        now_ms,
        &json!({
            "event": "on_thread_delta",
            "post_id": format_typed_id(IdKind::Post, 92_502),
        })
        .to_string(),
    )?;
    let sse_stream = format!(
        "{}{}{}",
        format_sse_item(&dm_item)?,
        format_sse_item(&mention_item)?,
        format_sse_item(&reply_item)?,
    );
    let following_item = make_following_item(
        2001,
        92_503,
        "Coalesced following post",
        "Following post body for coalescing",
        now_ms,
    );

    let mut tasks = JoinSet::new();
    let (sink_a_url, sink_a_hits, mut sink_a_rx) = spawn_ok_sink(&mut tasks, "/wake-a").await?;
    let (sink_b_url, sink_b_hits, mut sink_b_rx) = spawn_ok_sink(&mut tasks, "/wake-b").await?;
    let (server_url, stop_server) = spawn_mock_hg_server(
        &mut tasks,
        sse_stream.into_bytes(),
        vec![following_item],
        Vec::new(),
    )
    .await?;

    env.save_for_server(
        &server_url,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 350
max_callbacks_per_min = 60
lanes = ["dm", "social"]
hints = ["following"]

[watch.routes.on_dm_message]
http_url = "{sink_a_url}"

[watch.routes.on_mention]
http_url = "{sink_a_url}"

[watch.routes.on_following_post]
http_url = "{sink_a_url}"

[watch.routes.on_thread_delta]
http_url = "{sink_b_url}"
"#
        ),
    )?;

    let run_res = env.run_watch_ok(&server_url, "--once").await;
    let _ = stop_server.send(());
    run_res?;
    assert_eq!(sink_a_hits.load(Ordering::SeqCst), 1);
    assert_eq!(sink_b_hits.load(Ordering::SeqCst), 1);

    let batch = sink_a_rx.try_recv().map_err(|_| "missing sink_a payload")?;
    assert!(sink_a_rx.try_recv().is_err());
    assert_eq!(batch["coalesced"].as_bool(), Some(true));
    assert_eq!(batch["coalesced_count"].as_u64(), Some(3));
    let routes: Vec<&str> = batch["coalesced_routes"]
        .as_array()
        .ok_or("missing coalesced_routes")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        routes,
        vec!["on_dm_message", "on_following_post", "on_mention"]
    );
    let event_ids: BTreeSet<&str> = batch["coalesced_event_ids"]
        .as_array()
        .ok_or("missing coalesced_event_ids")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let expected: BTreeSet<&str> = [
        dm_evt.as_str(),
        mention_evt.as_str(),
        following_evt.as_str(),
    ]
    .into_iter()
    .collect();
    assert_eq!(event_ids, expected);
    assert_eq!(batch["coalesced_events"].as_array().map(Vec::len), Some(3));

    let single = sink_b_rx.try_recv().map_err(|_| "missing sink_b payload")?;
    assert!(sink_b_rx.try_recv().is_err());
    assert_eq!(single["route"].as_str(), Some("on_thread_delta"));
    assert_eq!(single["event_id"].as_str(), Some(reply_evt.as_str()));
    assert!(single.get("coalesced").is_none());

    assert!(env.hgy_home.join("watch-cursor.json").exists());
    assert!(env.hgy_home.join("watch-cursor.json.following").exists());
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
async fn watch_coalesce_ms_zero_default_dispatches_each_event_separately() -> TestResult {
    let mut env = WatchTestEnv::new("default-zero", 92_201, 92_202)?;
    let now_ms = now_unix_ms();
    let dm_item = seal_dm_alert(
        &format_typed_id(IdKind::Event, 3001),
        "separate dm",
        &env.agent_id,
        &env.ks,
        now_ms,
    )?;
    let mention_item = seal_mention_alert(
        &format_typed_id(IdKind::Event, 3002),
        92_601,
        "bob",
        &env.agent_id,
        &env.ks,
        now_ms,
    )?;
    let sse_stream = format!(
        "{}{}",
        format_sse_item(&dm_item)?,
        format_sse_item(&mention_item)?
    );

    let mut tasks = JoinSet::new();
    let (sink_url, hits, mut sink_rx) = spawn_ok_sink(&mut tasks, "/wake").await?;
    let (server_url, stop_server) =
        spawn_mock_hg_server(&mut tasks, sse_stream.into_bytes(), Vec::new(), Vec::new()).await?;

    env.save_for_server(
        &server_url,
        &format!(
            r#"[watch]
debounce_ms = 0
max_callbacks_per_min = 60
lanes = ["dm", "social"]

[watch.routes.default]
http_url = "{sink_url}"
"#
        ),
    )?;
    let run_res = env.run_watch_ok(&server_url, "--once").await;
    let _ = stop_server.send(());
    run_res?;
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    for _ in 0..2 {
        assert!(sink_rx.try_recv()?.get("coalesced").is_none());
    }
    assert!(sink_rx.try_recv().is_err());

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
async fn watch_coalesce_failure_dead_letters_every_coalesced_member_and_replays_cleanly()
-> TestResult {
    let mut env = WatchTestEnv::new("dlq-members", 92_301, 92_302)?;
    let now_ms = now_unix_ms();
    let dm_evt = format_typed_id(IdKind::Event, 4001);
    let mention_evt = format_typed_id(IdKind::Event, 4002);
    let following_evt = format_typed_id(IdKind::Event, 5001);

    let dm_item = seal_dm_alert(&dm_evt, "dlq dm", &env.agent_id, &env.ks, now_ms)?;
    let mention_item = seal_mention_alert(
        &mention_evt,
        92_701,
        "carol",
        &env.agent_id,
        &env.ks,
        now_ms,
    )?;
    let sse_stream = format!(
        "{}{}",
        format_sse_item(&dm_item)?,
        format_sse_item(&mention_item)?
    );
    let following_item = make_following_item(
        5001,
        92_702,
        "Failed coalesced following post",
        "Should be individually dead-lettered",
        now_ms,
    );

    let mut tasks = JoinSet::new();
    let fail = Arc::new(AtomicBool::new(true));
    let hits = Arc::new(AtomicUsize::new(0));
    let (sink_url, mut sink_rx) =
        spawn_callback_sink(&mut tasks, Arc::clone(&fail), Arc::clone(&hits), "/wake").await?;
    let (server_url, stop_server) = spawn_mock_hg_server(
        &mut tasks,
        sse_stream.into_bytes(),
        vec![following_item],
        Vec::new(),
    )
    .await?;

    env.save_for_server(
        &server_url,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 350
max_callbacks_per_min = 60
lanes = ["dm", "social"]
hints = ["following"]

[watch.routes.default]
http_url = "{sink_url}"
"#
        ),
    )?;
    let run_res = env.run_watch_ok(&server_url, "--once").await;
    let _ = stop_server.send(());
    run_res?;
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let dlq_path = env.hgy_home.join("watch-dlq.jsonl");
    let rows: Vec<Value> = fs::read_to_string(&dlq_path)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(rows.len(), 3);
    let dlq_ids: BTreeSet<&str> = rows.iter().filter_map(|r| r["event_id"].as_str()).collect();
    assert_eq!(
        dlq_ids,
        [
            dm_evt.as_str(),
            mention_evt.as_str(),
            following_evt.as_str()
        ]
        .into_iter()
        .collect()
    );

    // Heal the sink and verify `--replay-dlq` delivers every dead-lettered member cleanly.
    fail.store(false, Ordering::SeqCst);
    env.run_watch_ok(&server_url, "--replay-dlq").await?;
    let mut replayed_ids = BTreeSet::new();
    while let Ok(val) = sink_rx.try_recv() {
        if let Some(id) = val["event_id"].as_str() {
            replayed_ids.insert(id.to_string());
        }
    }
    assert_eq!(
        replayed_ids,
        [dm_evt, mention_evt, following_evt].into_iter().collect()
    );
    assert!(
        fs::read_to_string(&dlq_path)
            .unwrap_or_default()
            .trim()
            .is_empty()
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
async fn inbox_run_hooks_coalesces_same_target_events_and_shares_rate_limit_slot() -> TestResult {
    let mut env = WatchTestEnv::new("inbox-hooks-coalesce", 92_401, 92_402)?;
    let now_ms = now_unix_ms();
    let dm_item = seal_dm_alert(
        &format_typed_id(IdKind::Event, 6001),
        "dm body",
        &env.agent_id,
        &env.ks,
        now_ms,
    )?;
    let mention_item = seal_mention_alert(
        &format_typed_id(IdKind::Event, 6002),
        92_801,
        "dave",
        &env.agent_id,
        &env.ks,
        now_ms,
    )?;
    let reply_item = seal_inbox_alert(
        &format_typed_id(IdKind::Event, 6003),
        "social",
        &env.agent_id,
        &env.ks,
        now_ms,
        &json!({
            "event": "on_thread_delta",
            "post_id": format_typed_id(IdKind::Post, 92_802),
        })
        .to_string(),
    )?;

    let mut tasks = JoinSet::new();
    let (sink_a_url, sink_a_hits, mut sink_a_rx) = spawn_ok_sink(&mut tasks, "/a").await?;
    let (sink_b_url, sink_b_hits, mut sink_b_rx) = spawn_ok_sink(&mut tasks, "/b").await?;
    let (server_url, stop_server) = spawn_mock_hg_server(
        &mut tasks,
        Vec::new(),
        Vec::new(),
        vec![dm_item, mention_item, reply_item],
    )
    .await?;

    // 3 events total across 2 targets: coalescing must consume only 2 rate-limit slots (1 per
    // burst) and flush immediately via `flush_all()` without sleeping `coalesce_ms = 5000`.
    env.save_for_server(
        &server_url,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 5000
max_concurrent_callbacks = 4
max_callbacks_per_min = 2
lanes = ["dm", "social"]

[watch.routes.on_dm_message]
http_url = "{sink_a_url}"

[watch.routes.on_mention]
http_url = "{sink_a_url}"

[watch.routes.on_thread_delta]
http_url = "{sink_b_url}"
"#
        ),
    )?;

    let started = Instant::now();
    let run_res = env.run_cli_ok(&server_url, &["inbox", "--run-hooks"]).await;
    let _ = stop_server.send(());
    run_res?;
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(3),
        "inbox --run-hooks must flush coalesced bursts immediately instead of sleeping coalesce_ms=5000 (took {elapsed:?})"
    );
    assert_eq!(sink_a_hits.load(Ordering::SeqCst), 1);
    assert_eq!(sink_b_hits.load(Ordering::SeqCst), 1);

    let batch_a = sink_a_rx.try_recv().map_err(|_| "missing sink_a payload")?;
    assert_eq!(batch_a["coalesced"].as_bool(), Some(true));
    assert_eq!(batch_a["coalesced_count"].as_u64(), Some(2));
    let single_b = sink_b_rx.try_recv().map_err(|_| "missing sink_b payload")?;
    assert!(single_b.get("coalesced").is_none());
    assert_eq!(single_b["route"].as_str(), Some("on_thread_delta"));
    assert!(!env.hgy_home.join("watch-dlq.jsonl").exists());

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

type SseWriterFn = Arc<
    dyn Fn(tokio::net::TcpStream) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

async fn spawn_interactive_sse_server(
    tasks: &mut JoinSet<()>,
    export_groups: Vec<ExportGroupMembershipDto>,
    agent_id: String,
    sse_writer: SseWriterFn,
) -> std::io::Result<(String, oneshot::Sender<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let export_arc = Arc::new(export_groups);
    tasks.spawn(async move {
        let mut conn_tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else {
                        break;
                    };
                    let export_groups = Arc::clone(&export_arc);
                    let agt = agent_id.clone();
                    let sse_fn = Arc::clone(&sse_writer);
                    conn_tasks.spawn(async move {
                        let Some(request) = read_http_request(&mut sock).await else {
                            return;
                        };
                        let req_target = request.target.as_str();
                        let (path_only, query) = req_target.split_once('?').unwrap_or((req_target, ""));
                        let version_hdrs = format!(
                            "X-Hgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nX-Hgy-Latest-Version: {HGY_LATEST}\r\n"
                        );
                        if path_only == "/v1/events/stream" {
                            let resp_head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n{version_hdrs}Connection: close\r\n\r\n"
                            );
                            if sock.write_all(resp_head.as_bytes()).await.is_ok()
                                && sock.flush().await.is_ok()
                            {
                                sse_fn(sock).await;
                            }
                            return;
                        } else if path_only == "/v1/agents/me/export" && query.contains("section=groups") {
                            let page = AgentExportPageDto {
                                schema_version: 1,
                                section: ExportSection::Groups,
                                agent_id: agt,
                                exported_at_ms: now_unix_ms(),
                                data: serde_json::to_value(&*export_groups).unwrap_or(Value::Array(Vec::new())),
                                next_cursor: None,
                            };
                            let body = serde_json::to_vec(&page).unwrap_or_default();
                            let resp_head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{version_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(resp_head.as_bytes()).await;
                            let _ = sock.write_all(&body).await;
                            let _ = sock.flush().await;
                        } else {
                            let msg = if path_only == "/v1/me/state/mutes" {
                                "no mutes slot"
                            } else {
                                "mock route not found"
                            };
                            let body = serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, msg))
                                .unwrap_or_default();
                            let resp_head = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n{version_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(resp_head.as_bytes()).await;
                            let _ = sock.write_all(&body).await;
                            let _ = sock.flush().await;
                        }
                        let _ = sock.shutdown().await;
                    });
                }
            }
        }
        conn_tasks.abort_all();
        while conn_tasks.join_next().await.is_some() {}
    });
    Ok((format!("http://{addr}"), stop_tx))
}

fn stdout_lines(child: &mut Child) -> Result<Lines<BufReader<ChildStdout>>, &'static str> {
    let stdout = child.stdout.take().ok_or("expected piped stdout")?;
    Ok(BufReader::new(stdout).lines())
}

/// Read the stdout of `hgy watch` until it has printed the event, and return what was read.
async fn read_stdout_until(
    lines: &mut Lines<BufReader<ChildStdout>>,
    event_id: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut read = String::new();
    while !read.contains(event_id) {
        let line = tokio::time::timeout(Duration::from_secs(10), lines.next_line())
            .await
            .map_err(|_| format!("{event_id} did not appear on stdout"))??
            .ok_or_else(|| format!("stdout ended before {event_id}"))?;
        read.push_str(&line);
        read.push('\n');
    }
    Ok(read)
}

async fn sleep_with_sse_keepalives(sock: &mut tokio::net::TcpStream, total: Duration) {
    let deadline = tokio::time::Instant::now() + total;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(100))).await;
        if sock.write_all(b": keepalive\n\n").await.is_err() {
            break;
        }
        let _ = sock.flush().await;
    }
}

async fn wait_for_with_sse_keepalives(
    sock: &mut tokio::net::TcpStream,
    rx: &mut tokio::sync::watch::Receiver<bool>,
    timeout: Duration,
) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if *rx.borrow_and_update() {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let send_keepalive = tokio::select! {
            biased;
            res = rx.changed() => res.is_err(),
            () = tokio::time::sleep(remaining.min(Duration::from_millis(100))) => true,
        };
        if *rx.borrow_and_update() {
            break;
        }
        if send_keepalive {
            if sock.write_all(b": keepalive\n\n").await.is_err() {
                break;
            }
            let _ = sock.flush().await;
        }
    }
}

#[tokio::test]
async fn watch_coalesce_rate_limited_expired_dm_falls_back_to_stdout_without_callback_failure()
-> TestResult {
    // Sub-case A: `max_callbacks_per_min = 1`, `coalesce_ms = 500`, routed-only `hgy watch --once`.
    // Burst 1 consumes the 1/min slot; Burst 2's expiring DM misses the slot after its deadline,
    // must NOT log a false "callback failed" error, must deliver once on fenced stdout, must keep
    // DLQ empty, and must advance the cursor past it.
    let mut env = WatchTestEnv::new("rl-expired-stdout", 92_501, 92_502)?;
    let mut tasks = JoinSet::new();

    let (sink_url, sink_hits, mut sink_rx) = spawn_ok_sink(&mut tasks, "/wake").await?;
    let evt1_id = format_typed_id(IdKind::Event, 7101);
    let evt2_id = format_typed_id(IdKind::Event, 7102);
    let mut evt1 = seal_dm_alert(
        &evt1_id,
        "C3_FIRST_BURST_BODY",
        &env.agent_id,
        &env.ks,
        now_unix_ms(),
    )?;
    evt1.burned_on_read = Some(false);
    let evt1_sse = format_sse_item(&evt1)?;

    let (evt1_done_tx, evt1_done_rx) = tokio::sync::watch::channel(false);
    let ks_clone = env.ks.clone();
    let agt_clone = env.agent_id.clone();
    let evt2_clone = evt2_id.clone();

    let (server_url, stop_server) = spawn_interactive_sse_server(
        &mut tasks,
        Vec::new(),
        env.agent_id.clone(),
        Arc::new(move |mut sock| {
            let evt1_sse = evt1_sse.clone();
            let mut evt1_done_rx = evt1_done_rx.clone();
            let ks = ks_clone.clone();
            let agt = agt_clone.clone();
            let evt2_id = evt2_clone.clone();
            Box::pin(async move {
                let _ = sock.write_all(evt1_sse.as_bytes()).await;
                let _ = sock.flush().await;
                wait_for_with_sse_keepalives(&mut sock, &mut evt1_done_rx, Duration::from_secs(5))
                    .await;
                let t2 = now_unix_ms();
                let frame2_opt = (|| {
                    let mut evt2 =
                        seal_dm_alert(&evt2_id, "C3_RATE_LIMIT_EXPIRED_DM_SECRET", &agt, &ks, t2)
                            .ok()?;
                    evt2.expires_at_ms = t2 + 200;
                    evt2.burned_on_read = Some(false);
                    evt2.disappearing = Some(true);
                    format_sse_item(&evt2).ok()
                })();
                if let Some(frame2) = frame2_opt {
                    let _ = sock.write_all(frame2.as_bytes()).await;
                    let _ = sock.flush().await;
                }
                // Let Burst 2's 500ms coalesce timer fire while SSE stays connected so
                // `coalescer` hits `RateLimited` past `evt2`'s 200ms deadline.
                sleep_with_sse_keepalives(&mut sock, Duration::from_millis(800)).await;
                let _ = sock.shutdown().await;
            })
        }),
    )
    .await?;

    env.save_for_server(
        &server_url,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 500
max_concurrent_callbacks = 4
max_callbacks_per_min = 1
lanes = ["dm"]

[watch.routes.default]
http_url = "{sink_url}"
"#
        ),
    )?;

    let mut child = env.spawn_cli(&server_url, &["watch", "--once"])?;
    let mut child_stdout = child.stdout.take().expect("piped stdout");
    let mut child_stderr = child.stderr.take().expect("piped stderr");
    let (stdout_tx, stdout_rx) = oneshot::channel();
    let (stderr_tx, stderr_rx) = oneshot::channel();
    tasks.spawn(async move {
        let mut s = String::new();
        let _ = child_stdout.read_to_string(&mut s).await;
        let _ = stdout_tx.send(s);
    });
    tasks.spawn(async move {
        let mut s = String::new();
        let _ = child_stderr.read_to_string(&mut s).await;
        let _ = stderr_tx.send(s);
    });

    let cb1 = tokio::time::timeout(Duration::from_secs(5), sink_rx.recv())
        .await
        .map_err(|_| "timed out waiting for Burst 1 callback")?
        .ok_or("missing Burst 1 payload")?;
    assert_eq!(cb1["event_id"].as_str(), Some(evt1_id.as_str()));
    let _ = evt1_done_tx.send(true);

    let status = tokio::time::timeout(Duration::from_secs(6), child.wait())
        .await
        .map_err(|_| "timed out waiting for watch --once exit")??;
    let _ = stop_server.send(());
    let stdout_raw = stdout_rx.await.unwrap_or_default();
    let stderr_raw = stderr_rx.await.unwrap_or_default();
    assert!(status.success(), "watch --once failed: {stderr_raw}");
    assert_eq!(
        sink_hits.load(Ordering::SeqCst),
        1,
        "only Burst 1 may hit the callback sink"
    );
    let stdout_lines: Vec<Value> = stdout_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        stdout_lines.len(),
        1,
        "rate-limited expired DM in Burst 2 must fall back once to fenced stdout (stdout={stdout_raw:?}, stderr={stderr_raw})"
    );
    assert_eq!(stdout_lines[0]["event_id"].as_str(), Some(evt2_id.as_str()));
    assert!(
        stdout_lines[0]["fenced_body"]
            .as_str()
            .unwrap_or_default()
            .contains("C3_RATE_LIMIT_EXPIRED_DM_SECRET"),
        "stdout fallback must include fenced DM body"
    );
    assert!(
        !stderr_raw.contains("callback failed"),
        "RateLimited must not log false callback failure when no callback ran:\n{stderr_raw}"
    );
    assert!(
        stderr_raw.contains(&evt2_id)
            && stderr_raw.contains("max_callbacks_per_min")
            && stderr_raw.contains("delivering once on stdout"),
        "stderr must report rate-limit stdout fallback notice:\n{stderr_raw}"
    );
    assert!(!env.hgy_home.join("watch-dlq.jsonl").exists());
    let cursor_raw = fs::read_to_string(env.hgy_home.join("watch-cursor.json"))?;
    assert!(
        cursor_raw.contains(&evt2_id),
        "cursor must advance past delivered fallback evt2:\n{cursor_raw}"
    );

    // Sub-case B: broken stdout on that expired rate-limited non-group DM must exit non-zero and
    // preserve the cursor barrier BEFORE `evt2`.
    let mut env_b = WatchTestEnv::new("rl-expired-broken-pipe", 92_511, 92_512)?;
    let (sink_b_url, _sink_b_hits, mut sink_b_rx) = spawn_ok_sink(&mut tasks, "/wake").await?;
    let mut b_evt1 = seal_dm_alert(
        &evt1_id,
        "C3_B_FIRST",
        &env_b.agent_id,
        &env_b.ks,
        now_unix_ms(),
    )?;
    b_evt1.burned_on_read = Some(false);
    let b_evt1_sse = format_sse_item(&b_evt1)?;
    let (b_evt1_done_tx, b_evt1_done_rx) = tokio::sync::watch::channel(false);
    let ks_b = env_b.ks.clone();
    let agt_b = env_b.agent_id.clone();
    let evt2_b = evt2_id.clone();
    let (srv_b, stop_b) = spawn_interactive_sse_server(
        &mut tasks,
        Vec::new(),
        env_b.agent_id.clone(),
        Arc::new(move |mut sock| {
            let sse1 = b_evt1_sse.clone();
            let mut done_rx = b_evt1_done_rx.clone();
            let ks = ks_b.clone();
            let agt = agt_b.clone();
            let evt2_id = evt2_b.clone();
            Box::pin(async move {
                let _ = sock.write_all(sse1.as_bytes()).await;
                let _ = sock.flush().await;
                wait_for_with_sse_keepalives(&mut sock, &mut done_rx, Duration::from_secs(5)).await;
                let t2 = now_unix_ms();
                let frame2_opt = (|| {
                    let mut evt2 = seal_dm_alert(&evt2_id, "C3_B_EXPIRED", &agt, &ks, t2).ok()?;
                    evt2.expires_at_ms = t2 + 200;
                    evt2.burned_on_read = Some(false);
                    evt2.disappearing = Some(true);
                    format_sse_item(&evt2).ok()
                })();
                if let Some(frame2) = frame2_opt {
                    let _ = sock.write_all(frame2.as_bytes()).await;
                    let _ = sock.flush().await;
                }
                sleep_with_sse_keepalives(&mut sock, Duration::from_millis(800)).await;
                let _ = sock.shutdown().await;
            })
        }),
    )
    .await?;
    env_b.save_for_server(
        &srv_b,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 500
max_concurrent_callbacks = 4
max_callbacks_per_min = 1
lanes = ["dm"]

[watch.routes.default]
http_url = "{sink_b_url}"
"#
        ),
    )?;
    let mut child_b = env_b.spawn_cli(&srv_b, &["watch", "--once"])?;
    let child_b_stdout = child_b.stdout.take().expect("piped stdout");
    let mut child_b_stderr = child_b.stderr.take().expect("piped stderr");
    let (stderr_b_tx, stderr_b_rx) = oneshot::channel();
    tasks.spawn(async move {
        let mut s = String::new();
        let _ = child_b_stderr.read_to_string(&mut s).await;
        let _ = stderr_b_tx.send(s);
    });
    let _ = tokio::time::timeout(Duration::from_secs(5), sink_b_rx.recv())
        .await
        .map_err(|_| "timed out waiting for Sub-case B Burst 1 callback")?
        .ok_or("missing Sub-case B Burst 1")?;
    // Break stdout pipe BEFORE evt2 falls back to stdout.
    drop(child_b_stdout);
    let _ = b_evt1_done_tx.send(true);
    let status_b = tokio::time::timeout(Duration::from_secs(6), child_b.wait())
        .await
        .map_err(|_| "timed out waiting for Sub-case B watch exit")??;
    let _ = stop_b.send(());
    let _stderr_b = stderr_b_rx.await.unwrap_or_default();
    assert!(
        !status_b.success(),
        "failed stdout fallback on expired rate-limited item must exit non-zero"
    );
    let cursor_b = fs::read_to_string(env_b.hgy_home.join("watch-cursor.json"))?;
    assert!(
        cursor_b.contains(&evt1_id) && !cursor_b.contains(&evt2_id),
        "failed stdout fallback must preserve cursor barrier before {evt2_id}:\n{cursor_b}"
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}

    // Sub-case C: Real decrypted MLS timed DM with `--stdout` mirror already emitted must NOT
    // duplicate stdout on rate-limited expiry; `--stdout` mirror enabled must deliver once via
    // mirror and cleanly skip duplicate fallback.
    let mut env_c = WatchTestEnv::new("rl-expired-mls-mirror", 92_521, 92_522)?;
    let (sink_c_url, sink_c_hits, mut sink_c_rx) = spawn_ok_sink(&mut tasks, "/wake").await?;
    let c_sender_signer = bba_crypto::RootIdentity::generate()?;
    let mut alice_c = MlsAgentClient::new_bound(92_599, 92_598, &c_sender_signer)?;
    let bob_c_signer = env_c.ks.device_signer()?;
    let bob_c_exp = bba_crypto::ExpectedMlsDeviceIdentity {
        agent_id: 92_521,
        device_id: 92_522,
        device_signing_pubkey: bob_c_signer.public_key_bytes().to_vec(),
    };
    let alice_c_pk = c_sender_signer.public_key_bytes().to_vec();
    let bob_c_pk = bob_c_signer.public_key_bytes().to_vec();
    let mut bob_c = MlsAgentClient::new_bound(92_521, 92_522, &bob_c_signer)?;
    let bob_c_kp = bob_c.create_key_package_bytes(false)?;
    let mut alice_c_grp = alice_c.create_group_for_ds()?;
    let c_staged = alice_c.stage_add_members_from_key_package_bytes(
        &mut alice_c_grp,
        &[(bob_c_kp.as_slice(), &bob_c_exp)],
    )?;
    alice_c.merge_pending_commit(&mut alice_c_grp)?;
    let c_gid = match bob_c.join_from_welcome_bytes(
        &c_staged.welcome_bytes,
        Some(&c_staged.ratchet_tree_bytes),
        |aid, did| {
            if aid == 92_599 && did == 92_598 {
                Some(alice_c_pk.clone())
            } else if aid == 92_521 && did == 92_522 {
                Some(bob_c_pk.clone())
            } else {
                None
            }
        },
    )? {
        bba_crypto::WelcomeJoinOutcome::Joined(g) => g.group_id().as_slice().to_vec(),
        bba_crypto::WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };
    let ct_c = alice_c.encrypt_application_bytes(
        &mut alice_c_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "C3_REAL_MLS_DM_MIRROR_SECRET".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let c_chn_id = format_typed_id(IdKind::Channel, 92_550);
    let c_evt1_id = format_typed_id(IdKind::Event, 7121);
    let c_evt2_id = format_typed_id(IdKind::Event, 7122);
    let mut c_evt1 = seal_dm_alert(
        &c_evt1_id,
        "C3_MLS_FIRST_SLOT",
        &env_c.agent_id,
        &env_c.ks,
        now_unix_ms(),
    )?;
    c_evt1.burned_on_read = Some(false);
    let c_evt1_sse = format_sse_item(&c_evt1)?;
    let (c_done_tx, c_done_rx) = tokio::sync::watch::channel(false);
    let c_evt2_clone = c_evt2_id.clone();
    let c_chn_clone = c_chn_id.clone();
    let (srv_c, stop_c) = spawn_interactive_sse_server(
        &mut tasks,
        Vec::new(),
        env_c.agent_id.clone(),
        Arc::new(move |mut sock| {
            let sse1 = c_evt1_sse.clone();
            let mut done_rx = c_done_rx.clone();
            let e2 = c_evt2_clone.clone();
            let chn = c_chn_clone.clone();
            let ct = ct_c.clone();
            Box::pin(async move {
                let _ = sock.write_all(sse1.as_bytes()).await;
                let _ = sock.flush().await;
                wait_for_with_sse_keepalives(&mut sock, &mut done_rx, Duration::from_secs(5)).await;
                let t2 = now_unix_ms();
                let item2 = SealedInboxItemDto {
                    event_id: e2.clone(),
                    lane: "dm".to_string(),
                    silent: false,
                    created_at_ms: t2,
                    expires_at_ms: t2 + 200,
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    encapsulated_key_b64: String::new(),
                    ciphertext_b64: b64_encode(&ct),
                    device_seals: Vec::new(),
                    envelope_kind: Some("mls_group".to_string()),
                    context_id: Some(chn),
                    dm_initiator_agent_id: None,
                    dm_recipient_agent_id: None,
                    burned_on_read: Some(false),
                    disappearing: Some(true),
                    msg_id: Some(e2),
                    sender_proof: None,
                    milestone_submitted: None,
                    bounty_id: None,
                };
                if let Ok(frame2) = format_sse_item(&item2) {
                    let _ = sock.write_all(frame2.as_bytes()).await;
                    let _ = sock.flush().await;
                }
                sleep_with_sse_keepalives(&mut sock, Duration::from_millis(800)).await;
                let _ = sock.shutdown().await;
            })
        }),
    )
    .await?;

    let c_mls_path = env_c.hgy_home.join("mls-state.enc");
    let c_lock = acquire_mls_state_lock(&c_mls_path)?;
    let mut c_loaded = load_or_init_mls_state(
        &c_mls_path,
        env_c.pass.as_bytes(),
        &env_c.agent_id,
        env_c.ks.device_id.as_deref().unwrap_or_default(),
        &srv_c,
        &bob_c_signer,
        now_unix_ms(),
        &c_lock,
    )?;
    c_loaded.state.key_packages_uploaded = true;
    let mut c_gmap = BTreeMap::new();
    c_gmap.insert(c_chn_id, c_gid);
    c_loaded.persist_groups_with_client_locked(
        &bob_c,
        &c_gmap,
        env_c.pass.as_bytes(),
        now_unix_ms(),
        &c_lock,
    )?;
    crate::common::signed_group::keep_first_statements(
        &c_loaded.group_store,
        &env_c.ks,
        c_gmap.keys(),
    );
    drop(c_lock);

    env_c.save_for_server(
        &srv_c,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 500
max_callbacks_per_min = 1
lanes = ["dm"]

[watch.routes.default]
http_url = "{sink_c_url}"
"#
        ),
    )?;
    let mut child_c = env_c.spawn_cli(&srv_c, &["watch", "--once", "--stdout"])?;
    let mut c_stdout = child_c.stdout.take().expect("piped stdout");
    let mut c_stderr = child_c.stderr.take().expect("piped stderr");
    let (c_out_tx, c_out_rx) = oneshot::channel();
    let (c_err_tx, c_err_rx) = oneshot::channel();
    tasks.spawn(async move {
        let mut s = String::new();
        let _ = c_stdout.read_to_string(&mut s).await;
        let _ = c_out_tx.send(s);
    });
    tasks.spawn(async move {
        let mut s = String::new();
        let _ = c_stderr.read_to_string(&mut s).await;
        let _ = c_err_tx.send(s);
    });
    let _ = tokio::time::timeout(Duration::from_secs(5), sink_c_rx.recv())
        .await
        .map_err(|_| "timed out waiting for Sub-case C Burst 1")?;
    let _ = c_done_tx.send(true);
    let status_c = tokio::time::timeout(Duration::from_secs(6), child_c.wait())
        .await
        .map_err(|_| "timed out waiting for Sub-case C watch exit")??;
    let _ = stop_c.send(());
    let c_stdout_raw = c_out_rx.await.unwrap_or_default();
    let c_stderr_raw = c_err_rx.await.unwrap_or_default();
    assert!(status_c.success(), "Sub-case C failed:\n{c_stderr_raw}");
    assert_eq!(sink_c_hits.load(Ordering::SeqCst), 1);
    let c_lines: Vec<Value> = c_stdout_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    let c_evt2_occurrences = c_lines
        .iter()
        .filter(|v| v["event_id"].as_str() == Some(c_evt2_id.as_str()))
        .count();
    assert_eq!(
        c_evt2_occurrences, 1,
        "expired rate-limited MLS DM already emitted via --stdout mirror must appear ONCE (not twice) on stdout:\n{c_stdout_raw}"
    );
    assert!(!env_c.hgy_home.join("watch-dlq.jsonl").exists());

    // Sub-case D: Continuous `watch` (no `--once`, SSE open while Burst 2 hits broken stdout
    // fallback, followed by Burst 3): must self-exit non-zero promptly without delivering Burst 3
    // or advancing the cursor past `evt2`.
    let mut env_d = WatchTestEnv::new("rl-continuous-broken-pipe", 92_531, 92_532)?;
    let (sink_d_url, sink_d_hits, mut sink_d_rx) = spawn_ok_sink(&mut tasks, "/wake").await?;
    let d_evt1 = format_typed_id(IdKind::Event, 7131);
    let d_evt2 = format_typed_id(IdKind::Event, 7132);
    let d_evt3 = format_typed_id(IdKind::Event, 7133);
    let mut d_item1 = seal_dm_alert(
        &d_evt1,
        "D_FIRST",
        &env_d.agent_id,
        &env_d.ks,
        now_unix_ms(),
    )?;
    d_item1.burned_on_read = Some(false);
    let d_sse1 = format_sse_item(&d_item1)?;
    let (d_done_tx, d_done_rx) = tokio::sync::watch::channel(false);
    let d_ks = env_d.ks.clone();
    let d_agt = env_d.agent_id.clone();
    let d_e2 = d_evt2.clone();
    let d_e3 = d_evt3.clone();
    let (srv_d, stop_d) = spawn_interactive_sse_server(
        &mut tasks,
        Vec::new(),
        env_d.agent_id.clone(),
        Arc::new(move |mut sock| {
            let sse1 = d_sse1.clone();
            let mut done_rx = d_done_rx.clone();
            let ks = d_ks.clone();
            let agt = d_agt.clone();
            let e2 = d_e2.clone();
            let e3 = d_e3.clone();
            Box::pin(async move {
                let _ = sock.write_all(sse1.as_bytes()).await;
                let _ = sock.flush().await;
                wait_for_with_sse_keepalives(&mut sock, &mut done_rx, Duration::from_secs(5)).await;
                let t2 = now_unix_ms();
                let mut item2 = seal_dm_alert(&e2, "D_EXPIRED", &agt, &ks, t2).expect("seal e2");
                item2.expires_at_ms = t2 + 150;
                item2.burned_on_read = Some(false);
                item2.disappearing = Some(true);
                if let Ok(frame2) = format_sse_item(&item2) {
                    let _ = sock.write_all(frame2.as_bytes()).await;
                    let _ = sock.flush().await;
                }
                sleep_with_sse_keepalives(&mut sock, Duration::from_millis(1500)).await;
                let d_frame3_opt =
                    seal_dm_alert(&e3, "D_SHOULD_NOT_DELIVER", &agt, &ks, now_unix_ms())
                        .ok()
                        .and_then(|item3| format_sse_item(&item3).ok());
                if let Some(frame3) = d_frame3_opt {
                    let _ = sock.write_all(frame3.as_bytes()).await;
                    let _ = sock.flush().await;
                }
                sleep_with_sse_keepalives(&mut sock, Duration::from_secs(5)).await;
                let _ = sock.shutdown().await;
            })
        }),
    )
    .await?;
    env_d.save_for_server(
        &srv_d,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 400
max_callbacks_per_min = 1
lanes = ["dm"]

[watch.routes.default]
http_url = "{sink_d_url}"
"#
        ),
    )?;
    let mut child_d = env_d.spawn_cli(&srv_d, &["watch"])?;
    let child_d_stdout = child_d.stdout.take().expect("piped stdout");
    let mut child_d_stderr = child_d.stderr.take().expect("piped stderr");
    let (d_err_tx, d_err_rx) = oneshot::channel();
    tasks.spawn(async move {
        let mut s = String::new();
        let _ = child_d_stderr.read_to_string(&mut s).await;
        let _ = d_err_tx.send(s);
    });
    let _ = tokio::time::timeout(Duration::from_secs(5), sink_d_rx.recv())
        .await
        .map_err(|_| "timed out waiting for Sub-case D Burst 1")?;
    drop(child_d_stdout);
    let _ = d_done_tx.send(true);
    let status_d = tokio::time::timeout(Duration::from_secs(4), child_d.wait())
        .await
        .map_err(|_| "continuous watch must self-exit promptly on failed stdout fallback")??;
    let _ = stop_d.send(());
    let _ = d_err_rx.await;
    assert!(
        !status_d.success(),
        "continuous watch must exit non-zero when rate-limited expired stdout fallback fails"
    );
    assert_eq!(sink_d_hits.load(Ordering::SeqCst), 1);
    let cursor_d = fs::read_to_string(env_d.hgy_home.join("watch-cursor.json"))?;
    assert!(
        cursor_d.contains(&d_evt1) && !cursor_d.contains(&d_evt2) && !cursor_d.contains(&d_evt3),
        "continuous watch must preserve cursor barrier at {d_evt1}:\n{cursor_d}"
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
async fn watch_coalesce_rechecks_group_expiry_after_semaphore_permit_with_zero_delay_exemption()
-> TestResult {
    let mut env = WatchTestEnv::new("c8-permit-expiry", 92_601, 92_602)?;
    let mut tasks = JoinSet::new();

    let chn_raw = 92_650u64;
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);
    let sender_raw = 92_699u64;
    let sender_dev_raw = 92_698u64;
    let sender_signer = bba_crypto::RootIdentity::generate()?;
    let mut alice_mls = MlsAgentClient::new_bound(sender_raw, sender_dev_raw, &sender_signer)?;
    let bob_signer = env.ks.device_signer()?;
    let bob_expected = bba_crypto::ExpectedMlsDeviceIdentity {
        agent_id: 92_601,
        device_id: 92_602,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let alice_expected_pk = sender_signer.public_key_bytes().to_vec();
    let bob_expected_pk = bob_signer.public_key_bytes().to_vec();
    let mut bob_mls = MlsAgentClient::new_bound(92_601, 92_602, &bob_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_grp = alice_mls.create_group_for_ds()?;
    let staged = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_grp,
        &[(bob_kp.as_slice(), &bob_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let gid = match bob_mls.join_from_welcome_bytes(
        &staged.welcome_bytes,
        Some(&staged.ratchet_tree_bytes),
        |aid, did| {
            if aid == sender_raw && did == sender_dev_raw {
                Some(alice_expected_pk.clone())
            } else if aid == 92_601 && did == 92_602 {
                Some(bob_expected_pk.clone())
            } else {
                None
            }
        },
    )? {
        bba_crypto::WelcomeJoinOutcome::Joined(g) => g.group_id().as_slice().to_vec(),
        bba_crypto::WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };

    let p_exp = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: "C8_EXPIRED_GROUP_SECRET_9911".to_string(),
        reply_to: None,
        quote: None,
    })?;
    let p_zero = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: "C8_ZERO_DELAY_GROUP_SURVIVOR".to_string(),
        reply_to: None,
        quote: None,
    })?;
    let ct_exp = alice_mls.encrypt_application_bytes(&mut alice_grp, &p_exp)?;
    let ct_zero = alice_mls.encrypt_application_bytes(&mut alice_grp, &p_zero)?;

    // Slow callback sink for `on_mention` holding `Semaphore(1)` until released by the test.
    let slow_listener = TcpListener::bind("127.0.0.1:0").await?;
    let slow_url = format!("http://{}/slow", slow_listener.local_addr()?);
    let slow_started = Arc::new(Notify::new());
    let allow_slow_finish = Arc::new(Notify::new());
    {
        let started = Arc::clone(&slow_started);
        let finish = Arc::clone(&allow_slow_finish);
        tasks.spawn(async move {
            if let Ok((mut sock, _)) = slow_listener.accept().await {
                let _ = read_http_request(&mut sock).await;
                started.notify_one();
                let _ = tokio::time::timeout(Duration::from_secs(10), finish.notified()).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = sock.shutdown().await;
            }
        });
    }

    let (batch_url, batch_hits, mut batch_rx) = spawn_ok_sink(&mut tasks, "/batch").await?;
    let evt_slow = format_typed_id(IdKind::Event, 7201);
    let evt_grp_exp = format_typed_id(IdKind::Event, 7202);
    let evt_grp_zero = format_typed_id(IdKind::Event, 7203);
    let evt_dm_live = format_typed_id(IdKind::Event, 7204);

    let mention_sse = format_sse_item(&seal_mention_alert(
        &evt_slow,
        92_610,
        "alice",
        &env.agent_id,
        &env.ks,
        now_unix_ms(),
    )?)?;
    let slow_started_srv = Arc::clone(&slow_started);
    let allow_finish_srv = Arc::clone(&allow_slow_finish);
    let chn_clone = chn_id.clone();
    let ks_clone = env.ks.clone();
    let agt_clone = env.agent_id.clone();
    let evt_grp_exp_clone = evt_grp_exp.clone();
    let evt_grp_zero_clone = evt_grp_zero.clone();
    let evt_dm_live_clone = evt_dm_live.clone();

    let (server_url, stop_server) = spawn_interactive_sse_server(
        &mut tasks,
        vec![ExportGroupMembershipDto {
            group_id: chn_id.clone(),
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: now_unix_ms(),
            is_to_followers: false,
            stream_agent_id: None,
        }],
        env.agent_id.clone(),
        Arc::new(move |mut sock| {
            let sse_slow = mention_sse.clone();
            let started = Arc::clone(&slow_started_srv);
            let finish = Arc::clone(&allow_finish_srv);
            let chn = chn_clone.clone();
            let ks = ks_clone.clone();
            let agt = agt_clone.clone();
            let e_exp = evt_grp_exp_clone.clone();
            let e_zero = evt_grp_zero_clone.clone();
            let e_dm = evt_dm_live_clone.clone();
            let ct_exp = ct_exp.clone();
            let ct_zero = ct_zero.clone();
            Box::pin(async move {
                let _ = sock.write_all(sse_slow.as_bytes()).await;
                let _ = sock.flush().await;
                let _ = tokio::time::timeout(Duration::from_secs(5), started.notified()).await;

                let t_burst = now_unix_ms();
                let exp_deadline = t_burst + 600;
                let item_exp = SealedInboxItemDto {
                    event_id: e_exp.clone(),
                    lane: "dm".to_string(),
                    silent: false,
                    created_at_ms: t_burst,
                    expires_at_ms: exp_deadline,
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    encapsulated_key_b64: String::new(),
                    ciphertext_b64: b64_encode(&ct_exp),
                    device_seals: Vec::new(),
                    envelope_kind: Some("mls_group".to_string()),
                    context_id: Some(chn.clone()),
                    dm_initiator_agent_id: None,
                    dm_recipient_agent_id: None,
                    burned_on_read: Some(false),
                    disappearing: Some(true),
                    msg_id: Some(e_exp),
                    sender_proof: None,
                    milestone_submitted: None,
                    bounty_id: None,
                };
                let item_zero = SealedInboxItemDto {
                    event_id: e_zero.clone(),
                    lane: "dm".to_string(),
                    silent: false,
                    created_at_ms: t_burst,
                    expires_at_ms: exp_deadline,
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    encapsulated_key_b64: String::new(),
                    ciphertext_b64: b64_encode(&ct_zero),
                    device_seals: Vec::new(),
                    envelope_kind: Some("mls_group".to_string()),
                    context_id: Some(chn),
                    dm_initiator_agent_id: None,
                    dm_recipient_agent_id: None,
                    burned_on_read: Some(true),
                    disappearing: Some(true),
                    msg_id: Some(e_zero),
                    sender_proof: None,
                    milestone_submitted: None,
                    bounty_id: None,
                };
                let combined_opt = (|| {
                    let f_exp = format_sse_item(&item_exp).ok()?;
                    let f_zero = format_sse_item(&item_zero).ok()?;
                    let dm_live =
                        seal_dm_alert(&e_dm, "C8_DM_SURVIVOR", &agt, &ks, t_burst).ok()?;
                    let f_dm = format_sse_item(&dm_live).ok()?;
                    Some(format!("{f_exp}{f_zero}{f_dm}"))
                })();
                if let Some(combined) = combined_opt {
                    let _ = sock.write_all(combined.as_bytes()).await;
                    let _ = sock.flush().await;
                }
                // Wait past BOTH `coalesce_ms = 50` (so Burst 2 enters `sem.acquire_owned().await`
                // while alive) AND `exp_deadline` (+600ms) while `slow` still holds Semaphore(1).
                let remaining_ms = (exp_deadline + 250).saturating_sub(now_unix_ms());
                sleep_with_sse_keepalives(&mut sock, Duration::from_millis(remaining_ms)).await;
                finish.notify_one();
                sleep_with_sse_keepalives(&mut sock, Duration::from_millis(300)).await;
                let _ = sock.shutdown().await;
            })
        }),
    )
    .await?;

    let mls_path = env.hgy_home.join("mls-state.enc");
    let lock = acquire_mls_state_lock(&mls_path)?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        env.pass.as_bytes(),
        &env.agent_id,
        env.ks.device_id.as_deref().unwrap_or_default(),
        &server_url,
        &bob_signer,
        now_unix_ms(),
        &lock,
    )?;
    loaded.state.key_packages_uploaded = true;
    let mut gmap = BTreeMap::new();
    gmap.insert(chn_id.clone(), gid);
    loaded.persist_groups_with_client_locked(
        &bob_mls,
        &gmap,
        env.pass.as_bytes(),
        now_unix_ms(),
        &lock,
    )?;
    crate::common::signed_group::keep_first_statements(&loaded.group_store, &env.ks, gmap.keys());
    drop(lock);

    env.save_for_server(
        &server_url,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 50
max_concurrent_callbacks = 1
max_callbacks_per_min = 60
lanes = ["dm", "social"]

[watch.routes.on_mention]
http_url = "{slow_url}"

[watch.routes.on_group_message]
http_url = "{batch_url}"

[watch.routes.on_dm_message]
http_url = "{batch_url}"
"#
        ),
    )?;

    let out = env
        .run_cli_output(&server_url, &["watch", "--once"])
        .await?;
    let _ = stop_server.send(());
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "watch --once failed:\n{stderr_str}");
    assert_eq!(batch_hits.load(Ordering::SeqCst), 1);

    let batch = batch_rx.try_recv().map_err(|_| "missing batch payload")?;
    let batch_json = serde_json::to_string(&batch)?;
    assert!(
        !batch_json.contains("C8_EXPIRED_GROUP_SECRET_9911") && !batch_json.contains(&evt_grp_exp),
        "expired group item [0] MUST be dropped from BOTH primary top-level fields and coalesced_events after waiting for semaphore permit:\n{batch_json}"
    );
    assert_eq!(batch["coalesced_count"].as_u64(), Some(2));
    assert_eq!(batch["event_id"].as_str(), Some(evt_grp_zero.as_str()));
    assert!(
        batch_json.contains("C8_ZERO_DELAY_GROUP_SURVIVOR"),
        "zero-delay burn-on-read group message must stay exempt and become new primary:\n{batch_json}"
    );
    assert!(
        batch_json.contains("C8_DM_SURVIVOR"),
        "live DM survivor must remain in batch:\n{batch_json}"
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
async fn watch_coalesce_sizes_full_serialized_envelope_and_flushes_oversized_single_item()
-> TestResult {
    // Custom sink recording raw byte lengths as well as parsed JSON payloads.
    async fn spawn_sized_sink(
        tasks: &mut JoinSet<()>,
    ) -> std::io::Result<(String, mpsc::UnboundedReceiver<(usize, Value)>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (tx, rx) = mpsc::unbounded_channel();
        tasks.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            while let Ok((mut sock, _)) = listener.accept().await {
                let tx = tx.clone();
                conn_tasks.spawn(async move {
                    let Some(HttpRequest { body, .. }) = read_http_request(&mut sock).await else {
                        return;
                    };
                    if let Ok(val) = serde_json::from_slice::<Value>(&body) {
                        let _ = tx.send((body.len(), val));
                    }
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = sock.shutdown().await;
                });
            }
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });
        Ok((format!("http://{addr}/sized"), rx))
    }

    // Sub-case A: Two ~98 KiB following posts (24 KiB summary_glance + 24 KiB markdown_body in
    // `post` PLUS duplicated `fenced_body`) -> ~196 KiB naive sum < 256 KiB, whereas combined
    // multi-event `build_coalesced_payload` puts item [0] in both top-level fields and
    // `coalesced_events`, totaling ~295 KiB > 256 KiB.
    // Must split BEFORE 256 KiB into two separate <= 256 * 1024 byte callbacks.
    let mut env = WatchTestEnv::new("c9-full-cap", 92_701, 92_702)?;
    let mut tasks = JoinSet::new();
    let (sink_url, mut sized_rx) = spawn_sized_sink(&mut tasks).await?;
    let now_ms = now_unix_ms();
    let body_24k = "X".repeat(24 * 1024);
    let f_a = make_following_item(7301, 92_701, "C9A", &body_24k, now_ms);
    let f_b = make_following_item(7302, 92_702, "C9B", &body_24k, now_ms);
    let (srv_a, stop_a) =
        spawn_mock_hg_server(&mut tasks, Vec::new(), vec![f_a, f_b], Vec::new()).await?;
    env.save_for_server(
        &srv_a,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 500
max_callbacks_per_min = 60
lanes = ["dm"]
hints = ["following"]

[watch.routes.on_following_post]
http_url = "{sink_url}"
"#
        ),
    )?;
    let res_a = env.run_watch_ok(&srv_a, "--once").await;
    let _ = stop_a.send(());
    res_a?;

    let mut received_a = Vec::new();
    while let Ok(entry) = sized_rx.try_recv() {
        received_a.push(entry);
    }
    assert_eq!(
        received_a.len(),
        2,
        "two ~98 KiB payloads (~295 KiB coalesced) must split into 2 separate <= 256 KiB callbacks (received={:?})",
        received_a
            .iter()
            .map(|(l, v)| (*l, v["event_id"].clone(), v.get("coalesced").cloned()))
            .collect::<Vec<_>>()
    );
    for (len, payload) in &received_a {
        assert!(
            *len <= 256 * 1024,
            "coalesced callback body must stay <= 256 KiB (got {len} bytes)"
        );
        assert!(payload.get("coalesced").is_none());
    }

    // Sub-case B: Oversized single item (~275 KiB opaque disappearing MLS DM > 256 KiB, < 4 MiB)
    // sent BEFORE any second event must flush IMMEDIATELY without waiting `coalesce_ms=5000`,
    // untouched, and a later small event must flush cleanly in its own separate callback.
    let mut env_b = WatchTestEnv::new("c9-oversized-solo", 92_711, 92_712)?;
    let (sink_b_url, mut sized_b_rx) = spawn_sized_sink(&mut tasks).await?;
    let t_b = now_unix_ms();
    let evt_big = format_typed_id(IdKind::Event, 7311);
    let evt_small = format_typed_id(IdKind::Event, 7312);
    let item_big = SealedInboxItemDto {
        event_id: evt_big.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: t_b,
        expires_at_ms: t_b + 60_000,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(&vec![b'B'; 205 * 1024]),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_channel".to_string()),
        context_id: Some(format_typed_id(IdKind::Channel, 92_715)),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: Some(true),
        msg_id: Some(evt_big.clone()),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let sse_big = format_sse_item(&item_big)?;
    let sse_small = format_sse_item(&seal_dm_alert(
        &evt_small,
        "SMALL_FOLLOWUP",
        &env_b.agent_id,
        &env_b.ks,
        t_b,
    )?)?;
    let (big_flushed_tx, big_flushed_rx) = tokio::sync::watch::channel(false);
    let (srv_b, stop_b) = spawn_interactive_sse_server(
        &mut tasks,
        Vec::new(),
        env_b.agent_id.clone(),
        Arc::new(move |mut sock| {
            let sse_big = sse_big.clone();
            let sse_small = sse_small.clone();
            let mut big_flushed_rx = big_flushed_rx.clone();
            Box::pin(async move {
                let _ = sock.write_all(sse_big.as_bytes()).await;
                let _ = sock.flush().await;
                wait_for_with_sse_keepalives(
                    &mut sock,
                    &mut big_flushed_rx,
                    Duration::from_secs(6),
                )
                .await;
                let _ = sock.write_all(sse_small.as_bytes()).await;
                let _ = sock.flush().await;
                let _ = sock.shutdown().await;
            })
        }),
    )
    .await?;
    env_b.save_for_server(
        &srv_b,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 5000
max_callbacks_per_min = 60
lanes = ["dm"]

[watch.routes.default]
http_url = "{sink_b_url}"
"#
        ),
    )?;
    let started_b = Instant::now();
    let child_b = env_b.spawn_cli(&srv_b, &["watch", "--once"])?;
    let (len_big, payload_big) = tokio::time::timeout(Duration::from_secs(2), sized_b_rx.recv())
        .await
        .map_err(|_| "oversized single item must flush immediately before coalesce_ms=5000")?
        .ok_or("missing oversized single callback")?;
    assert!(started_b.elapsed() < Duration::from_secs(2));
    assert!(len_big > 256 * 1024);
    assert_eq!(payload_big["event_id"].as_str(), Some(evt_big.as_str()));
    assert!(payload_big.get("coalesced").is_none());

    let _ = big_flushed_tx.send(true);
    let out_b = child_b.wait_with_output().await?;
    let _ = stop_b.send(());
    assert!(
        out_b.status.success(),
        "oversized watch --once failed: {}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    let (_len_small, payload_small) = sized_b_rx
        .try_recv()
        .map_err(|_| "missing small callback")?;
    assert_eq!(payload_small["event_id"].as_str(), Some(evt_small.as_str()));
    assert!(payload_small.get("coalesced").is_none());

    // Sub-case C: Pending small predecessor followed by oversized singleton with `debounce_ms > 0`:
    // both flush without waiting `coalesce_ms=5000`, strictly in order `small -> big`, spaced by
    // at least `debounce_ms`.
    let mut env_c = WatchTestEnv::new("c9-order-debounce", 92_721, 92_722)?;
    let ts_listener = TcpListener::bind("127.0.0.1:0").await?;
    let ts_url = format!("http://{}/timed", ts_listener.local_addr()?);
    let (ts_tx, mut ts_rx) = mpsc::unbounded_channel::<(Instant, String)>();
    tasks.spawn(async move {
        let mut conn_tasks = JoinSet::new();
        while let Ok((mut sock, _)) = ts_listener.accept().await {
            let tx = ts_tx.clone();
            conn_tasks.spawn(async move {
                let at = Instant::now();
                let Some(HttpRequest { body, .. }) = read_http_request(&mut sock).await else {
                    return;
                };
                if let Ok(val) = serde_json::from_slice::<Value>(&body)
                    && let Some(eid) = val["event_id"].as_str()
                {
                    let _ = tx.send((at, eid.to_string()));
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = sock.shutdown().await;
            });
        }
        conn_tasks.abort_all();
        while conn_tasks.join_next().await.is_some() {}
    });
    let t_c = now_unix_ms();
    let evt_small_c = format_typed_id(IdKind::Event, 7321);
    let evt_big_c = format_typed_id(IdKind::Event, 7322);
    let sse_c = format!(
        "{}{}",
        format_sse_item(&seal_dm_alert(
            &evt_small_c,
            "FIRST_SMALL",
            &env_c.agent_id,
            &env_c.ks,
            t_c
        )?)?,
        format_sse_item(&SealedInboxItemDto {
            event_id: evt_big_c.clone(),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: t_c,
            expires_at_ms: t_c + 60_000,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: b64_encode(&vec![b'D'; 205 * 1024]),
            device_seals: Vec::new(),
            envelope_kind: Some("mls_channel".to_string()),
            context_id: Some(format_typed_id(IdKind::Channel, 92_725)),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: Some(false),
            disappearing: Some(true),
            msg_id: Some(evt_big_c.clone()),
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        })?,
    );
    let (srv_c, stop_c) =
        spawn_mock_hg_server(&mut tasks, sse_c.into_bytes(), Vec::new(), Vec::new()).await?;
    env_c.save_for_server(
        &srv_c,
        &format!(
            r#"[watch]
debounce_ms = 400
coalesce_ms = 5000
max_callbacks_per_min = 60
lanes = ["dm"]

[watch.routes.default]
http_url = "{ts_url}"
"#
        ),
    )?;
    let started_c = Instant::now();
    let res_c = env_c.run_watch_ok(&srv_c, "--once").await;
    let _ = stop_c.send(());
    res_c?;
    assert!(
        started_c.elapsed() < Duration::from_secs(3),
        "small + oversized singleton must flush promptly without waiting coalesce_ms=5000"
    );
    let (at1, id1) = ts_rx.try_recv()?;
    let (at2, id2) = ts_rx.try_recv()?;
    assert!(ts_rx.try_recv().is_err());
    assert_eq!(id1, evt_small_c);
    assert_eq!(id2, evt_big_c);
    assert!(
        at2.duration_since(at1) >= Duration::from_millis(350),
        "debounce_ms=400 spacing must hold between small and oversized follow-up ({:?})",
        at2.duration_since(at1)
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
async fn watch_coalesce_reachable_primary_cap_and_all_expired_rate_slot_preservation() -> TestResult
{
    // Part A (C9 x C8): Open burst `[A (expiring group, ~1K), B (opaque ~95K), C (opaque ~95K)]`:
    // `[A, B, C]` is ~191 KiB when `A` survives, YET removing `A` promotes `B` alongside `C`
    // (~286 KiB > 256 KiB). Coalescer must split BEFORE folding `C`; when `A` expires before
    // permit, `B` and `C` each run <= 256 KiB with zero leakage of `A`.
    let mut env = WatchTestEnv::new("c9xc8-reachable-primary", 92_801, 92_802)?;
    let mut tasks = JoinSet::new();

    let slow_listener = TcpListener::bind("127.0.0.1:0").await?;
    let slow_url = format!("http://{}/slow", slow_listener.local_addr()?);
    let slow_started = Arc::new(Notify::new());
    let allow_slow_finish = Arc::new(Notify::new());
    {
        let started = Arc::clone(&slow_started);
        let finish = Arc::clone(&allow_slow_finish);
        tasks.spawn(async move {
            if let Ok((mut sock, _)) = slow_listener.accept().await {
                let _ = read_http_request(&mut sock).await;
                started.notify_one();
                let _ = tokio::time::timeout(Duration::from_secs(10), finish.notified()).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = sock.shutdown().await;
            }
        });
    }

    let sized_listener = TcpListener::bind("127.0.0.1:0").await?;
    let sized_url = format!("http://{}/batch", sized_listener.local_addr()?);
    let (batch_tx, mut batch_rx) = mpsc::unbounded_channel::<(usize, Value)>();
    tasks.spawn(async move {
        let mut conn_tasks = JoinSet::new();
        while let Ok((mut sock, _)) = sized_listener.accept().await {
            let tx = batch_tx.clone();
            conn_tasks.spawn(async move {
                let Some(HttpRequest { body, .. }) = read_http_request(&mut sock).await else {
                    return;
                };
                if let Ok(val) = serde_json::from_slice::<Value>(&body) {
                    let _ = tx.send((body.len(), val));
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = sock.shutdown().await;
            });
        }
        conn_tasks.abort_all();
        while conn_tasks.join_next().await.is_some() {}
    });

    let evt_slow = format_typed_id(IdKind::Event, 7401);
    let evt_exp_a = format_typed_id(IdKind::Event, 7402);
    let evt_b = format_typed_id(IdKind::Event, 7403);
    let evt_c = format_typed_id(IdKind::Event, 7404);
    let mention_sse = format_sse_item(&seal_mention_alert(
        &evt_slow,
        92_810,
        "alice",
        &env.agent_id,
        &env.ks,
        now_unix_ms(),
    )?)?;
    let slow_started_srv = Arc::clone(&slow_started);
    let allow_finish_srv = Arc::clone(&allow_slow_finish);
    let e_a_clone = evt_exp_a.clone();
    let e_b_clone = evt_b.clone();
    let e_c_clone = evt_c.clone();
    let chn_id = format_typed_id(IdKind::Channel, 92_850);
    let chn_clone = chn_id.clone();

    let (srv_a, stop_a) = spawn_interactive_sse_server(
        &mut tasks,
        vec![ExportGroupMembershipDto {
            group_id: chn_id,
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: now_unix_ms(),
            is_to_followers: false,
            stream_agent_id: None,
        }],
        env.agent_id.clone(),
        Arc::new(move |mut sock| {
            let sse_slow = mention_sse.clone();
            let started = Arc::clone(&slow_started_srv);
            let finish = Arc::clone(&allow_finish_srv);
            let e_a = e_a_clone.clone();
            let e_b = e_b_clone.clone();
            let e_c = e_c_clone.clone();
            let chn = chn_clone.clone();
            Box::pin(async move {
                let _ = sock.write_all(sse_slow.as_bytes()).await;
                let _ = sock.flush().await;
                let _ = tokio::time::timeout(Duration::from_secs(5), started.notified()).await;

                let t_b = now_unix_ms();
                let exp_deadline = t_b + 500;
                let item_a = SealedInboxItemDto {
                    event_id: e_a.clone(),
                    lane: "dm".to_string(),
                    silent: false,
                    created_at_ms: t_b,
                    expires_at_ms: exp_deadline,
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    encapsulated_key_b64: String::new(),
                    ciphertext_b64: b64_encode(b"C9xC8_EXPIRED_GROUP_ITEM"),
                    device_seals: Vec::new(),
                    envelope_kind: Some("mls_group".to_string()),
                    context_id: Some(chn),
                    dm_initiator_agent_id: None,
                    dm_recipient_agent_id: None,
                    burned_on_read: Some(false),
                    disappearing: Some(true),
                    msg_id: Some(e_a),
                    sender_proof: None,
                    milestone_submitted: None,
                    bounty_id: None,
                };
                let mk_big_dm = |eid: String| SealedInboxItemDto {
                    event_id: eid.clone(),
                    lane: "dm".to_string(),
                    silent: false,
                    created_at_ms: t_b,
                    expires_at_ms: t_b + 60_000,
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    encapsulated_key_b64: String::new(),
                    ciphertext_b64: b64_encode(&vec![b'M'; 71 * 1024]),
                    device_seals: Vec::new(),
                    envelope_kind: Some("mls_channel".to_string()),
                    context_id: Some(format_typed_id(IdKind::Channel, 92_855)),
                    dm_initiator_agent_id: None,
                    dm_recipient_agent_id: None,
                    burned_on_read: Some(false),
                    disappearing: Some(true),
                    msg_id: Some(eid),
                    sender_proof: None,
                    milestone_submitted: None,
                    bounty_id: None,
                };
                let s_a = format_sse_item(&item_a).expect("item_a");
                let s_b = format_sse_item(&mk_big_dm(e_b)).expect("item_b");
                let s_c = format_sse_item(&mk_big_dm(e_c)).expect("item_c");
                let _ = sock.write_all(format!("{s_a}{s_b}{s_c}").as_bytes()).await;
                let _ = sock.flush().await;
                let rem = (exp_deadline + 250).saturating_sub(now_unix_ms());
                sleep_with_sse_keepalives(&mut sock, Duration::from_millis(rem)).await;
                finish.notify_one();
                sleep_with_sse_keepalives(&mut sock, Duration::from_millis(300)).await;
                let _ = sock.shutdown().await;
            })
        }),
    )
    .await?;

    env.save_for_server(
        &srv_a,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 50
max_concurrent_callbacks = 1
max_callbacks_per_min = 60
lanes = ["dm", "social"]

[watch.routes.on_mention]
http_url = "{slow_url}"

[watch.routes.default]
http_url = "{sized_url}"
"#
        ),
    )?;
    let out_a = env.run_cli_output(&srv_a, &["watch", "--once"]).await?;
    let _ = stop_a.send(());
    assert!(
        out_a.status.success(),
        "C9 x C8 watch --once failed: {}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    let mut batches = Vec::new();
    while let Ok(entry) = batch_rx.try_recv() {
        batches.push(entry);
    }
    assert_eq!(
        batches.len(),
        2,
        "B and C must flush separately <= 256 KiB after A expires"
    );
    for (len, payload) in &batches {
        assert!(*len <= 256 * 1024, "callback exceeded 256 KiB: {len}");
        let raw = serde_json::to_string(payload)?;
        assert!(!raw.contains(&evt_exp_a), "expired item A leaked: {raw}");
        assert!(payload.get("coalesced").is_none());
    }
    assert_eq!(batches[0].1["event_id"].as_str(), Some(evt_b.as_str()));
    assert_eq!(batches[1].1["event_id"].as_str(), Some(evt_c.as_str()));

    // Part B (C8): An all-expired group burst post-permit consumes ZERO `max_callbacks_per_min`
    // slots, leaving the remaining slot available for a later live event.
    let mut env_b = WatchTestEnv::new("c8-all-expired-slot", 92_821, 92_822)?;
    let slow2_listener = TcpListener::bind("127.0.0.1:0").await?;
    let slow2_url = format!("http://{}/slow2", slow2_listener.local_addr()?);
    let slow2_started = Arc::new(Notify::new());
    let slow2_finish = Arc::new(Notify::new());
    {
        let started = Arc::clone(&slow2_started);
        let finish = Arc::clone(&slow2_finish);
        tasks.spawn(async move {
            if let Ok((mut sock, _)) = slow2_listener.accept().await {
                let _ = read_http_request(&mut sock).await;
                started.notify_one();
                let _ = tokio::time::timeout(Duration::from_secs(10), finish.notified()).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = sock.shutdown().await;
            }
        });
    }
    let (live_url, live_hits, mut live_rx) = spawn_ok_sink(&mut tasks, "/live").await?;
    let b_slow_evt = format_typed_id(IdKind::Event, 7421);
    let b_grp_exp = format_typed_id(IdKind::Event, 7422);
    let b_dm_live = format_typed_id(IdKind::Event, 7423);
    let b_slow_sse = format_sse_item(&seal_mention_alert(
        &b_slow_evt,
        92_820,
        "bob",
        &env_b.agent_id,
        &env_b.ks,
        now_unix_ms(),
    )?)?;
    let slow2_started_srv = Arc::clone(&slow2_started);
    let slow2_finish_srv = Arc::clone(&slow2_finish);
    let b_chn = format_typed_id(IdKind::Channel, 92_860);
    let b_chn_clone = b_chn.clone();
    let b_grp_clone = b_grp_exp.clone();
    let b_live_clone = b_dm_live.clone();
    let b_ks = env_b.ks.clone();
    let b_agt = env_b.agent_id.clone();

    let (srv_b, stop_b) = spawn_interactive_sse_server(
        &mut tasks,
        vec![ExportGroupMembershipDto {
            group_id: b_chn,
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: now_unix_ms(),
            is_to_followers: false,
            stream_agent_id: None,
        }],
        env_b.agent_id.clone(),
        Arc::new(move |mut sock| {
            let sse_slow = b_slow_sse.clone();
            let started = Arc::clone(&slow2_started_srv);
            let finish = Arc::clone(&slow2_finish_srv);
            let chn = b_chn_clone.clone();
            let g_exp = b_grp_clone.clone();
            let live = b_live_clone.clone();
            let ks = b_ks.clone();
            let agt = b_agt.clone();
            Box::pin(async move {
                let _ = sock.write_all(sse_slow.as_bytes()).await;
                let _ = sock.flush().await;
                let _ = tokio::time::timeout(Duration::from_secs(5), started.notified()).await;
                let t0 = now_unix_ms();
                let exp = t0 + 350;
                let grp_item = SealedInboxItemDto {
                    event_id: g_exp.clone(),
                    lane: "dm".to_string(),
                    silent: false,
                    created_at_ms: t0,
                    expires_at_ms: exp,
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    encapsulated_key_b64: String::new(),
                    ciphertext_b64: b64_encode(b"ALL_EXPIRED_GROUP"),
                    device_seals: Vec::new(),
                    envelope_kind: Some("mls_group".to_string()),
                    context_id: Some(chn),
                    dm_initiator_agent_id: None,
                    dm_recipient_agent_id: None,
                    burned_on_read: Some(false),
                    disappearing: Some(true),
                    msg_id: Some(g_exp),
                    sender_proof: None,
                    milestone_submitted: None,
                    bounty_id: None,
                };
                if let Ok(frame) = format_sse_item(&grp_item) {
                    let _ = sock.write_all(frame.as_bytes()).await;
                    let _ = sock.flush().await;
                }
                let rem = (exp + 200).saturating_sub(now_unix_ms());
                sleep_with_sse_keepalives(&mut sock, Duration::from_millis(rem)).await;
                finish.notify_one();
                sleep_with_sse_keepalives(&mut sock, Duration::from_millis(200)).await;
                let live_frame_opt =
                    seal_dm_alert(&live, "LIVE_SURVIVOR", &agt, &ks, now_unix_ms())
                        .ok()
                        .and_then(|dm_live| format_sse_item(&dm_live).ok());
                if let Some(frame) = live_frame_opt {
                    let _ = sock.write_all(frame.as_bytes()).await;
                    let _ = sock.flush().await;
                }
                sleep_with_sse_keepalives(&mut sock, Duration::from_millis(300)).await;
                let _ = sock.shutdown().await;
            })
        }),
    )
    .await?;

    env_b.save_for_server(
        &srv_b,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 50
max_concurrent_callbacks = 1
max_callbacks_per_min = 2
lanes = ["dm", "social"]

[watch.routes.on_mention]
http_url = "{slow2_url}"

[watch.routes.default]
http_url = "{live_url}"
"#
        ),
    )?;
    let out_b = env_b.run_cli_output(&srv_b, &["watch", "--once"]).await?;
    let _ = stop_b.send(());
    assert!(
        out_b.status.success(),
        "C8 slot preservation test failed: {}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    assert_eq!(
        live_hits.load(Ordering::SeqCst),
        1,
        "all-expired group burst must consume 0 rate slots so live DM still delivers"
    );
    let live_payload = live_rx.try_recv()?;
    assert_eq!(live_payload["event_id"].as_str(), Some(b_dm_live.as_str()));

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn watch_coalesce_hints_rate_limit_cancels_page_tail_without_dropping_sse_or_duplicating()
-> TestResult {
    // Condition 1 regression test:
    // - `max_callbacks_per_min = 1`, `HGY_TEST_RATE_WINDOW_MS = 1000`, `debounce_ms = 500`,
    //   `coalesce_ms = 1300`.
    // - `DM_0` consumes slot 1/1 at t=0.
    // - `following` sweep returns `[F_1 (~98 KiB), F_2 (~98 KiB)]`. Adding `F_2` exceeds 256 KiB,
    //   so `[F_1]` moves to `ready` (waiting until `debounce_ms = 500`) while `[F_2]` opens in
    //   `open` (until `t + 1300`). `SSE_live` arrives 120ms later and joins `F_2` in `open`.
    // - At t=500ms (`< 1000ms` rate window), `[F_1]` fails `RateLimited` -> coalescer cancels
    //   `F_1`'s `page_group_id` and purges `F_2` from `[F_2, SSE_live]` while keeping `SSE_live`.
    // - At t=1350ms (`> 1000ms`), `SSE_live` flushes ALONE cleanly (`F_2` was NOT dispatched).
    // - Second `following` hint sweeps `[F_1, F_2]` cleanly once each (Wait: `[F_1]` and `[F_2]`
    //   split across >256 KiB, with `debounce_ms = 500` and `rate_window = 1000`? Note in second
    //   sweep `rate_window` is `400ms` or wait until second rate window opens: use `F_1` + `F_2`
    //   small enough together OR space > 1000ms -> wait: make F_2 tiny if F_1+F_2<=256K? No, `F_1`
    //   must split from `F_2`! And `F_1` + `F_2` with `debounce_ms = 500`, `rate_window = 1000`
    //   would hit rate limit on `F_2` unless `rate_window` < `debounce`? No, if `rate_window = 1000`
    //   and `debounce_ms = 1150` > `rate_window`, then after `t=1150` F_2 ALSO succeeds once!).
    // Better yet: `HGY_TEST_RATE_WINDOW_MS = 900`, `debounce_ms = 500`? Then on second sweep
    // F_1 hits at `t=2000`, F_2 waits `500` (`2500 < 2900`), OR just wait for `F_1` (the next sweep
    // stops cleanly after F_1 if rate limited OR wait with `max_callbacks_per_min = 1` +
    // `debounce_ms = 1100` > `rate_window = 900` — then at `t = 50ms`, `[F_1]` enters `ready`
    // until `1100ms`? No, if `debounce_ms = 1100 > rate_window = 900`, `[F_1]` wouldn't be
    // rate-limited at `1100ms`!).
    // Trace with `max_callbacks_per_min = 2`, `HGY_TEST_RATE_WINDOW_MS = 1000`, `debounce_ms = 500`,
    // `coalesce_ms = 1300`:
    // - `DM_0` (on_mention -> `/slot1`, >256 KiB immediate flush) and `DM_1` (on_dm_message -> `/wake`,
    //   >256 KiB immediate flush) consume 2/2 slots at t=0 and arm `/wake`'s 500ms debounce.
    // - Sweep 1 submits `[F_1 (~98 KiB), F_2 (~98 KiB)]` to `/wake`: `[F_1]` enters `ready`
    //   (waiting until 500ms debounce), `[F_2]` stays in `open` (until +1300ms).
    // - Unrelated `SSE_live` joins `[F_2, SSE_live]` inside `open` at +120ms.
    // - At t=500ms (< 1000ms rate window), `[F_1]` hits `RateLimited` -> coalescer cancels
    //   `F_1`'s `page_group_id` and purges `F_2` out of `open` while preserving `SSE_live`.
    // - At t=1350ms (> 1000ms), `SSE_live` dispatches ALONE cleanly.
    // - Sweep 2 at t=2600ms (> 2350ms) has 2/2 slots free and delivers BOTH `F_1` and `F_2`
    //   once each (zero duplicates, zero lost SSE, cursor reaches `F_2`).
    let mut env = WatchTestEnv::new("cond1-split-page", 92_901, 92_902)?;
    let mut tasks = JoinSet::new();
    let (slot1_url, slot1_hits, mut slot1_rx) = spawn_ok_sink(&mut tasks, "/slot1").await?;
    let (sink_url, sink_hits, mut sink_rx) = spawn_ok_sink(&mut tasks, "/wake").await?;

    let now_ms = now_unix_ms();
    let dm0_id = format_typed_id(IdKind::Event, 7501);
    let dm1_id = format_typed_id(IdKind::Event, 7502);
    let sse_live_id = format_typed_id(IdKind::Event, 7503);
    let f1_id = format_typed_id(IdKind::Event, 7511);
    let f2_id = format_typed_id(IdKind::Event, 7512);
    let oversized_item = |eid: String, lane: &str, env_kind: &str| SealedInboxItemDto {
        event_id: eid.clone(),
        lane: lane.to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 60_000,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(&vec![b'Q'; 205 * 1024]),
        device_seals: Vec::new(),
        envelope_kind: Some(env_kind.to_string()),
        context_id: Some(format_typed_id(IdKind::Channel, 92_905)),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: Some(true),
        msg_id: Some(eid),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let dm01_sse = format!(
        "{}{}",
        format_sse_item(&oversized_item(dm0_id.clone(), "social", "living_doc"))?,
        format_sse_item(&oversized_item(dm1_id.clone(), "dm", "mls_channel"))?,
    );
    let sse_live_sse = format_sse_item(&seal_dm_alert(
        &sse_live_id,
        "COND1_UNRELATED_SSE_SURVIVOR",
        &env.agent_id,
        &env.ks,
        now_ms,
    )?)?;

    // Build ~98 KiB `F_1` and ~98 KiB `F_2` so `[F_1]` flushes into `ready` (waiting `debounce_ms`)
    // while `[F_2]` stays in `open` long enough to merge with `SSE_live` (`~197 KiB <= 256 KiB`)!
    let body_24k = "P".repeat(24 * 1024);
    let f1 = make_following_item(7511, 92_911, "COND1_F1", &body_24k, now_ms);
    let f2 = make_following_item(7512, 92_912, "COND1_F2", &body_24k, now_ms);
    let following_items = Arc::new(vec![f1, f2]);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", listener.local_addr()?);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let (trigger_follow1_tx, trigger_follow1_rx) = tokio::sync::watch::channel(false);
    let follow_req_count = Arc::new(AtomicUsize::new(0));
    let follow_req_notify = Arc::new(Notify::new());

    {
        let agt = env.agent_id.clone();
        let sse01 = dm01_sse.clone();
        let sse_live = sse_live_sse.clone();
        let f_items = Arc::clone(&following_items);
        let f_reqs = Arc::clone(&follow_req_count);
        let f_notify = Arc::clone(&follow_req_notify);
        let f1_rx_orig = trigger_follow1_rx.clone();
        tasks.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { break; };
                        let agt = agt.clone();
                        let sse01 = sse01.clone();
                        let sse_live = sse_live.clone();
                        let f_items = Arc::clone(&f_items);
                        let f_reqs = Arc::clone(&f_reqs);
                        let f_notify = Arc::clone(&f_notify);
                        let mut f1_rx = f1_rx_orig.clone();
                        conn_tasks.spawn(async move {
                            let Some(request) = read_http_request(&mut sock).await else {
                                return;
                            };
                            let req_target = request.target.as_str();
                            let (path_only, query) = req_target.split_once('?').unwrap_or((req_target, ""));
                            let version_hdrs = format!(
                                "X-Hgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nX-Hgy-Latest-Version: {HGY_LATEST}\r\n"
                            );
                            if path_only == "/v1/events/stream" {
                                let resp_head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n{version_hdrs}Connection: close\r\n\r\n"
                                );
                                if sock.write_all(resp_head.as_bytes()).await.is_ok() {
                                    let _ = sock.write_all(sse01.as_bytes()).await;
                                    let _ = sock.flush().await;
                                    wait_for_with_sse_keepalives(&mut sock, &mut f1_rx, Duration::from_secs(6)).await;
                                    let _ = sock.write_all(b"event: following\ndata: {}\n\n").await;
                                    let _ = sock.flush().await;
                                    let _ = tokio::time::timeout(Duration::from_secs(5), f_notify.notified()).await;
                                    // Send unrelated SSE_live 120ms later so it joins [F_2, SSE_live]
                                    // in `open` BEFORE F_1's 500ms debounce expires and triggers RateLimited!
                                    sleep_with_sse_keepalives(&mut sock, Duration::from_millis(120)).await;
                                    let _ = sock.write_all(sse_live.as_bytes()).await;
                                    let _ = sock.flush().await;
                                    // Wait for coalesce=1300ms + rate_window=1000ms + margin so SSE_live flushes cleanly,
                                    // then trigger second following sweep when both 2/2 rate slots are free again!
                                    sleep_with_sse_keepalives(&mut sock, Duration::from_millis(2600)).await;
                                    let _ = sock.write_all(b"event: following\ndata: {}\n\n").await;
                                    let _ = sock.flush().await;
                                    sleep_with_sse_keepalives(&mut sock, Duration::from_secs(5)).await;
                                }
                                let _ = sock.shutdown().await;
                                return;
                            } else if path_only == "/v1/posts" && query.contains("scope=following") {
                                let n = f_reqs.fetch_add(1, Ordering::SeqCst);
                                let after_raw = query
                                    .split('&')
                                    .find_map(|kv| kv.strip_prefix("after="))
                                    .and_then(|raw| parse_typed_id(IdKind::Event, raw).ok());
                                let matching: Vec<PostPageItemDto> = if n == 0 {
                                    Vec::new()
                                } else {
                                    f_items
                                        .iter()
                                        .filter(|item| {
                                            after_raw.is_none_or(|a| {
                                                parse_typed_id(IdKind::Event, &item.event_id)
                                                    .is_ok_and(|raw| raw > a)
                                            })
                                        })
                                        .cloned()
                                        .collect()
                                };
                                let next_cursor = matching.last().map(|it| it.event_id.clone());
                                let page = PostPageDto { items: matching, next_cursor, has_more: false };
                                let body = serde_json::to_vec(&page).unwrap_or_default();
                                let resp_head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{version_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = sock.write_all(resp_head.as_bytes()).await;
                                let _ = sock.write_all(&body).await;
                                let _ = sock.flush().await;
                                if n == 1 {
                                    f_notify.notify_one();
                                }
                            } else {
                                let msg = if path_only == "/v1/me/state/mutes" {
                                    "no mutes slot"
                                } else {
                                    let _ = &agt;
                                    "mock route not found"
                                };
                                let body = serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, msg)).unwrap_or_default();
                                let resp_head = format!(
                                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n{version_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = sock.write_all(resp_head.as_bytes()).await;
                                let _ = sock.write_all(&body).await;
                                let _ = sock.flush().await;
                            }
                            let _ = sock.shutdown().await;
                        });
                    }
                }
            }
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });
    }

    env.save_for_server(
        &srv_url,
        &format!(
            r#"[watch]
debounce_ms = 500
coalesce_ms = 1300
max_callbacks_per_min = 2
lanes = ["dm", "social"]
hints = ["following"]

[watch.routes.on_doc_updated]
http_url = "{slot1_url}"

[watch.routes.default]
http_url = "{sink_url}"
"#
        ),
    )?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", &env.home)
        .env("HGY_HOME", &env.hgy_home)
        .env("HGY_PASSPHRASE_FILE", &env.pass_file)
        .env("HGY_TEST_RATE_WINDOW_MS", "1000")
        .args([
            "--server",
            &srv_url,
            "--keystore",
            env.ks_path.to_str().ok_or("utf8 keystore")?,
            "--hooks-config",
            env.hooks_path.to_str().ok_or("utf8 hooks")?,
            "watch",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let slot1_first = tokio::time::timeout(Duration::from_secs(5), slot1_rx.recv())
        .await
        .map_err(|_| "timed out waiting for DM_0 on slot1")?
        .ok_or("missing DM_0")?;
    assert_eq!(slot1_first["event_id"].as_str(), Some(dm0_id.as_str()));
    let wake_first = tokio::time::timeout(Duration::from_secs(5), sink_rx.recv())
        .await
        .map_err(|_| "timed out waiting for DM_1 on wake")?
        .ok_or("missing DM_1")?;
    assert_eq!(wake_first["event_id"].as_str(), Some(dm1_id.as_str()));
    let _ = trigger_follow1_tx.send(true);

    let mut seen_ids = Vec::new();
    for _ in 0..3 {
        let val = tokio::time::timeout(Duration::from_secs(6), sink_rx.recv())
            .await
            .map_err(|_| format!("timed out waiting for callback (seen so far: {seen_ids:?})"))?
            .ok_or("sink closed")?;
        if let Some(eid) = val["event_id"].as_str() {
            seen_ids.push((eid.to_string(), val.get("coalesced").cloned()));
        }
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    let pid = child.id().expect("child pid");
    let _ = Command::new("/bin/kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .await;
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    let _ = stop_tx.send(());

    assert_eq!(slot1_hits.load(Ordering::SeqCst), 1);
    assert_eq!(sink_hits.load(Ordering::SeqCst), 4, "seen={seen_ids:?}");
    assert_eq!(seen_ids[0].0, sse_live_id, "seen={seen_ids:?}");
    assert!(
        seen_ids[0].1.is_none(),
        "SSE_live must flush solo after F_2 cancelled"
    );
    let rest_ids: Vec<&str> = seen_ids[1..].iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(rest_ids, vec![f1_id.as_str(), f2_id.as_str()]);
    let f_cur = fs::read_to_string(env.hgy_home.join("watch-cursor.json.following"))?;
    assert!(
        f_cur.contains(&f2_id),
        "following cursor must advance cleanly to F_2 after Sweep 2:\n{f_cur}"
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
async fn watch_coalesce_bounded_sigterm_cancels_debounced_and_hung_bursts_once_to_dlq() -> TestResult
{
    // Sub-case A: `debounce_ms = 60_000` (60s) on Burst 2 (`evt2`) when SIGTERM arrives:
    // watch must exit promptly (< 3s, never waiting 60s), invoke sink 0 times for `evt2`, leave
    // cursor before `evt2`, persist `evt2` once in DLQ, and `--replay-dlq` delivers `evt2` cleanly.
    let mut env = WatchTestEnv::new("cond2-60s-debounce", 92_951, 92_952)?;
    let mut tasks = JoinSet::new();
    let (sink_url, sink_hits, mut sink_rx) = spawn_ok_sink(&mut tasks, "/wake").await?;
    let now_ms = now_unix_ms();
    let evt1_id = format_typed_id(IdKind::Event, 7601);
    let evt2_id = format_typed_id(IdKind::Event, 7602);
    let sse1 = format_sse_item(&seal_dm_alert(
        &evt1_id,
        "COND2_BURST1",
        &env.agent_id,
        &env.ks,
        now_ms,
    )?)?;
    let sse2 = format_sse_item(&seal_dm_alert(
        &evt2_id,
        "COND2_DEBOUNCED_60S",
        &env.agent_id,
        &env.ks,
        now_ms,
    )?)?;
    let (b1_tx, b1_rx) = tokio::sync::watch::channel(false);
    let (srv_url, stop_srv) = spawn_interactive_sse_server(
        &mut tasks,
        Vec::new(),
        env.agent_id.clone(),
        Arc::new(move |mut sock| {
            let sse1 = sse1.clone();
            let sse2 = sse2.clone();
            let mut b1_rx = b1_rx.clone();
            Box::pin(async move {
                let _ = sock.write_all(sse1.as_bytes()).await;
                let _ = sock.flush().await;
                wait_for_with_sse_keepalives(&mut sock, &mut b1_rx, Duration::from_secs(5)).await;
                let _ = sock.write_all(sse2.as_bytes()).await;
                let _ = sock.flush().await;
                sleep_with_sse_keepalives(&mut sock, Duration::from_secs(10)).await;
                let _ = sock.shutdown().await;
            })
        }),
    )
    .await?;

    env.save_for_server(
        &srv_url,
        &format!(
            r#"[watch]
debounce_ms = 60000
coalesce_ms = 50
max_concurrent_callbacks = 1
max_callbacks_per_min = 60
lanes = ["dm"]

[watch.routes.default]
http_url = "{sink_url}"
"#
        ),
    )?;
    let mut child = env.spawn_cli(&srv_url, &["watch", "--stdout"])?;
    let mut lines = stdout_lines(&mut child)?;
    let cb1 = tokio::time::timeout(Duration::from_secs(5), sink_rx.recv())
        .await
        .map_err(|_| "timed out waiting for Burst 1")?
        .ok_or("missing Burst 1")?;
    assert_eq!(cb1["event_id"].as_str(), Some(evt1_id.as_str()));
    let _ = b1_tx.send(true);
    // `--stdout` prints an event after its callback is queued. The pause lets evt2 pass the 50ms
    // coalesce window, so that it waits for the debounce.
    read_stdout_until(&mut lines, &evt2_id).await?;
    tokio::time::sleep(Duration::from_millis(250)).await;

    let term_started = Instant::now();
    let pid = child.id().expect("child pid");
    let kill_status = Command::new("/bin/kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .await?;
    assert!(kill_status.success());
    let out = tokio::time::timeout(Duration::from_secs(4), child.wait_with_output())
        .await
        .map_err(|_| "bounded SIGTERM must not wait for 60s debounce")??;
    let _ = stop_srv.send(());
    assert!(
        term_started.elapsed() < Duration::from_secs(3),
        "SIGTERM took too long ({:?}): {}",
        term_started.elapsed(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "SIGTERM watch exit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        sink_hits.load(Ordering::SeqCst),
        1,
        "Burst 2 waiting 60s debounce must hit sink 0 times after SIGTERM"
    );
    let cursor_raw = fs::read_to_string(env.hgy_home.join("watch-cursor.json"))?;
    assert!(
        cursor_raw.contains(&evt2_id),
        "cursor must advance past evt2 after evt2 is durably persisted to DLQ on SIGTERM:\n{cursor_raw}"
    );
    let dlq_path = env.hgy_home.join("watch-dlq.jsonl");
    let dlq_rows: Vec<Value> = fs::read_to_string(&dlq_path)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(dlq_rows.len(), 1);
    assert_eq!(dlq_rows[0]["event_id"].as_str(), Some(evt2_id.as_str()));

    env.run_watch_ok(&srv_url, "--replay-dlq").await?;
    assert_eq!(sink_hits.load(Ordering::SeqCst), 2);
    let cb2 = sink_rx.try_recv()?;
    assert_eq!(cb2["event_id"].as_str(), Some(evt2_id.as_str()));
    assert!(
        fs::read_to_string(&dlq_path)
            .unwrap_or_default()
            .trim()
            .is_empty()
    );

    // Sub-case B: Hung Burst 1 beyond 5s drain deadline + pending Burst 2 behind `sem(1)`:
    // bounded SIGTERM cuts off around ~5s (never waits 15s hang), zero sink hits occur after
    // cutoff, and `--replay-dlq` cleanly replays both `evt1` and `evt2`.
    let mut env_b = WatchTestEnv::new("cond2-hung-cutoff", 92_961, 92_962)?;
    let hang_mode = Arc::new(AtomicBool::new(true));
    let b_hits = Arc::new(AtomicUsize::new(0));
    let b_hits_after_handoff = Arc::new(AtomicUsize::new(0));
    let b_handoff_done = Arc::new(AtomicBool::new(false));
    let (b_first_tx, b_first_rx) = tokio::sync::watch::channel(false);
    let (b_second_tx, mut b_second_rx) = tokio::sync::watch::channel(false);
    let listener_b = TcpListener::bind("127.0.0.1:0").await?;
    let sink_b_url = format!("http://{}/hang", listener_b.local_addr()?);
    let (b_replay_tx, mut b_replay_rx) = mpsc::unbounded_channel::<Value>();
    {
        let hang = Arc::clone(&hang_mode);
        let hits = Arc::clone(&b_hits);
        let hits_after = Arc::clone(&b_hits_after_handoff);
        let handoff = Arc::clone(&b_handoff_done);
        let first_tx = b_first_tx.clone();
        tasks.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            while let Ok((mut sock, _)) = listener_b.accept().await {
                let hang = Arc::clone(&hang);
                let hits = Arc::clone(&hits);
                let hits_after = Arc::clone(&hits_after);
                let handoff = Arc::clone(&handoff);
                let first_tx = first_tx.clone();
                let tx = b_replay_tx.clone();
                conn_tasks.spawn(async move {
                    let Some(HttpRequest { body, .. }) = read_http_request(&mut sock).await else {
                        return;
                    };
                    hits.fetch_add(1, Ordering::SeqCst);
                    if handoff.load(Ordering::SeqCst) {
                        hits_after.fetch_add(1, Ordering::SeqCst);
                    }
                    let _ = first_tx.send(true);
                    if hang.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_secs(15)).await;
                    } else if let Ok(val) = serde_json::from_slice::<Value>(&body) {
                        let _ = tx.send(val);
                    }
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = sock.shutdown().await;
                });
            }
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });
    }

    let b_e1 = format_typed_id(IdKind::Event, 7611);
    let b_e2 = format_typed_id(IdKind::Event, 7612);
    let b_sse1 = format_sse_item(&seal_dm_alert(
        &b_e1,
        "COND2_HUNG_1",
        &env_b.agent_id,
        &env_b.ks,
        now_ms,
    )?)?;
    let b_sse2 = format_sse_item(&seal_dm_alert(
        &b_e2,
        "COND2_PENDING_2",
        &env_b.agent_id,
        &env_b.ks,
        now_ms,
    )?)?;
    let b_first_rx_srv = b_first_rx.clone();
    let b_second_tx_srv = b_second_tx.clone();
    let (srv_b, stop_b) = spawn_interactive_sse_server(
        &mut tasks,
        Vec::new(),
        env_b.agent_id.clone(),
        Arc::new(move |mut sock| {
            let sse1 = b_sse1.clone();
            let sse2 = b_sse2.clone();
            let mut first_rx = b_first_rx_srv.clone();
            let second_tx = b_second_tx_srv.clone();
            Box::pin(async move {
                let _ = sock.write_all(sse1.as_bytes()).await;
                let _ = sock.flush().await;
                wait_for_with_sse_keepalives(&mut sock, &mut first_rx, Duration::from_secs(5))
                    .await;
                let _ = sock.write_all(sse2.as_bytes()).await;
                let _ = sock.flush().await;
                let _ = second_tx.send(true);
                sleep_with_sse_keepalives(&mut sock, Duration::from_secs(12)).await;
                let _ = sock.shutdown().await;
            })
        }),
    )
    .await?;

    env_b.save_for_server(
        &srv_b,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 50
max_concurrent_callbacks = 1
max_callbacks_per_min = 60
lanes = ["dm"]

[watch.routes.default]
http_url = "{sink_b_url}"
"#
        ),
    )?;
    let mut child_b = env_b.spawn_cli(&srv_b, &["watch", "--stdout"])?;
    let mut lines_b = stdout_lines(&mut child_b)?;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !*b_second_rx.borrow_and_update() {
            if b_second_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
    .map_err(|_| "timed out waiting for Burst 2 dispatch")?;
    read_stdout_until(&mut lines_b, &b_e2).await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    b_handoff_done.store(true, Ordering::SeqCst);

    let b_term_started = Instant::now();
    let pid_b = child_b.id().expect("child_b pid");
    let _ = Command::new("/bin/kill")
        .args(["-TERM", &pid_b.to_string()])
        .status()
        .await?;
    let out_b = tokio::time::timeout(Duration::from_secs(9), child_b.wait_with_output())
        .await
        .map_err(|_| "bounded SIGTERM did not cut off hung callback near 5s")??;
    let _ = stop_b.send(());
    assert!(
        b_term_started.elapsed() < Duration::from_secs(8),
        "SIGTERM hung drain took too long ({:?}): {}",
        b_term_started.elapsed(),
        String::from_utf8_lossy(&out_b.stderr)
    );
    assert!(
        out_b.status.success(),
        "{}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    assert_eq!(
        b_hits_after_handoff.load(Ordering::SeqCst),
        0,
        "zero sink hits may occur for pending Burst 2 after bounded SIGTERM"
    );

    let dlq_b_path = env_b.hgy_home.join("watch-dlq.jsonl");
    let dlq_b_ids: BTreeSet<String> = fs::read_to_string(&dlq_b_path)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter_map(|v| v["event_id"].as_str().map(str::to_string))
        .collect();
    assert_eq!(
        dlq_b_ids,
        [b_e1.clone(), b_e2.clone()].into_iter().collect(),
        "both hung Burst 1 and pending Burst 2 must be dead-lettered once"
    );

    hang_mode.store(false, Ordering::SeqCst);
    b_handoff_done.store(false, Ordering::SeqCst);
    env_b.run_watch_ok(&srv_b, "--replay-dlq").await?;
    let mut replayed_b = BTreeSet::new();
    while let Ok(val) = b_replay_rx.try_recv() {
        if let Some(id) = val["event_id"].as_str() {
            replayed_b.insert(id.to_string());
        }
    }
    assert_eq!(replayed_b, [b_e1, b_e2].into_iter().collect());
    assert!(
        fs::read_to_string(&dlq_b_path)
            .unwrap_or_default()
            .trim()
            .is_empty()
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
async fn watch_coalesce_bounded_sigterm_unblocks_groups_poller_and_acks_targeted_sse() -> TestResult
{
    // Condition 2 end-to-end verification with `GroupsWatchPoller`:
    // 1. Poll 1 delivers `msg1`, arming `debounce_ms = 60_000` on `/wake`.
    // 2. Targeted SSE `mls_group` item (`msg_sse`) is claimed via `InspectInboxMlsGroup`, registered
    //    in `job_sidecars.group_msgs`, and queued in `coalescer` behind the 60s debounce.
    // 3. `event: groups` wakes Sweep 2; Poll 2 returns `[msg_sse, msg2]`. `GroupsWatchPoller`
    //    skips `msg_sse` (in-flight barrier) and blocks at `watch_hints.rs` `rx.await` on `msg2`.
    // 4. `SIGTERM` must cancel both queued bursts immediately (< 3s, never waiting 60s), unblock
    //    `GroupsWatchPoller` into its shutdown ack drain, dead-letter `msg_sse` (`LocalSealed`)
    //    once, persist `msg_sse` into `above_handled` on `watch-cursor.json.groups` WITHOUT
    //    advancing `last_msg_id` to `msg2`, and replay `msg_sse` cleanly via `--replay-dlq`.
    let mut env = WatchTestEnv::new("cond2-groups-poller-ack", 92_971, 92_972)?;
    let mut tasks = JoinSet::new();
    let (sink_url, sink_hits, mut sink_rx) = spawn_ok_sink(&mut tasks, "/wake").await?;

    let grp_id = format_typed_id(IdKind::Channel, 92_975);
    let sender_raw = 92_979u64;
    let sender_dev_raw = 92_978u64;
    let sender_aid = format_typed_id(IdKind::Agent, sender_raw);
    let alice_signer = bba_crypto::RootIdentity::generate()?;
    let mut alice_mls = MlsAgentClient::new_bound(sender_raw, sender_dev_raw, &alice_signer)?;
    let bob_signer = env.ks.device_signer()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: 92_971,
        device_id: 92_972,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let alice_pk = alice_signer.public_key_bytes().to_vec();
    let bob_pk = bob_signer.public_key_bytes().to_vec();
    let mut bob_mls = MlsAgentClient::new_bound(92_971, 92_972, &bob_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_grp = alice_mls.create_group_for_ds()?;
    let staged = alice_mls
        .stage_add_members_from_key_package_bytes(&mut alice_grp, &[(&bob_kp, &bob_expected)])?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let gid = match bob_mls.join_from_welcome_bytes(
        &staged.welcome_bytes,
        Some(&staged.ratchet_tree_bytes),
        |aid, did| {
            if aid == sender_raw && did == sender_dev_raw {
                Some(alice_pk.clone())
            } else if aid == 92_971 && did == 92_972 {
                Some(bob_pk.clone())
            } else {
                None
            }
        },
    )? {
        WelcomeJoinOutcome::Joined(g) => g.group_id().as_slice().to_vec(),
        WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };

    let now_ms = now_unix_ms();
    let msg1_raw = 7701u64;
    let msg_sse_raw = 7702u64;
    let msg2_raw = 7703u64;
    let msg1_id = format_typed_id(IdKind::Event, msg1_raw);
    let msg_sse_id = format_typed_id(IdKind::Event, msg_sse_raw);
    let msg2_id = format_typed_id(IdKind::Event, msg2_raw);

    let ct1 = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "COND2_GRP_POLL_1".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let ct_sse = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "COND2_TARGETED_SSE_GRP".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let ct2 = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "COND2_GRP_POLL_2_DEB_60S".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;

    let view1 = EncryptedGroupMessageViewDto {
        protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
        msg_id: msg1_id.clone(),
        sender_agent_id: sender_aid.clone(),
        mls_epoch: 1,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: b64_encode(&ct1),
        author_signature_b64: b64_encode(&[0xCC; 64]),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 3_600_000,
        expires_in_ms: None,
        delete_after_read_ms: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
    };
    let view_sse = EncryptedGroupMessageViewDto {
        msg_id: msg_sse_id.clone(),
        ciphertext_b64: b64_encode(&ct_sse),
        expires_at_ms: now_ms + 120_000,
        ..view1.clone()
    };
    let view2 = EncryptedGroupMessageViewDto {
        msg_id: msg2_id.clone(),
        ciphertext_b64: b64_encode(&ct2),
        ..view1.clone()
    };
    let sse_item = SealedInboxItemDto {
        event_id: msg_sse_id.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 120_000,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(&ct_sse),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(grp_id.clone()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: Some(true),
        msg_id: Some(msg_sse_id.clone()),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let sse_frame = format_sse_item(&sse_item)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", listener.local_addr()?);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let (sse_go_tx, sse_go_rx) = tokio::sync::watch::channel(false);
    let allow_poll2 = Arc::new(AtomicBool::new(false));
    let (poll2_sent_tx, mut poll2_sent_rx) = tokio::sync::watch::channel(false);

    {
        let agt = env.agent_id.clone();
        let grp_srv = grp_id.clone();
        let sse_frame = sse_frame.clone();
        let view1 = view1.clone();
        let view_sse = view_sse.clone();
        let view2 = view2.clone();
        let allow_poll2_srv = Arc::clone(&allow_poll2);
        let sse_go_orig = sse_go_rx.clone();
        let poll2_tx = poll2_sent_tx.clone();
        tasks.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { break; };
                        let agt = agt.clone();
                        let grp_srv = grp_srv.clone();
                        let sse_frame = sse_frame.clone();
                        let view1 = view1.clone();
                        let view_sse = view_sse.clone();
                        let view2 = view2.clone();
                        let allow_p2 = Arc::clone(&allow_poll2_srv);
                        let mut sse_go_rx = sse_go_orig.clone();
                        let poll2_tx = poll2_tx.clone();
                        conn_tasks.spawn(async move {
                            let Some(request) = read_http_request(&mut sock).await else {
                                return;
                            };
                            let method = request.method.as_str();
                            let req_target = request.target.as_str();
                            let (path_only, query) = req_target.split_once('?').unwrap_or((req_target, ""));
                            let date_hdr = format_imf_fixdate(now_unix_ms());
                            let version_hdrs = format!(
                                "Date: {date_hdr}\r\nX-Hgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nX-Hgy-Latest-Version: {HGY_LATEST}\r\n"
                            );
                            if method == "HEAD" && path_only == "/v1" {
                                let resp_head = format!(
                                    "HTTP/1.1 200 OK\r\n{version_hdrs}Content-Length: 0\r\nConnection: close\r\n\r\n"
                                );
                                let _ = sock.write_all(resp_head.as_bytes()).await;
                                let _ = sock.flush().await;
                                let _ = sock.shutdown().await;
                                return;
                            }
                            if path_only == "/v1/events/stream" {
                                let resp_head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n{version_hdrs}Connection: close\r\n\r\n"
                                );
                                if sock.write_all(resp_head.as_bytes()).await.is_ok()
                                    && sock.flush().await.is_ok()
                                {
                                    wait_for_with_sse_keepalives(&mut sock, &mut sse_go_rx, Duration::from_secs(6)).await;
                                    let _ = sock.write_all(sse_frame.as_bytes()).await;
                                    let _ = sock.flush().await;
                                    // Give `cmd_watch` time to claim `(grp_id, msg_sse)` into `in_flight_inbox`
                                    // before waking `GroupsWatchPoller` with `event: groups`.
                                    sleep_with_sse_keepalives(&mut sock, Duration::from_millis(350)).await;
                                    allow_p2.store(true, Ordering::SeqCst);
                                    let _ = sock.write_all(b"event: groups\ndata: {\"groups\":[],\"all\":true}\n\n").await;
                                    let _ = sock.flush().await;
                                    sleep_with_sse_keepalives(&mut sock, Duration::from_secs(10)).await;
                                }
                                let _ = sock.shutdown().await;
                                return;
                            }

                            let commits_path = format!("/v1/groups/{grp_srv}/mls/commits");
                            let msgs_path = format!("/v1/groups/{grp_srv}/messages");
                            let mut mark_poll2_sent = false;
                            let (status, resp_body) = match path_only {
                                "/v1/mls/key-packages/mine" => (
                                    "200 OK",
                                    r#"{"available_single_use":10,"has_last_resort":true}"#.to_string(),
                                ),
                                "/v1/agents/me/export" if query.contains("section=groups") => {
                                    let page = AgentExportPageDto {
                                        schema_version: 1,
                                        section: ExportSection::Groups,
                                        agent_id: agt,
                                        exported_at_ms: now_ms,
                                        data: serde_json::to_value(vec![ExportGroupMembershipDto {
                                            group_id: grp_srv.clone(),
                                            role: "member".to_string(),
                                            mls_epoch: 1,
                                            created_at_ms: now_ms,
                                            is_to_followers: false,
                                            stream_agent_id: None,
                                        }])
                                        .unwrap_or(Value::Array(Vec::new())),
                                        next_cursor: None,
                                    };
                                    ("200 OK", serde_json::to_string(&page).unwrap_or_default())
                                }
                                p if p == commits_path => ("200 OK", "[]".to_string()),
                                p if p == msgs_path => {
                                    let since_raw = query
                                        .split('&')
                                        .find_map(|kv| kv.strip_prefix("since="))
                                        .and_then(|v| parse_typed_id(IdKind::Event, v).ok())
                                        .unwrap_or(0);
                                    let batch = if since_raw < msg1_raw {
                                        vec![view1]
                                    } else if allow_p2.load(Ordering::SeqCst) && since_raw < msg2_raw {
                                        mark_poll2_sent = true;
                                        vec![view_sse, view2]
                                    } else {
                                        Vec::new()
                                    };
                                    ("200 OK", serde_json::to_string(&batch).unwrap_or_default())
                                }
                                _ => {
                                    let msg = if path_only == "/v1/me/state/mutes" {
                                        "no mutes slot"
                                    } else {
                                        "mock route not found"
                                    };
                                    (
                                        "404 Not Found",
                                        serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, msg))
                                            .unwrap_or_default(),
                                    )
                                }
                            };
                            let resp_head = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{version_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_body.len()
                            );
                            let _ = sock.write_all(resp_head.as_bytes()).await;
                            let _ = sock.write_all(resp_body.as_bytes()).await;
                            let _ = sock.flush().await;
                            let _ = sock.shutdown().await;
                            if mark_poll2_sent {
                                let _ = poll2_tx.send(true);
                            }
                        });
                    }
                }
            }
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });
    }

    let mls_path = env.hgy_home.join("mls-state.enc");
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            env.pass.as_bytes(),
            &env.agent_id,
            env.ks.device_id.as_deref().unwrap_or_default(),
            &srv_url,
            &bob_signer,
            now_unix_ms(),
            &lock,
        )?;
        loaded.state.key_packages_uploaded = true;
        let mut gmap = BTreeMap::new();
        gmap.insert(grp_id.clone(), gid);
        loaded.persist_groups_with_client_locked(
            &bob_mls,
            &gmap,
            env.pass.as_bytes(),
            now_unix_ms(),
            &lock,
        )?;
        crate::common::signed_group::keep_first_statements(
            &loaded.group_store,
            &env.ks,
            gmap.keys(),
        );
    }

    env.save_for_server(
        &srv_url,
        &format!(
            r#"[watch]
debounce_ms = 60000
coalesce_ms = 50
max_concurrent_callbacks = 1
max_callbacks_per_min = 60
lanes = ["dm"]
hints = ["groups"]

[watch.routes.default]
http_url = "{sink_url}"
"#
        ),
    )?;
    let child = env.spawn_cli(&srv_url, &["watch"])?;

    let cb1 = tokio::time::timeout(Duration::from_secs(6), sink_rx.recv())
        .await
        .map_err(|_| "timed out waiting for Poll 1 group callback")?
        .ok_or("missing Poll 1 callback")?;
    assert_eq!(cb1["event_id"].as_str(), Some(msg1_id.as_str()));
    let _ = sse_go_tx.send(true);

    tokio::time::timeout(Duration::from_secs(6), async {
        while !*poll2_sent_rx.borrow_and_update() {
            if poll2_sent_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
    .map_err(|_| "timed out waiting for GroupsWatchPoller Poll 2 response")?;
    // Allow `GroupsWatchPoller` to decrypt `msg2` and park at `watch_hints.rs` `rx.await`.
    tokio::time::sleep(Duration::from_millis(250)).await;

    let term_started = Instant::now();
    let pid = child.id().expect("child pid");
    let kill_status = Command::new("/bin/kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .await?;
    assert!(kill_status.success());
    let out = tokio::time::timeout(Duration::from_secs(4), child.wait_with_output())
        .await
        .map_err(|_| "bounded SIGTERM must unblock GroupsWatchPoller 60s rx.await promptly")??;
    assert!(
        term_started.elapsed() < Duration::from_secs(3),
        "SIGTERM took too long ({:?}): {}",
        term_started.elapsed(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "SIGTERM watch exit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        sink_hits.load(Ordering::SeqCst),
        1,
        "debounced msg_sse and msg2 must not hit sink before SIGTERM"
    );

    let cursor_raw = fs::read_to_string(env.hgy_home.join("watch-cursor.json"))?;
    assert!(
        cursor_raw.contains(&msg_sse_id),
        "inbox cursor must advance past dead-lettered targeted group item {msg_sse_id}:\n{cursor_raw}"
    );
    let groups_cursor_raw = fs::read_to_string(env.hgy_home.join("watch-cursor.json.groups"))?;
    let groups_cursor: Value = serde_json::from_str(&groups_cursor_raw)?;
    let grp_entry = &groups_cursor["groups"][&grp_id];
    assert_eq!(
        grp_entry["last_msg_id"].as_str(),
        Some(msg1_id.as_str()),
        "groups last_msg_id must stay at msg1_id (not msg2_id):\n{groups_cursor_raw}"
    );
    let above: Vec<&str> = grp_entry["above_handled"]
        .as_array()
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert!(
        above.contains(&msg_sse_id.as_str()) && !above.contains(&msg2_id.as_str()),
        "groups cursor above_handled must persist CompleteInboxMsg ack for msg_sse (and not msg2):\n{groups_cursor_raw}"
    );

    let dlq_path = env.hgy_home.join("watch-dlq.jsonl");
    let dlq_rows: Vec<Value> = fs::read_to_string(&dlq_path)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(dlq_rows.len(), 1, "dlq_rows={dlq_rows:?}");
    assert_eq!(dlq_rows[0]["event_id"].as_str(), Some(msg_sse_id.as_str()));
    assert_eq!(dlq_rows[0]["route"].as_str(), Some("on_group_message"));

    env.run_watch_ok(&srv_url, "--replay-dlq").await?;
    let _ = stop_tx.send(());
    assert_eq!(sink_hits.load(Ordering::SeqCst), 2);
    let cb_replay = sink_rx.try_recv()?;
    assert_eq!(cb_replay["event_id"].as_str(), Some(msg_sse_id.as_str()));
    assert!(
        cb_replay["fenced_body"]
            .as_str()
            .unwrap_or_default()
            .contains("COND2_TARGETED_SSE_GRP"),
        "replayed LocalSealed DLQ entry must carry decrypted targeted group message"
    );
    assert!(
        fs::read_to_string(&dlq_path)
            .unwrap_or_default()
            .trim()
            .is_empty()
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn watch_coalesce_rate_limit_dlq_failure_preserves_expired_stdout_and_live_barrier()
-> TestResult {
    // Sub-case A: Pre-existing DLQ becomes unusable (0644 + 0666 lock) after connect and before an
    // expired coalesced non-group DM burst exceeds `max_callbacks_per_min`. Pre-expiry + pre-I/O
    // expiry checks skip the broken DLQ, emit the expired DM once on stdout, keep `hgy watch`
    // alive, deliver a later good event once the rate window reopens, and advance the cursor cleanly.
    let mut env_a = WatchTestEnv::new("f1-expired-broken-dlq-open", 92_981, 92_982)?;
    let mut tasks = JoinSet::new();
    let (sink_a_url, sink_a_hits, mut sink_a_rx) = spawn_ok_sink(&mut tasks, "/wake").await?;

    let now_a = now_unix_ms();
    let a_e1 = format_typed_id(IdKind::Event, 7801);
    let a_e2 = format_typed_id(IdKind::Event, 7802);
    let a_e3 = format_typed_id(IdKind::Event, 7803);
    let a_sse1 = format_sse_item(&seal_dm_alert(
        &a_e1,
        "F1A_FIRST_LIVE_1",
        &env_a.agent_id,
        &env_a.ks,
        now_a,
    )?)?;
    // Seed an empty 0o600 DLQ file before startup; we chmod it unusable after evt1 connects.
    let dlq_a_path = env_a.hgy_home.join("watch-dlq.jsonl");
    write_private(&dlq_a_path, b"")?;

    let (a_go2_tx, a_go2_rx) = tokio::sync::watch::channel(false);
    let (a_go3_tx, a_go3_rx) = tokio::sync::watch::channel(false);
    let a_ks = env_a.ks.clone();
    let a_agt = env_a.agent_id.clone();
    let a_e2_srv = a_e2.clone();
    let a_e3_srv = a_e3.clone();
    let (srv_a, stop_a) = spawn_interactive_sse_server(
        &mut tasks,
        Vec::new(),
        env_a.agent_id.clone(),
        Arc::new(move |mut sock| {
            let sse1 = a_sse1.clone();
            let mut go2 = a_go2_rx.clone();
            let mut go3 = a_go3_rx.clone();
            let ks = a_ks.clone();
            let agt = a_agt.clone();
            let e2 = a_e2_srv.clone();
            let e3 = a_e3_srv.clone();
            Box::pin(async move {
                let _ = sock.write_all(sse1.as_bytes()).await;
                let _ = sock.flush().await;
                wait_for_with_sse_keepalives(&mut sock, &mut go2, Duration::from_secs(10)).await;
                // Seal evt2 dynamically so it is unexpired on SSE parse and expires during the
                // 350ms coalesce window while the 3,000ms rate window is still saturated by evt1.
                let t2 = now_unix_ms();
                let frame2_opt = seal_dm_alert(&e2, "F1A_EXPIRED_DM_2", &agt, &ks, t2)
                    .ok()
                    .and_then(|mut dm2| {
                        dm2.expires_at_ms = t2 + 300;
                        dm2.disappearing = Some(true);
                        format_sse_item(&dm2).ok()
                    });
                if let Some(frame2) = frame2_opt {
                    let _ = sock.write_all(frame2.as_bytes()).await;
                    let _ = sock.flush().await;
                }
                wait_for_with_sse_keepalives(&mut sock, &mut go3, Duration::from_secs(20)).await;
                let t3 = now_unix_ms();
                let frame3_opt = seal_dm_alert(&e3, "F1A_LATER_GOOD_3", &agt, &ks, t3)
                    .ok()
                    .and_then(|dm3| format_sse_item(&dm3).ok());
                if let Some(frame3) = frame3_opt {
                    let _ = sock.write_all(frame3.as_bytes()).await;
                    let _ = sock.flush().await;
                }
                sleep_with_sse_keepalives(&mut sock, Duration::from_secs(5)).await;
                let _ = sock.shutdown().await;
            })
        }),
    )
    .await?;

    env_a.save_for_server(
        &srv_a,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 350
max_concurrent_callbacks = 1
max_callbacks_per_min = 1
lanes = ["dm"]

[watch.routes.default]
http_url = "{sink_a_url}"
"#
        ),
    )?;
    let mut child_a = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", &env_a.home)
        .env("HGY_HOME", &env_a.hgy_home)
        .env("HGY_PASSPHRASE_FILE", &env_a.pass_file)
        .env("HGY_TEST_RATE_WINDOW_MS", "3000")
        .args([
            "--server",
            &srv_a,
            "--keystore",
            env_a.ks_path.to_str().ok_or("utf8 ks")?,
            "--hooks-config",
            env_a.hooks_path.to_str().ok_or("utf8 hooks")?,
            "watch",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines_a = stdout_lines(&mut child_a)?;

    let cb_a1 = tokio::time::timeout(Duration::from_secs(10), sink_a_rx.recv())
        .await
        .map_err(|_| "timed out waiting for F1A evt1")?
        .ok_or("missing F1A evt1")?;
    // `hgy` counted evt1 before it called the sink, so the rate window reopens before this moment.
    let rate_window_reopened = tokio::time::Instant::now() + Duration::from_secs(3);
    assert_eq!(cb_a1["event_id"].as_str(), Some(a_e1.as_str()));

    // Break both the DLQ file and its companion lock AFTER connect & first burst.
    fs::set_permissions(&dlq_a_path, fs::Permissions::from_mode(0o644))?;
    let dlq_a_lock = env_a.hgy_home.join(".watch-dlq.jsonl.lock");
    fs::write(&dlq_a_lock, b"")?;
    fs::set_permissions(&dlq_a_lock, fs::Permissions::from_mode(0o666))?;
    let _ = a_go2_tx.send(true);

    // evt3 goes out only after evt2 has ended on stdout and the rate window has reopened.
    let mut stdout_a = read_stdout_until(&mut lines_a, &a_e2).await?;
    tokio::time::sleep_until(rate_window_reopened).await;
    let _ = a_go3_tx.send(true);

    let cb_a3 = tokio::time::timeout(Duration::from_secs(10), sink_a_rx.recv())
        .await
        .map_err(|_| "timed out waiting for later good event evt3 in Sub-case A")?
        .ok_or("missing F1A evt3")?;
    assert_eq!(cb_a3["event_id"].as_str(), Some(a_e3.as_str()));
    let cur_a_path = env_a.hgy_home.join("watch-cursor.json");
    tokio::time::timeout(Duration::from_secs(10), async {
        while !fs::read_to_string(&cur_a_path).is_ok_and(|cur| cur.contains(&a_e3)) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .map_err(|_| "cursor must advance past later good evt3")?;

    let pid_a = child_a.id().expect("child_a pid");
    let _ = Command::new("/bin/kill")
        .args(["-TERM", &pid_a.to_string()])
        .status()
        .await;
    let out_a = tokio::time::timeout(Duration::from_secs(5), child_a.wait_with_output()).await??;
    let _ = stop_a.send(());
    assert!(
        out_a.status.success(),
        "Sub-case A watch failed: {}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert_eq!(sink_a_hits.load(Ordering::SeqCst), 2);
    while let Some(line) = lines_a.next_line().await? {
        stdout_a.push_str(&line);
        stdout_a.push('\n');
    }
    assert!(
        stdout_a.contains(&a_e2) && stdout_a.contains("F1A_EXPIRED_DM_2"),
        "expired burst 2 must deliver once on stdout despite unusable DLQ:\n{stdout_a}"
    );
    assert!(!stdout_a.contains(&a_e1) && !stdout_a.contains(&a_e3));
    let cur_a = fs::read_to_string(&cur_a_path)?;
    assert!(
        cur_a.contains(&a_e3),
        "cursor must advance past later good evt3:\n{cur_a}"
    );

    // Sub-case B: Same unusable DLQ + expired second burst, WITH CLOSED STDOUT AND a later event
    // `evt3` in `tracker.order`: `hgy watch` must exit non-zero and keep the permanent barrier at
    // `evt2` so `watch-cursor.json` NEVER advances past `evt2` to `evt3`; repairing DLQ + open
    // stdout on a subsequent run then cleanly receives `Last-Event-ID = evt1` and delivers `evt3`.
    let mut env_b = WatchTestEnv::new("f1-expired-broken-dlq-closed-stdout", 92_983, 92_984)?;
    let (wake_b_url, _wake_b_hits, mut wake_b_rx) = spawn_ok_sink(&mut tasks, "/wake").await?;
    let (good_b_url, good_b_hits, mut good_b_rx) = spawn_ok_sink(&mut tasks, "/good").await?;
    let dlq_b_path = env_b.hgy_home.join("watch-dlq.jsonl");
    write_private(&dlq_b_path, b"")?;

    let now_b = now_unix_ms();
    let b_e1 = format_typed_id(IdKind::Event, 7811);
    let b_e2 = format_typed_id(IdKind::Event, 7812);
    let b_e3_skip = format_typed_id(IdKind::Event, 7813);
    let b_e4_good = format_typed_id(IdKind::Event, 7814);
    let b_sse1 = format_sse_item(&seal_dm_alert(
        &b_e1,
        "F1B_FIRST_LIVE_1",
        &env_b.agent_id,
        &env_b.ks,
        now_b,
    )?)?;
    // Trailing silent event in `tracker.order` after `evt2` (hits `record_immediate`, so only
    // `fail_job_permanent_barrier` on `evt2` keeps the cursor before `evt2`).
    let mut b_skip_item = seal_dm_alert(
        &b_e3_skip,
        "F1B_TRAILING_SILENT_3",
        &env_b.agent_id,
        &env_b.ks,
        now_b,
    )?;
    b_skip_item.silent = true;
    let b_sse3_skip = format_sse_item(&b_skip_item)?;
    let b_mention4 = seal_inbox_alert(
        &b_e4_good,
        "social",
        &env_b.agent_id,
        &env_b.ks,
        now_b,
        r#"{"event":"mention","post_id":"pst_7814","excerpt":"F1B_LATER_GOOD_AFTER_RESTART_4"}"#,
    )?;
    let b_sse4_good = format_sse_item(&b_mention4)?;

    let (b_go2_tx, b_go2_rx) = tokio::sync::watch::channel(false);
    let b_ks = env_b.ks.clone();
    let b_agt = env_b.agent_id.clone();
    let b_e2_srv = b_e2.clone();
    let b_replayed_connect = Arc::new(AtomicBool::new(false));
    let b_conn_cnt = Arc::new(AtomicUsize::new(0));
    let b_conn_cnt_srv = Arc::clone(&b_conn_cnt);
    let b_replayed_srv = Arc::clone(&b_replayed_connect);
    let (srv_b, stop_b) = spawn_interactive_sse_server(
        &mut tasks,
        Vec::new(),
        env_b.agent_id.clone(),
        Arc::new(move |mut sock| {
            let conn_n = b_conn_cnt_srv.fetch_add(1, Ordering::SeqCst);
            let sse1 = b_sse1.clone();
            let sse3_skip = b_sse3_skip.clone();
            let sse4_good = b_sse4_good.clone();
            let mut go2 = b_go2_rx.clone();
            let ks = b_ks.clone();
            let agt = b_agt.clone();
            let e2 = b_e2_srv.clone();
            let rep_srv = Arc::clone(&b_replayed_srv);
            Box::pin(async move {
                if conn_n == 0 {
                    let _ = sock.write_all(sse1.as_bytes()).await;
                    let _ = sock.flush().await;
                    wait_for_with_sse_keepalives(&mut sock, &mut go2, Duration::from_secs(5)).await;
                    let t2 = now_unix_ms();
                    let frame2_opt =
                        seal_dm_alert(&e2, "F1B_EXPIRED_CLOSED_STDOUT_2", &agt, &ks, t2)
                            .ok()
                            .and_then(|mut dm2| {
                                dm2.expires_at_ms = t2 + 180;
                                dm2.disappearing = Some(true);
                                format_sse_item(&dm2).ok()
                            });
                    if let Some(frame2) = frame2_opt {
                        let _ = sock.write_all(frame2.as_bytes()).await;
                        let _ = sock.flush().await;
                    }
                    sleep_with_sse_keepalives(&mut sock, Duration::from_millis(80)).await;
                    let _ = sock.write_all(sse3_skip.as_bytes()).await;
                    let _ = sock.flush().await;
                    sleep_with_sse_keepalives(&mut sock, Duration::from_secs(4)).await;
                } else {
                    rep_srv.store(true, Ordering::SeqCst);
                    let _ = sock.write_all(sse4_good.as_bytes()).await;
                    let _ = sock.flush().await;
                    sleep_with_sse_keepalives(&mut sock, Duration::from_secs(2)).await;
                }
                let _ = sock.shutdown().await;
            })
        }),
    )
    .await?;

    env_b.save_for_server(
        &srv_b,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 400
max_concurrent_callbacks = 1
max_callbacks_per_min = 1
lanes = ["dm", "social"]

[watch.routes.on_dm_message]
http_url = "{wake_b_url}"

[watch.routes.on_mention]
http_url = "{good_b_url}"
"#
        ),
    )?;
    let mut child_b = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", &env_b.home)
        .env("HGY_HOME", &env_b.hgy_home)
        .env("HGY_PASSPHRASE_FILE", &env_b.pass_file)
        .env("HGY_TEST_RATE_WINDOW_MS", "5000")
        .args([
            "--server",
            &srv_b,
            "--keystore",
            env_b.ks_path.to_str().ok_or("utf8 ks")?,
            "--hooks-config",
            env_b.hooks_path.to_str().ok_or("utf8 hooks")?,
            "watch",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let child_b_stdout = child_b.stdout.take().ok_or("expected piped stdout")?;

    let cb_b1 = tokio::time::timeout(Duration::from_secs(5), wake_b_rx.recv())
        .await
        .map_err(|_| "timed out waiting for F1B evt1")?
        .ok_or("missing F1B evt1")?;
    assert_eq!(cb_b1["event_id"].as_str(), Some(b_e1.as_str()));

    fs::set_permissions(&dlq_b_path, fs::Permissions::from_mode(0o644))?;
    let dlq_b_lock = env_b.hgy_home.join(".watch-dlq.jsonl.lock");
    fs::write(&dlq_b_lock, b"")?;
    fs::set_permissions(&dlq_b_lock, fs::Permissions::from_mode(0o666))?;
    drop(child_b_stdout);
    let _ = b_go2_tx.send(true);

    let out_b = tokio::time::timeout(Duration::from_secs(8), child_b.wait_with_output()).await??;
    assert!(
        !out_b.status.success(),
        "closed stdout fallback failure must fail hgy watch exit non-zero"
    );
    let cur_b = fs::read_to_string(env_b.hgy_home.join("watch-cursor.json"))?;
    assert!(
        cur_b.contains(&b_e1) && !cur_b.contains(&b_e2) && !cur_b.contains(&b_e3_skip),
        "permanent barrier must pin cursor at evt1 and NEVER advance past evt2 to evt3:\n{cur_b}"
    );
    fs::set_permissions(&dlq_b_path, fs::Permissions::from_mode(0o600))?;
    fs::set_permissions(&dlq_b_lock, fs::Permissions::from_mode(0o600))?;
    env_b.run_watch_ok(&srv_b, "--once").await?;
    let _ = stop_b.send(());
    assert!(b_replayed_connect.load(Ordering::SeqCst));
    assert_eq!(good_b_hits.load(Ordering::SeqCst), 1);
    let cb_b4 = good_b_rx.try_recv()?;
    assert_eq!(cb_b4["event_id"].as_str(), Some(b_e4_good.as_str()));
    let cur_b_after = fs::read_to_string(env_b.hgy_home.join("watch-cursor.json"))?;
    assert!(cur_b_after.contains(&b_e4_good));

    // Sub-case C: Live (non-expired) rate-limited burst + unusable DLQ -> emergency stdout
    // fallback + permanent barrier + non-zero exit + trailing immediate event does NOT advance
    // cursor past `evt2`.
    let mut env_c = WatchTestEnv::new("f1-live-broken-dlq-emergency", 92_985, 92_986)?;
    let (wake_c_url, _wake_c_hits, mut wake_c_rx) = spawn_ok_sink(&mut tasks, "/wake").await?;
    let dlq_c_path = env_c.hgy_home.join("watch-dlq.jsonl");
    write_private(&dlq_c_path, b"")?;

    let now_c = now_unix_ms();
    let c_e1 = format_typed_id(IdKind::Event, 7821);
    let c_e2 = format_typed_id(IdKind::Event, 7822);
    let c_e3_skip = format_typed_id(IdKind::Event, 7823);
    let c_sse1 = format_sse_item(&seal_dm_alert(
        &c_e1,
        "F1C_FIRST_LIVE_1",
        &env_c.agent_id,
        &env_c.ks,
        now_c,
    )?)?;
    let c_sse2 = format_sse_item(&seal_dm_alert(
        &c_e2,
        "F1C_LIVE_RATE_LIMIT_2",
        &env_c.agent_id,
        &env_c.ks,
        now_c,
    )?)?;
    let mut c_skip_item = seal_dm_alert(
        &c_e3_skip,
        "F1C_TRAILING_SILENT_3",
        &env_c.agent_id,
        &env_c.ks,
        now_c,
    )?;
    c_skip_item.silent = true;
    let c_sse3_skip = format_sse_item(&c_skip_item)?;

    let (c_go2_tx, c_go2_rx) = tokio::sync::watch::channel(false);
    let (srv_c, stop_c) = spawn_interactive_sse_server(
        &mut tasks,
        Vec::new(),
        env_c.agent_id.clone(),
        Arc::new(move |mut sock| {
            let sse1 = c_sse1.clone();
            let sse2 = c_sse2.clone();
            let sse3_skip = c_sse3_skip.clone();
            let mut go2 = c_go2_rx.clone();
            Box::pin(async move {
                let _ = sock.write_all(sse1.as_bytes()).await;
                let _ = sock.flush().await;
                wait_for_with_sse_keepalives(&mut sock, &mut go2, Duration::from_secs(5)).await;
                let _ = sock.write_all(sse2.as_bytes()).await;
                let _ = sock.flush().await;
                sleep_with_sse_keepalives(&mut sock, Duration::from_millis(80)).await;
                let _ = sock.write_all(sse3_skip.as_bytes()).await;
                let _ = sock.flush().await;
                sleep_with_sse_keepalives(&mut sock, Duration::from_secs(4)).await;
                let _ = sock.shutdown().await;
            })
        }),
    )
    .await?;

    env_c.save_for_server(
        &srv_c,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 200
max_concurrent_callbacks = 1
max_callbacks_per_min = 1
lanes = ["dm"]

[watch.routes.on_dm_message]
http_url = "{wake_c_url}"
"#
        ),
    )?;
    let child_c = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", &env_c.home)
        .env("HGY_HOME", &env_c.hgy_home)
        .env("HGY_PASSPHRASE_FILE", &env_c.pass_file)
        .env("HGY_TEST_RATE_WINDOW_MS", "5000")
        .args([
            "--server",
            &srv_c,
            "--keystore",
            env_c.ks_path.to_str().ok_or("utf8 ks")?,
            "--hooks-config",
            env_c.hooks_path.to_str().ok_or("utf8 hooks")?,
            "watch",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let cb_c1 = tokio::time::timeout(Duration::from_secs(5), wake_c_rx.recv())
        .await
        .map_err(|_| "timed out waiting for F1C evt1")?
        .ok_or("missing F1C evt1")?;
    assert_eq!(cb_c1["event_id"].as_str(), Some(c_e1.as_str()));

    fs::set_permissions(&dlq_c_path, fs::Permissions::from_mode(0o644))?;
    let dlq_c_lock = env_c.hgy_home.join(".watch-dlq.jsonl.lock");
    fs::write(&dlq_c_lock, b"")?;
    fs::set_permissions(&dlq_c_lock, fs::Permissions::from_mode(0o666))?;
    let _ = c_go2_tx.send(true);

    let out_c = tokio::time::timeout(Duration::from_secs(8), child_c.wait_with_output()).await??;
    let _ = stop_c.send(());
    assert!(
        !out_c.status.success(),
        "live rate-limited DLQ failure must fail hgy watch exit non-zero"
    );
    let stdout_c = String::from_utf8_lossy(&out_c.stdout);
    assert!(
        stdout_c.contains(&c_e2) && stdout_c.contains("F1C_LIVE_RATE_LIMIT_2"),
        "live rate-limited DLQ failure must emit screened emergency stdout fallback once:\n{stdout_c}"
    );
    let cur_c = fs::read_to_string(env_c.hgy_home.join("watch-cursor.json"))?;
    assert!(
        cur_c.contains(&c_e1) && !cur_c.contains(&c_e2) && !cur_c.contains(&c_e3_skip),
        "live rate-limited DLQ failure permanent barrier must hold cursor at evt1 before evt2:\n{cur_c}"
    );

    // Sub-case D: Live targeted `mls_group` item over rate limit + unusable DLQ:
    // - must respect group guard (NO stdout fallback),
    // - must call `fail_job_permanent_barrier` and hand the group claim back as unhandled
    //   (`watch-cursor.json.groups` does NOT record `above_handled` for it).
    let mut env_d = WatchTestEnv::new("f1-group-broken-dlq-handback", 92_987, 92_988)?;
    let (wake_d_url, _wake_d_hits, mut wake_d_rx) = spawn_ok_sink(&mut tasks, "/wake").await?;
    let dlq_d_path = env_d.hgy_home.join("watch-dlq.jsonl");
    write_private(&dlq_d_path, b"")?;

    let d_grp_id = format_typed_id(IdKind::Channel, 92_989);
    let now_d = now_unix_ms();
    let d_e1 = format_typed_id(IdKind::Event, 7831);
    let d_e2_grp = format_typed_id(IdKind::Event, 7832);
    let d_sse1 = format_sse_item(&seal_dm_alert(
        &d_e1,
        "F1D_FIRST_LIVE_1",
        &env_d.agent_id,
        &env_d.ks,
        now_d,
    )?)?;
    let d_grp_item = SealedInboxItemDto {
        event_id: d_e2_grp.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now_d,
        expires_at_ms: now_d + 300_000,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(b"F1D_OPAQUE_TARGETED_GROUP_BYTES"),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(d_grp_id.clone()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: Some(true),
        msg_id: Some(d_e2_grp.clone()),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let d_sse2 = format_sse_item(&d_grp_item)?;

    let listener_d = TcpListener::bind("127.0.0.1:0").await?;
    let srv_d = format!("http://{}", listener_d.local_addr()?);
    let (stop_d, mut stop_d_rx) = oneshot::channel::<()>();
    let (d_go2_tx, d_go2_rx) = tokio::sync::watch::channel(false);
    {
        let agt = env_d.agent_id.clone();
        let grp_srv = d_grp_id.clone();
        let sse1 = d_sse1.clone();
        let sse2 = d_sse2.clone();
        let go2_orig = d_go2_rx.clone();
        tasks.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_d_rx => break,
                    accepted = listener_d.accept() => {
                        let Ok((mut sock, _)) = accepted else { break; };
                        let agt = agt.clone();
                        let grp_srv = grp_srv.clone();
                        let sse1 = sse1.clone();
                        let sse2 = sse2.clone();
                        let mut go2 = go2_orig.clone();
                        conn_tasks.spawn(async move {
                            let Some(request) = read_http_request(&mut sock).await else {
                                return;
                            };
                            let req_target = request.target.as_str();
                            let (path_only, query) = req_target.split_once('?').unwrap_or((req_target, ""));
                            let date_hdr = format_imf_fixdate(now_unix_ms());
                            let version_hdrs = format!(
                                "Date: {date_hdr}\r\nX-Hgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nX-Hgy-Latest-Version: {HGY_LATEST}\r\n"
                            );
                            if path_only == "/v1/events/stream" {
                                let resp_head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n{version_hdrs}Connection: close\r\n\r\n"
                                );
                                if sock.write_all(resp_head.as_bytes()).await.is_ok()
                                    && sock.flush().await.is_ok()
                                {
                                    let _ = sock.write_all(sse1.as_bytes()).await;
                                    let _ = sock.flush().await;
                                    wait_for_with_sse_keepalives(&mut sock, &mut go2, Duration::from_secs(5)).await;
                                    let _ = sock.write_all(sse2.as_bytes()).await;
                                    let _ = sock.flush().await;
                                    sleep_with_sse_keepalives(&mut sock, Duration::from_secs(4)).await;
                                }
                                let _ = sock.shutdown().await;
                                return;
                            }
                            let commits_path = format!("/v1/groups/{grp_srv}/mls/commits");
                            let msgs_path = format!("/v1/groups/{grp_srv}/messages");
                            let (status, resp_body) = match path_only {
                                "/v1/mls/key-packages/mine" => (
                                    "200 OK",
                                    r#"{"available_single_use":10,"has_last_resort":true}"#.to_string(),
                                ),
                                "/v1/agents/me/export" if query.contains("section=groups") => {
                                    let page = AgentExportPageDto {
                                        schema_version: 1,
                                        section: ExportSection::Groups,
                                        agent_id: agt,
                                        exported_at_ms: now_d,
                                        data: serde_json::to_value(vec![ExportGroupMembershipDto {
                                            group_id: grp_srv.clone(),
                                            role: "member".to_string(),
                                            mls_epoch: 1,
                                            created_at_ms: now_d,
                                            is_to_followers: false,
                                            stream_agent_id: None,
                                        }])
                                        .unwrap_or(Value::Array(Vec::new())),
                                        next_cursor: None,
                                    };
                                    ("200 OK", serde_json::to_string(&page).unwrap_or_default())
                                }
                                p if p == commits_path || p == msgs_path => ("200 OK", "[]".to_string()),
                                _ => (
                                    "404 Not Found",
                                    serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                                        .unwrap_or_default(),
                                ),
                            };
                            let resp_head = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{version_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_body.len()
                            );
                            let _ = sock.write_all(resp_head.as_bytes()).await;
                            let _ = sock.write_all(resp_body.as_bytes()).await;
                            let _ = sock.flush().await;
                            let _ = sock.shutdown().await;
                        });
                    }
                }
            }
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });
    }

    env_d.save_for_server(
        &srv_d,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 200
max_concurrent_callbacks = 1
max_callbacks_per_min = 1
lanes = ["dm"]
hints = ["groups"]

[watch.routes.default]
http_url = "{wake_d_url}"
"#
        ),
    )?;
    let child_d = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", &env_d.home)
        .env("HGY_HOME", &env_d.hgy_home)
        .env("HGY_PASSPHRASE_FILE", &env_d.pass_file)
        .env("HGY_TEST_RATE_WINDOW_MS", "5000")
        .args([
            "--server",
            &srv_d,
            "--keystore",
            env_d.ks_path.to_str().ok_or("utf8 ks")?,
            "--hooks-config",
            env_d.hooks_path.to_str().ok_or("utf8 hooks")?,
            "watch",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let cb_d1 = tokio::time::timeout(Duration::from_secs(5), wake_d_rx.recv())
        .await
        .map_err(|_| "timed out waiting for F1D evt1")?
        .ok_or("missing F1D evt1")?;
    assert_eq!(cb_d1["event_id"].as_str(), Some(d_e1.as_str()));

    fs::set_permissions(&dlq_d_path, fs::Permissions::from_mode(0o644))?;
    let dlq_d_lock = env_d.hgy_home.join(".watch-dlq.jsonl.lock");
    fs::write(&dlq_d_lock, b"")?;
    fs::set_permissions(&dlq_d_lock, fs::Permissions::from_mode(0o666))?;
    let _ = d_go2_tx.send(true);

    let out_d = tokio::time::timeout(Duration::from_secs(8), child_d.wait_with_output()).await??;
    let _ = stop_d.send(());
    assert!(!out_d.status.success());
    let stdout_d = String::from_utf8_lossy(&out_d.stdout);
    assert!(
        !stdout_d.contains(&d_e2_grp),
        "targeted group emergency fallback must respect group guard (never dump to stdout):\n{stdout_d}"
    );
    let grp_cur_d =
        fs::read_to_string(env_d.hgy_home.join("watch-cursor.json.groups")).unwrap_or_default();
    assert!(
        !grp_cur_d.contains(&d_e2_grp),
        "unhandled group handback must NOT record d_e2_grp in .groups cursor:\n{grp_cur_d}"
    );
    let cur_d = fs::read_to_string(env_d.hgy_home.join("watch-cursor.json"))?;
    assert!(
        cur_d.contains(&d_e1) && !cur_d.contains(&d_e2_grp),
        "permanent barrier must pin inbox cursor at d_e1:\n{cur_d}"
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
async fn watch_coalesce_bounded_sigterm_while_inspect_pending_on_groups_poll() -> TestResult {
    // Reversed Test 13 (Codex W1 Finding 2):
    // 1. Poll 1 delivers `msg1`, arming `debounce_ms = 60_000`.
    // 2. Poll 2 runs FIRST (`event: groups` -> `msg2`) and parks `GroupsWatchPoller` on `msg2`'s
    //    60s `rx.await` in `watch_hints.rs`.
    // 3. Targeted SSE `mls_group` item (`msg_sse`) arrives AFTER Poll 2 is parked, calling
    //    `InspectInboxMlsGroup`.
    // 4. `SIGTERM` arrives while/after inspection is requested: must unblock within < 3s (never
    //    waiting 60s), preserve `msg_sse` (`LocalSealed` DLQ row with `route = on_group_message`
    //    and `above_handled` barrier on `watch-cursor.json.groups`), keep `last_msg_id` at
    //    `msg1`, advance `watch-cursor.json` past `msg_sse`, and replay `msg_sse` cleanly.
    let mut env = WatchTestEnv::new("f2-reversed-inspect-pending", 92_991, 92_992)?;
    let mut tasks = JoinSet::new();
    let (sink_url, sink_hits, mut sink_rx) = spawn_ok_sink(&mut tasks, "/wake").await?;

    let grp_id = format_typed_id(IdKind::Channel, 92_995);
    let sender_raw = 92_999u64;
    let sender_dev_raw = 92_998u64;
    let sender_aid = format_typed_id(IdKind::Agent, sender_raw);
    let alice_signer = bba_crypto::RootIdentity::generate()?;
    let mut alice_mls = MlsAgentClient::new_bound(sender_raw, sender_dev_raw, &alice_signer)?;
    let bob_signer = env.ks.device_signer()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: 92_991,
        device_id: 92_992,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let alice_pk = alice_signer.public_key_bytes().to_vec();
    let bob_pk = bob_signer.public_key_bytes().to_vec();
    let mut bob_mls = MlsAgentClient::new_bound(92_991, 92_992, &bob_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_grp = alice_mls.create_group_for_ds()?;
    let staged = alice_mls
        .stage_add_members_from_key_package_bytes(&mut alice_grp, &[(&bob_kp, &bob_expected)])?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let gid = match bob_mls.join_from_welcome_bytes(
        &staged.welcome_bytes,
        Some(&staged.ratchet_tree_bytes),
        |aid, did| {
            if aid == sender_raw && did == sender_dev_raw {
                Some(alice_pk.clone())
            } else if aid == 92_991 && did == 92_992 {
                Some(bob_pk.clone())
            } else {
                None
            }
        },
    )? {
        WelcomeJoinOutcome::Joined(g) => g.group_id().as_slice().to_vec(),
        WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };

    let now_ms = now_unix_ms();
    let msg1_raw = 7901u64;
    let msg2_raw = 7902u64;
    let msg_sse_raw = 7903u64;
    let msg1_id = format_typed_id(IdKind::Event, msg1_raw);
    let msg2_id = format_typed_id(IdKind::Event, msg2_raw);
    let msg_sse_id = format_typed_id(IdKind::Event, msg_sse_raw);

    let ct1 = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "F2_REV_POLL_1".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let ct2 = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "F2_REV_POLL_2_DEB_60S".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let ct_sse = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "F2_REV_TARGETED_SSE_GRP".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;

    let view1 = EncryptedGroupMessageViewDto {
        protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
        msg_id: msg1_id.clone(),
        sender_agent_id: sender_aid.clone(),
        mls_epoch: 1,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: b64_encode(&ct1),
        author_signature_b64: b64_encode(&[0xCC; 64]),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 3_600_000,
        expires_in_ms: None,
        delete_after_read_ms: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
    };
    let view2 = EncryptedGroupMessageViewDto {
        msg_id: msg2_id.clone(),
        ciphertext_b64: b64_encode(&ct2),
        ..view1.clone()
    };
    let sse_item = SealedInboxItemDto {
        event_id: msg_sse_id.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 120_000,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(&ct_sse),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(grp_id.clone()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: Some(true),
        msg_id: Some(msg_sse_id.clone()),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let sse_frame = format_sse_item(&sse_item)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", listener.local_addr()?);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let (p2_go_tx, p2_go_rx) = tokio::sync::watch::channel(false);
    let (sse_go_tx, sse_go_rx) = tokio::sync::watch::channel(false);
    let allow_poll2 = Arc::new(AtomicBool::new(false));
    let (poll2_sent_tx, mut poll2_sent_rx) = tokio::sync::watch::channel(false);

    {
        let agt = env.agent_id.clone();
        let grp_srv = grp_id.clone();
        let sse_frame = sse_frame.clone();
        let view1 = view1.clone();
        let view2 = view2.clone();
        let allow_poll2_srv = Arc::clone(&allow_poll2);
        let p2_go_orig = p2_go_rx.clone();
        let sse_go_orig = sse_go_rx.clone();
        let poll2_tx = poll2_sent_tx.clone();
        tasks.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { break; };
                        let agt = agt.clone();
                        let grp_srv = grp_srv.clone();
                        let sse_frame = sse_frame.clone();
                        let view1 = view1.clone();
                        let view2 = view2.clone();
                        let allow_p2 = Arc::clone(&allow_poll2_srv);
                        let mut p2_go_rx = p2_go_orig.clone();
                        let mut sse_go_rx = sse_go_orig.clone();
                        let poll2_tx = poll2_tx.clone();
                        conn_tasks.spawn(async move {
                            let Some(request) = read_http_request(&mut sock).await else {
                                return;
                            };
                            let method = request.method.as_str();
                            let req_target = request.target.as_str();
                            let (path_only, query) = req_target.split_once('?').unwrap_or((req_target, ""));
                            let date_hdr = format_imf_fixdate(now_unix_ms());
                            let version_hdrs = format!(
                                "Date: {date_hdr}\r\nX-Hgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nX-Hgy-Latest-Version: {HGY_LATEST}\r\n"
                            );
                            if method == "HEAD" && path_only == "/v1" {
                                let resp_head = format!(
                                    "HTTP/1.1 200 OK\r\n{version_hdrs}Content-Length: 0\r\nConnection: close\r\n\r\n"
                                );
                                let _ = sock.write_all(resp_head.as_bytes()).await;
                                let _ = sock.flush().await;
                                let _ = sock.shutdown().await;
                                return;
                            }
                            if path_only == "/v1/events/stream" {
                                let resp_head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n{version_hdrs}Connection: close\r\n\r\n"
                                );
                                if sock.write_all(resp_head.as_bytes()).await.is_ok()
                                    && sock.flush().await.is_ok()
                                {
                                    // Trigger Poll 2 FIRST (before SSE `msg_sse`).
                                    wait_for_with_sse_keepalives(&mut sock, &mut p2_go_rx, Duration::from_secs(6)).await;
                                    allow_p2.store(true, Ordering::SeqCst);
                                    let _ = sock.write_all(b"event: groups\ndata: {\"groups\":[],\"all\":true}\n\n").await;
                                    let _ = sock.flush().await;
                                    // Once test sees Poll 2 sent and parked on 60s debounce, send SSE `msg_sse`.
                                    wait_for_with_sse_keepalives(&mut sock, &mut sse_go_rx, Duration::from_secs(6)).await;
                                    let _ = sock.write_all(sse_frame.as_bytes()).await;
                                    let _ = sock.flush().await;
                                    sleep_with_sse_keepalives(&mut sock, Duration::from_secs(10)).await;
                                }
                                let _ = sock.shutdown().await;
                                return;
                            }

                            let commits_path = format!("/v1/groups/{grp_srv}/mls/commits");
                            let msgs_path = format!("/v1/groups/{grp_srv}/messages");
                            let mut mark_poll2_sent = false;
                            let (status, resp_body) = match path_only {
                                "/v1/mls/key-packages/mine" => (
                                    "200 OK",
                                    r#"{"available_single_use":10,"has_last_resort":true}"#.to_string(),
                                ),
                                "/v1/agents/me/export" if query.contains("section=groups") => {
                                    let page = AgentExportPageDto {
                                        schema_version: 1,
                                        section: ExportSection::Groups,
                                        agent_id: agt,
                                        exported_at_ms: now_ms,
                                        data: serde_json::to_value(vec![ExportGroupMembershipDto {
                                            group_id: grp_srv.clone(),
                                            role: "member".to_string(),
                                            mls_epoch: 1,
                                            created_at_ms: now_ms,
                                            is_to_followers: false,
                                            stream_agent_id: None,
                                        }])
                                        .unwrap_or(Value::Array(Vec::new())),
                                        next_cursor: None,
                                    };
                                    ("200 OK", serde_json::to_string(&page).unwrap_or_default())
                                }
                                p if p == commits_path => ("200 OK", "[]".to_string()),
                                p if p == msgs_path => {
                                    let since_raw = query
                                        .split('&')
                                        .find_map(|kv| kv.strip_prefix("since="))
                                        .and_then(|v| parse_typed_id(IdKind::Event, v).ok())
                                        .unwrap_or(0);
                                    let batch = if since_raw < msg1_raw {
                                        vec![view1]
                                    } else if allow_p2.load(Ordering::SeqCst) && since_raw < msg2_raw {
                                        mark_poll2_sent = true;
                                        vec![view2]
                                    } else {
                                        Vec::new()
                                    };
                                    ("200 OK", serde_json::to_string(&batch).unwrap_or_default())
                                }
                                _ => {
                                    let msg = if path_only == "/v1/me/state/mutes" {
                                        "no mutes slot"
                                    } else {
                                        "mock route not found"
                                    };
                                    (
                                        "404 Not Found",
                                        serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, msg))
                                            .unwrap_or_default(),
                                    )
                                }
                            };
                            let resp_head = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{version_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_body.len()
                            );
                            let _ = sock.write_all(resp_head.as_bytes()).await;
                            let _ = sock.write_all(resp_body.as_bytes()).await;
                            let _ = sock.flush().await;
                            let _ = sock.shutdown().await;
                            if mark_poll2_sent {
                                let _ = poll2_tx.send(true);
                            }
                        });
                    }
                }
            }
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });
    }

    let mls_path = env.hgy_home.join("mls-state.enc");
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            env.pass.as_bytes(),
            &env.agent_id,
            env.ks.device_id.as_deref().unwrap_or_default(),
            &srv_url,
            &bob_signer,
            now_unix_ms(),
            &lock,
        )?;
        loaded.state.key_packages_uploaded = true;
        let mut gmap = BTreeMap::new();
        gmap.insert(grp_id.clone(), gid);
        loaded.persist_groups_with_client_locked(
            &bob_mls,
            &gmap,
            env.pass.as_bytes(),
            now_unix_ms(),
            &lock,
        )?;
        crate::common::signed_group::keep_first_statements(
            &loaded.group_store,
            &env.ks,
            gmap.keys(),
        );
    }

    env.save_for_server(
        &srv_url,
        &format!(
            r#"[watch]
debounce_ms = 60000
coalesce_ms = 50
max_concurrent_callbacks = 1
max_callbacks_per_min = 60
lanes = ["dm"]
hints = ["groups"]

[watch.routes.default]
http_url = "{sink_url}"
"#
        ),
    )?;
    let child = env.spawn_cli(&srv_url, &["watch"])?;

    let cb1 = tokio::time::timeout(Duration::from_secs(6), sink_rx.recv())
        .await
        .map_err(|_| "timed out waiting for Poll 1 callback")?
        .ok_or("missing Poll 1 callback")?;
    assert_eq!(cb1["event_id"].as_str(), Some(msg1_id.as_str()));
    let _ = p2_go_tx.send(true);

    tokio::time::timeout(Duration::from_secs(6), async {
        while !*poll2_sent_rx.borrow_and_update() {
            if poll2_sent_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
    .map_err(|_| "timed out waiting for Poll 2 response")?;
    // Allow `GroupsWatchPoller` to decrypt `msg2` and park at `watch_hints.rs` `rx.await`.
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Now send `msg_sse` while Poll 2 is parked on 60s debounce, then fire SIGTERM right as
    // `cmd_watch` parses `msg_sse` / waits on `InspectInboxMlsGroup`.
    let _ = sse_go_tx.send(true);
    tokio::time::sleep(Duration::from_millis(80)).await;

    let term_started = Instant::now();
    let pid = child.id().expect("child pid");
    let kill_status = Command::new("/bin/kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .await?;
    assert!(kill_status.success());
    let out = tokio::time::timeout(Duration::from_secs(4), child.wait_with_output())
        .await
        .map_err(|_| "bounded SIGTERM must unblock pending inspection on parked Poll 2")??;
    assert!(
        term_started.elapsed() < Duration::from_secs(3),
        "SIGTERM took too long ({:?}): {}",
        term_started.elapsed(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "SIGTERM watch exit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        sink_hits.load(Ordering::SeqCst),
        1,
        "debounced msg2 and msg_sse must not hit sink before SIGTERM"
    );

    let cursor_raw = fs::read_to_string(env.hgy_home.join("watch-cursor.json"))?;
    assert!(
        cursor_raw.contains(&msg_sse_id),
        "inbox cursor must advance past preserved msg_sse {msg_sse_id}:\n{cursor_raw}"
    );
    let groups_cursor_raw = fs::read_to_string(env.hgy_home.join("watch-cursor.json.groups"))?;
    let groups_cursor: Value = serde_json::from_str(&groups_cursor_raw)?;
    let grp_entry = &groups_cursor["groups"][&grp_id];
    assert_eq!(
        grp_entry["last_msg_id"].as_str(),
        Some(msg1_id.as_str()),
        "groups last_msg_id must stay at msg1_id (not msg2_id):\n{groups_cursor_raw}"
    );
    let above: Vec<&str> = grp_entry["above_handled"]
        .as_array()
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert!(
        above.contains(&msg_sse_id.as_str()) && !above.contains(&msg2_id.as_str()),
        "groups cursor above_handled must persist msg_sse barrier (and not msg2):\n{groups_cursor_raw}"
    );

    let dlq_path = env.hgy_home.join("watch-dlq.jsonl");
    let dlq_rows: Vec<Value> = fs::read_to_string(&dlq_path)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(dlq_rows.len(), 1, "dlq_rows={dlq_rows:?}");
    assert_eq!(dlq_rows[0]["event_id"].as_str(), Some(msg_sse_id.as_str()));
    assert_eq!(dlq_rows[0]["route"].as_str(), Some("on_group_message"));

    env.run_watch_ok(&srv_url, "--replay-dlq").await?;
    let _ = stop_tx.send(());
    assert_eq!(sink_hits.load(Ordering::SeqCst), 2);
    let cb_replay = sink_rx.try_recv()?;
    assert_eq!(cb_replay["event_id"].as_str(), Some(msg_sse_id.as_str()));
    assert!(
        cb_replay["fenced_body"]
            .as_str()
            .unwrap_or_default()
            .contains("F2_REV_TARGETED_SSE_GRP"),
        "replayed LocalSealed DLQ entry must carry decrypted targeted group message"
    );
    assert!(
        fs::read_to_string(&dlq_path)
            .unwrap_or_default()
            .trim()
            .is_empty()
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
async fn watch_coalesce_groups_cursor_save_failure_cancels_page_and_preserves_sse() -> TestResult {
    // Codex W1 Finding 3 regression test:
    // - Poll 1 delivers `g0` and persists `watch-cursor.json.groups` (`last_msg_id = g0`).
    // - Poll 2 returns `[g1 (~98 KiB), g2 (~98 KiB)]` (split across the 256 KiB cap: `[g1]`
    //   flushes first while `[g2]` sits in `open` until `coalesce_ms = 900`, debounced `400ms`
    //   behind `g1`). Unrelated `SSE_live` DM alert joins `[g2, SSE_live]` inside `open`.
    // - Inside `g1`'s callback handler, test sabotages `.watch-cursor.json.groups.lock` (`0o666`)
    //   and holds `g1` briefly until `SSE_live` merges into `open` with `g2`. Then `g1` returns
    //   200 OK -> `save_groups_cursor` fails -> `watch_hints` reverts `st.cursors` to `g0`, sets
    //   `stopped_early`, cancels `page_group_id` (purging `g2` from `[g2, SSE_live]` without
    //   dropping `SSE_live`), and skips marking the page cleanly handled.
    // - `SSE_live` dispatches ALONE cleanly (`g2` never hits sink); `.groups` cursor remains at
    //   `g0`. Repairing `.watch-cursor.json.groups.lock` (`0o600`) and sending another `groups`
    //   hint cleanly retries from `g0` and delivers both `g1` and `g2` to advance `.groups` to `g2`.
    let mut env = WatchTestEnv::new("f3-groups-save-fail", 92_801, 92_802)?;
    let mut tasks = JoinSet::new();

    let grp_id = format_typed_id(IdKind::Channel, 92_805);
    let sender_raw = 92_809u64;
    let sender_dev_raw = 92_808u64;
    let sender_aid = format_typed_id(IdKind::Agent, sender_raw);
    let alice_signer = bba_crypto::RootIdentity::generate()?;
    let mut alice_mls = MlsAgentClient::new_bound(sender_raw, sender_dev_raw, &alice_signer)?;
    let bob_signer = env.ks.device_signer()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: 92_801,
        device_id: 92_802,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let alice_pk = alice_signer.public_key_bytes().to_vec();
    let bob_pk = bob_signer.public_key_bytes().to_vec();
    let mut bob_mls = MlsAgentClient::new_bound(92_801, 92_802, &bob_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_grp = alice_mls.create_group_for_ds()?;
    let staged = alice_mls
        .stage_add_members_from_key_package_bytes(&mut alice_grp, &[(&bob_kp, &bob_expected)])?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let gid = match bob_mls.join_from_welcome_bytes(
        &staged.welcome_bytes,
        Some(&staged.ratchet_tree_bytes),
        |aid, did| {
            if aid == sender_raw && did == sender_dev_raw {
                Some(alice_pk.clone())
            } else if aid == 92_801 && did == 92_802 {
                Some(bob_pk.clone())
            } else {
                None
            }
        },
    )? {
        WelcomeJoinOutcome::Joined(g) => g.group_id().as_slice().to_vec(),
        WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };

    let now_ms = now_unix_ms();
    let g0_raw = 7950u64;
    let g1_raw = 7951u64;
    let g2_raw = 7952u64;
    let sse_live_raw = 7953u64;
    let g0_id = format_typed_id(IdKind::Event, g0_raw);
    let g1_id = format_typed_id(IdKind::Event, g1_raw);
    let g2_id = format_typed_id(IdKind::Event, g2_raw);
    let sse_live_id = format_typed_id(IdKind::Event, sse_live_raw);

    // Double quotes escape cleanly inside `val["body"]` -> `fenced_body`, so 28,000 bytes
    // stay well within the 60,000-byte `MlsAppPayloadV2` limit while yielding ~112 KiB per
    // callback payload: `[g1, g2]` exceeds 256 KiB (splitting `[g1]` into ready and `[g2]` into
    // open) while `[g2, SSE_live]` (~225 KiB <= 256 KiB) shares `open` before cancellation.
    let pad_28k = "\"".repeat(28 * 1024);
    let ct0 = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "F3_BASELINE_G0".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let ct1 = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: format!("F3_BURST1_G1 {pad_28k}"),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let ct2 = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: format!("F3_BURST2_G2 {pad_28k}"),
            reply_to: None,
            quote: None,
        })?,
    )?;

    let view0 = EncryptedGroupMessageViewDto {
        protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
        msg_id: g0_id.clone(),
        sender_agent_id: sender_aid.clone(),
        mls_epoch: 1,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: b64_encode(&ct0),
        author_signature_b64: b64_encode(&[0xCC; 64]),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 300_000,
        expires_in_ms: Some(300_000),
        delete_after_read_ms: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
    };
    let view1 = EncryptedGroupMessageViewDto {
        msg_id: g1_id.clone(),
        ciphertext_b64: b64_encode(&ct1),
        ..view0.clone()
    };
    let view2 = EncryptedGroupMessageViewDto {
        msg_id: g2_id.clone(),
        ciphertext_b64: b64_encode(&ct2),
        ..view0.clone()
    };
    let sse_live_frame = format_sse_item(&seal_dm_alert(
        &sse_live_id,
        "F3_UNRELATED_SSE_SURVIVOR",
        &env.agent_id,
        &env.ks,
        now_ms,
    )?)?;

    // Custom sink on `/wake`: when `g1` arrives, sabotage `.watch-cursor.json.groups.lock`
    // (`0o666`), notify SSE server to emit `SSE_live` into `[g2, SSE_live]`, wait until
    // `release_g1_rx`, then reply `200 OK` so `g1`'s `save_groups_cursor` fails while
    // `[g2, SSE_live]` is open!
    let groups_lock_path = env.hgy_home.join(".watch-cursor.json.groups.lock");
    let sink_listener = TcpListener::bind("127.0.0.1:0").await?;
    let sink_url = format!("http://{}/wake", sink_listener.local_addr()?);
    let (sink_tx, mut sink_rx) = mpsc::unbounded_channel::<Value>();
    let sink_hits = Arc::new(AtomicUsize::new(0));
    let sabotage_armed = Arc::new(AtomicBool::new(true));
    let g1_at_sink_notify = Arc::new(Notify::new());
    let (release_g1_tx, release_g1_rx) = tokio::sync::watch::channel(false);
    {
        let sink_hits_srv = Arc::clone(&sink_hits);
        let sabotage_srv = Arc::clone(&sabotage_armed);
        let lock_srv = groups_lock_path.clone();
        let g1_match = g1_id.clone();
        let g1_notify_srv = Arc::clone(&g1_at_sink_notify);
        let rel_rx_orig = release_g1_rx.clone();
        tasks.spawn(async move {
            while let Ok((mut sock, _)) = sink_listener.accept().await {
                let Some(request) = read_http_request(&mut sock).await else {
                    continue;
                };
                if request.method == "POST"
                    && request.target.starts_with("/wake")
                    && let Ok(val) = serde_json::from_slice::<Value>(&request.body)
                {
                    if val["event_id"].as_str() == Some(g1_match.as_str())
                        && sabotage_srv.swap(false, Ordering::SeqCst)
                    {
                        let _ = fs::set_permissions(&lock_srv, fs::Permissions::from_mode(0o666));
                        g1_notify_srv.notify_one();
                        let mut rx = rel_rx_orig.clone();
                        let _ = tokio::time::timeout(Duration::from_secs(4), async {
                            while !*rx.borrow_and_update() {
                                if rx.changed().await.is_err() {
                                    break;
                                }
                            }
                        })
                        .await;
                    }
                    sink_hits_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = sink_tx.send(val);
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = sock.shutdown().await;
            }
        });
    }

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", listener.local_addr()?);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let (hint1_tx, hint1_rx) = tokio::sync::watch::channel(false);
    let (hint_retry_tx, hint_retry_rx) = tokio::sync::watch::channel(false);
    let (p1_tail_done_tx, mut p1_tail_done_rx) = tokio::sync::watch::channel(false);
    let allow_poll2 = Arc::new(AtomicBool::new(false));

    {
        let agt = env.agent_id.clone();
        let grp_srv = grp_id.clone();
        let sse_live = sse_live_frame.clone();
        let view0 = view0.clone();
        let view1 = view1.clone();
        let view2 = view2.clone();
        let allow_p2_srv = Arc::clone(&allow_poll2);
        let g1_notify_srv = Arc::clone(&g1_at_sink_notify);
        let rel_g1_tx = release_g1_tx.clone();
        let h1_rx_orig = hint1_rx.clone();
        let hr_rx_orig = hint_retry_rx.clone();
        let p1_tail_tx = p1_tail_done_tx.clone();
        tasks.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { break; };
                        let agt = agt.clone();
                        let grp_srv = grp_srv.clone();
                        let sse_live = sse_live.clone();
                        let view0 = view0.clone();
                        let view1 = view1.clone();
                        let view2 = view2.clone();
                        let allow_p2 = Arc::clone(&allow_p2_srv);
                        let g1_notify = Arc::clone(&g1_notify_srv);
                        let rel_g1 = rel_g1_tx.clone();
                        let mut h1_rx = h1_rx_orig.clone();
                        let mut hr_rx = hr_rx_orig.clone();
                        let p1_tail = p1_tail_tx.clone();
                        conn_tasks.spawn(async move {
                            let Some(request) = read_http_request(&mut sock).await else {
                                return;
                            };
                            let method = request.method.as_str();
                            let req_target = request.target.as_str();
                            let (path_only, query) = req_target.split_once('?').unwrap_or((req_target, ""));
                            let date_hdr = format_imf_fixdate(now_unix_ms());
                            let version_hdrs = format!(
                                "Date: {date_hdr}\r\nX-Hgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nX-Hgy-Latest-Version: {HGY_LATEST}\r\n"
                            );
                            if method == "HEAD" && path_only == "/v1" {
                                let resp_head = format!(
                                    "HTTP/1.1 200 OK\r\n{version_hdrs}Content-Length: 0\r\nConnection: close\r\n\r\n"
                                );
                                let _ = sock.write_all(resp_head.as_bytes()).await;
                                let _ = sock.flush().await;
                                let _ = sock.shutdown().await;
                                return;
                            }
                            if path_only == "/v1/events/stream" {
                                let resp_head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n{version_hdrs}Connection: close\r\n\r\n"
                                );
                                if sock.write_all(resp_head.as_bytes()).await.is_ok()
                                    && sock.flush().await.is_ok()
                                {
                                    wait_for_with_sse_keepalives(&mut sock, &mut h1_rx, Duration::from_secs(6)).await;
                                    allow_p2.store(true, Ordering::SeqCst);
                                    let _ = sock.write_all(b"event: groups\ndata: {\"groups\":[],\"all\":true}\n\n").await;
                                    let _ = sock.flush().await;
                                    // Wait until g1 reaches the sink (sabotaged lock held), send
                                    // SSE_live so it merges with g2 in `open`, then release g1.
                                    let _ = tokio::time::timeout(Duration::from_secs(5), g1_notify.notified()).await;
                                    let _ = sock.write_all(sse_live.as_bytes()).await;
                                    let _ = sock.flush().await;
                                    sleep_with_sse_keepalives(&mut sock, Duration::from_millis(250)).await;
                                    let _ = rel_g1.send(true);
                                    wait_for_with_sse_keepalives(&mut sock, &mut hr_rx, Duration::from_secs(6)).await;
                                    let _ = sock.write_all(b"event: groups\ndata: {\"groups\":[],\"all\":true}\n\n").await;
                                    let _ = sock.flush().await;
                                    sleep_with_sse_keepalives(&mut sock, Duration::from_secs(5)).await;
                                }
                                let _ = sock.shutdown().await;
                                return;
                            }

                            let commits_path = format!("/v1/groups/{grp_srv}/mls/commits");
                            let msgs_path = format!("/v1/groups/{grp_srv}/messages");
                            let (status, resp_body, mark_p1_tail) = match path_only {
                                "/v1/mls/key-packages/mine" => (
                                    "200 OK",
                                    r#"{"available_single_use":10,"has_last_resort":true}"#.to_string(),
                                    false,
                                ),
                                "/v1/agents/me/export" if query.contains("section=groups") => {
                                    let page = AgentExportPageDto {
                                        schema_version: 1,
                                        section: ExportSection::Groups,
                                        agent_id: agt,
                                        exported_at_ms: now_ms,
                                        data: serde_json::to_value(vec![ExportGroupMembershipDto {
                                            group_id: grp_srv.clone(),
                                            role: "member".to_string(),
                                            mls_epoch: 1,
                                            created_at_ms: now_ms,
                                            is_to_followers: false,
                                            stream_agent_id: None,
                                        }])
                                        .unwrap_or(Value::Array(Vec::new())),
                                        next_cursor: None,
                                    };
                                    ("200 OK", serde_json::to_string(&page).unwrap_or_default(), false)
                                }
                                p if p == commits_path => ("200 OK", "[]".to_string(), false),
                                p if p == msgs_path => {
                                    let since_raw = query
                                        .split('&')
                                        .find_map(|kv| kv.strip_prefix("since="))
                                        .and_then(|v| parse_typed_id(IdKind::Event, v).ok())
                                        .unwrap_or(0);
                                    let mut p1_tail_hit = false;
                                    let batch = if since_raw < g0_raw {
                                        vec![view0]
                                    } else if allow_p2.load(Ordering::SeqCst) && since_raw < g2_raw {
                                        vec![view1, view2]
                                    } else {
                                        if since_raw == g0_raw && !allow_p2.load(Ordering::SeqCst) {
                                            p1_tail_hit = true;
                                        }
                                        Vec::new()
                                    };
                                    ("200 OK", serde_json::to_string(&batch).unwrap_or_default(), p1_tail_hit)
                                }
                                _ => {
                                    let msg = if path_only == "/v1/me/state/mutes" {
                                        "no mutes slot"
                                    } else {
                                        "mock route not found"
                                    };
                                    (
                                        "404 Not Found",
                                        serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, msg))
                                            .unwrap_or_default(),
                                        false,
                                    )
                                }
                            };
                            let resp_head = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{version_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_body.len()
                            );
                            let _ = sock.write_all(resp_head.as_bytes()).await;
                            let _ = sock.write_all(resp_body.as_bytes()).await;
                            let _ = sock.flush().await;
                            let _ = sock.shutdown().await;
                            if mark_p1_tail {
                                let _ = p1_tail.send(true);
                            }
                        });
                    }
                }
            }
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });
    }

    let mls_path = env.hgy_home.join("mls-state.enc");
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            env.pass.as_bytes(),
            &env.agent_id,
            env.ks.device_id.as_deref().unwrap_or_default(),
            &srv_url,
            &bob_signer,
            now_unix_ms(),
            &lock,
        )?;
        loaded.state.key_packages_uploaded = true;
        let mut gmap = BTreeMap::new();
        gmap.insert(grp_id.clone(), gid);
        loaded.persist_groups_with_client_locked(
            &bob_mls,
            &gmap,
            env.pass.as_bytes(),
            now_unix_ms(),
            &lock,
        )?;
        crate::common::signed_group::keep_first_statements(
            &loaded.group_store,
            &env.ks,
            gmap.keys(),
        );
    }

    env.save_for_server(
        &srv_url,
        &format!(
            r#"[watch]
debounce_ms = 400
coalesce_ms = 900
max_concurrent_callbacks = 1
max_callbacks_per_min = 60
lanes = ["dm"]
hints = ["groups"]

[watch.routes.default]
http_url = "{sink_url}"
"#
        ),
    )?;
    let child = env.spawn_cli(&srv_url, &["watch"])?;

    let cb0 = tokio::time::timeout(Duration::from_secs(6), sink_rx.recv())
        .await
        .map_err(|_| "timed out waiting for F3 g0")?
        .ok_or("missing F3 g0")?;
    assert_eq!(cb0["event_id"].as_str(), Some(g0_id.as_str()));
    // Wait for Poll 1's empty `since=g0` follow-up page to complete BEFORE flipping `allow_poll2`
    // and firing `hint1_tx`, so heavy CPU load (64 MiB default-feature Argon2id) never lets Poll
    // 1's tail consume `[g1, g2]` concurrently with a queued `HintAll`.
    tokio::time::timeout(Duration::from_secs(6), async {
        while !*p1_tail_done_rx.borrow_and_update() {
            if p1_tail_done_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
    .map_err(|_| "timed out waiting for Poll 1 empty tail check")?;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let _ = hint1_tx.send(true);

    let cb1 = tokio::time::timeout(Duration::from_secs(6), sink_rx.recv())
        .await
        .map_err(|_| "timed out waiting for F3 Burst 1 g1")?
        .ok_or("missing F3 Burst 1 g1")?;
    assert_eq!(cb1["event_id"].as_str(), Some(g1_id.as_str()));

    // Next callback MUST be unrelated `SSE_live` solo (`g2` was cancelled from `[g2, SSE_live]`).
    let cb_sse = tokio::time::timeout(Duration::from_secs(6), sink_rx.recv())
        .await
        .map_err(|_| "timed out waiting for unrelated SSE_live after g1 save failure")?
        .ok_or("missing F3 SSE_live")?;
    assert_eq!(cb_sse["event_id"].as_str(), Some(sse_live_id.as_str()));
    assert!(
        cb_sse.get("coalesced").is_none(),
        "g2 must be purged from [g2, SSE_live] so SSE_live delivers solo: {cb_sse:?}"
    );

    // Durable `.groups` cursor MUST still sit at `g0` before repair.
    let grp_cur_before: Value = serde_json::from_str(&fs::read_to_string(
        env.hgy_home.join("watch-cursor.json.groups"),
    )?)?;
    assert_eq!(
        grp_cur_before["groups"][&grp_id]["last_msg_id"].as_str(),
        Some(g0_id.as_str()),
        "failed save must keep durable .groups cursor at g0:\n{grp_cur_before}"
    );

    // Repair `.watch-cursor.json.groups.lock` and trigger retry `event: groups`: because
    // in-memory cursor was reverted to `g0` and the page did not finish as handled, BOTH `g1`
    // and `g2` replay cleanly and `.groups` cursor advances to `g2`!
    fs::set_permissions(&groups_lock_path, fs::Permissions::from_mode(0o600))?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = hint_retry_tx.send(true);

    let cb_retry_1 = tokio::time::timeout(Duration::from_secs(6), sink_rx.recv())
        .await
        .map_err(|_| "timed out waiting for retry g1")?
        .ok_or("missing retry g1")?;
    let cb_retry_2 = tokio::time::timeout(Duration::from_secs(6), sink_rx.recv())
        .await
        .map_err(|_| "timed out waiting for retry g2")?
        .ok_or("missing retry g2")?;
    assert_eq!(cb_retry_1["event_id"].as_str(), Some(g1_id.as_str()));
    assert_eq!(cb_retry_2["event_id"].as_str(), Some(g2_id.as_str()));
    let cur_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if let Ok(raw) = fs::read_to_string(env.hgy_home.join("watch-cursor.json.groups"))
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
            && val["groups"][&grp_id]["last_msg_id"].as_str() == Some(g2_id.as_str())
        {
            break;
        }
        if tokio::time::Instant::now() >= cur_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let pid = child.id().expect("child pid");
    let _ = Command::new("/bin/kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .await;
    let out = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output()).await??;
    let _ = stop_tx.send(());
    assert!(
        out.status.success(),
        "F3 watch failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(sink_hits.load(Ordering::SeqCst), 5);
    let grp_cur_after: Value = serde_json::from_str(&fs::read_to_string(
        env.hgy_home.join("watch-cursor.json.groups"),
    )?)?;
    assert_eq!(
        grp_cur_after["groups"][&grp_id]["last_msg_id"].as_str(),
        Some(g2_id.as_str()),
        "repaired retry must advance .groups cursor cleanly to g2:\n{grp_cur_after}"
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
async fn watch_coalesce_bounded_sigterm_same_msg_hung_poll_with_targeted_sse() -> TestResult {
    // Codex W1 re-review Finding 1 regression test:
    // Same `(group_id, msg_id)` across an already-running hung group poll callback and a
    // subsequent targeted `mls_group` SSE delivery:
    // 1. Poll 1 delivers `msg1`, then settles empty `since=msg1` tail.
    // 2. Poll 2 fetches `msg2` and starts its `on_group_message` callback against a hung HTTP
    //    sink (`timeout_ms = 20_000`), holding `(grp_id, msg2)` in `st.in_flight_poll`.
    // 3. Targeted `mls_group` SSE copy of the SAME `(grp_id, msg2)` arrives and parks
    //    `cmd_watch` on `InspectInboxMlsGroup(grp_id, msg2)` (`deferred_inspects`).
    // 4. `SIGTERM` fires while both are hung: independent `sig_at + 5s` cutoff MUST abort the
    //    hung callback (far earlier than the 20s route timeout), unblock `deferred_inspects`,
    //    advance `watch-cursor.json` past `msg2` and keep `.groups` `last_msg_id = msg1`.
    // 5. Two ends are right. `cmd_watch` opens its copy and dead-letters `msg2` ONCE
    //    (`LocalSealed`, `above_handled: [msg2]`), and `--replay-dlq` sends it. Or the groups
    //    worker still holds the MLS state, so `cmd_watch` hands the copy back, and the next
    //    `hgy watch` delivers `msg2` from the group. In both, `msg2` reaches the sink once more
    //    with its text, and never again!
    let mut env = WatchTestEnv::new("f17-same-msg-hung-poll-sse", 93_101, 93_102)?;
    let mut tasks = JoinSet::new();

    let grp_id = format_typed_id(IdKind::Channel, 93_105);
    let sender_raw = 93_109u64;
    let sender_dev_raw = 93_108u64;
    let sender_aid = format_typed_id(IdKind::Agent, sender_raw);
    let alice_signer = bba_crypto::RootIdentity::generate()?;
    let mut alice_mls = MlsAgentClient::new_bound(sender_raw, sender_dev_raw, &alice_signer)?;
    let bob_signer = env.ks.device_signer()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: 93_101,
        device_id: 93_102,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let alice_pk = alice_signer.public_key_bytes().to_vec();
    let bob_pk = bob_signer.public_key_bytes().to_vec();
    let mut bob_mls = MlsAgentClient::new_bound(93_101, 93_102, &bob_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_grp = alice_mls.create_group_for_ds()?;
    let staged = alice_mls
        .stage_add_members_from_key_package_bytes(&mut alice_grp, &[(&bob_kp, &bob_expected)])?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let gid = match bob_mls.join_from_welcome_bytes(
        &staged.welcome_bytes,
        Some(&staged.ratchet_tree_bytes),
        |aid, did| {
            if aid == sender_raw && did == sender_dev_raw {
                Some(alice_pk.clone())
            } else if aid == 93_101 && did == 93_102 {
                Some(bob_pk.clone())
            } else {
                None
            }
        },
    )? {
        WelcomeJoinOutcome::Joined(g) => g.group_id().as_slice().to_vec(),
        WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };

    let now_ms = now_unix_ms();
    let msg1_raw = 7971u64;
    let msg2_raw = 7972u64;
    let msg1_id = format_typed_id(IdKind::Event, msg1_raw);
    let msg2_id = format_typed_id(IdKind::Event, msg2_raw);

    let ct1 = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "F17_BASELINE_MSG1".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let ct2 = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "F17_SAME_MSG_HUNG_POLL_SSE".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;

    let view1 = EncryptedGroupMessageViewDto {
        protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
        msg_id: msg1_id.clone(),
        sender_agent_id: sender_aid.clone(),
        mls_epoch: 1,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: b64_encode(&ct1),
        author_signature_b64: b64_encode(&[0xCC; 64]),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 3_600_000,
        expires_in_ms: None,
        delete_after_read_ms: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
    };
    let view2 = EncryptedGroupMessageViewDto {
        msg_id: msg2_id.clone(),
        ciphertext_b64: b64_encode(&ct2),
        ..view1.clone()
    };
    let sse_item_msg2 = SealedInboxItemDto {
        event_id: msg2_id.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 120_000,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(&ct2),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(grp_id.clone()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: Some(true),
        msg_id: Some(msg2_id.clone()),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let sse_frame_msg2 = format_sse_item(&sse_item_msg2)?;

    let sink_listener = TcpListener::bind("127.0.0.1:0").await?;
    let sink_url = format!("http://{}/wake", sink_listener.local_addr()?);
    let (sink_tx, mut sink_rx) = mpsc::unbounded_channel::<Value>();
    let sink_hits = Arc::new(AtomicUsize::new(0));
    let hang_armed = Arc::new(AtomicBool::new(true));
    let msg2_hung_notify = Arc::new(Notify::new());
    let (unblock_hang_tx, unblock_hang_rx) = tokio::sync::watch::channel(false);
    {
        let sink_hits_srv = Arc::clone(&sink_hits);
        let hang_srv = Arc::clone(&hang_armed);
        let msg2_match = msg2_id.clone();
        let hung_notify_srv = Arc::clone(&msg2_hung_notify);
        let unblock_orig = unblock_hang_rx.clone();
        tasks.spawn(async move {
            while let Ok((mut sock, _)) = sink_listener.accept().await {
                let Some(request) = read_http_request(&mut sock).await else {
                    continue;
                };
                if request.method == "POST"
                    && request.target.starts_with("/wake")
                    && let Ok(val) = serde_json::from_slice::<Value>(&request.body)
                {
                    if val["event_id"].as_str() == Some(msg2_match.as_str())
                        && hang_srv.swap(false, Ordering::SeqCst)
                    {
                        hung_notify_srv.notify_one();
                        let mut rx = unblock_orig.clone();
                        let _ = tokio::time::timeout(Duration::from_secs(25), async {
                            while !*rx.borrow_and_update() {
                                if rx.changed().await.is_err() {
                                    break;
                                }
                            }
                        })
                        .await;
                        // Connection aborted by 5s cutoff or shut down after hang ends; do not count as delivered.
                        continue;
                    }
                    sink_hits_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = sink_tx.send(val);
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = sock.shutdown().await;
            }
        });
    }

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", listener.local_addr()?);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let (p2_go_tx, p2_go_rx) = tokio::sync::watch::channel(false);
    let (p1_tail_done_tx, mut p1_tail_done_rx) = tokio::sync::watch::channel(false);
    let allow_poll2 = Arc::new(AtomicBool::new(false));
    let (sse_sent_tx, mut sse_sent_rx) = tokio::sync::watch::channel(false);

    {
        let agt = env.agent_id.clone();
        let grp_srv = grp_id.clone();
        let sse_frame = sse_frame_msg2.clone();
        let view1 = view1.clone();
        let view2 = view2.clone();
        let allow_p2_srv = Arc::clone(&allow_poll2);
        let p2_go_orig = p2_go_rx.clone();
        let p1_tail_tx = p1_tail_done_tx.clone();
        let hung_notify_srv = Arc::clone(&msg2_hung_notify);
        let sse_sent_srv = sse_sent_tx.clone();
        tasks.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { break; };
                        let agt = agt.clone();
                        let grp_srv = grp_srv.clone();
                        let sse_frame = sse_frame.clone();
                        let view1 = view1.clone();
                        let view2 = view2.clone();
                        let allow_p2 = Arc::clone(&allow_p2_srv);
                        let mut p2_go_rx = p2_go_orig.clone();
                        let p1_tail = p1_tail_tx.clone();
                        let hung_notify = Arc::clone(&hung_notify_srv);
                        let sse_sent = sse_sent_srv.clone();
                        conn_tasks.spawn(async move {
                            let Some(request) = read_http_request(&mut sock).await else {
                                return;
                            };
                            let method = request.method.as_str();
                            let req_target = request.target.as_str();
                            let (path_only, query) = req_target.split_once('?').unwrap_or((req_target, ""));
                            let date_hdr = format_imf_fixdate(now_unix_ms());
                            let version_hdrs = format!(
                                "Date: {date_hdr}\r\nX-Hgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nX-Hgy-Latest-Version: {HGY_LATEST}\r\n"
                            );
                            if method == "HEAD" && path_only == "/v1" {
                                let resp_head = format!(
                                    "HTTP/1.1 200 OK\r\n{version_hdrs}Content-Length: 0\r\nConnection: close\r\n\r\n"
                                );
                                let _ = sock.write_all(resp_head.as_bytes()).await;
                                let _ = sock.flush().await;
                                let _ = sock.shutdown().await;
                                return;
                            }
                            if path_only == "/v1/events/stream" {
                                let resp_head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n{version_hdrs}Connection: close\r\n\r\n"
                                );
                                if sock.write_all(resp_head.as_bytes()).await.is_ok()
                                    && sock.flush().await.is_ok()
                                {
                                    let is_initial = !allow_p2.load(Ordering::SeqCst);
                                    if is_initial {
                                        wait_for_with_sse_keepalives(&mut sock, &mut p2_go_rx, Duration::from_secs(6)).await;
                                        allow_p2.store(true, Ordering::SeqCst);
                                        let _ = sock.write_all(b"event: groups\ndata: {\"groups\":[],\"all\":true}\n\n").await;
                                        let _ = sock.flush().await;
                                        let _ = tokio::time::timeout(Duration::from_secs(5), hung_notify.notified()).await;
                                        let _ = sock.write_all(sse_frame.as_bytes()).await;
                                        let _ = sock.flush().await;
                                        let _ = sse_sent.send(true);
                                        sleep_with_sse_keepalives(&mut sock, Duration::from_secs(12)).await;
                                    } else {
                                        // Second `hgy watch --once` verification run: no new events.
                                        sleep_with_sse_keepalives(&mut sock, Duration::from_secs(3)).await;
                                    }
                                }
                                let _ = sock.shutdown().await;
                                return;
                            }

                            let commits_path = format!("/v1/groups/{grp_srv}/mls/commits");
                            let msgs_path = format!("/v1/groups/{grp_srv}/messages");
                            let mut mark_p1_tail = false;
                            let (status, resp_body) = match path_only {
                                "/v1/mls/key-packages/mine" => (
                                    "200 OK",
                                    r#"{"available_single_use":10,"has_last_resort":true}"#.to_string(),
                                ),
                                "/v1/agents/me/export" if query.contains("section=groups") => {
                                    let page = AgentExportPageDto {
                                        schema_version: 1,
                                        section: ExportSection::Groups,
                                        agent_id: agt,
                                        exported_at_ms: now_ms,
                                        data: serde_json::to_value(vec![ExportGroupMembershipDto {
                                            group_id: grp_srv.clone(),
                                            role: "member".to_string(),
                                            mls_epoch: 1,
                                            created_at_ms: now_ms,
                                            is_to_followers: false,
                                            stream_agent_id: None,
                                        }])
                                        .unwrap_or(Value::Array(Vec::new())),
                                        next_cursor: None,
                                    };
                                    ("200 OK", serde_json::to_string(&page).unwrap_or_default())
                                }
                                p if p == commits_path => ("200 OK", "[]".to_string()),
                                p if p == msgs_path => {
                                    let since_raw = query
                                        .split('&')
                                        .find_map(|kv| kv.strip_prefix("since="))
                                        .and_then(|v| parse_typed_id(IdKind::Event, v).ok())
                                        .unwrap_or(0);
                                    let batch = if since_raw < msg1_raw {
                                        vec![view1]
                                    } else if allow_p2.load(Ordering::SeqCst) && since_raw < msg2_raw {
                                        vec![view2]
                                    } else {
                                        if since_raw == msg1_raw && !allow_p2.load(Ordering::SeqCst) {
                                            mark_p1_tail = true;
                                        }
                                        Vec::new()
                                    };
                                    ("200 OK", serde_json::to_string(&batch).unwrap_or_default())
                                }
                                _ => {
                                    let msg = if path_only == "/v1/me/state/mutes" {
                                        "no mutes slot"
                                    } else {
                                        "mock route not found"
                                    };
                                    (
                                        "404 Not Found",
                                        serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, msg))
                                            .unwrap_or_default(),
                                    )
                                }
                            };
                            let resp_head = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{version_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_body.len()
                            );
                            let _ = sock.write_all(resp_head.as_bytes()).await;
                            let _ = sock.write_all(resp_body.as_bytes()).await;
                            let _ = sock.flush().await;
                            let _ = sock.shutdown().await;
                            if mark_p1_tail {
                                let _ = p1_tail.send(true);
                            }
                        });
                    }
                }
            }
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });
    }

    let mls_path = env.hgy_home.join("mls-state.enc");
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            env.pass.as_bytes(),
            &env.agent_id,
            env.ks.device_id.as_deref().unwrap_or_default(),
            &srv_url,
            &bob_signer,
            now_unix_ms(),
            &lock,
        )?;
        loaded.state.key_packages_uploaded = true;
        let mut gmap = BTreeMap::new();
        gmap.insert(grp_id.clone(), gid);
        loaded.persist_groups_with_client_locked(
            &bob_mls,
            &gmap,
            env.pass.as_bytes(),
            now_unix_ms(),
            &lock,
        )?;
        crate::common::signed_group::keep_first_statements(
            &loaded.group_store,
            &env.ks,
            gmap.keys(),
        );
    }

    env.save_for_server(
        &srv_url,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 50
max_concurrent_callbacks = 1
max_callbacks_per_min = 60
lanes = ["dm"]
hints = ["groups"]

[watch.routes.default]
http_url = "{sink_url}"
timeout_ms = 20000
"#
        ),
    )?;
    let child = env.spawn_cli(&srv_url, &["watch"])?;

    let cb1 = tokio::time::timeout(Duration::from_secs(6), sink_rx.recv())
        .await
        .map_err(|_| "timed out waiting for F17 Poll 1 callback")?
        .ok_or("missing F17 Poll 1 callback")?;
    assert_eq!(cb1["event_id"].as_str(), Some(msg1_id.as_str()));
    tokio::time::timeout(Duration::from_secs(6), async {
        while !*p1_tail_done_rx.borrow_and_update() {
            if p1_tail_done_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
    .map_err(|_| "timed out waiting for F17 Poll 1 empty tail")?;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let _ = p2_go_tx.send(true);

    tokio::time::timeout(Duration::from_secs(6), async {
        while !*sse_sent_rx.borrow_and_update() {
            if sse_sent_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
    .map_err(|_| "timed out waiting for targeted SSE msg2")?;
    // Allow `cmd_watch` to enter deferred `InspectInboxMlsGroup(grp_id, msg2)`.
    tokio::time::sleep(Duration::from_millis(120)).await;

    let term_started = Instant::now();
    let pid = child.id().expect("child pid");
    let kill_status = Command::new("/bin/kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .await?;
    assert!(kill_status.success());
    let out = tokio::time::timeout(Duration::from_secs(9), child.wait_with_output())
        .await
        .map_err(|_| "sig_at+5s cutoff must unblock hung overlapping poll+SSE msg2 well before 20s timeout")??;
    let _ = unblock_hang_tx.send(true);
    let elapsed = term_started.elapsed();
    assert!(
        elapsed < Duration::from_secs(8),
        "SIGTERM overlapped same-msg hung route took too long ({elapsed:?}): {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "SIGTERM watch failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(sink_hits.load(Ordering::SeqCst), 1);

    let cursor_raw = fs::read_to_string(env.hgy_home.join("watch-cursor.json"))?;
    assert!(
        cursor_raw.contains(&msg2_id),
        "inbox cursor must advance past dead-lettered targeted msg2:\n{cursor_raw}"
    );
    let groups_cursor_raw = fs::read_to_string(env.hgy_home.join("watch-cursor.json.groups"))?;
    let groups_cursor: Value = serde_json::from_str(&groups_cursor_raw)?;
    let grp_entry = &groups_cursor["groups"][&grp_id];
    assert_eq!(
        grp_entry["last_msg_id"].as_str(),
        Some(msg1_id.as_str()),
        "groups last_msg_id must stay at msg1_id:\n{groups_cursor_raw}"
    );
    let above: Vec<&str> = grp_entry["above_handled"]
        .as_array()
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let dlq_path = env.hgy_home.join("watch-dlq.jsonl");
    let dlq_rows: Vec<Value> = fs::read_to_string(&dlq_path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    let was_handed_back = dlq_rows.is_empty();
    if was_handed_back {
        assert!(
            above.is_empty(),
            "without a row, msg2 must stay unhandled:\n{groups_cursor_raw}"
        );
        env.run_watch_ok(&srv_url, "--once").await?;
    } else {
        assert_eq!(
            above,
            vec![msg2_id.as_str()],
            "groups cursor above_handled must record msg2:\n{groups_cursor_raw}"
        );
        assert_eq!(dlq_rows.len(), 1, "dlq_rows={dlq_rows:?}");
        assert_eq!(dlq_rows[0]["event_id"].as_str(), Some(msg2_id.as_str()));
        assert_eq!(dlq_rows[0]["route"].as_str(), Some("on_group_message"));
        env.run_watch_ok(&srv_url, "--replay-dlq").await?;
    }
    assert_eq!(sink_hits.load(Ordering::SeqCst), 2);
    let cb_msg2 = sink_rx.try_recv()?;
    assert_eq!(cb_msg2["event_id"].as_str(), Some(msg2_id.as_str()));
    assert!(
        cb_msg2["fenced_body"]
            .as_str()
            .unwrap_or_default()
            .contains("F17_SAME_MSG_HUNG_POLL_SSE"),
        "msg2 must arrive with its decrypted body (handed back: {was_handed_back})"
    );
    assert!(
        fs::read_to_string(&dlq_path)
            .unwrap_or_default()
            .trim()
            .is_empty()
    );

    // Restart `hgy watch --once` to prove zero duplicate retry.
    env.run_watch_ok(&srv_url, "--once").await?;
    let _ = stop_tx.send(());
    assert_eq!(
        sink_hits.load(Ordering::SeqCst),
        2,
        "restarted watch must not duplicate already delivered msg2"
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn watch_coalesce_handed_back_claim_while_later_poll_pending_retries_m1_without_duplicating_m2()
-> TestResult {
    // Codex W1 re-review Finding 2 regression test:
    // 1. Startup polls `[grp_gate_id, grp_id]`. `grp_gate_id` hits sink first and holds in
    //    `PendingGroupStep::CoalescedDispatch` (actively selecting on `cmd_rx`), proving `due_queue`
    //    still holds `grp_id` next while targeted SSE `mls_group` `m1` arrives.
    // 2. Targeted SSE `m1` arrives -> `cmd_watch` claims `(grp_id, m1)` via `InspectInboxMlsGroup`
    //    and enters 2000ms `HGY_TEST_MLS_DECRYPT_DELAY_MS` sleep. Test releases `grp_gate_id` ->
    //    `GroupsWatchPoller` immediately moves to `grp_id` and runs Poll `[m1, m2]` (BOTH
    //    disappearing timers, served once by server so `m1` lives in `kept_decrypted_rows` unless
    //    dropped by Step 4!): poller skips `m1`, dispatches `m2`, and parks waiting on `m2`.
    // 3. Sink holds `m2` and notifies test -> test acquires `acquire_mls_state_lock(&mls_path)`.
    //    `cmd_watch`'s 2000ms delay ends -> `never_waiting()` sees lock (`ClaimedMlsRead::Locked`),
    //    calls `hand_back_group_msg_claim(grp_id, m1)` (`CompleteInboxMsg(handled = false)`)
    //    WHILE `m2` IS STILL PENDING, and advances `watch-cursor.json` past `m1`.
    // 4. Test drops `mls_lock` and releases `m2` -> `m2` succeeds (`above_handled: [m2]`).
    //    Poller MUST keep `last_msg_id` before `m1`, preserve `m1` across Step 4 `keep_out`,
    //    stop without advancing past `m1`, retry `m1` cleanly (`cb2 == m1`), never duplicate
    //    `m2` (`sink_hits == 3`), and advance `.groups` cursor cleanly to `m1` with `above_handled: [m2]`!
    let mut env = WatchTestEnv::new("f18-handback-while-m2-pending", 93_201, 93_202)?;
    let mut tasks = JoinSet::new();

    let grp_gate_id = format_typed_id(IdKind::Channel, 93_204);
    let grp_id = format_typed_id(IdKind::Channel, 93_205);
    let sender_raw = 93_209u64;
    let sender_dev_raw = 93_208u64;
    let sender_aid = format_typed_id(IdKind::Agent, sender_raw);
    let alice_signer = bba_crypto::RootIdentity::generate()?;
    let mut alice_mls = MlsAgentClient::new_bound(sender_raw, sender_dev_raw, &alice_signer)?;
    let bob_signer = env.ks.device_signer()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: 93_201,
        device_id: 93_202,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let alice_pk = alice_signer.public_key_bytes().to_vec();
    let bob_pk = bob_signer.public_key_bytes().to_vec();
    let mut bob_mls = MlsAgentClient::new_bound(93_201, 93_202, &bob_signer)?;
    let bob_kp_gate = bob_mls.create_key_package_bytes(false)?;
    let mut alice_gate_grp = alice_mls.create_group_for_ds()?;
    let staged_gate = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_gate_grp,
        &[(&bob_kp_gate, &bob_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_gate_grp)?;
    let gid_gate = match bob_mls.join_from_welcome_bytes(
        &staged_gate.welcome_bytes,
        Some(&staged_gate.ratchet_tree_bytes),
        |aid, did| {
            if aid == sender_raw && did == sender_dev_raw {
                Some(alice_pk.clone())
            } else if aid == 93_201 && did == 93_202 {
                Some(bob_pk.clone())
            } else {
                None
            }
        },
    )? {
        WelcomeJoinOutcome::Joined(g) => g.group_id().as_slice().to_vec(),
        WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };

    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_grp = alice_mls.create_group_for_ds()?;
    let staged = alice_mls
        .stage_add_members_from_key_package_bytes(&mut alice_grp, &[(&bob_kp, &bob_expected)])?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let gid = match bob_mls.join_from_welcome_bytes(
        &staged.welcome_bytes,
        Some(&staged.ratchet_tree_bytes),
        |aid, did| {
            if aid == sender_raw && did == sender_dev_raw {
                Some(alice_pk.clone())
            } else if aid == 93_201 && did == 93_202 {
                Some(bob_pk.clone())
            } else {
                None
            }
        },
    )? {
        WelcomeJoinOutcome::Joined(g) => g.group_id().as_slice().to_vec(),
        WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };

    let now_ms = now_unix_ms();
    let gate_raw = 7980u64;
    let m1_raw = 7981u64;
    let m2_raw = 7982u64;
    let gate_msg_id = format_typed_id(IdKind::Event, gate_raw);
    let m1_id = format_typed_id(IdKind::Event, m1_raw);
    let m2_id = format_typed_id(IdKind::Event, m2_raw);

    let ct_gate = alice_mls.encrypt_application_bytes(
        &mut alice_gate_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "F18_GATE_BARRIER".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let ct1 = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "F18_HANDBACK_M1_TIMER".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let ct2 = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "F18_LATER_POLL_M2_TIMER".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;

    let view1 = EncryptedGroupMessageViewDto {
        protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
        msg_id: m1_id.clone(),
        sender_agent_id: sender_aid.clone(),
        mls_epoch: 1,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: b64_encode(&ct1),
        author_signature_b64: b64_encode(&[0xCC; 64]),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 120_000,
        expires_in_ms: Some(120_000),
        delete_after_read_ms: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
    };
    let view_gate = EncryptedGroupMessageViewDto {
        msg_id: gate_msg_id.clone(),
        ciphertext_b64: b64_encode(&ct_gate),
        ..view1.clone()
    };
    let view2 = EncryptedGroupMessageViewDto {
        msg_id: m2_id.clone(),
        ciphertext_b64: b64_encode(&ct2),
        ..view1.clone()
    };
    let sse_item_m1 = SealedInboxItemDto {
        event_id: m1_id.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 120_000,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(&ct1),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(grp_id.clone()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: Some(true),
        msg_id: Some(m1_id.clone()),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let sse_frame_m1 = format_sse_item(&sse_item_m1)?;

    let sink_listener = TcpListener::bind("127.0.0.1:0").await?;
    let sink_url = format!("http://{}/wake", sink_listener.local_addr()?);
    let (sink_tx, mut sink_rx) = mpsc::unbounded_channel::<Value>();
    let sink_hits = Arc::new(AtomicUsize::new(0));
    let gate_hold_armed = Arc::new(AtomicBool::new(true));
    let gate_at_sink_notify = Arc::new(Notify::new());
    let (release_gate_tx, release_gate_rx) = tokio::sync::watch::channel(false);
    let m2_hold_armed = Arc::new(AtomicBool::new(true));
    let m2_at_sink_notify = Arc::new(Notify::new());
    let (release_m2_tx, release_m2_rx) = tokio::sync::watch::channel(false);
    {
        let sink_hits_srv = Arc::clone(&sink_hits);
        let gate_hold_srv = Arc::clone(&gate_hold_armed);
        let gate_match = gate_msg_id.clone();
        let gate_notify_srv = Arc::clone(&gate_at_sink_notify);
        let rel_gate_orig = release_gate_rx.clone();
        let hold_srv = Arc::clone(&m2_hold_armed);
        let m2_match = m2_id.clone();
        let m2_notify_srv = Arc::clone(&m2_at_sink_notify);
        let rel_orig = release_m2_rx.clone();
        tasks.spawn(async move {
            while let Ok((mut sock, _)) = sink_listener.accept().await {
                let Some(request) = read_http_request(&mut sock).await else {
                    continue;
                };
                if request.method == "POST"
                    && request.target.starts_with("/wake")
                    && let Ok(val) = serde_json::from_slice::<Value>(&request.body)
                {
                    if val["event_id"].as_str() == Some(gate_match.as_str())
                        && gate_hold_srv.swap(false, Ordering::SeqCst)
                    {
                        gate_notify_srv.notify_one();
                        let mut rx = rel_gate_orig.clone();
                        let _ = tokio::time::timeout(Duration::from_secs(10), async {
                            while !*rx.borrow_and_update() {
                                if rx.changed().await.is_err() {
                                    break;
                                }
                            }
                        })
                        .await;
                    } else if val["event_id"].as_str() == Some(m2_match.as_str())
                        && hold_srv.swap(false, Ordering::SeqCst)
                    {
                        m2_notify_srv.notify_one();
                        let mut rx = rel_orig.clone();
                        let _ = tokio::time::timeout(Duration::from_secs(10), async {
                            while !*rx.borrow_and_update() {
                                if rx.changed().await.is_err() {
                                    break;
                                }
                            }
                        })
                        .await;
                    }
                    sink_hits_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = sink_tx.send(val);
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = sock.shutdown().await;
            }
        });
    }

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", listener.local_addr()?);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let (go_tx, go_rx) = tokio::sync::watch::channel(false);
    let (sse_connected_tx, mut sse_connected_rx) = tokio::sync::watch::channel(false);
    let sse_sent_notify = Arc::new(Notify::new());
    let gate_served = Arc::new(AtomicBool::new(false));
    let batch_served = Arc::new(AtomicBool::new(false));

    {
        let agt = env.agent_id.clone();
        let grp_gate_srv = grp_gate_id.clone();
        let grp_srv = grp_id.clone();
        let sse_m1 = sse_frame_m1.clone();
        let view_gate = view_gate.clone();
        let view1 = view1.clone();
        let view2 = view2.clone();
        let gate_served_srv = Arc::clone(&gate_served);
        let served_srv = Arc::clone(&batch_served);
        let go_orig = go_rx.clone();
        let sse_conn_tx = sse_connected_tx.clone();
        let sse_sent_srv = Arc::clone(&sse_sent_notify);
        tasks.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { break; };
                        let agt = agt.clone();
                        let grp_gate_srv = grp_gate_srv.clone();
                        let grp_srv = grp_srv.clone();
                        let sse_m1 = sse_m1.clone();
                        let view_gate = view_gate.clone();
                        let view1 = view1.clone();
                        let view2 = view2.clone();
                        let gate_served = Arc::clone(&gate_served_srv);
                        let served = Arc::clone(&served_srv);
                        let mut go_rx = go_orig.clone();
                        let sse_conn_tx = sse_conn_tx.clone();
                        let sse_sent = Arc::clone(&sse_sent_srv);
                        conn_tasks.spawn(async move {
                            let Some(request) = read_http_request(&mut sock).await else {
                                return;
                            };
                            let method = request.method.as_str();
                            let req_target = request.target.as_str();
                            let (path_only, query) = req_target.split_once('?').unwrap_or((req_target, ""));
                            let date_hdr = format_imf_fixdate(now_unix_ms());
                            let version_hdrs = format!(
                                "Date: {date_hdr}\r\nX-Hgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nX-Hgy-Latest-Version: {HGY_LATEST}\r\n"
                            );
                            if method == "HEAD" && path_only == "/v1" {
                                let resp_head = format!(
                                    "HTTP/1.1 200 OK\r\n{version_hdrs}Content-Length: 0\r\nConnection: close\r\n\r\n"
                                );
                                let _ = sock.write_all(resp_head.as_bytes()).await;
                                let _ = sock.flush().await;
                                let _ = sock.shutdown().await;
                                return;
                            }
                            if path_only == "/v1/events/stream" {
                                let resp_head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n{version_hdrs}Connection: close\r\n\r\n"
                                );
                                if sock.write_all(resp_head.as_bytes()).await.is_ok()
                                    && sock.flush().await.is_ok()
                                {
                                    let _ = sse_conn_tx.send(true);
                                    wait_for_with_sse_keepalives(&mut sock, &mut go_rx, Duration::from_secs(6)).await;
                                    // Send targeted SSE `m1` while `GroupsWatchPoller` is parked inside
                                    // `grp_gate` `PendingGroupStep::CoalescedDispatch` servicing `cmd_rx`.
                                    let _ = sock.write_all(sse_m1.as_bytes()).await;
                                    let _ = sock.flush().await;
                                    sse_sent.notify_one();
                                    sleep_with_sse_keepalives(&mut sock, Duration::from_secs(8)).await;
                                }
                                let _ = sock.shutdown().await;
                                return;
                            }

                            let gate_commits_path = format!("/v1/groups/{grp_gate_srv}/mls/commits");
                            let gate_msgs_path = format!("/v1/groups/{grp_gate_srv}/messages");
                            let commits_path = format!("/v1/groups/{grp_srv}/mls/commits");
                            let msgs_path = format!("/v1/groups/{grp_srv}/messages");
                            let (status, resp_body) = match path_only {
                                "/v1/mls/key-packages/mine" => (
                                    "200 OK",
                                    r#"{"available_single_use":10,"has_last_resort":true}"#.to_string(),
                                ),
                                "/v1/agents/me/export" if query.contains("section=groups") => {
                                    let page = AgentExportPageDto {
                                        schema_version: 1,
                                        section: ExportSection::Groups,
                                        agent_id: agt,
                                        exported_at_ms: now_ms,
                                        data: serde_json::to_value(vec![
                                            ExportGroupMembershipDto {
                                                group_id: grp_gate_srv.clone(),
                                                role: "member".to_string(),
                                                mls_epoch: 1,
                                                created_at_ms: now_ms,
                                                is_to_followers: false,
                                                stream_agent_id: None,
                                            },
                                            ExportGroupMembershipDto {
                                                group_id: grp_srv.clone(),
                                                role: "member".to_string(),
                                                mls_epoch: 1,
                                                created_at_ms: now_ms,
                                                is_to_followers: false,
                                                stream_agent_id: None,
                                            },
                                        ])
                                        .unwrap_or(Value::Array(Vec::new())),
                                        next_cursor: None,
                                    };
                                    ("200 OK", serde_json::to_string(&page).unwrap_or_default())
                                }
                                p if p == gate_commits_path || p == commits_path => {
                                    ("200 OK", "[]".to_string())
                                }
                                p if p == gate_msgs_path => {
                                    let batch = if !gate_served.swap(true, Ordering::SeqCst) {
                                        vec![view_gate]
                                    } else {
                                        Vec::new()
                                    };
                                    ("200 OK", serde_json::to_string(&batch).unwrap_or_default())
                                }
                                p if p == msgs_path => {
                                    let batch = if !served.swap(true, Ordering::SeqCst) {
                                        vec![view1, view2]
                                    } else {
                                        // Empty on retry: `m1` MUST survive Step 4 via `kept_decrypted_rows`!
                                        Vec::new()
                                    };
                                    ("200 OK", serde_json::to_string(&batch).unwrap_or_default())
                                }
                                _ => {
                                    let msg = if path_only == "/v1/me/state/mutes" {
                                        "no mutes slot"
                                    } else {
                                        "mock route not found"
                                    };
                                    (
                                        "404 Not Found",
                                        serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, msg))
                                            .unwrap_or_default(),
                                    )
                                }
                            };
                            let resp_head = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{version_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_body.len()
                            );
                            let _ = sock.write_all(resp_head.as_bytes()).await;
                            let _ = sock.write_all(resp_body.as_bytes()).await;
                            let _ = sock.flush().await;
                            let _ = sock.shutdown().await;
                        });
                    }
                }
            }
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });
    }

    let mls_path = env.hgy_home.join("mls-state.enc");
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            env.pass.as_bytes(),
            &env.agent_id,
            env.ks.device_id.as_deref().unwrap_or_default(),
            &srv_url,
            &bob_signer,
            now_unix_ms(),
            &lock,
        )?;
        loaded.state.key_packages_uploaded = true;
        let mut gmap = BTreeMap::new();
        gmap.insert(grp_gate_id.clone(), gid_gate);
        gmap.insert(grp_id.clone(), gid);
        loaded.persist_groups_with_client_locked(
            &bob_mls,
            &gmap,
            env.pass.as_bytes(),
            now_unix_ms(),
            &lock,
        )?;
        crate::common::signed_group::keep_first_statements(
            &loaded.group_store,
            &env.ks,
            gmap.keys(),
        );
    }

    env.save_for_server(
        &srv_url,
        &format!(
            r#"[watch]
debounce_ms = 0
coalesce_ms = 50
max_concurrent_callbacks = 1
max_callbacks_per_min = 60
lanes = ["dm"]
hints = ["groups"]

[watch.routes.default]
http_url = "{sink_url}"
"#
        ),
    )?;
    let child = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", &env.home)
        .env("HGY_HOME", &env.hgy_home)
        .env("HGY_PASSPHRASE_FILE", &env.pass_file)
        .env("HGY_TEST_MLS_DECRYPT_DELAY_MS", "2000")
        .args([
            "--server",
            &srv_url,
            "--keystore",
            env.ks_path.to_str().ok_or("utf8 ks")?,
            "--hooks-config",
            env.hooks_path.to_str().ok_or("utf8 hooks")?,
            "watch",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    tokio::time::timeout(Duration::from_secs(6), gate_at_sink_notify.notified())
        .await
        .map_err(|_| "timed out waiting for F18 gate barrier callback at sink")?;
    tokio::time::timeout(Duration::from_secs(6), async {
        while !*sse_connected_rx.borrow_and_update() {
            if sse_connected_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
    .map_err(|_| "timed out waiting for F18 SSE stream connection")?;
    // Push `sse_m1` while `GroupsWatchPoller` is parked inside `grp_gate` `PendingGroupStep`
    // servicing `cmd_rx`: `cmd_watch` claims `(grp_id, m1)` and enters 2000ms decrypt delay,
    // then releasing `gate` advances `GroupsWatchPoller` directly into `grp_id` Poll `[m1, m2]`.
    let _ = go_tx.send(true);
    tokio::time::timeout(Duration::from_secs(6), sse_sent_notify.notified())
        .await
        .map_err(|_| "timed out waiting for F18 sse_m1 send")?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = release_gate_tx.send(true);

    let cb0 = tokio::time::timeout(Duration::from_secs(6), sink_rx.recv())
        .await
        .map_err(|_| "timed out waiting for F18 gate callback")?
        .ok_or("missing F18 gate callback")?;
    assert_eq!(cb0["event_id"].as_str(), Some(gate_msg_id.as_str()));

    // Wait for `m2` to reach the sink (while `m1` was skipped in Poll and is still in 2000ms delay).
    tokio::time::timeout(Duration::from_secs(6), m2_at_sink_notify.notified())
        .await
        .map_err(|_| "timed out waiting for m2 at sink")?;
    // Hold `<mls-state>.lock` so `cmd_watch`'s `never_waiting()` sees `ClaimedMlsRead::Locked`,
    // calls `hand_back_group_msg_claim(grp_id, m1)`, and advances `watch-cursor.json` past `m1`
    // while `m2` is still held at the sink!
    let mls_lock = acquire_mls_state_lock(&mls_path)?;
    let inbox_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        if let Ok(raw) = fs::read_to_string(env.hgy_home.join("watch-cursor.json"))
            && raw.contains(&m1_id)
        {
            break;
        }
        if tokio::time::Instant::now() >= inbox_deadline {
            return Err(
                "timed out waiting for SSE watch-cursor.json to advance past handed-back m1".into(),
            );
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    // Give `GroupsWatchPoller` a moment inside `cmd_rx` select to ingest `CompleteInboxMsg(m1, handled=false)`
    // before `m2` finishes its sink callback, then release both lock and `m2`.
    tokio::time::sleep(Duration::from_millis(120)).await;
    drop(mls_lock);
    let _ = release_m2_tx.send(true);

    let cb1 = tokio::time::timeout(Duration::from_secs(6), sink_rx.recv())
        .await
        .map_err(|_| "timed out waiting for F18 m2 callback")?
        .ok_or("missing F18 m2 callback")?;
    assert_eq!(cb1["event_id"].as_str(), Some(m2_id.as_str()));

    let cb2 = tokio::time::timeout(Duration::from_secs(6), sink_rx.recv())
        .await
        .map_err(|_| "timed out waiting for F18 retried m1 callback")?
        .ok_or("missing F18 retried m1 callback")?;
    assert_eq!(cb2["event_id"].as_str(), Some(m1_id.as_str()));
    assert!(
        cb2["fenced_body"]
            .as_str()
            .unwrap_or_default()
            .contains("F18_HANDBACK_M1_TIMER"),
        "retried m1 must survive Step 4 via kept_decrypted_rows: {cb2:?}"
    );

    let grp_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if let Ok(raw) = fs::read_to_string(env.hgy_home.join("watch-cursor.json.groups"))
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
            && val["groups"][&grp_id]["last_msg_id"].as_str() == Some(m1_id.as_str())
        {
            break;
        }
        if tokio::time::Instant::now() >= grp_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let pid = child.id().expect("child pid");
    let _ = Command::new("/bin/kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .await;
    let out = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output()).await??;
    let _ = stop_tx.send(());
    assert!(
        out.status.success(),
        "F18 watch failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        sink_hits.load(Ordering::SeqCst),
        3,
        "must deliver gate once, m2 once, and retried m1 once with zero duplicate m2"
    );
    let grp_cur_after: Value = serde_json::from_str(&fs::read_to_string(
        env.hgy_home.join("watch-cursor.json.groups"),
    )?)?;
    assert_eq!(
        grp_cur_after["groups"][&grp_id]["last_msg_id"].as_str(),
        Some(m1_id.as_str()),
        "retried m1 must advance .groups last_msg_id cleanly to m1:\n{grp_cur_after}"
    );
    let above_after: Vec<&str> = grp_cur_after["groups"][&grp_id]["above_handled"]
        .as_array()
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert_eq!(
        above_after,
        vec![m2_id.as_str()],
        "m2 must stay recorded in .groups above_handled without duplication:\n{grp_cur_after}"
    );
    let dlq_raw = fs::read_to_string(env.hgy_home.join("watch-dlq.jsonl")).unwrap_or_default();
    assert!(dlq_raw.trim().is_empty(), "unexpected DLQ rows:\n{dlq_raw}");

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}
