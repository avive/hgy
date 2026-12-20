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

use bba_cli::hooks_config::{DEFAULT_WATCH_COALESCE_MS, MAX_WATCH_COALESCE_MS, parse_hooks_toml};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::{HpkePublicKey, PqHpkeBox};
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
use bba_proto::{
    ApiErrorBody, DEFAULT_RELAY_RETENTION_MS, DocKind, ErrorCode, GroundingKind, IdKind,
    PostPageDto, PostPageItemDto, PostViewDto, PublicRefDto, ReadTier, ReplyPolicy,
    SealedInboxItemDto, b64_encode, format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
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

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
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
        },
    }
}

async fn read_http_head_and_body(
    sock: &mut tokio::net::TcpStream,
    read_body: bool,
) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let body = if read_body {
        let content_len: usize = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let Ok(n) = sock.read(&mut tmp).await else {
                break;
            };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        buf[header_end..(header_end + content_len).min(buf.len())].to_vec()
    } else {
        Vec::new()
    };
    Some((head, body))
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
                let Some((_, body)) = read_http_head_and_body(&mut sock, true).await else {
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
                        let Some((head, _)) = read_http_head_and_body(&mut sock, false).await else {
                            return;
                        };
                        let req_target = head
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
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
        let output = Command::new(env!("CARGO_BIN_EXE_hgy"))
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
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await?;
        assert!(
            output.status.success(),
            "hgy {:?} failed: stderr={}",
            sub_args,
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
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
