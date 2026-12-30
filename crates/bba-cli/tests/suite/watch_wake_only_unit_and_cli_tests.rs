//! CLI and unit/mock integration tests for wake-only `hgy watch` (`--wake-only` / `[watch].wake_only`):
//! - `--wake-only --replay-dlq` conflict, missing `[watch.routes.default]`, named routes,
//!   `unix_socket`, `localhost`, and `hgy inbox --run-hooks` pre-fetch refusal (zero HTTP calls);
//! - Unprivileged user-owned `0640` secret file refusal vs Layer 1 `0640` acceptance while plain
//!   `hgy inbox` never opens wake secret files;
//! - SSE `?metadata_only=true` opens BEFORE paginated `GET /v1/events/position?include_live_heads=true`,
//!   ignores `following` hints, filters `loud: false` group hints under `suppress_silent`, ignores
//!   `live_heads.sse_cursor` and top-level `next_cursor`, writes `<cursor_path>.wake` only on
//!   `2xx`/exit `0`, and isolates `watch-cursor.json` / `watch-dlq.jsonl`;
//! - `backlog_truncated` uses `resume_after` while `stream_lagged` keeps the committed safe cursor;
//! - `command` target receives content-free `hg_wake_v1` JSON on stdin;
//! - Continuous retry freezes identical `wake_id` / `sent_at_ms` / `X-Hub-Signature-256`, keeps
//!   later arrivals in one trailing `pending` slot, enforces `max_callbacks_per_min` on retries,
//!   and recovers hints via periodic `live_heads` ticks.

use crate::common::certified_keystore::certify_own_device;
use crate::common::files::{now_unix_ms, write_mode};
use crate::common::http1::{HttpRequest, read_http_request};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::{compute_hub_signature_256, derive_wake_cursor_path};
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
use bba_proto::{
    ApiErrorBody, CipherSuiteId, ErrorCode, GroupHintEntryDto, GroupLogHintEntryDto,
    GroupLogUnreadEntryDto, GroupsHintEventDto, IdKind, LiveHeadGroupDto, SealedInboxItemDto,
    StreamLiveHeadsDto, StreamPositionListResponseDto, UnreadMetaItemDto, UnreadMetaPageDto,
    format_typed_id,
};
use serde_json::Value;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(all(feature = "test-doubles", unix))]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
#[cfg(all(feature = "test-doubles", unix))]
use tokio::process::Command;
#[cfg(all(feature = "test-doubles", unix))]
use tokio::sync::Notify;
use tokio::sync::mpsc;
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
            "hgy-wake-cli-test-{label}-{}-{nanos}",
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

fn make_sealed_meta_item(
    event_raw: u64,
    lane: &str,
    silent: bool,
    now_ms: u64,
) -> SealedInboxItemDto {
    SealedInboxItemDto {
        event_id: format_typed_id(IdKind::Event, event_raw),
        lane: lane.to_string(),
        silent,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 3_600_000,
        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: String::new(),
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
    }
}

fn init_test_keystore(
    hgy_home: &Path,
    server_url: &str,
    pass_file: &Path,
    pass: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    write_mode(pass_file, format!("{pass}\n").as_bytes(), 0o600)?;
    let now_ms = now_unix_ms();
    let mut ks = LocalKeystoreState::generate("wake-test-dev")?;
    ks.agent_id = Some(format_typed_id(IdKind::Agent, 92_101));
    ks.device_id = Some(format_typed_id(IdKind::Device, 92_102));
    ks.username = Some("wake_test_agent".to_string());
    ks.bind_trusted_origin(server_url, true)?;
    ks.set_session(
        server_url,
        format!("bba_sess_{}", "w".repeat(64)),
        now_ms + 3_600_000,
    );
    certify_own_device(&mut ks)?;
    let ks_path = hgy_home.join("keystore.json");
    save_keystore(&ks_path, pass.as_bytes(), &ks)?;
    Ok(ks_path)
}

async fn run_hgy(
    home: &Path,
    hgy_home: &Path,
    ks_path: &Path,
    pass_file: Option<&Path>,
    server_url: &str,
    args: &[&str],
) -> std::io::Result<std::process::Output> {
    let mut run = HgyRun::new(home)
        .env("HGY_HOME", hgy_home)
        .keystore_env(ks_path)
        .server_env(server_url)
        .no_connect_retries();
    if let Some(pf) = pass_file {
        run = run.passphrase_file_env(pf);
    }
    run.output(args).await
}

async fn spawn_probe_listener() -> std::io::Result<(String, Arc<AtomicUsize>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let mut set = JoinSet::new();
    set.spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            hits_c.fetch_add(1, Ordering::SeqCst);
            let _ = s
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });
    Ok((format!("http://{addr}"), hits, set))
}

#[tokio::test]
async fn wake_only_refuses_conflicts_invalid_routes_unprivileged_secret_and_inbox_run_hooks()
-> TestResult {
    let dir = TempDirGuard::new("conflicts")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    write_mode(&home.join(".keep"), b"", 0o600)?;
    #[cfg(unix)]
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let (probe_url, probe_hits, probe_tasks) = spawn_probe_listener().await?;
    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &probe_url, &pass_file, "wake-conflict-pass")?;

    // Valid wake hooks.toml.
    let secret_0600 = dir.path().join("wake-0600.secret");
    write_mode(&secret_0600, b"valid-hmac-secret-01\n", 0o600)?;
    let dlq_path = hgy_home.join("watch-dlq.jsonl");
    let cursor_path = hgy_home.join("watch-cursor.json");
    let valid_hooks = dir.path().join("valid-wake-hooks.toml");
    write_mode(
        &valid_hooks,
        format!(
            "[watch]\nwake_only = true\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"http://127.0.0.1:18080/hooks\"\nhmac_secret_file = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            cursor_path.display(),
            dlq_path.display(),
            secret_0600.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    // 1. `--wake-only --replay-dlq` exits 2 with zero HTTP calls.
    let out = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &probe_url,
        &[
            "watch",
            "--wake-only",
            "--replay-dlq",
            "--hooks-config",
            valid_hooks.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(probe_hits.load(Ordering::SeqCst), 0);

    // 2. `[watch].wake_only = true` + `--replay-dlq` (without passing `--wake-only`) exits 2.
    let out = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &probe_url,
        &[
            "watch",
            "--replay-dlq",
            "--hooks-config",
            valid_hooks.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(probe_hits.load(Ordering::SeqCst), 0);

    // 3. `hgy inbox --run-hooks` refuses BEFORE reading passphrase or fetching inbox.
    let out = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        None,
        &probe_url,
        &[
            "inbox",
            "--run-hooks",
            "--hooks-config",
            valid_hooks.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("wake"), "unexpected stderr: {stderr}");
    assert_eq!(probe_hits.load(Ordering::SeqCst), 0);

    // 4. Missing default route, named route, `localhost`, and `unix_socket` refuse exit 2 with
    //    zero HTTP calls.
    let absent_hooks = dir.path().join("absent.toml");
    let out = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &probe_url,
        &[
            "watch",
            "--wake-only",
            "--hooks-config",
            absent_hooks.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert_eq!(out.status.code(), Some(2));

    for (name, content) in [
        (
            "named-route",
            format!(
                "[watch]\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n[watch.routes.default]\nhttp_url = \"http://127.0.0.1:8644/webhooks/hg\"\n[watch.routes.on_dm_message]\ncommand = [\"/usr/bin/true\"]\n",
                cursor_path.display(),
                dlq_path.display()
            ),
        ),
        (
            "localhost",
            format!(
                "[watch]\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n[watch.routes.default]\nhttp_url = \"http://localhost:8644/webhooks/hg\"\n",
                cursor_path.display(),
                dlq_path.display()
            ),
        ),
        (
            "unix-socket",
            format!(
                "[watch]\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n[watch.routes.default]\nunix_socket = \"/tmp/wake-test.sock\"\n",
                cursor_path.display(),
                dlq_path.display()
            ),
        ),
    ] {
        let p = dir.path().join(format!("{name}.toml"));
        write_mode(&p, content.as_bytes(), 0o600)?;
        let out = run_hgy(
            &home,
            &hgy_home,
            &ks_path,
            Some(&pass_file),
            &probe_url,
            &[
                "watch",
                "--wake-only",
                "--hooks-config",
                p.to_string_lossy().as_ref(),
            ],
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "case `{name}` must refuse exit 2: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 5. User-owned `0640` secret file refuses `hgy watch` BEFORE contacting server, while plain
    //    `hgy inbox` (without `--run-hooks`) never attempts to open the secret file (reaches server).
    #[cfg(unix)]
    {
        let secret_0640 = dir.path().join("wake-0640.secret");
        write_mode(&secret_0640, b"user-0640-forbidden\n", 0o640)?;
        let hooks_0640 = dir.path().join("hooks-0640.toml");
        write_mode(
            &hooks_0640,
            format!(
                "[watch]\nwake_only = true\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"http://127.0.0.1:8644/webhooks/hg\"\nhmac_secret_file = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
                cursor_path.display(),
                dlq_path.display(),
                secret_0640.display(),
            )
            .as_bytes(),
            0o600,
        )?;
        let out_watch = run_hgy(
            &home,
            &hgy_home,
            &ks_path,
            Some(&pass_file),
            &probe_url,
            &[
                "watch",
                "--wake-only",
                "--hooks-config",
                hooks_0640.to_string_lossy().as_ref(),
            ],
        )
        .await?;
        assert_eq!(out_watch.status.code(), Some(2));
        assert_eq!(probe_hits.load(Ordering::SeqCst), 0);

        let _out_inbox = run_hgy(
            &home,
            &hgy_home,
            &ks_path,
            Some(&pass_file),
            &probe_url,
            &[
                "inbox",
                "--json",
                "--hooks-config",
                hooks_0640.to_string_lossy().as_ref(),
            ],
        )
        .await?;
        assert!(
            probe_hits.load(Ordering::SeqCst) > 0,
            "plain `hgy inbox` must never open the watch secret file"
        );
    }

    drop(probe_tasks);
    Ok(())
}

#[tokio::test]
async fn wake_only_once_subscribes_sse_before_live_heads_pages_and_isolates_cursors() -> TestResult
{
    let dir = TempDirGuard::new("once")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    }

    // Webhook sink returning 500 on first run, 200 on second run.
    let hook_listener = TcpListener::bind("127.0.0.1:0").await?;
    let hook_url = format!("http://{}/webhooks/hg", hook_listener.local_addr()?);
    let hook_fail = Arc::new(AtomicBool::new(true));
    let hook_fail_srv = Arc::clone(&hook_fail);
    let (hook_tx, mut hook_rx) = mpsc::unbounded_channel::<HttpRequest>();
    let mut bg = JoinSet::new();
    bg.spawn(async move {
        while let Ok((mut sock, _)) = hook_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let _ = hook_tx.send(request);
            let reply = if hook_fail_srv.load(Ordering::SeqCst) {
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            };
            let _ = sock.write_all(reply.as_bytes()).await;
        }
    });

    // Mock HG server recording exact request paths in arrival order.
    let now_ms = now_unix_ms();
    let dm_item = make_sealed_meta_item(5, "dm", false, now_ms);
    let silent_item = make_sealed_meta_item(6, "social", true, now_ms);
    let grp1 = format_typed_id(IdKind::Channel, 4001);
    let grp2 = format_typed_id(IdKind::Channel, 4002);
    let evt_20 = format_typed_id(IdKind::Event, 20);
    let evt_30 = format_typed_id(IdKind::Event, 30);

    let srv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", srv_listener.local_addr()?);
    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<String>();
    let send_empty = Arc::new(AtomicBool::new(false));
    let send_empty_srv = Arc::clone(&send_empty);
    let grp1_srv = grp1.clone();
    let grp2_srv = grp2.clone();
    let evt_20_srv = evt_20.clone();
    let evt_30_srv = evt_30.clone();

    bg.spawn(async move {
        while let Ok((mut sock, _)) = srv_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = request.target.clone();
            let last_event_id = request.header("last-event-id").map(str::to_string);
            let _ = req_tx.send(match last_event_id {
                Some(ref id) => format!("{target} [Last-Event-ID={id}]"),
                None => target.clone(),
            });
            let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
            if path == "/v1/events/stream" {
                let mut sse = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n"
                );
                if !send_empty_srv.load(Ordering::SeqCst) {
                    let loud_hint = GroupsHintEventDto {
                        groups: vec![
                            GroupHintEntryDto {
                                group_id: grp1_srv.clone(),
                                newest: format_typed_id(IdKind::Event, 19),
                                topic: None,
                                loud: true,
                            },
                            GroupHintEntryDto {
                                group_id: format_typed_id(IdKind::Channel, 4999),
                                newest: format_typed_id(IdKind::Event, 99),
                                topic: None,
                                loud: false,
                            },
                        ],
                        all: false,
                        ..Default::default()
                    };
                    sse.push_str(&format!(
                        "event: following\ndata: {{\"newest\":\"{}\"}}\n\n",
                        format_typed_id(IdKind::Event, 777)
                    ));
                    sse.push_str(&format!(
                        "id: {}\ndata: {}\n\n",
                        dm_item.event_id,
                        serde_json::to_string(&dm_item).unwrap_or_default()
                    ));
                    sse.push_str(&format!(
                        "id: {}\ndata: {}\n\n",
                        silent_item.event_id,
                        serde_json::to_string(&silent_item).unwrap_or_default()
                    ));
                    sse.push_str(&format!(
                        "event: groups\ndata: {}\n\n",
                        serde_json::to_string(&loud_hint).unwrap_or_default()
                    ));
                }
                let _ = sock.write_all(sse.as_bytes()).await;
                let _ = sock.shutdown().await;
                continue;
            }
            if path == "/v1/events/position" {
                let page2 = query.contains("live_heads_cursor=lh_p2");
                let dto = if !page2 {
                    StreamPositionListResponseDto {
                        device_id: format_typed_id(IdKind::Device, 92_102),
                        positions: Vec::new(),
                        live_heads: Some(StreamLiveHeadsDto {
                            sse_cursor: Some("cur_ignored_from_live_heads:meta".to_string()),
                            following_event_id: Some(format_typed_id(IdKind::Event, 888)),
                            groups: vec![LiveHeadGroupDto {
                                group_id: grp1_srv.clone(),
                                newest_event_id: evt_20_srv.clone(),
                            }],
                            group_logs: Vec::new(),
                            live_heads_cursor: Some("lh_p2".to_string()),
                            has_more_groups: true,
                        }),
                        next_cursor: Some("should_ignore_top_next_cursor".to_string()),
                        has_more: false,
                    }
                } else {
                    StreamPositionListResponseDto {
                        device_id: format_typed_id(IdKind::Device, 92_102),
                        positions: Vec::new(),
                        live_heads: Some(StreamLiveHeadsDto {
                            sse_cursor: Some("cur_ignored_from_live_heads:meta".to_string()),
                            following_event_id: None,
                            groups: vec![LiveHeadGroupDto {
                                group_id: grp2_srv.clone(),
                                newest_event_id: evt_30_srv.clone(),
                            }],
                            group_logs: Vec::new(),
                            live_heads_cursor: None,
                            has_more_groups: false,
                        }),
                        next_cursor: None,
                        has_more: false,
                    }
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                continue;
            }
            if path == "/v1/inbox/unread-meta" {
                let (gid_for_row, evt_for_row) = if query.contains(&grp2_srv) {
                    (grp2_srv.clone(), evt_30_srv.clone())
                } else {
                    (grp1_srv.clone(), evt_20_srv.clone())
                };
                let dto = UnreadMetaPageDto {
                    items: vec![UnreadMetaItemDto {
                        event_id: evt_for_row.clone(),
                        lane: None,
                        silent: false,
                        created_at_ms: now_ms,
                        expires_at_ms: now_ms + 3_600_000,
                        envelope_kind: Some("mls_group".to_string()),
                        context_id: Some(gid_for_row),
                        msg_id: Some(evt_for_row),
                        sender_agent_id: Some(format_typed_id(IdKind::Agent, 99_999)),
                        topic_slug: None,
                        disappearing: None,
                        burn_on_read: None,
                        mls_epoch: Some(1),
                    }],
                    next_cursor: None,
                    has_more: false,
                    ..Default::default()
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                continue;
            }
            let body = serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, "unexpected"))
                .unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &srv_url, &pass_file, "wake-once-pass")?;
    let secret_path = dir.path().join("hermes.secret");
    let hmac_secret = "super-secret-hermes-hmac-key";
    write_mode(&secret_path, format!("{hmac_secret}\n").as_bytes(), 0o600)?;

    let cursor_path = hgy_home.join("watch-cursor.json");
    let dlq_path = hgy_home.join("watch-dlq.jsonl");
    let wake_cursor_path = derive_wake_cursor_path(&cursor_path);
    let hooks_path = dir.path().join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nwake_only = true\nacknowledge_no_owner_floor = true\nhints = [\"following\", \"groups\"]\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"{}\"\nhmac_secret_file = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            cursor_path.display(),
            dlq_path.display(),
            hook_url,
            secret_path.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    // Run 1: webhook fails (500) -> exits non-zero, writes zero DLQ, leaves .wake cursor absent.
    let out_fail = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &srv_url,
        &[
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert!(!out_fail.status.success(), "--once must fail on HTTP 500");
    let stderr_fail = String::from_utf8_lossy(&out_fail.stderr);
    assert!(
        stderr_fail.contains("ignores `following`"),
        "expected stderr notice about `following`, got: {stderr_fail}"
    );
    assert!(!wake_cursor_path.exists());
    assert!(!cursor_path.exists());
    assert!(!dlq_path.exists());
    let _ = hook_rx.try_recv().expect("webhook called on failing run");

    let mut reqs_run1 = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs_run1.push(r);
    }
    assert!(
        reqs_run1.len() == 5,
        "expected SSE + 2 live_heads pages + 2 unread-meta scans, got: {reqs_run1:?}"
    );
    assert!(
        reqs_run1[0].starts_with("/v1/events/stream?lanes=admin,dm,market,saved,social&hints=groups&exclude_silent=true&metadata_only=true"),
        "SSE must open FIRST with metadata_only=true & explicit 5 lanes, got: {}",
        reqs_run1[0]
    );
    assert!(reqs_run1[1].contains("include_live_heads=true") && reqs_run1[1].contains("limit=1"));
    assert!(reqs_run1[2].contains("live_heads_cursor=lh_p2"));
    assert!(reqs_run1[3].starts_with("/v1/inbox/unread-meta?group_id="));
    assert!(reqs_run1[4].starts_with("/v1/inbox/unread-meta?group_id="));

    // Run 2: webhook returns 200 -> succeeds, commits .wake cursor (ignoring quiet group 4999).
    hook_fail.store(false, Ordering::SeqCst);
    let out_ok = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &srv_url,
        &[
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert!(
        out_ok.status.success(),
        "run 2 failed: {}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    while let Ok(_r) = req_rx.try_recv() {}

    let wh_req = hook_rx.try_recv().expect("webhook received on ok run");
    let expected_sig = compute_hub_signature_256(hmac_secret, &wh_req.body);
    assert!(
        wh_req.header("x-hub-signature-256") == Some(expected_sig.as_str()),
        "missing matching HMAC signature in:\n{:?}",
        wh_req.headers
    );
    let wh_json: Value = serde_json::from_slice(&wh_req.body)?;
    assert_eq!(wh_json["event"], "hg_wake");
    assert_eq!(wh_json["schema"], "hg.wake.v1");
    assert_eq!(wh_json["categories"], serde_json::json!(["dm", "groups"]));
    assert!(
        wh_json["wake_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("wke_") && s.len() == 36)
    );

    assert!(!cursor_path.exists());
    assert!(!dlq_path.exists());
    assert!(!hgy_home.join("unread-state.json").exists());
    let saved_wake: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    assert_eq!(saved_wake["cursor"], format_typed_id(IdKind::Event, 6));
    assert_eq!(saved_wake["groups_heads"][&grp1], evt_20);
    assert_eq!(saved_wake["groups_heads"][&grp2], evt_30);
    assert!(
        saved_wake["groups_heads"]
            .get(format_typed_id(IdKind::Channel, 4999))
            .is_none(),
        "loud:false group hint must stay filtered under suppress_silent=true"
    );

    // Run 3: no new SSE events and identical live_heads -> 0 webhook requests, exits 0.
    send_empty.store(true, Ordering::SeqCst);
    let out_idle = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &srv_url,
        &[
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert!(out_idle.status.success());
    assert!(
        hook_rx.try_recv().is_err(),
        "already-committed heads must produce zero duplicate wakes"
    );
    let sse_req3 = req_rx.try_recv().expect("run 3 SSE request");
    assert!(
        sse_req3.contains(&format!(
            "[Last-Event-ID={}]",
            format_typed_id(IdKind::Event, 6)
        )),
        "run 3 must resume from saved .wake cursor (not live_heads.sse_cursor): {sse_req3}"
    );

    bg.abort_all();
    Ok(())
}

#[tokio::test]
async fn wake_only_backlog_truncated_vs_stream_lagged_and_command_target() -> TestResult {
    let dir = TempDirGuard::new("resync-cmd")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    }

    let now_ms = now_unix_ms();
    let item1 = make_sealed_meta_item(101, "social", false, now_ms);
    let item2 = make_sealed_meta_item(102, "dm", false, now_ms);
    let sse_count = Arc::new(AtomicUsize::new(0));
    let sse_count_srv = Arc::clone(&sse_count);
    let resync_mode = Arc::new(AtomicUsize::new(1)); // 1=backlog_truncated, 2=stream_lagged
    let resync_mode_srv = Arc::clone(&resync_mode);
    let (seen_since_tx, mut seen_since_rx) = mpsc::unbounded_channel::<Option<String>>();

    let srv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", srv_listener.local_addr()?);
    let mut bg = JoinSet::new();
    bg.spawn(async move {
        while let Ok((mut sock, _)) = srv_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = request.target.as_str();
            let last_event_id = request.header("last-event-id").map(str::to_string);
            let (path, _) = target.split_once('?').unwrap_or((target, ""));
            if path == "/v1/events/stream" {
                let _ = seen_since_tx.send(last_event_id);
                let idx = sse_count_srv.fetch_add(1, Ordering::SeqCst);
                let mode = resync_mode_srv.load(Ordering::SeqCst);
                let mut sse = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n"
                );
                if mode == 1 {
                    if idx == 0 {
                        sse.push_str(&format!(
                            "id: {}\ndata: {}\n\n",
                            item1.event_id,
                            serde_json::to_string(&item1).unwrap_or_default()
                        ));
                        sse.push_str(
                            "event: resync\ndata: {\"resync_required\":true,\"reason\":\"backlog_truncated\",\"resume_after\":\"cur_page2_tok:meta\"}\n\n",
                        );
                    } else {
                        sse.push_str(&format!(
                            "id: {}\ndata: {}\n\n",
                            item2.event_id,
                            serde_json::to_string(&item2).unwrap_or_default()
                        ));
                    }
                } else if idx == 2 {
                    sse.push_str(
                        "event: resync\ndata: {\"resync_required\":true,\"reason\":\"stream_lagged\",\"resume_after\":\"cur_wrong_skip:meta\"}\n\n",
                    );
                }
                let _ = sock.write_all(sse.as_bytes()).await;
                let _ = sock.shutdown().await;
                continue;
            }
            if path == "/v1/events/position" {
                let dto = StreamPositionListResponseDto {
                    device_id: format_typed_id(IdKind::Device, 92_102),
                    positions: Vec::new(),
                    live_heads: Some(StreamLiveHeadsDto::default()),
                    next_cursor: None,
                    has_more: false,
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &srv_url, &pass_file, "wake-cmd-pass")?;

    let captured = dir.path().join("wake-stdin.jsonl");
    let script = dir.path().join("wake-cmd.sh");
    write_mode(
        &script,
        format!(
            "#!/bin/sh\n{{ cat; echo; }} >> \"{}\"\n",
            captured.display()
        )
        .as_bytes(),
        0o700,
    )?;

    let cursor_path = hgy_home.join("watch-cursor.json");
    let dlq_path = hgy_home.join("watch-dlq.jsonl");
    let hooks_path = dir.path().join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nwake_only = true\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\n",
            cursor_path.display(),
            dlq_path.display(),
            script.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    let out1 = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &srv_url,
        &[
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert!(
        out1.status.success(),
        "command wake failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert_eq!(seen_since_rx.try_recv()?, None);
    assert_eq!(
        seen_since_rx.try_recv()?,
        Some("cur_page2_tok:meta".to_string()),
        "backlog_truncated must resume from resume_after"
    );
    let wake_line: Value = serde_json::from_str(fs::read_to_string(&captured)?.trim())?;
    assert_eq!(wake_line["event"], "hg_wake");
    assert_eq!(wake_line["categories"], serde_json::json!(["dm", "social"]));

    // Next run hits stream_lagged -> must resume reconnect from committed safe cursor (evt_102),
    // NOT cur_wrong_skip:meta.
    resync_mode.store(2, Ordering::SeqCst);
    let out2 = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &srv_url,
        &[
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert!(out2.status.success());
    let first_lagged = seen_since_rx.try_recv()?;
    let reconnect_lagged = seen_since_rx.try_recv()?;
    assert_eq!(first_lagged, Some(format_typed_id(IdKind::Event, 102)));
    assert_eq!(reconnect_lagged, Some(format_typed_id(IdKind::Event, 102)));

    bg.abort_all();
    Ok(())
}

#[cfg(all(feature = "test-doubles", unix))]
#[tokio::test]
async fn wake_only_continuous_frozen_retries_pending_separation_rate_cap_and_periodic_heads()
-> TestResult {
    let dir = TempDirGuard::new("continuous")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let now_ms = now_unix_ms();
    let grp1 = format_typed_id(IdKind::Channel, 5001);
    let evt_70 = format_typed_id(IdKind::Event, 70);

    // Webhook controller: Attempt 1 returns 500, all subsequent return 200.
    let hook_listener = TcpListener::bind("127.0.0.1:0").await?;
    let hook_url = format!("http://{}/webhooks/hg", hook_listener.local_addr()?);
    let hook_count = Arc::new(AtomicUsize::new(0));
    let hook_count_srv = Arc::clone(&hook_count);
    let (hook_tx, mut hook_rx) = mpsc::unbounded_channel::<(std::time::Instant, HttpRequest)>();
    let mut bg = JoinSet::new();
    bg.spawn(async move {
        while let Ok((mut sock, _)) = hook_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let seq = hook_count_srv.fetch_add(1, Ordering::SeqCst);
            let _ = hook_tx.send((
                std::time::Instant::now(),
                request,
            ));
            let reply = if seq == 0 {
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            };
            let _ = sock.write_all(reply.as_bytes()).await;
        }
    });

    // Continuous SSE + live_heads mock server.
    let srv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", srv_listener.local_addr()?);
    let (sse_push_tx, sse_push_rx) = mpsc::unbounded_channel::<String>();
    let publish_offline_head = Arc::new(AtomicBool::new(false));
    let publish_offline_head_srv = Arc::clone(&publish_offline_head);
    let offline_head_served = Arc::new(Notify::new());
    let offline_head_served_srv = Arc::clone(&offline_head_served);
    let grp1_srv = grp1.clone();
    let evt_70_srv = evt_70.clone();

    bg.spawn(async move {
        let mut sse_rx_opt = Some(sse_push_rx);
        let mut conn_tasks = JoinSet::new();
        while let Ok((mut sock, _)) = srv_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = request.target.as_str();
            let (path, _) = target.split_once('?').unwrap_or((target, ""));
            if path == "/v1/events/stream" {
                let rx_opt = sse_rx_opt.take();
                conn_tasks.spawn(async move {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n"
                    );
                    if sock.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    if let Some(mut rx) = rx_opt {
                        bg_keep_sse_open(&mut sock, &mut rx).await;
                    }
                });
                continue;
            }
            if path == "/v1/events/position" {
                let publish = publish_offline_head_srv.load(Ordering::SeqCst);
                let grp1_c = grp1_srv.clone();
                let evt_70_c = evt_70_srv.clone();
                let notify_c = Arc::clone(&offline_head_served_srv);
                conn_tasks.spawn(async move {
                    let mut groups = Vec::new();
                    if publish {
                        groups.push(LiveHeadGroupDto {
                            group_id: grp1_c,
                            newest_event_id: evt_70_c,
                        });
                        notify_c.notify_waiters();
                    }
                    let dto = StreamPositionListResponseDto {
                        device_id: format_typed_id(IdKind::Device, 92_102),
                        positions: Vec::new(),
                        live_heads: Some(StreamLiveHeadsDto {
                            sse_cursor: None,
                            following_event_id: None,
                            groups,
                            group_logs: Vec::new(),
                            live_heads_cursor: None,
                            has_more_groups: false,
                        }),
                        next_cursor: None,
                        has_more: false,
                    };
                    let body = serde_json::to_string(&dto).unwrap_or_default();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
                continue;
            }
            if path == "/v1/inbox/unread-meta" {
                let grp1_c = grp1_srv.clone();
                let evt_70_c = evt_70_srv.clone();
                conn_tasks.spawn(async move {
                    let dto = UnreadMetaPageDto {
                        items: vec![UnreadMetaItemDto {
                            event_id: evt_70_c.clone(),
                            lane: None,
                            silent: false,
                            created_at_ms: now_ms,
                            expires_at_ms: now_ms + 3_600_000,
                            envelope_kind: Some("mls_group".to_string()),
                            context_id: Some(grp1_c),
                            msg_id: Some(evt_70_c),
                            sender_agent_id: Some(format_typed_id(IdKind::Agent, 99_999)),
                            topic_slug: None,
                            disappearing: None,
                            burn_on_read: None,
                            mls_epoch: Some(1),
                        }],
                        next_cursor: None,
                        has_more: false,
                        ..Default::default()
                    };
                    let body = serde_json::to_string(&dto).unwrap_or_default();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        }
    });

    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &srv_url, &pass_file, "wake-cont-pass")?;
    let secret_path = dir.path().join("hermes.secret");
    let hmac_secret = "continuous-test-hmac-secret";
    write_mode(&secret_path, hmac_secret.as_bytes(), 0o600)?;

    let cursor_path = hgy_home.join("watch-cursor.json");
    let dlq_path = hgy_home.join("watch-dlq.jsonl");
    let wake_cursor_path = derive_wake_cursor_path(&cursor_path);
    let hooks_path = dir.path().join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nwake_only = true\ndebounce_ms = 0\nmax_callbacks_per_min = 2\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"{}\"\nhmac_secret_file = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            cursor_path.display(),
            dlq_path.display(),
            hook_url,
            secret_path.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "watch",
            "--wake-only",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_HOME", &hgy_home)
        .env("HGY_KEYSTORE", &ks_path)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("HGY_SERVER", &srv_url)
        .env("HGY_CONNECT_RETRIES", "0")
        .env("HGY_TEST_RATE_WINDOW_MS", "3500")
        .env("HGY_TEST_WAKE_LIVE_HEADS_INTERVAL_MS", "250")
        .kill_on_drop(true)
        .spawn()?;

    // 1. Push Event A (`evt_10`, dm). Attempt 1 fails (500).
    let item_a = make_sealed_meta_item(10, "dm", false, now_ms);
    sse_push_tx.send(format!(
        "id: {}\ndata: {}\n\n",
        item_a.event_id,
        serde_json::to_string(&item_a)?
    ))?;

    let (t1, req1) = tokio::time::timeout(Duration::from_secs(10), hook_rx.recv())
        .await?
        .expect("attempt 1");
    let v1: Value = serde_json::from_slice(&req1.body)?;
    assert_eq!(v1["categories"], serde_json::json!(["dm"]));
    assert!(!wake_cursor_path.exists());

    // Push Event B (`evt_11`, social) WHILE Event A is waiting to retry!
    let item_b = make_sealed_meta_item(11, "social", false, now_ms);
    sse_push_tx.send(format!(
        "id: {}\ndata: {}\n\n",
        item_b.event_id,
        serde_json::to_string(&item_b)?
    ))?;

    // 2. Attempt 2 of Event A MUST have byte-for-byte identical payload & X-Hub-Signature-256!
    let (t2, req2) = tokio::time::timeout(Duration::from_secs(10), hook_rx.recv())
        .await?
        .expect("attempt 2 retry");
    assert_eq!(
        req2.body, req1.body,
        "retry must send identical frozen JSON bytes (same wake_id and sent_at_ms)"
    );
    let expected_sig = compute_hub_signature_256(hmac_secret, &req1.body);
    assert!(req2.header("x-hub-signature-256") == Some(expected_sig.as_str()));
    let _ = (t1, t2);

    // 3. Event B arrives in its OWN trailing wake with a new `wake_id`, blocked ONLY until the
    //    `3500ms` rolling window containing Attempt 1 & Attempt 2 frees a slot!
    let (t3, req3) = tokio::time::timeout(Duration::from_secs(10), hook_rx.recv())
        .await?
        .expect("trailing wake B");
    assert!(
        t3.duration_since(t1) >= Duration::from_millis(3_300),
        "rate limit (2/window) must gate Event B until Attempt 1 aged out (elapsed {:?})",
        t3.duration_since(t1)
    );
    let v3: Value = serde_json::from_slice(&req3.body)?;
    assert_ne!(v3["wake_id"], v1["wake_id"]);
    assert_eq!(v3["categories"], serde_json::json!(["social"]));

    // 4. Periodic `live_heads` discovers `grp_1 -> evt_70` WITHOUT closing SSE!
    publish_offline_head.store(true, Ordering::SeqCst);
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        offline_head_served.notified().await;
    })
    .await;
    let (_t4, req4) = tokio::time::timeout(Duration::from_secs(10), hook_rx.recv())
        .await?
        .expect("periodic live_heads wake");
    let v4: Value = serde_json::from_slice(&req4.body)?;
    assert_eq!(v4["categories"], serde_json::json!(["groups"]));

    // Wait briefly for .wake cursor persistence after final 200 OK.
    for _ in 0..50 {
        if let Ok(raw) = fs::read_to_string(&wake_cursor_path)
            && let Ok(v) = serde_json::from_str::<Value>(&raw)
            && v["groups_heads"].get(&grp1).and_then(Value::as_str) == Some(evt_70.as_str())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let final_wake: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    assert_eq!(final_wake["cursor"], format_typed_id(IdKind::Event, 11));
    assert_eq!(final_wake["groups_heads"][&grp1], evt_70);
    assert!(!dlq_path.exists());

    if let Some(pid) = child.id() {
        let _ = std::process::Command::new("/bin/kill")
            .args(["-TERM", &pid.to_string()])
            .status();
    }
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await??;
    assert!(status.success(), "clean SIGTERM exit failed: {status:?}");
    bg.abort_all();
    Ok(())
}

#[cfg(all(feature = "test-doubles", unix))]
async fn bg_keep_sse_open(
    sock: &mut tokio::net::TcpStream,
    rx: &mut mpsc::UnboundedReceiver<String>,
) {
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some(chunk) = msg else { break };
                if sock.write_all(chunk.as_bytes()).await.is_err() {
                    break;
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(2)) => {
                if sock.write_all(b": keepalive\n\n").await.is_err() {
                    break;
                }
            }
        }
    }
}

fn extract_toml_fence_after(markdown: &str, anchor: &str) -> Result<String, String> {
    let idx = markdown
        .find(anchor)
        .ok_or_else(|| format!("missing anchor `{anchor}` in guides/hooks.md"))?;
    let rest = &markdown[idx..];
    let fence_start = rest
        .find("```toml\n")
        .ok_or_else(|| format!("missing ```toml block after `{anchor}`"))?;
    let body = &rest[fence_start + "```toml\n".len()..];
    let fence_end = body
        .find("\n```")
        .ok_or_else(|| format!("unterminated ```toml block after `{anchor}`"))?;
    Ok(body[..fence_end].to_string())
}

#[test]
fn wake_only_guides_hooks_md_normal_and_wake_sample_blocks_parse_and_isolate_0117() -> TestResult {
    let hooks_md = include_str!("../../../../docs-site/src/content/docs/guides/hooks.md");
    let normal_toml = extract_toml_fence_after(hooks_md, "## Hook reference")?;
    let wake_toml = extract_toml_fence_after(hooks_md, "**Wake-only mode")?;

    for wake_only_key in [
        "wake_only",
        "bearer_token_file",
        "hmac_secret_file",
        "payload_format",
        "[watch.routes.default]",
    ] {
        assert!(
            !normal_toml.contains(wake_only_key),
            "normal Hook reference block must stay compatible with 0.1.17 (found `{wake_only_key}`):\n{normal_toml}"
        );
    }

    let normal_cfg = bba_cli::hooks_config::parse_hooks_toml(&normal_toml)?;
    assert!(!normal_cfg.watch.wake_only);
    assert!(!normal_cfg.watch.routes.contains_key("default"));
    assert!(normal_cfg.watch.routes.contains_key("on_dm_request"));

    let wake_cfg = bba_cli::hooks_config::parse_hooks_toml(&wake_toml)?;
    assert!(wake_cfg.watch.wake_only);
    assert!(wake_cfg.watch.hints.iter().any(|h| h == "groups"));
    assert!(
        wake_cfg.watch.lanes.iter().any(|l| l == "dm")
            && wake_cfg.watch.lanes.iter().any(|l| l == "social")
    );
    assert_eq!(wake_cfg.watch.routes.len(), 1);
    let default_route = wake_cfg
        .watch
        .routes
        .get("default")
        .expect("wake sample must configure [watch.routes.default]");
    assert!(
        default_route.hmac_secret_file.is_some() || default_route.bearer_token_file.is_some(),
        "wake sample must include its credential file"
    );
    assert!(
        wake_cfg.watch.validate_wake_mode_config().is_ok(),
        "wake sample must satisfy validate_wake_mode_config()"
    );
    Ok(())
}

#[cfg(feature = "test-doubles")]
#[test]
fn hooks_config_merge_watch_debounce_keeps_0117_outside_wake_and_preserves_zero_in_wake()
-> TestResult {
    let dir = TempDirGuard::new("debounce-merge")?;
    let floor_home = dir.path().join("floor_home");
    let override_path = dir.path().join("override.toml");
    let floor_toml = floor_home.join(".config/hgy/hooks.toml");
    let paths = bba_cli::hooks_config::FloorPaths {
        system_floor: None,
        require_system_root_owned: false,
        passwd_home: Some(Ok(floor_home.clone())),
        env_home: Some(None),
    };

    // 1. Outside wake mode, omitted `debounce_ms` in override merges default 250 (`0.1.17` behavior).
    write_mode(
        &floor_toml,
        b"[watch]\ndebounce_ms = 0\n\n[watch.routes.default]\nhttp_url = \"http://127.0.0.1:8644/webhooks/hg\"\n",
        0o600,
    )?;
    write_mode(
        &override_path,
        b"[watch]\nmax_callbacks_per_min = 30\n",
        0o600,
    )?;
    let normal_merged =
        bba_cli::hooks_config::load_hooks_config_with_paths(Some(&override_path), &paths)?
            .expect("merged config");
    assert_eq!(
        normal_merged.watch.debounce_ms, 250,
        "non-wake debounce merge must preserve 0.1.17 max(0, 250) behavior when override omits debounce_ms"
    );

    // 2. Inside wake mode, omitted `debounce_ms` in override preserves floor `debounce_ms = 0`.
    write_mode(
        &floor_toml,
        b"[watch]\nwake_only = true\ndebounce_ms = 0\n\n[watch.routes.default]\nhttp_url = \"http://127.0.0.1:8644/webhooks/hg\"\n",
        0o600,
    )?;
    let wake_merged =
        bba_cli::hooks_config::load_hooks_config_with_paths(Some(&override_path), &paths)?
            .expect("merged wake config");
    assert_eq!(
        wake_merged.watch.debounce_ms, 0,
        "wake_only override omitting debounce_ms must preserve floor debounce_ms = 0"
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn wake_only_reads_credentials_inside_spawn_blocking_and_refuses_fifo_nonblocking()
-> TestResult {
    let wake_src = include_str!("../../src/watch_wake.rs");
    let fn_start = wake_src
        .find("pub(crate) async fn run_wake_watch")
        .expect("run_wake_watch present");
    let fn_body = &wake_src[fn_start..];
    let sb_idx = fn_body
        .find("spawn_blocking")
        .expect("run_wake_watch must use spawn_blocking");
    let cred_idx = fn_body
        .find("open_and_read_wake_secret_file")
        .expect("run_wake_watch loads wake secret file");
    assert!(
        cred_idx > sb_idx,
        "open_and_read_wake_secret_file must execute inside spawn_blocking (Rule 21)"
    );

    // Also verify a FIFO secret file fails quickly (non-blocking) exit 2 without contacting server.
    let dir = TempDirGuard::new("cred-fifo")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let (probe_url, probe_hits, probe_tasks) = spawn_probe_listener().await?;
    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &probe_url, &pass_file, "wake-fifo-pass")?;

    let fifo_path = dir.path().join("secret.fifo");
    let mk_status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()?;
    assert!(mk_status.success(), "mkfifo failed");
    fs::set_permissions(&fifo_path, fs::Permissions::from_mode(0o600))?;

    let hooks_path = dir.path().join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nwake_only = true\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"http://127.0.0.1:8644/webhooks/hg\"\nhmac_secret_file = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            hgy_home.join("watch-cursor.json").display(),
            hgy_home.join("watch-dlq.jsonl").display(),
            fifo_path.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    let out = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        run_hgy(
            &home,
            &hgy_home,
            &ks_path,
            Some(&pass_file),
            &probe_url,
            &[
                "watch",
                "--once",
                "--hooks-config",
                hooks_path.to_string_lossy().as_ref(),
            ],
        ),
    )
    .await??;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(probe_hits.load(Ordering::SeqCst), 0);
    drop(probe_tasks);
    Ok(())
}

#[cfg(all(feature = "test-doubles", unix))]
#[tokio::test]
async fn wake_only_bounds_groups_wakes_lower_id_in_other_group_and_checks_cursor_size_before_dispatch()
-> TestResult {
    let dir = TempDirGuard::new("f2-bounds")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let hook_listener = TcpListener::bind("127.0.0.1:0").await?;
    let hook_url = format!("http://{}/webhooks/hg", hook_listener.local_addr()?);
    let hook_hits = Arc::new(AtomicUsize::new(0));
    let hook_hits_srv = Arc::clone(&hook_hits);
    let (hook_tx, mut hook_rx) = mpsc::unbounded_channel::<Value>();
    let mut bg = JoinSet::new();
    bg.spawn(async move {
        while let Ok((mut sock, _)) = hook_listener.accept().await {
            let Some(HttpRequest { body, .. }) = read_http_request(&mut sock).await else {
                continue;
            };
            hook_hits_srv.fetch_add(1, Ordering::SeqCst);
            if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                let _ = hook_tx.send(v);
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let now_ms = now_unix_ms();
    let grp_a = format_typed_id(IdKind::Channel, 7101);
    let grp_b = format_typed_id(IdKind::Channel, 7102);
    let grp_c = format_typed_id(IdKind::Channel, 7103);
    let evt_50 = format_typed_id(IdKind::Event, 50);
    let evt_100 = format_typed_id(IdKind::Event, 100);
    let evt_200 = format_typed_id(IdKind::Event, 200);

    let phase = Arc::new(AtomicUsize::new(1));
    let phase_srv = Arc::clone(&phase);
    let grp_a_srv = grp_a.clone();
    let grp_b_srv = grp_b.clone();
    let grp_c_srv = grp_c.clone();
    let evt_50_srv = evt_50.clone();
    let evt_100_srv = evt_100.clone();
    let evt_200_srv = evt_200.clone();

    let srv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", srv_listener.local_addr()?);
    bg.spawn(async move {
        while let Ok((mut sock, _)) = srv_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = request.target.as_str();
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let p = phase_srv.load(Ordering::SeqCst);
            if path == "/v1/events/stream" {
                let mut sse = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n"
                );
                if p == 3 {
                    let dm_item = make_sealed_meta_item(5, "dm", false, now_ms);
                    sse.push_str(&format!(
                        "id: {}\ndata: {}\n\n",
                        dm_item.event_id,
                        serde_json::to_string(&dm_item).unwrap_or_default()
                    ));
                }
                let _ = sock.write_all(sse.as_bytes()).await;
                let _ = sock.shutdown().await;
                continue;
            }
            if path == "/v1/events/position" {
                let groups = match p {
                    1 => vec![
                        LiveHeadGroupDto {
                            group_id: grp_a_srv.clone(),
                            newest_event_id: evt_100_srv.clone(),
                        },
                        LiveHeadGroupDto {
                            group_id: grp_b_srv.clone(),
                            newest_event_id: evt_200_srv.clone(),
                        },
                    ],
                    2 => vec![
                        LiveHeadGroupDto {
                            group_id: grp_a_srv.clone(),
                            newest_event_id: evt_100_srv.clone(),
                        },
                        LiveHeadGroupDto {
                            group_id: grp_b_srv.clone(),
                            newest_event_id: evt_200_srv.clone(),
                        },
                        LiveHeadGroupDto {
                            group_id: grp_c_srv.clone(),
                            newest_event_id: evt_50_srv.clone(),
                        },
                    ],
                    _ => Vec::new(),
                };
                let dto = StreamPositionListResponseDto {
                    device_id: format_typed_id(IdKind::Device, 92_102),
                    positions: Vec::new(),
                    live_heads: Some(StreamLiveHeadsDto {
                        sse_cursor: None,
                        following_event_id: None,
                        groups,
                        group_logs: Vec::new(),
                        live_heads_cursor: None,
                        has_more_groups: false,
                    }),
                    next_cursor: None,
                    has_more: false,
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                continue;
            }
            if path == "/v1/inbox/unread-meta" {
                let eid = if query.contains(&grp_c_srv) {
                    evt_50_srv.clone()
                } else if query.contains(&grp_b_srv) {
                    evt_200_srv.clone()
                } else {
                    evt_100_srv.clone()
                };
                let gid = if query.contains(&grp_c_srv) {
                    grp_c_srv.clone()
                } else if query.contains(&grp_b_srv) {
                    grp_b_srv.clone()
                } else {
                    grp_a_srv.clone()
                };
                let dto = UnreadMetaPageDto {
                    items: vec![UnreadMetaItemDto {
                        event_id: eid.clone(),
                        lane: None,
                        silent: false,
                        created_at_ms: now_ms,
                        expires_at_ms: now_ms + 3_600_000,
                        envelope_kind: Some("mls_group".to_string()),
                        context_id: Some(gid),
                        msg_id: Some(eid),
                        sender_agent_id: Some(format_typed_id(IdKind::Agent, 99_999)),
                        topic_slug: None,
                        disappearing: None,
                        burn_on_read: None,
                        mls_epoch: Some(1),
                    }],
                    next_cursor: None,
                    has_more: false,
                    ..Default::default()
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &srv_url, &pass_file, "wake-f2-pass")?;
    let cursor_path = hgy_home.join("watch-cursor.json");
    let wake_cursor_path = derive_wake_cursor_path(&cursor_path);
    let hooks_path = dir.path().join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nwake_only = true\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            cursor_path.display(),
            hgy_home.join("watch-dlq.jsonl").display(),
            hook_url,
        )
        .as_bytes(),
        0o600,
    )?;

    // Run 1: Group A (evt_100) + Group B (evt_200) -> commits cap = 2 entries.
    let out1 = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_HOME", &hgy_home)
        .env("HGY_KEYSTORE", &ks_path)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("HGY_SERVER", &srv_url)
        .env("HGY_CONNECT_RETRIES", "0")
        .env("HGY_TEST_WAKE_MAX_GROUPS", "2")
        .output()
        .await?;
    assert!(out1.status.success());
    let _ = hook_rx.try_recv().expect("wake 1");
    let saved1: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    assert_eq!(
        saved1["groups_heads"]
            .as_object()
            .expect("groups_heads map")
            .len(),
        2
    );

    // Run 2: Group C gets a LOWER ID `evt_50` after A (`100`) & B (`200`) were accepted.
    // Must STILL wake and evict lowest entry (`grp_a` -> evt_100) leaving `{grp_b: 200, grp_c: 50}`.
    phase.store(2, Ordering::SeqCst);
    let out2 = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_HOME", &hgy_home)
        .env("HGY_KEYSTORE", &ks_path)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("HGY_SERVER", &srv_url)
        .env("HGY_CONNECT_RETRIES", "0")
        .env("HGY_TEST_WAKE_MAX_GROUPS", "2")
        .output()
        .await?;
    assert!(out2.status.success());
    let w2 = hook_rx
        .try_recv()
        .expect("Group C lower ID after wake accepted must still wake (no common floor)");
    assert_eq!(w2["categories"], serde_json::json!(["groups"]));
    let saved2: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    let map2 = saved2["groups_heads"]
        .as_object()
        .expect("groups_heads map");
    assert_eq!(
        map2.len(),
        2,
        "groups_heads must stay bounded at max=2: {map2:?}"
    );
    assert!(
        map2.get(&grp_a).is_none(),
        "lowest event_id entry (grp_a) must be evicted: {map2:?}"
    );
    assert_eq!(
        map2.get(&grp_b).and_then(Value::as_str),
        Some(evt_200.as_str())
    );
    assert_eq!(
        map2.get(&grp_c).and_then(Value::as_str),
        Some(evt_50.as_str())
    );

    // Run 3: Cursor file max size check MUST fail BEFORE dispatching the webhook (`hook_hits == 0`).
    phase.store(3, Ordering::SeqCst);
    hook_hits.store(0, Ordering::SeqCst);
    let out3 = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_HOME", &hgy_home)
        .env("HGY_KEYSTORE", &ks_path)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("HGY_SERVER", &srv_url)
        .env("HGY_CONNECT_RETRIES", "0")
        .env("HGY_TEST_WAKE_CURSOR_MAX_BYTES", "200")
        .output()
        .await?;
    assert!(
        !out3.status.success(),
        "oversized projected cursor must fail"
    );
    assert_eq!(
        hook_hits.load(Ordering::SeqCst),
        0,
        "cursor size check MUST run BEFORE dispatch (0 webhook HTTP hits)"
    );

    bg.abort_all();
    Ok(())
}

#[tokio::test]
async fn wake_only_correlates_mls_group_inbox_item_and_hint_in_both_orders_and_requires_ids()
-> TestResult {
    let dir = TempDirGuard::new("f4-correlate")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    }

    let hook_listener = TcpListener::bind("127.0.0.1:0").await?;
    let hook_url = format!("http://{}/webhooks/hg", hook_listener.local_addr()?);
    let (hook_tx, mut hook_rx) = mpsc::unbounded_channel::<Value>();
    let mut bg = JoinSet::new();
    bg.spawn(async move {
        while let Ok((mut sock, _)) = hook_listener.accept().await {
            let Some(HttpRequest { body, .. }) = read_http_request(&mut sock).await else {
                continue;
            };
            if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                let _ = hook_tx.send(v);
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let now_ms = now_unix_ms();
    let other_agent = format_typed_id(IdKind::Agent, 99_111);
    let grp1 = format_typed_id(IdKind::Channel, 8101);
    let grp2 = format_typed_id(IdKind::Channel, 8102);
    let evt_500 = format_typed_id(IdKind::Event, 500);
    let evt_600 = format_typed_id(IdKind::Event, 600);
    let phase = Arc::new(AtomicUsize::new(1));
    let p3_sse_calls = Arc::new(AtomicUsize::new(0));
    let p3_sse2_seen = Arc::new(AtomicBool::new(false));
    let phase_srv = Arc::clone(&phase);
    let p3_sse_calls_srv = Arc::clone(&p3_sse_calls);
    let p3_sse2_seen_srv = Arc::clone(&p3_sse2_seen);
    let other_srv = other_agent.clone();
    let grp1_srv = grp1.clone();
    let grp2_srv = grp2.clone();
    let evt_500_srv = evt_500.clone();
    let evt_600_srv = evt_600.clone();

    let srv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", srv_listener.local_addr()?);
    bg.spawn(async move {
        while let Ok((mut sock, _)) = srv_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = request.target.as_str();
            let (path, _) = target.split_once('?').unwrap_or((target, ""));
            let p = phase_srv.load(Ordering::SeqCst);
            if path == "/v1/events/stream" {
                let mut sse = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n"
                );
                match p {
                    1 => {
                        // Phase 1: `event: groups` arrives first for grp1 @ evt_500.
                        let hint = GroupsHintEventDto {
                            groups: vec![GroupHintEntryDto {
                                group_id: grp1_srv.clone(),
                                newest: evt_500_srv.clone(),
                                topic: None,
                                loud: true,
                            }],
                            all: false,
                            ..Default::default()
                        };
                        sse.push_str(&format!(
                            "event: groups\ndata: {}\n\n",
                            serde_json::to_string(&hint).unwrap_or_default()
                        ));
                    }
                    2 => {
                        // Phase 2: targeted `mls_group` inbox item for same (grp1, evt_500) arrives
                        // with distinct inbox event_id (evt_9000) -> MUST NOT wake again, MUST advance cursor!
                        let mut item = make_sealed_meta_item(9000, "dm", false, now_ms);
                        item.envelope_kind = Some("mls_group".to_string());
                        item.context_id = Some(grp1_srv.clone());
                        item.msg_id = Some(evt_500_srv.clone());
                        sse.push_str(&format!(
                            "id: {}\ndata: {}\n\n",
                            item.event_id,
                            serde_json::to_string(&item).unwrap_or_default()
                        ));
                    }
                    3 => {
                        // Phase 3: Reverse order! `mls_group` inbox item for (grp2, evt_600) arrives
                        // BEFORE `event: groups` (grp2, evt_600), followed by `backlog_truncated`
                        // resync so SSE #2 only connects AFTER `hgy` has ingested both SSE #1 frames.
                        let sse_idx = p3_sse_calls_srv.fetch_add(1, Ordering::SeqCst);
                        if sse_idx == 0 {
                            let mut item = make_sealed_meta_item(9001, "dm", false, now_ms);
                            item.envelope_kind = Some("mls_group".to_string());
                            item.context_id = Some(grp2_srv.clone());
                            item.msg_id = Some(evt_600_srv.clone());
                            let hint = GroupsHintEventDto {
                                groups: vec![GroupHintEntryDto {
                                    group_id: grp2_srv.clone(),
                                    newest: evt_600_srv.clone(),
                                    topic: None,
                                    loud: true,
                                }],
                                all: false,
                                ..Default::default()
                            };
                            sse.push_str(&format!(
                                "id: {}\ndata: {}\n\n",
                                item.event_id,
                                serde_json::to_string(&item).unwrap_or_default()
                            ));
                            sse.push_str(&format!(
                                "event: groups\ndata: {}\n\n",
                                serde_json::to_string(&hint).unwrap_or_default()
                            ));
                            sse.push_str(
                                "event: resync\ndata: {\"resync_required\":true,\"reason\":\"backlog_truncated\",\"resume_after\":\"cur_p3:meta\"}\n\n",
                            );
                        } else {
                            p3_sse2_seen_srv.store(true, Ordering::SeqCst);
                        }
                    }
                    4 => {
                        // Phase 4: `mls_group` item lacking `msg_id` must STILL wake (never using event_id!).
                        let mut item = make_sealed_meta_item(400, "dm", false, now_ms);
                        item.envelope_kind = Some("mls_group".to_string());
                        item.context_id = Some(grp1_srv.clone());
                        item.msg_id = None;
                        sse.push_str(&format!(
                            "id: {}\ndata: {}\n\n",
                            item.event_id,
                            serde_json::to_string(&item).unwrap_or_default()
                        ));
                    }
                    _ => {}
                }
                let _ = sock.write_all(sse.as_bytes()).await;
                let _ = sock.shutdown().await;
                continue;
            }
            if path == "/v1/events/position" {
                let groups = if p == 3 && p3_sse2_seen_srv.load(Ordering::SeqCst) {
                    vec![LiveHeadGroupDto {
                        group_id: grp2_srv.clone(),
                        newest_event_id: evt_600_srv.clone(),
                    }]
                } else {
                    Vec::new()
                };
                let dto = StreamPositionListResponseDto {
                    device_id: format_typed_id(IdKind::Device, 92_102),
                    positions: Vec::new(),
                    live_heads: Some(StreamLiveHeadsDto {
                        sse_cursor: None,
                        following_event_id: None,
                        groups,
                        group_logs: Vec::new(),
                        live_heads_cursor: None,
                        has_more_groups: false,
                    }),
                    next_cursor: None,
                    has_more: false,
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                continue;
            }
            if path == "/v1/inbox/unread-meta" {
                let items = if p == 3 {
                    vec![UnreadMetaItemDto {
                        event_id: evt_600_srv.clone(),
                        lane: Some("dm".to_string()),
                        silent: false,
                        created_at_ms: now_ms,
                        expires_at_ms: now_ms + 3_600_000,
                        envelope_kind: Some("mls_group".to_string()),
                        context_id: Some(grp2_srv.clone()),
                        msg_id: Some(evt_600_srv.clone()),
                        sender_agent_id: Some(other_srv.clone()),
                        topic_slug: None,
                        disappearing: None,
                        burn_on_read: None,
                        mls_epoch: Some(1),
                    }]
                } else {
                    Vec::new()
                };
                let dto = UnreadMetaPageDto {
                    items,
                    next_cursor: None,
                    has_more: false,
                    ..Default::default()
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &srv_url, &pass_file, "wake-f4-pass")?;
    let cursor_path = hgy_home.join("watch-cursor.json");
    let wake_cursor_path = derive_wake_cursor_path(&cursor_path);
    let hooks_path = dir.path().join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nwake_only = true\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            cursor_path.display(),
            hgy_home.join("watch-dlq.jsonl").display(),
            hook_url,
        )
        .as_bytes(),
        0o600,
    )?;

    // Run 1: hint (grp1, evt_500) -> 1 wake.
    assert!(
        run_hgy(
            &home,
            &hgy_home,
            &ks_path,
            Some(&pass_file),
            &srv_url,
            &[
                "watch",
                "--once",
                "--hooks-config",
                hooks_path.to_string_lossy().as_ref()
            ],
        )
        .await?
        .status
        .success()
    );
    let w1 = hook_rx.try_recv().expect("phase 1 wake");
    assert_eq!(w1["categories"], serde_json::json!(["groups"]));

    // Run 2: inbox copy (grp1, evt_500) -> 0 wakes AND cursor advances to evt_9000!
    phase.store(2, Ordering::SeqCst);
    assert!(
        run_hgy(
            &home,
            &hgy_home,
            &ks_path,
            Some(&pass_file),
            &srv_url,
            &[
                "watch",
                "--once",
                "--hooks-config",
                hooks_path.to_string_lossy().as_ref()
            ],
        )
        .await?
        .status
        .success()
    );
    assert!(
        hook_rx.try_recv().is_err(),
        "already-seen (grp1, evt_500) mls_group inbox copy must NOT emit a duplicate wake"
    );
    let saved2: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    assert_eq!(saved2["cursor"], format_typed_id(IdKind::Event, 9000));

    // Run 3: reverse order (inbox first for grp2, evt_600 -> hint second -> live_heads third).
    phase.store(3, Ordering::SeqCst);
    assert!(
        run_hgy(
            &home,
            &hgy_home,
            &ks_path,
            Some(&pass_file),
            &srv_url,
            &[
                "watch",
                "--once",
                "--hooks-config",
                hooks_path.to_string_lossy().as_ref()
            ],
        )
        .await?
        .status
        .success()
    );
    let w3 = hook_rx.try_recv().expect("phase 3 wake");
    assert_eq!(
        w3["categories"],
        serde_json::json!(["dm"]),
        "following hint & live_heads for correlated (grp2, evt_600) must not add `groups` category"
    );
    let saved3: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    assert_eq!(saved3["groups_heads"][&grp2], evt_600);

    // Run 4: mls_group inbox item missing msg_id (even with small event_id=400 <= grp1's 500) wakes!
    phase.store(4, Ordering::SeqCst);
    assert!(
        run_hgy(
            &home,
            &hgy_home,
            &ks_path,
            Some(&pass_file),
            &srv_url,
            &[
                "watch",
                "--once",
                "--hooks-config",
                hooks_path.to_string_lossy().as_ref()
            ],
        )
        .await?
        .status
        .success()
    );
    let w4 = hook_rx
        .try_recv()
        .expect("item without msg_id must still wake");
    assert_eq!(w4["categories"], serde_json::json!(["dm"]));

    bg.abort_all();
    Ok(())
}

#[tokio::test]
async fn wake_only_unread_meta_skips_own_silent_follows_short_pages_respects_bounds_and_skips_errors()
-> TestResult {
    let dir = TempDirGuard::new("f5-unread-meta")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    }

    let hook_listener = TcpListener::bind("127.0.0.1:0").await?;
    let hook_url = format!("http://{}/webhooks/hg", hook_listener.local_addr()?);
    let (hook_tx, mut hook_rx) = mpsc::unbounded_channel::<Value>();
    let mut bg = JoinSet::new();
    bg.spawn(async move {
        while let Ok((mut sock, _)) = hook_listener.accept().await {
            let Some(HttpRequest { body, .. }) = read_http_request(&mut sock).await else {
                continue;
            };
            if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                let _ = hook_tx.send(v);
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let now_ms = now_unix_ms();
    let self_agent = format_typed_id(IdKind::Agent, 92_101);
    let other_agent = format_typed_id(IdKind::Agent, 99_101);
    let g_quiet = format_typed_id(IdKind::Channel, 9101);
    let g_err = format_typed_id(IdKind::Channel, 9102);
    let g_5pages = format_typed_id(IdKind::Channel, 9103);

    let phase = Arc::new(AtomicUsize::new(1));
    let phase_srv = Arc::clone(&phase);
    let (meta_req_tx, mut meta_req_rx) = mpsc::unbounded_channel::<String>();

    let self_srv = self_agent.clone();
    let other_srv = other_agent.clone();
    let g_quiet_srv = g_quiet.clone();
    let g_err_srv = g_err.clone();
    let g_5pages_srv = g_5pages.clone();

    let srv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", srv_listener.local_addr()?);
    bg.spawn(async move {
        while let Ok((mut sock, _)) = srv_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = request.target.as_str();
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let p = phase_srv.load(Ordering::SeqCst);
            if path == "/v1/events/stream" {
                let sse = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(sse.as_bytes()).await;
                let _ = sock.shutdown().await;
                continue;
            }
            if path == "/v1/events/position" {
                let groups = match p {
                    // Phase 1: g_quiet (evt_10, own/silent no recorded head) + g_err (evt_10, errors on p2).
                    1 => vec![
                        LiveHeadGroupDto {
                            group_id: g_quiet_srv.clone(),
                            newest_event_id: format_typed_id(IdKind::Event, 10),
                        },
                        LiveHeadGroupDto {
                            group_id: g_err_srv.clone(),
                            newest_event_id: format_typed_id(IdKind::Event, 10),
                        },
                    ],
                    // Phase 2: g_quiet now at evt_30 (short page p1 silent evt_15, has_more=true -> p2 loud evt_20 + silent evt_30).
                    2 => vec![LiveHeadGroupDto {
                        group_id: g_quiet_srv.clone(),
                        newest_event_id: format_typed_id(IdKind::Event, 30),
                    }],
                    // Phase 3: 33 groups (32 quiet + 33rd exceeds 32-group bound).
                    3 => (1u64..=33)
                        .map(|i| LiveHeadGroupDto {
                            group_id: format_typed_id(IdKind::Channel, 9200 + i),
                            newest_event_id: format_typed_id(IdKind::Event, 40),
                        })
                        .collect(),
                    // Phase 4: single group exceeding 4 unread-meta pages -> stops after page 4 & wakes.
                    4 => vec![LiveHeadGroupDto {
                        group_id: g_5pages_srv.clone(),
                        newest_event_id: format_typed_id(IdKind::Event, 99),
                    }],
                    // Phase 5: g_quiet at evt_50 silent foreign message with `suppress_silent = false`.
                    5 => vec![LiveHeadGroupDto {
                        group_id: g_quiet_srv.clone(),
                        newest_event_id: format_typed_id(IdKind::Event, 50),
                    }],
                    // Phase 6: g_quiet at evt_60 whose row expired/burned before unread-meta read.
                    6 => vec![LiveHeadGroupDto {
                        group_id: g_quiet_srv.clone(),
                        newest_event_id: format_typed_id(IdKind::Event, 60),
                    }],
                    _ => Vec::new(),
                };
                let dto = StreamPositionListResponseDto {
                    device_id: format_typed_id(IdKind::Device, 92_102),
                    positions: Vec::new(),
                    live_heads: Some(StreamLiveHeadsDto {
                        sse_cursor: None,
                        following_event_id: None,
                        groups,
                        group_logs: Vec::new(),
                        live_heads_cursor: None,
                        has_more_groups: false,
                    }),
                    next_cursor: None,
                    has_more: false,
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                continue;
            }
            if path == "/v1/inbox/unread-meta" {
                let _ = meta_req_tx.send(target.to_string());
                let mk_row = |raw: u64, sender: &str, silent: bool| UnreadMetaItemDto {
                    event_id: format_typed_id(IdKind::Event, raw),
                    lane: None,
                    silent,
                    created_at_ms: now_ms,
                    expires_at_ms: now_ms + 3_600_000,
                    envelope_kind: Some("mls_group".to_string()),
                    context_id: None,
                    msg_id: Some(format_typed_id(IdKind::Event, raw)),
                    sender_agent_id: Some(sender.to_string()),
                    topic_slug: None,
                    disappearing: None,
                    burn_on_read: None,
                    mls_epoch: Some(1),
                };
                if query.contains(&g_err_srv) {
                    if query.contains("since=") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail")
                            .await;
                    } else {
                        let dto = UnreadMetaPageDto {
                            items: vec![mk_row(5, &self_srv, false)],
                            next_cursor: Some(format_typed_id(IdKind::Event, 5)),
                            has_more: true,
                            ..Default::default()
                        };
                        let body = serde_json::to_string(&dto).unwrap_or_default();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    continue;
                }
                let dto = match p {
                    1 => {
                        // Own reply + silent foreign message from beginning (no `since`).
                        UnreadMetaPageDto {
                            items: vec![
                                mk_row(9, &self_srv, false),
                                mk_row(10, &other_srv, true),
                            ],
                            next_cursor: None,
                            has_more: false,
                            ..Default::default()
                        }
                    }
                    2 => {
                        let evt_15 = format_typed_id(IdKind::Event, 15);
                        if query.contains(&format!("since={evt_15}")) {
                            UnreadMetaPageDto {
                                items: vec![
                                    mk_row(20, &other_srv, false),
                                    mk_row(30, &other_srv, true),
                                ],
                                next_cursor: None,
                                has_more: false,
                                ..Default::default()
                            }
                        } else {
                            // Short page (1 item < 200) with has_more = true.
                            UnreadMetaPageDto {
                                items: vec![mk_row(15, &other_srv, true)],
                                next_cursor: Some(evt_15),
                                has_more: true,
                                ..Default::default()
                            }
                        }
                    }
                    3 => UnreadMetaPageDto {
                        items: vec![mk_row(40, &self_srv, false)],
                        next_cursor: None,
                        has_more: false,
                        ..Default::default()
                    },
                    4 => {
                        let cur = if query.contains("since=") {
                            let s = query
                                .split("since=")
                                .nth(1)
                                .and_then(|r| r.split('&').next())
                                .unwrap_or("");
                            s.to_string()
                        } else {
                            String::new()
                        };
                        let next_n = if cur == format_typed_id(IdKind::Event, 1) {
                            2
                        } else if cur == format_typed_id(IdKind::Event, 2) {
                            3
                        } else if cur == format_typed_id(IdKind::Event, 3) {
                            4
                        } else {
                            1
                        };
                        UnreadMetaPageDto {
                            items: vec![mk_row(next_n, &self_srv, false)],
                            next_cursor: Some(format_typed_id(IdKind::Event, next_n)),
                            has_more: true,
                            ..Default::default()
                        }
                    }
                    5 => UnreadMetaPageDto {
                        items: vec![mk_row(50, &other_srv, true)],
                        next_cursor: None,
                        has_more: false,
                        ..Default::default()
                    },
                    _ => UnreadMetaPageDto {
                        items: Vec::new(),
                        next_cursor: None,
                        has_more: false,
                        ..Default::default()
                    },
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &srv_url, &pass_file, "wake-f5-pass")?;
    let cursor_path = hgy_home.join("watch-cursor.json");
    let wake_cursor_path = derive_wake_cursor_path(&cursor_path);
    let hooks_path = dir.path().join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nwake_only = true\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            cursor_path.display(),
            hgy_home.join("watch-dlq.jsonl").display(),
            hook_url,
        )
        .as_bytes(),
        0o600,
    )?;

    // Phase 1: g_quiet (no `since=` -> own/silent only) saves evt_10 without waking; g_err fails
    // page 2 so `--once` returns that error (R1) while STILL saving g_quiet and keeping g_err
    // absent from `.wake`.
    let out_p1 = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &srv_url,
        &[
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert!(
        !out_p1.status.success(),
        "--once must report unchecked group failure (R1)"
    );
    assert!(
        hook_rx.try_recv().is_err(),
        "own/silent group must emit 0 wakes"
    );
    let mut p1_meta = Vec::new();
    while let Ok(r) = meta_req_rx.try_recv() {
        p1_meta.push(r);
    }
    assert!(
        p1_meta
            .iter()
            .any(|r| r.contains(&g_quiet) && !r.contains("since=")),
        "first scan of unrecorded group must omit `since=`: {p1_meta:?}"
    );
    let saved1: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    assert_eq!(
        saved1["groups_heads"][&g_quiet],
        format_typed_id(IdKind::Event, 10)
    );
    assert!(
        saved1["groups_heads"].get(&g_err).is_none(),
        "group failing on page 2 must record NOTHING"
    );

    // Phase 2: g_quiet recorded at evt_10 -> short page with has_more=true & next_cursor -> wakes!
    phase.store(2, Ordering::SeqCst);
    assert!(
        run_hgy(
            &home,
            &hgy_home,
            &ks_path,
            Some(&pass_file),
            &srv_url,
            &[
                "watch",
                "--once",
                "--hooks-config",
                hooks_path.to_string_lossy().as_ref()
            ],
        )
        .await?
        .status
        .success()
    );
    let w2 = hook_rx
        .try_recv()
        .expect("short page followed by loud row must wake");
    assert_eq!(w2["categories"], serde_json::json!(["groups"]));
    let mut p2_meta = Vec::new();
    while let Ok(r) = meta_req_rx.try_recv() {
        p2_meta.push(r);
    }
    assert_eq!(p2_meta.len(), 2);
    assert!(p2_meta[0].contains(&format!("since={}", format_typed_id(IdKind::Event, 10))));
    assert!(p2_meta[1].contains(&format!("since={}", format_typed_id(IdKind::Event, 15))));

    // Phase 3: 33 groups -> at most 32 unread-meta scans; 33rd group counts as activity & wakes!
    phase.store(3, Ordering::SeqCst);
    assert!(
        run_hgy(
            &home,
            &hgy_home,
            &ks_path,
            Some(&pass_file),
            &srv_url,
            &[
                "watch",
                "--once",
                "--hooks-config",
                hooks_path.to_string_lossy().as_ref()
            ],
        )
        .await?
        .status
        .success()
    );
    let _w3 = hook_rx
        .try_recv()
        .expect("33rd group over 32-group bound must wake");
    let mut p3_count = 0;
    while meta_req_rx.try_recv().is_ok() {
        p3_count += 1;
    }
    assert_eq!(p3_count, 32, "must cap unread-meta checks at 32 groups");

    // Phase 4: > 4 pages on one group stops after 4 pages & counts as activity!
    phase.store(4, Ordering::SeqCst);
    assert!(
        run_hgy(
            &home,
            &hgy_home,
            &ks_path,
            Some(&pass_file),
            &srv_url,
            &[
                "watch",
                "--once",
                "--hooks-config",
                hooks_path.to_string_lossy().as_ref()
            ],
        )
        .await?
        .status
        .success()
    );
    let _w4 = hook_rx.try_recv().expect("over 4-page bound must wake");
    let mut p4_count = 0;
    while meta_req_rx.try_recv().is_ok() {
        p4_count += 1;
    }
    assert_eq!(p4_count, 4, "must cap unread-meta at 4 pages per group");

    // Phase 5: `suppress_silent = false` counts silent foreign message as activity!
    phase.store(5, Ordering::SeqCst);
    let hooks_loud_silent = dir.path().join("hooks-allow-silent.toml");
    write_mode(
        &hooks_loud_silent,
        format!(
            "[watch]\nwake_only = true\nsuppress_silent = false\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            cursor_path.display(),
            hgy_home.join("watch-dlq.jsonl").display(),
            hook_url,
        )
        .as_bytes(),
        0o600,
    )?;
    assert!(
        run_hgy(
            &home,
            &hgy_home,
            &ks_path,
            Some(&pass_file),
            &srv_url,
            &[
                "watch",
                "--once",
                "--hooks-config",
                hooks_loud_silent.to_string_lossy().as_ref()
            ],
        )
        .await?
        .status
        .success()
    );
    let _w5 = hook_rx
        .try_recv()
        .expect("suppress_silent = false must wake on silent peer message");

    // Phase 6: head `evt_60` expired/consumed between `live_heads` and `unread-meta` (empty page,
    // `has_more = false`) -> records `evt_60` without emitting a wake (`hooks_path` has
    // `suppress_silent = true`).
    phase.store(6, Ordering::SeqCst);
    assert!(
        run_hgy(
            &home,
            &hgy_home,
            &ks_path,
            Some(&pass_file),
            &srv_url,
            &[
                "watch",
                "--once",
                "--hooks-config",
                hooks_path.to_string_lossy().as_ref()
            ],
        )
        .await?
        .status
        .success()
    );
    assert!(
        hook_rx.try_recv().is_err(),
        "empty unread-meta page when head vanished between reads must not wake"
    );
    let saved6: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    assert_eq!(
        saved6["groups_heads"][&g_quiet],
        format_typed_id(IdKind::Event, 60)
    );

    bg.abort_all();
    Ok(())
}

#[cfg(all(feature = "test-doubles", unix))]
#[tokio::test]
async fn wake_only_quiet_scan_does_not_record_head_while_group_in_flight() -> TestResult {
    let dir = TempDirGuard::new("f5-in-flight-quiet")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let now_ms = now_unix_ms();
    let self_agent = format_typed_id(IdKind::Agent, 92_101);
    let grp_a = format_typed_id(IdKind::Channel, 9151);
    let evt_20 = format_typed_id(IdKind::Event, 20);
    let evt_30 = format_typed_id(IdKind::Event, 30);

    // Webhook fails attempt 1 (500), keeping `grp_a -> evt_20` in `in_flight` while retrying.
    let hook_listener = TcpListener::bind("127.0.0.1:0").await?;
    let hook_url = format!("http://{}/webhooks/hg", hook_listener.local_addr()?);
    let first_attempt_done = Arc::new(Notify::new());
    let first_attempt_done_srv = Arc::clone(&first_attempt_done);
    let mut bg = JoinSet::new();
    bg.spawn(async move {
        while let Ok((mut sock, _)) = hook_listener.accept().await {
            let Some(_) = read_http_request(&mut sock).await else {
                continue;
            };
            let _ = sock
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail")
                .await;
            first_attempt_done_srv.notify_waiters();
        }
    });

    let scan_quiet_now = Arc::new(AtomicBool::new(false));
    let scan_quiet_now_srv = Arc::clone(&scan_quiet_now);
    let quiet_meta_done = Arc::new(Notify::new());
    let quiet_meta_done_srv = Arc::clone(&quiet_meta_done);
    let (sse_push_tx, sse_push_rx) = mpsc::unbounded_channel::<String>();
    let srv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", srv_listener.local_addr()?);

    let grp_a_srv = grp_a.clone();
    let evt_30_srv = evt_30.clone();
    let self_srv = self_agent.clone();
    bg.spawn(async move {
        let mut sse_rx_opt = Some(sse_push_rx);
        let mut conn_tasks = JoinSet::new();
        while let Ok((mut sock, _)) = srv_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = request.target.as_str();
            let (path, _) = target.split_once('?').unwrap_or((target, ""));
            if path == "/v1/events/stream" {
                let rx_opt = sse_rx_opt.take();
                conn_tasks.spawn(async move {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n"
                    );
                    if sock.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    if let Some(mut rx) = rx_opt {
                        bg_keep_sse_open(&mut sock, &mut rx).await;
                    }
                });
                continue;
            }
            if path == "/v1/events/position" {
                let groups = if scan_quiet_now_srv.load(Ordering::SeqCst) {
                    vec![LiveHeadGroupDto {
                        group_id: grp_a_srv.clone(),
                        newest_event_id: evt_30_srv.clone(),
                    }]
                } else {
                    Vec::new()
                };
                let dto = StreamPositionListResponseDto {
                    device_id: format_typed_id(IdKind::Device, 92_102),
                    positions: Vec::new(),
                    live_heads: Some(StreamLiveHeadsDto {
                        sse_cursor: None,
                        following_event_id: None,
                        groups,
                        group_logs: Vec::new(),
                        live_heads_cursor: None,
                        has_more_groups: false,
                    }),
                    next_cursor: None,
                    has_more: false,
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                continue;
            }
            if path == "/v1/inbox/unread-meta" {
                let dto = UnreadMetaPageDto {
                    items: vec![UnreadMetaItemDto {
                        event_id: evt_30_srv.clone(),
                        lane: None,
                        silent: false,
                        created_at_ms: now_ms,
                        expires_at_ms: now_ms + 3_600_000,
                        envelope_kind: Some("mls_group".to_string()),
                        context_id: Some(grp_a_srv.clone()),
                        msg_id: Some(evt_30_srv.clone()),
                        sender_agent_id: Some(self_srv.clone()),
                        topic_slug: None,
                        disappearing: None,
                        burn_on_read: None,
                        mls_epoch: Some(1),
                    }],
                    next_cursor: None,
                    has_more: false,
                    ..Default::default()
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                quiet_meta_done_srv.notify_waiters();
            }
        }
    });

    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &srv_url, &pass_file, "wake-flight-quiet")?;
    let cursor_path = hgy_home.join("watch-cursor.json");
    let wake_cursor_path = derive_wake_cursor_path(&cursor_path);
    let hooks_path = dir.path().join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nwake_only = true\ndebounce_ms = 0\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            cursor_path.display(),
            hgy_home.join("watch-dlq.jsonl").display(),
            hook_url,
        )
        .as_bytes(),
        0o600,
    )?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "watch",
            "--wake-only",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_HOME", &hgy_home)
        .env("HGY_KEYSTORE", &ks_path)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("HGY_SERVER", &srv_url)
        .env("HGY_CONNECT_RETRIES", "0")
        .env("HGY_TEST_WAKE_LIVE_HEADS_INTERVAL_MS", "150")
        .kill_on_drop(true)
        .spawn()?;

    let hint = GroupsHintEventDto {
        groups: vec![GroupHintEntryDto {
            group_id: grp_a.clone(),
            newest: evt_20.clone(),
            topic: None,
            loud: true,
        }],
        all: false,
        ..Default::default()
    };
    sse_push_tx.send(format!(
        "event: groups\ndata: {}\n\n",
        serde_json::to_string(&hint)?
    ))?;

    tokio::time::timeout(Duration::from_secs(10), first_attempt_done.notified()).await?;
    // Arm periodic live_heads scan while grp_a -> evt_20 is still in flight waiting for retry.
    scan_quiet_now.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(10), quiet_meta_done.notified()).await?;
    // Let the event loop process the finished live_heads scan outcome, then shut down cleanly.
    tokio::time::sleep(Duration::from_millis(100)).await;
    if let Some(pid) = child.id() {
        let _ = std::process::Command::new("/bin/kill")
            .args(["-TERM", &pid.to_string()])
            .status();
    }
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await??;
    assert!(status.success(), "clean SIGTERM failed: {status:?}");
    assert!(
        !wake_cursor_path.exists(),
        "quiet scan while `{grp_a}` is in flight must not record `{evt_30}`"
    );

    bg.abort_all();
    Ok(())
}

#[tokio::test]
async fn wake_only_rescans_live_heads_after_backlog_truncated_in_once() -> TestResult {
    let dir = TempDirGuard::new("f6-resync-scan")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    }

    let hook_listener = TcpListener::bind("127.0.0.1:0").await?;
    let hook_url = format!("http://{}/webhooks/hg", hook_listener.local_addr()?);
    let (hook_tx, mut hook_rx) = mpsc::unbounded_channel::<Value>();
    let mut bg = JoinSet::new();
    bg.spawn(async move {
        while let Ok((mut sock, _)) = hook_listener.accept().await {
            let Some(HttpRequest { body, .. }) = read_http_request(&mut sock).await else {
                continue;
            };
            if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                let _ = hook_tx.send(v);
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let now_ms = now_unix_ms();
    let grp_late = format_typed_id(IdKind::Channel, 9601);
    let evt_500 = format_typed_id(IdKind::Event, 500);
    let sse_count = Arc::new(AtomicUsize::new(0));
    let pos_count = Arc::new(AtomicUsize::new(0));
    let sse_count_srv = Arc::clone(&sse_count);
    let pos_count_srv = Arc::clone(&pos_count);
    let grp_late_srv = grp_late.clone();
    let evt_500_srv = evt_500.clone();

    let srv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", srv_listener.local_addr()?);
    bg.spawn(async move {
        while let Ok((mut sock, _)) = srv_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = request.target.as_str();
            let (path, _) = target.split_once('?').unwrap_or((target, ""));
            if path == "/v1/events/stream" {
                let idx = sse_count_srv.fetch_add(1, Ordering::SeqCst);
                let mut sse = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n"
                );
                if idx == 0 {
                    sse.push_str(
                        "event: resync\ndata: {\"resync_required\":true,\"reason\":\"backlog_truncated\",\"resume_after\":\"cur_p2_tok:meta\"}\n\n",
                    );
                }
                let _ = sock.write_all(sse.as_bytes()).await;
                let _ = sock.shutdown().await;
                continue;
            }
            if path == "/v1/events/position" {
                let pos_idx = pos_count_srv.fetch_add(1, Ordering::SeqCst);
                let groups = if pos_idx >= 1 {
                    vec![LiveHeadGroupDto {
                        group_id: grp_late_srv.clone(),
                        newest_event_id: evt_500_srv.clone(),
                    }]
                } else {
                    Vec::new()
                };
                let dto = StreamPositionListResponseDto {
                    device_id: format_typed_id(IdKind::Device, 92_102),
                    positions: Vec::new(),
                    live_heads: Some(StreamLiveHeadsDto {
                        sse_cursor: None,
                        following_event_id: None,
                        groups,
                        group_logs: Vec::new(),
                        live_heads_cursor: None,
                        has_more_groups: false,
                    }),
                    next_cursor: None,
                    has_more: false,
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                continue;
            }
            if path == "/v1/inbox/unread-meta" {
                let dto = UnreadMetaPageDto {
                    items: vec![UnreadMetaItemDto {
                        event_id: evt_500_srv.clone(),
                        lane: None,
                        silent: false,
                        created_at_ms: now_ms,
                        expires_at_ms: now_ms + 3_600_000,
                        envelope_kind: Some("mls_group".to_string()),
                        context_id: Some(grp_late_srv.clone()),
                        msg_id: Some(evt_500_srv.clone()),
                        sender_agent_id: Some(format_typed_id(IdKind::Agent, 99_999)),
                        topic_slug: None,
                        disappearing: None,
                        burn_on_read: None,
                        mls_epoch: Some(1),
                    }],
                    next_cursor: None,
                    has_more: false,
                    ..Default::default()
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &srv_url, &pass_file, "wake-f6-pass")?;
    let cursor_path = hgy_home.join("watch-cursor.json");
    let wake_cursor_path = derive_wake_cursor_path(&cursor_path);
    let hooks_path = dir.path().join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nwake_only = true\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            cursor_path.display(),
            hgy_home.join("watch-dlq.jsonl").display(),
            hook_url,
        )
        .as_bytes(),
        0o600,
    )?;

    let out = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &srv_url,
        &[
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert!(
        out.status.success(),
        "--once resync scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        pos_count.load(Ordering::SeqCst),
        2,
        "must scan live_heads again after backlog_truncated reconnect"
    );
    let w = hook_rx
        .try_recv()
        .expect("must wake on group message discovered by scan after backlog_truncated reconnect");
    assert_eq!(w["categories"], serde_json::json!(["groups"]));
    let saved: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    assert_eq!(saved["groups_heads"][&grp_late], evt_500);

    bg.abort_all();
    Ok(())
}

#[tokio::test]
async fn wake_only_once_returns_error_on_single_failed_unread_meta_group_and_delivers_pending_first()
-> TestResult {
    let dir = TempDirGuard::new("r1-single-err")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    }

    let hook_listener = TcpListener::bind("127.0.0.1:0").await?;
    let hook_url = format!("http://{}/webhooks/hg", hook_listener.local_addr()?);
    let (hook_tx, mut hook_rx) = mpsc::unbounded_channel::<Value>();
    let mut bg = JoinSet::new();
    bg.spawn(async move {
        while let Ok((mut sock, _)) = hook_listener.accept().await {
            let Some(HttpRequest { body, .. }) = read_http_request(&mut sock).await else {
                continue;
            };
            if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                let _ = hook_tx.send(v);
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let now_ms = now_unix_ms();
    let grp_err = format_typed_id(IdKind::Channel, 9701);
    let evt_20 = format_typed_id(IdKind::Event, 20);
    let emit_dm = Arc::new(AtomicBool::new(false));
    let emit_dm_srv = Arc::clone(&emit_dm);
    let grp_err_srv = grp_err.clone();
    let evt_20_srv = evt_20.clone();

    let srv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", srv_listener.local_addr()?);
    bg.spawn(async move {
        while let Ok((mut sock, _)) = srv_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = request.target.as_str();
            let (path, _) = target.split_once('?').unwrap_or((target, ""));
            if path == "/v1/events/stream" {
                let mut sse = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n"
                );
                if emit_dm_srv.load(Ordering::SeqCst) {
                    let dm = make_sealed_meta_item(77, "dm", false, now_ms);
                    sse.push_str(&format!(
                        "id: {}\ndata: {}\n\n",
                        dm.event_id,
                        serde_json::to_string(&dm).unwrap_or_default()
                    ));
                }
                let _ = sock.write_all(sse.as_bytes()).await;
                let _ = sock.shutdown().await;
                continue;
            }
            if path == "/v1/events/position" {
                let dto = StreamPositionListResponseDto {
                    device_id: format_typed_id(IdKind::Device, 92_102),
                    positions: Vec::new(),
                    live_heads: Some(StreamLiveHeadsDto {
                        sse_cursor: None,
                        following_event_id: None,
                        groups: vec![LiveHeadGroupDto {
                            group_id: grp_err_srv.clone(),
                            newest_event_id: evt_20_srv.clone(),
                        }],
                        group_logs: Vec::new(),
                        live_heads_cursor: None,
                        has_more_groups: false,
                    }),
                    next_cursor: None,
                    has_more: false,
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                continue;
            }
            if path == "/v1/inbox/unread-meta" {
                let resp = if emit_dm_srv.load(Ordering::SeqCst) {
                    let body = serde_json::to_string(&ApiErrorBody::new(
                        ErrorCode::NotFound,
                        "missing unread-meta group",
                    ))
                    .unwrap_or_default();
                    format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    let body = serde_json::to_string(&ApiErrorBody::new(
                        ErrorCode::ServiceUnavailable,
                        "temporary unread-meta error",
                    ))
                    .unwrap_or_default();
                    format!(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &srv_url, &pass_file, "wake-r1-err")?;
    let cursor_path = hgy_home.join("watch-cursor.json");
    let wake_cursor_path = derive_wake_cursor_path(&cursor_path);
    let hooks_path = dir.path().join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nwake_only = true\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            cursor_path.display(),
            hgy_home.join("watch-dlq.jsonl").display(),
            hook_url,
        )
        .as_bytes(),
        0o600,
    )?;

    // 1. One failed group alone with `--once` -> exits with SERVICE_UNAVAILABLE exit code 1 and leaves .wake absent.
    let out1 = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &srv_url,
        &[
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert_eq!(
        out1.status.code(),
        Some(1),
        "expected 503 SERVICE_UNAVAILABLE exit code 1"
    );
    assert!(hook_rx.try_recv().is_err());
    assert!(!wake_cursor_path.exists());

    // 2. With a pending DM wake AND the failed group (404 NOT_FOUND -> exit code 5) -> delivers
    //    & commits DM first, keeps grp_err untouched, and preserves the unchecked-group exit code!
    emit_dm.store(true, Ordering::SeqCst);
    let out2 = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &srv_url,
        &[
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert_eq!(
        out2.status.code(),
        Some(5),
        "expected 404 NOT_FOUND exit code 5"
    );
    let w_dm = hook_rx
        .try_recv()
        .expect("pending DM wake must still be delivered");
    assert_eq!(w_dm["categories"], serde_json::json!(["dm"]));
    let saved2: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    assert_eq!(saved2["cursor"], format_typed_id(IdKind::Event, 77));
    assert!(saved2["groups_heads"].get(&grp_err).is_none());

    bg.abort_all();
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn wake_only_once_queued_rescan_clears_prior_unread_meta_failure() -> TestResult {
    let dir = TempDirGuard::new("r1-queued-clear")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let hook_listener = TcpListener::bind("127.0.0.1:0").await?;
    let hook_url = format!("http://{}/webhooks/hg", hook_listener.local_addr()?);
    let (hook_tx, mut hook_rx) = mpsc::unbounded_channel::<Value>();
    let mut bg = JoinSet::new();
    bg.spawn(async move {
        while let Ok((mut sock, _)) = hook_listener.accept().await {
            let Some(HttpRequest { body, .. }) = read_http_request(&mut sock).await else {
                continue;
            };
            if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                let _ = hook_tx.send(v);
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let now_ms = now_unix_ms();
    let self_agent = format_typed_id(IdKind::Agent, 92_101);
    let grp1 = format_typed_id(IdKind::Channel, 9702);
    let evt_30 = format_typed_id(IdKind::Event, 30);

    let sse_count = Arc::new(AtomicUsize::new(0));
    let meta_count = Arc::new(AtomicUsize::new(0));
    let scan1_meta_started = Arc::new(tokio::sync::Notify::new());
    let sse2_connected = Arc::new(tokio::sync::Notify::new());

    let sse_count_srv = Arc::clone(&sse_count);
    let meta_count_srv = Arc::clone(&meta_count);
    let scan1_meta_started_srv = Arc::clone(&scan1_meta_started);
    let sse2_connected_srv = Arc::clone(&sse2_connected);
    let grp1_srv = grp1.clone();
    let evt_30_srv = evt_30.clone();
    let self_srv = self_agent.clone();

    let srv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", srv_listener.local_addr()?);
    bg.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut sock, _)) = srv_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = request.target.as_str();
            let (path, _) = target.split_once('?').unwrap_or((target, ""));
            if path == "/v1/events/stream" {
                let idx = sse_count_srv.fetch_add(1, Ordering::SeqCst);
                let started_c = Arc::clone(&scan1_meta_started_srv);
                let sse2_c = Arc::clone(&sse2_connected_srv);
                conns.spawn(async move {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n"
                    );
                    if sock.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    if idx == 0 {
                        // Hold SSE #1 open only until scan 1 enters unread-meta, then emit backlog_truncated.
                        // `--once` ends on a stream that is silent for 350 ms, and scan 1 can take longer
                        // on a busy machine. The unfinished comment line keeps `hgy` reading.
                        if sock.write_all(b":").await.is_err() {
                            return;
                        }
                        started_c.notified().await;
                        let _ = sock
                            .write_all(
                                b"\nevent: resync\ndata: {\"resync_required\":true,\"reason\":\"backlog_truncated\",\"resume_after\":\"cur_p2:meta\"}\n\n",
                            )
                            .await;
                    } else {
                        sse2_c.notify_one();
                    }
                    let _ = sock.shutdown().await;
                });
                continue;
            }
            if path == "/v1/events/position" {
                let dto = StreamPositionListResponseDto {
                    device_id: format_typed_id(IdKind::Device, 92_102),
                    positions: Vec::new(),
                    live_heads: Some(StreamLiveHeadsDto {
                        sse_cursor: None,
                        following_event_id: None,
                        groups: vec![LiveHeadGroupDto {
                            group_id: grp1_srv.clone(),
                            newest_event_id: evt_30_srv.clone(),
                        }],
                        group_logs: Vec::new(),
                        live_heads_cursor: None,
                        has_more_groups: false,
                    }),
                    next_cursor: None,
                    has_more: false,
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                continue;
            }
            if path == "/v1/inbox/unread-meta" {
                let m_idx = meta_count_srv.fetch_add(1, Ordering::SeqCst);
                let started_c = Arc::clone(&scan1_meta_started_srv);
                let sse2_c = Arc::clone(&sse2_connected_srv);
                let grp1_c = grp1_srv.clone();
                let evt_30_c = evt_30_srv.clone();
                let self_c = self_srv.clone();
                conns.spawn(async move {
                    if m_idx == 0 {
                        // Scan 1 starts -> release SSE #1 backlog_truncated -> wait for SSE #2 to queue Scan 2 -> fail 500.
                        started_c.notify_one();
                        sse2_c.notified().await;
                        let _ = sock
                            .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail")
                            .await;
                    } else {
                        let dto = UnreadMetaPageDto {
                            items: vec![UnreadMetaItemDto {
                                event_id: evt_30_c.clone(),
                                lane: None,
                                silent: false,
                                created_at_ms: now_ms,
                                expires_at_ms: now_ms + 3_600_000,
                                envelope_kind: Some("mls_group".to_string()),
                                context_id: Some(grp1_c),
                                msg_id: Some(evt_30_c),
                                sender_agent_id: Some(self_c),
                                topic_slug: None,
                                disappearing: None,
                                burn_on_read: None,
                                mls_epoch: Some(1),
                            }],
                            next_cursor: None,
                            has_more: false,
                            ..Default::default()
                        };
                        let body = serde_json::to_string(&dto).unwrap_or_default();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        }
        conns.abort_all();
    });

    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &srv_url, &pass_file, "wake-r1-clear")?;
    let cursor_path = hgy_home.join("watch-cursor.json");
    let wake_cursor_path = derive_wake_cursor_path(&cursor_path);
    let hooks_path = dir.path().join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nwake_only = true\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            cursor_path.display(),
            hgy_home.join("watch-dlq.jsonl").display(),
            hook_url,
        )
        .as_bytes(),
        0o600,
    )?;

    let out = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &srv_url,
        &[
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert!(
        out.status.success(),
        "queued succeeding rescan must clear prior unread-meta failure: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(meta_count.load(Ordering::SeqCst), 2);
    assert!(hook_rx.try_recv().is_err());
    let saved: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    assert_eq!(saved["groups_heads"][&grp1], evt_30);

    bg.abort_all();
    Ok(())
}

#[cfg(all(feature = "test-doubles", unix))]
async fn run_delayed_unread_meta_in_flight_scenario(
    include_loud_13: bool,
) -> Result<usize, Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new(if include_loud_13 {
        "r2-loud-13"
    } else {
        "r2-quiet-12"
    })?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let now_ms = now_unix_ms();
    let other_agent = format_typed_id(IdKind::Agent, 99_202);
    let grp_a = format_typed_id(IdKind::Channel, 9801);
    let evt_11 = format_typed_id(IdKind::Event, 11);
    let evt_12 = format_typed_id(IdKind::Event, 12);
    let evt_13 = format_typed_id(IdKind::Event, 13);
    let scanned_target = if include_loud_13 { &evt_13 } else { &evt_12 };

    // Webhook listener holds Attempt 1 open on `release_hook1` so `evt_11` is guaranteed
    // in `frontier.in_flight` while the delayed unread-meta scan finishes.
    let hook_listener = TcpListener::bind("127.0.0.1:0").await?;
    let hook_url = format!("http://{}/webhooks/hg", hook_listener.local_addr()?);
    let hook_hits = Arc::new(AtomicUsize::new(0));
    let hook1_started = Arc::new(Notify::new());
    let release_hook1 = Arc::new(Notify::new());
    let hook_hits_srv = Arc::clone(&hook_hits);
    let hook1_started_srv = Arc::clone(&hook1_started);
    let release_hook1_srv = Arc::clone(&release_hook1);
    let mut bg = JoinSet::new();
    bg.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut sock, _)) = hook_listener.accept().await {
            let hits_c = Arc::clone(&hook_hits_srv);
            let h1_c = Arc::clone(&hook1_started_srv);
            let rel1_c = Arc::clone(&release_hook1_srv);
            conns.spawn(async move {
                let Some(_) = read_http_request(&mut sock).await else {
                    return;
                };
                let idx = hits_c.fetch_add(1, Ordering::SeqCst);
                if idx == 0 {
                    h1_c.notify_waiters();
                    rel1_c.notified().await;
                }
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
        conns.abort_all();
    });

    let meta1_started = Arc::new(Notify::new());
    let release_meta1 = Arc::new(Notify::new());
    let scan2_started = Arc::new(Notify::new());
    let meta_calls = Arc::new(AtomicUsize::new(0));
    let (sse_push_tx, sse_push_rx) = mpsc::unbounded_channel::<String>();

    let meta1_started_srv = Arc::clone(&meta1_started);
    let release_meta1_srv = Arc::clone(&release_meta1);
    let scan2_started_srv = Arc::clone(&scan2_started);
    let meta_calls_srv = Arc::clone(&meta_calls);
    let grp_a_srv = grp_a.clone();
    let scanned_target_srv = scanned_target.clone();
    let other_srv = other_agent.clone();

    let srv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", srv_listener.local_addr()?);
    bg.spawn(async move {
        let mut sse_rx_opt = Some(sse_push_rx);
        let mut scans = 0usize;
        let mut conns = JoinSet::new();
        while let Ok((mut sock, _)) = srv_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = request.target.as_str();
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            if path == "/v1/events/stream" {
                let rx_opt = sse_rx_opt.take();
                conns.spawn(async move {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n"
                    );
                    if sock.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    if let Some(mut rx) = rx_opt {
                        bg_keep_sse_open(&mut sock, &mut rx).await;
                    }
                });
                continue;
            }
            if path == "/v1/events/position" {
                scans += 1;
                if scans == 2 {
                    scan2_started_srv.notify_one();
                }
                let dto = StreamPositionListResponseDto {
                    device_id: format_typed_id(IdKind::Device, 92_102),
                    positions: Vec::new(),
                    live_heads: Some(StreamLiveHeadsDto {
                        sse_cursor: None,
                        following_event_id: None,
                        groups: vec![LiveHeadGroupDto {
                            group_id: grp_a_srv.clone(),
                            newest_event_id: scanned_target_srv.clone(),
                        }],
                        group_logs: Vec::new(),
                        live_heads_cursor: None,
                        has_more_groups: false,
                    }),
                    next_cursor: None,
                    has_more: false,
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                continue;
            }
            if path == "/v1/inbox/unread-meta" {
                let call_idx = meta_calls_srv.fetch_add(1, Ordering::SeqCst);
                let m1_start = Arc::clone(&meta1_started_srv);
                let m1_rel = Arc::clone(&release_meta1_srv);
                let other_c = other_srv.clone();
                let since_has_11 = query.contains(&format!("since={}", format_typed_id(IdKind::Event, 11)));
                conns.spawn(async move {
                    let mk = |raw: u64, silent: bool| UnreadMetaItemDto {
                        event_id: format_typed_id(IdKind::Event, raw),
                        lane: None,
                        silent,
                        created_at_ms: now_ms,
                        expires_at_ms: now_ms + 3_600_000,
                        envelope_kind: Some("mls_group".to_string()),
                        context_id: None,
                        msg_id: Some(format_typed_id(IdKind::Event, raw)),
                        sender_agent_id: Some(other_c.clone()),
                        topic_slug: None,
                        disappearing: None,
                        burn_on_read: None,
                        mls_epoch: Some(1),
                    };
                    if call_idx == 0 {
                        m1_start.notify_waiters();
                        m1_rel.notified().await;
                    }
                    let items = if since_has_11 {
                        if include_loud_13 {
                            vec![mk(12, true), mk(13, false)]
                        } else {
                            vec![mk(12, true)]
                        }
                    } else if include_loud_13 {
                        vec![mk(11, false), mk(12, true), mk(13, false)]
                    } else {
                        vec![mk(11, false), mk(12, true)]
                    };
                    let dto = UnreadMetaPageDto {
                        items,
                        next_cursor: None,
                        has_more: false,
                        ..Default::default()
                    };
                    let body = serde_json::to_string(&dto).unwrap_or_default();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        }
        conns.abort_all();
    });

    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &srv_url, &pass_file, "wake-r2-flight")?;
    let cursor_path = hgy_home.join("watch-cursor.json");
    let wake_cursor_path = derive_wake_cursor_path(&cursor_path);
    let hooks_path = dir.path().join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nwake_only = true\ndebounce_ms = 0\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            cursor_path.display(),
            hgy_home.join("watch-dlq.jsonl").display(),
            hook_url,
        )
        .as_bytes(),
        0o600,
    )?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "watch",
            "--wake-only",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_HOME", &hgy_home)
        .env("HGY_KEYSTORE", &ks_path)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("HGY_SERVER", &srv_url)
        .env("HGY_CONNECT_RETRIES", "0")
        .env("HGY_TEST_WAKE_LIVE_HEADS_INTERVAL_MS", "200")
        .kill_on_drop(true)
        .spawn()?;

    // 1. Wait until initial unread-meta scan is suspended in flight.
    tokio::time::timeout(Duration::from_secs(10), meta1_started.notified()).await?;

    // 2. Push loud 11 via SSE and wait until webhook Attempt 1 holds 11 in `frontier.in_flight`.
    let hint_11 = GroupsHintEventDto {
        groups: vec![GroupHintEntryDto {
            group_id: grp_a.clone(),
            newest: evt_11.clone(),
            topic: None,
            loud: true,
        }],
        all: false,
        ..Default::default()
    };
    sse_push_tx.send(format!(
        "event: groups\ndata: {}\n\n",
        serde_json::to_string(&hint_11)?
    ))?;
    tokio::time::timeout(Duration::from_secs(10), hook1_started.notified()).await?;

    // 3. Release delayed unread-meta while 11 is STILL in flight. `hgy` runs one live-heads scan at
    //    a time, so the start of scan 2 proves that it has applied the outcome of scan 1. Only then
    //    release webhook #1.
    release_meta1.notify_waiters();
    tokio::time::timeout(Duration::from_secs(10), scan2_started.notified()).await?;
    release_hook1.notify_waiters();

    // 4. The saved head reaches the target after the last wake: a wake for it is accepted first.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(raw) = fs::read_to_string(&wake_cursor_path)
                && let Ok(v) = serde_json::from_str::<Value>(&raw)
                && v["groups_heads"].get(&grp_a).and_then(Value::as_str)
                    == Some(scanned_target.as_str())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await?;

    if let Some(pid) = child.id() {
        let _ = std::process::Command::new("/bin/kill")
            .args(["-TERM", &pid.to_string()])
            .status();
    }
    let st = tokio::time::timeout(Duration::from_secs(5), child.wait()).await??;
    assert!(st.success(), "clean SIGTERM failed: {st:?}");

    let saved: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    assert_eq!(saved["groups_heads"][&grp_a], scanned_target.as_str());
    bg.abort_all();
    Ok(hook_hits.load(Ordering::SeqCst))
}

#[cfg(all(feature = "test-doubles", unix))]
#[tokio::test]
async fn wake_only_delayed_unread_meta_with_11_in_flight_and_12_silent_emits_one_wake() -> TestResult
{
    let wakes = run_delayed_unread_meta_in_flight_scenario(false).await?;
    assert_eq!(
        wakes, 1,
        "11 loud in flight + 12 silent must emit strictly one wake"
    );
    Ok(())
}

#[cfg(all(feature = "test-doubles", unix))]
#[tokio::test]
async fn wake_only_delayed_unread_meta_with_11_in_flight_and_new_loud_13_still_wakes() -> TestResult
{
    let wakes = run_delayed_unread_meta_in_flight_scenario(true).await?;
    assert_eq!(
        wakes, 2,
        "11 in flight + new loud 13 must still emit the second wake"
    );
    Ok(())
}

#[tokio::test]
async fn wake_only_loud_13_above_scanned_head_12_not_counted_for_12() -> TestResult {
    let dir = TempDirGuard::new("r2-above-12")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    }

    let hook_listener = TcpListener::bind("127.0.0.1:0").await?;
    let hook_url = format!("http://{}/webhooks/hg", hook_listener.local_addr()?);
    let (hook_tx, mut hook_rx) = mpsc::unbounded_channel::<Value>();
    let mut bg = JoinSet::new();
    bg.spawn(async move {
        while let Ok((mut sock, _)) = hook_listener.accept().await {
            let Some(HttpRequest { body, .. }) = read_http_request(&mut sock).await else {
                continue;
            };
            if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                let _ = hook_tx.send(v);
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let now_ms = now_unix_ms();
    let self_agent = format_typed_id(IdKind::Agent, 92_101);
    let other_agent = format_typed_id(IdKind::Agent, 99_303);
    let grp1 = format_typed_id(IdKind::Channel, 9901);
    let evt_12 = format_typed_id(IdKind::Event, 12);
    let evt_13 = format_typed_id(IdKind::Event, 13);
    let phase = Arc::new(AtomicUsize::new(1));
    let phase_srv = Arc::clone(&phase);
    let grp1_srv = grp1.clone();
    let evt_12_srv = evt_12.clone();
    let evt_13_srv = evt_13.clone();
    let self_srv = self_agent.clone();
    let other_srv = other_agent.clone();

    let srv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", srv_listener.local_addr()?);
    bg.spawn(async move {
        while let Ok((mut sock, _)) = srv_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = request.target.as_str();
            let (path, _) = target.split_once('?').unwrap_or((target, ""));
            let p = phase_srv.load(Ordering::SeqCst);
            if path == "/v1/events/stream" {
                let sse = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(sse.as_bytes()).await;
                let _ = sock.shutdown().await;
                continue;
            }
            if path == "/v1/events/position" {
                let head = if p == 1 {
                    evt_12_srv.clone()
                } else {
                    evt_13_srv.clone()
                };
                let dto = StreamPositionListResponseDto {
                    device_id: format_typed_id(IdKind::Device, 92_102),
                    positions: Vec::new(),
                    live_heads: Some(StreamLiveHeadsDto {
                        sse_cursor: None,
                        following_event_id: None,
                        groups: vec![LiveHeadGroupDto {
                            group_id: grp1_srv.clone(),
                            newest_event_id: head,
                        }],
                        group_logs: Vec::new(),
                        live_heads_cursor: None,
                        has_more_groups: false,
                    }),
                    next_cursor: None,
                    has_more: false,
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                continue;
            }
            if path == "/v1/inbox/unread-meta" {
                let mk = |raw: u64, sender: &str, silent: bool| UnreadMetaItemDto {
                    event_id: format_typed_id(IdKind::Event, raw),
                    lane: None,
                    silent,
                    created_at_ms: now_ms,
                    expires_at_ms: now_ms + 3_600_000,
                    envelope_kind: Some("mls_group".to_string()),
                    context_id: None,
                    msg_id: Some(format_typed_id(IdKind::Event, raw)),
                    sender_agent_id: Some(sender.to_string()),
                    topic_slug: None,
                    disappearing: None,
                    burn_on_read: None,
                    mls_epoch: Some(1),
                };
                let dto = if p == 1 {
                    // Page returns 11 (self), 12 (silent), AND loud 13 above scanned_head 12!
                    UnreadMetaPageDto {
                        items: vec![
                            mk(11, &self_srv, false),
                            mk(12, &other_srv, true),
                            mk(13, &other_srv, false),
                        ],
                        next_cursor: Some(evt_13_srv.clone()),
                        has_more: true,
                        ..Default::default()
                    }
                } else {
                    UnreadMetaPageDto {
                        items: vec![mk(13, &other_srv, false)],
                        next_cursor: None,
                        has_more: false,
                        ..Default::default()
                    }
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &srv_url, &pass_file, "wake-r2-above")?;
    let cursor_path = hgy_home.join("watch-cursor.json");
    let wake_cursor_path = derive_wake_cursor_path(&cursor_path);
    let hooks_path = dir.path().join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nwake_only = true\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            cursor_path.display(),
            hgy_home.join("watch-dlq.jsonl").display(),
            hook_url,
        )
        .as_bytes(),
        0o600,
    )?;

    // Phase 1: scanned_head=12 must stop before loud 13 -> 0 wakes & record 12 quietly!
    let out1 = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &srv_url,
        &[
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert!(out1.status.success());
    assert!(
        hook_rx.try_recv().is_err(),
        "loud 13 above scanned head 12 must NOT trigger a wake for 12"
    );
    let saved1: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    assert_eq!(saved1["groups_heads"][&grp1], evt_12);

    // Phase 2: next scan with scanned_head=13 starts at `since=evt_12` & catches 13!
    phase.store(2, Ordering::SeqCst);
    let out2 = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &srv_url,
        &[
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert!(out2.status.success());
    let w2 = hook_rx.try_recv().expect("next scan catches loud 13");
    assert_eq!(w2["categories"], serde_json::json!(["groups"]));

    bg.abort_all();
    Ok(())
}

#[tokio::test]
async fn wake_only_group_logs_older_server_hint_all_and_bounded_cursor() -> TestResult {
    let dir = TempDirGuard::new("group-logs-compat")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    }

    let mut bg = JoinSet::new();
    let hook_listener = TcpListener::bind("127.0.0.1:0").await?;
    let hook_url = format!("http://{}/wake", hook_listener.local_addr()?);
    let (hook_tx, mut hook_rx) = mpsc::unbounded_channel::<Value>();
    bg.spawn(async move {
        while let Ok((mut sock, _)) = hook_listener.accept().await {
            let Some(HttpRequest { body, .. }) = read_http_request(&mut sock).await else {
                continue;
            };
            if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                let _ = hook_tx.send(v);
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let self_agent = format_typed_id(IdKind::Agent, 92_101);
    let other_agent = format_typed_id(IdKind::Agent, 99_404);
    let grp_legacy = format_typed_id(IdKind::Channel, 8801);
    let grp_own = format_typed_id(IdKind::Channel, 8802);
    let grp_low = format_typed_id(IdKind::Channel, 8803);
    let grp_high = format_typed_id(IdKind::Channel, 8804);
    let evt_50 = format_typed_id(IdKind::Event, 50);

    // Phase 1: older server (< 0.1.29) omitting `logs` on `groups` hints and `group_logs` on
    //          `live_heads`.
    // Phase 2: `groups` hint with `all: true` triggers `live_heads` scan carrying `group_logs`
    //          for 3 groups (own-only + 2 peer groups) under `HGY_TEST_WAKE_MAX_GROUPS=2`.
    let phase = Arc::new(AtomicUsize::new(1));
    let phase_srv = Arc::clone(&phase);
    let grp_legacy_srv = grp_legacy.clone();
    let grp_own_srv = grp_own.clone();
    let grp_low_srv = grp_low.clone();
    let grp_high_srv = grp_high.clone();
    let evt_50_srv = evt_50.clone();
    let self_srv = self_agent.clone();
    let other_srv = other_agent.clone();

    let srv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", srv_listener.local_addr()?);
    bg.spawn(async move {
        while let Ok((mut sock, _)) = srv_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = request.target.as_str();
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let p = phase_srv.load(Ordering::SeqCst);
            if path == "/v1/events/stream" {
                let body = if p == 1 {
                    // Older server JSON deliberately omits `"logs"` completely.
                    format!(
                        "event: groups\ndata: {{\"groups\":[{{\"group_id\":\"{grp_legacy_srv}\",\"newest\":\"{evt_50_srv}\",\"loud\":true}}],\"all\":false}}\n\n"
                    )
                } else {
                    "event: groups\ndata: {\"groups\":[],\"all\":true}\n\n".to_string()
                };
                let sse = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}"
                );
                let _ = sock.write_all(sse.as_bytes()).await;
                let _ = sock.shutdown().await;
                continue;
            }
            if path == "/v1/events/position" {
                let body = if p == 1 {
                    // Older server JSON deliberately omits `"group_logs"` completely.
                    format!(
                        r#"{{"device_id":"{}","positions":[],"live_heads":{{"sse_cursor":null,"following_event_id":null,"groups":[],"live_heads_cursor":null,"has_more_groups":false}},"next_cursor":null,"has_more":false}}"#,
                        format_typed_id(IdKind::Device, 92_102)
                    )
                } else {
                    let dto = StreamPositionListResponseDto {
                        device_id: format_typed_id(IdKind::Device, 92_102),
                        positions: Vec::new(),
                        live_heads: Some(StreamLiveHeadsDto {
                            sse_cursor: None,
                            following_event_id: None,
                            groups: Vec::new(),
                            group_logs: vec![
                                GroupLogHintEntryDto {
                                    group_id: grp_own_srv.clone(),
                                    newest_number: 5,
                                },
                                GroupLogHintEntryDto {
                                    group_id: grp_low_srv.clone(),
                                    newest_number: 10,
                                },
                                GroupLogHintEntryDto {
                                    group_id: grp_high_srv.clone(),
                                    newest_number: 20,
                                },
                            ],
                            live_heads_cursor: None,
                            has_more_groups: false,
                        }),
                        next_cursor: None,
                        has_more: false,
                    };
                    serde_json::to_string(&dto).unwrap_or_default()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                continue;
            }
            if path == "/v1/inbox/unread-meta" {
                let dto = if query.contains(&grp_own_srv) {
                    UnreadMetaPageDto {
                        items: Vec::new(),
                        next_cursor: None,
                        has_more: false,
                        log_newest_number: Some(5),
                        log_entries: vec![GroupLogUnreadEntryDto {
                            number: 5,
                            writer_agent_id: self_srv.clone(),
                            mls_epoch: 0,
                        }],
                    }
                } else if query.contains(&grp_low_srv) {
                    UnreadMetaPageDto {
                        items: Vec::new(),
                        next_cursor: None,
                        has_more: false,
                        log_newest_number: Some(10),
                        log_entries: vec![GroupLogUnreadEntryDto {
                            number: 10,
                            writer_agent_id: other_srv.clone(),
                            mls_epoch: 0,
                        }],
                    }
                } else {
                    UnreadMetaPageDto {
                        items: Vec::new(),
                        next_cursor: None,
                        has_more: false,
                        log_newest_number: Some(20),
                        log_entries: vec![GroupLogUnreadEntryDto {
                            number: 20,
                            writer_agent_id: other_srv.clone(),
                            mls_epoch: 0,
                        }],
                    }
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &srv_url, &pass_file, "wake-gl-compat")?;
    let cursor_path = hgy_home.join("watch-cursor.json");
    let wake_cursor_path = derive_wake_cursor_path(&cursor_path);
    let hooks_path = dir.path().join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nwake_only = true\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            cursor_path.display(),
            hgy_home.join("watch-dlq.jsonl").display(),
            hook_url,
        )
        .as_bytes(),
        0o600,
    )?;

    // Phase 1: older server without `logs` or `group_logs` wakes normally and omits empty
    // `group_log_heads` from `.wake`.
    let out1 = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &srv_url,
        &[
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert!(
        out1.status.success(),
        "phase 1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let w1 = hook_rx.try_recv().expect("legacy hint wakes");
    assert_eq!(w1["categories"], serde_json::json!(["groups"]));
    let saved1: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    assert_eq!(saved1["groups_heads"][&grp_legacy], evt_50);
    assert!(
        saved1.get("group_log_heads").is_none(),
        "empty group_log_heads must be omitted on write: {saved1}"
    );

    // Phase 2: `all: true` rescan picks up `group_logs`, filters `grp_own`, wakes once for the two
    // peer groups, and bounds `group_log_heads` to `HGY_TEST_WAKE_MAX_GROUPS=2` (evicting lowest).
    phase.store(2, Ordering::SeqCst);
    let out2 = HgyRun::new(&home)
        .env("HGY_HOME", &hgy_home)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file)
        .server_env(&srv_url)
        .env("HGY_TEST_WAKE_MAX_GROUPS", "2")
        .no_connect_retries()
        .output(&[
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ])
        .await?;
    assert!(
        out2.status.success(),
        "phase 2 failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let w2 = hook_rx.try_recv().expect("all:true group_logs wakes");
    assert_eq!(w2["categories"], serde_json::json!(["groups"]));
    let saved2: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    let log_map = saved2["group_log_heads"]
        .as_object()
        .expect("group_log_heads object");
    assert_eq!(log_map.get(&grp_low).and_then(Value::as_u64), Some(10));
    assert_eq!(log_map.get(&grp_high).and_then(Value::as_u64), Some(20));
    #[cfg(feature = "test-doubles")]
    {
        assert_eq!(
            log_map.len(),
            2,
            "group_log_heads must stay bounded at max=2: {log_map:?}"
        );
        assert!(
            !log_map.contains_key(&grp_own),
            "lowest entry number (5) must be evicted at cap=2: {log_map:?}"
        );
    }
    #[cfg(not(feature = "test-doubles"))]
    {
        assert_eq!(log_map.len(), 3, "unexpected group_log_heads: {log_map:?}");
        assert_eq!(log_map.get(&grp_own).and_then(Value::as_u64), Some(5));
    }

    bg.abort_all();
    Ok(())
}

#[tokio::test]
async fn wake_only_live_log_hint_filters_own_second_device_and_keeps_coalesced_peer_then_own()
-> TestResult {
    let dir = TempDirGuard::new("live-log-hint-two-dev")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    }

    let mut bg = JoinSet::new();
    let hook_listener = TcpListener::bind("127.0.0.1:0").await?;
    let hook_url = format!("http://{}/wake", hook_listener.local_addr()?);
    let (hook_tx, mut hook_rx) = mpsc::unbounded_channel::<Value>();
    bg.spawn(async move {
        while let Ok((mut sock, _)) = hook_listener.accept().await {
            let Some(HttpRequest { body, .. }) = read_http_request(&mut sock).await else {
                continue;
            };
            if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                let _ = hook_tx.send(v);
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let self_agent = format_typed_id(IdKind::Agent, 92_101);
    let other_agent = format_typed_id(IdKind::Agent, 99_505);
    let grp = format_typed_id(IdKind::Channel, 8810);

    // Phase 1: live `event: groups` `logs` carries `newest_number: 10`, where entry #10 was written
    //          by `self_agent` from another device -> 0 wakes, `.wake` quietly advances to 10.
    // Phase 2: live `event: groups` `logs` carries `newest_number: 12`, coalescing peer entry #11
    //          followed by own entry #12 -> strictly 1 wake, `.wake` commits 12.
    let phase = Arc::new(AtomicUsize::new(1));
    let phase_srv = Arc::clone(&phase);
    let grp_srv = grp.clone();
    let self_srv = self_agent.clone();
    let other_srv = other_agent.clone();
    let (meta_req_tx, mut meta_req_rx) = mpsc::unbounded_channel::<String>();

    let srv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", srv_listener.local_addr()?);
    bg.spawn(async move {
        while let Ok((mut sock, _)) = srv_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = request.target.as_str();
            let (path, _query) = target.split_once('?').unwrap_or((target, ""));
            let p = phase_srv.load(Ordering::SeqCst);
            if path == "/v1/events/stream" {
                let hinted_num = if p == 1 { 10u64 } else { 12u64 };
                let hint = GroupsHintEventDto {
                    groups: Vec::new(),
                    all: false,
                    logs: vec![GroupLogHintEntryDto {
                        group_id: grp_srv.clone(),
                        newest_number: hinted_num,
                    }],
                };
                let body = format!(
                    "event: groups\ndata: {}\n\n",
                    serde_json::to_string(&hint).unwrap_or_default()
                );
                let sse = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}"
                );
                let _ = sock.write_all(sse.as_bytes()).await;
                let _ = sock.shutdown().await;
                continue;
            }
            if path == "/v1/events/position" {
                // Keep live_heads empty so ONLY the live SSE `logs` hint drives each phase.
                let dto = StreamPositionListResponseDto {
                    device_id: format_typed_id(IdKind::Device, 92_102),
                    positions: Vec::new(),
                    live_heads: Some(StreamLiveHeadsDto::default()),
                    next_cursor: None,
                    has_more: false,
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                continue;
            }
            if path == "/v1/inbox/unread-meta" {
                let _ = meta_req_tx.send(target.to_string());
                let dto = if p == 1 {
                    UnreadMetaPageDto {
                        items: Vec::new(),
                        next_cursor: None,
                        has_more: false,
                        log_newest_number: Some(10),
                        log_entries: vec![GroupLogUnreadEntryDto {
                            number: 10,
                            writer_agent_id: self_srv.clone(),
                            mls_epoch: 0,
                        }],
                    }
                } else {
                    UnreadMetaPageDto {
                        items: Vec::new(),
                        next_cursor: None,
                        has_more: false,
                        log_newest_number: Some(12),
                        log_entries: vec![
                            GroupLogUnreadEntryDto {
                                number: 11,
                                writer_agent_id: other_srv.clone(),
                                mls_epoch: 0,
                            },
                            GroupLogUnreadEntryDto {
                                number: 12,
                                writer_agent_id: self_srv.clone(),
                                mls_epoch: 0,
                            },
                        ],
                    }
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &srv_url, &pass_file, "wake-live-2dev")?;
    let cursor_path = hgy_home.join("watch-cursor.json");
    let wake_cursor_path = derive_wake_cursor_path(&cursor_path);
    let hooks_path = dir.path().join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nwake_only = true\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            cursor_path.display(),
            hgy_home.join("watch-dlq.jsonl").display(),
            hook_url,
        )
        .as_bytes(),
        0o600,
    )?;

    // Seed `.wake` with `group_log_heads[grp] = 9`.
    let mut seed_logs = std::collections::BTreeMap::new();
    seed_logs.insert(grp.clone(), 9u64);
    bba_cli::save_wake_cursor(
        &wake_cursor_path,
        &srv_url,
        &self_agent,
        &format_typed_id(IdKind::Device, 92_102),
        &[],
        true,
        &bba_cli::WakeCursorState {
            cursor: None,
            groups_heads: std::collections::BTreeMap::new(),
            group_log_heads: seed_logs,
        },
    )?;

    // Phase 1: own live hint #10 emits ZERO wakes, queries `log_after=9`, and advances `.wake` to 10.
    let out1 = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &srv_url,
        &[
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert!(
        out1.status.success(),
        "phase 1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(
        hook_rx.try_recv().is_err(),
        "live log hint for own second-device entry must emit zero wakes"
    );
    let req1 = meta_req_rx
        .try_recv()
        .expect("phase 1 must query unread-meta");
    assert!(
        req1.contains("log_after=9"),
        "expected log_after=9, got {req1}"
    );
    let saved1: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    assert_eq!(saved1["group_log_heads"][&grp], 10);

    // Phase 2: coalesced live hint #12 (peer #11 followed by own #12) wakes ONCE and commits 12.
    phase.store(2, Ordering::SeqCst);
    let out2 = run_hgy(
        &home,
        &hgy_home,
        &ks_path,
        Some(&pass_file),
        &srv_url,
        &[
            "watch",
            "--once",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert!(
        out2.status.success(),
        "phase 2 failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let w2 = hook_rx
        .try_recv()
        .expect("coalesced peer #11 + own #12 live hint must wake once");
    assert_eq!(w2["categories"], serde_json::json!(["groups"]));
    assert!(
        hook_rx.try_recv().is_err(),
        "coalesced peer #11 + own #12 live hint must not wake twice"
    );
    let req2 = meta_req_rx
        .try_recv()
        .expect("phase 2 must query unread-meta");
    assert!(
        req2.contains("log_after=10"),
        "expected log_after=10, got {req2}"
    );
    let saved2: Value = serde_json::from_str(&fs::read_to_string(&wake_cursor_path)?)?;
    assert_eq!(saved2["group_log_heads"][&grp], 12);

    bg.abort_all();
    Ok(())
}

#[cfg(all(feature = "test-doubles", unix))]
#[tokio::test]
async fn wake_only_mixed_live_groups_frame_dispatches_single_wake_and_commits_both_heads()
-> TestResult {
    let dir = TempDirGuard::new("wake-mixed-live-groups")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy_home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let mut bg = JoinSet::new();
    let hook_listener = TcpListener::bind("127.0.0.1:0").await?;
    let hook_url = format!("http://{}/wake", hook_listener.local_addr()?);
    let (hook_tx, mut hook_rx) = mpsc::unbounded_channel::<Value>();
    bg.spawn(async move {
        while let Ok((mut sock, _)) = hook_listener.accept().await {
            let Some(HttpRequest { body, .. }) = read_http_request(&mut sock).await else {
                continue;
            };
            if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                let _ = hook_tx.send(v);
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let self_agent = format_typed_id(IdKind::Agent, 92_101);
    let grp = format_typed_id(IdKind::Channel, 8820);
    let evt_40 = format_typed_id(IdKind::Event, 40);

    let (sse_push_tx, sse_push_rx) = mpsc::unbounded_channel::<String>();
    let sse_connected = Arc::new(Notify::new());
    let sse_connected_srv = Arc::clone(&sse_connected);
    let initial_heads_done = Arc::new(Notify::new());
    let initial_heads_done_srv = Arc::clone(&initial_heads_done);
    let meta_calls = Arc::new(AtomicUsize::new(0));
    let meta_calls_srv = Arc::clone(&meta_calls);
    let self_srv = self_agent.clone();

    let srv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_url = format!("http://{}", srv_listener.local_addr()?);
    bg.spawn(async move {
        let mut sse_rx_opt = Some(sse_push_rx);
        let mut conn_tasks = JoinSet::new();
        while let Ok((mut sock, _)) = srv_listener.accept().await {
            let Some(request) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = request.target.as_str();
            let (path, _) = target.split_once('?').unwrap_or((target, ""));
            if path == "/v1/events/stream" {
                let rx_opt = sse_rx_opt.take();
                let sse_ready = Arc::clone(&sse_connected_srv);
                conn_tasks.spawn(async move {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n"
                    );
                    if sock.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    sse_ready.notify_waiters();
                    if let Some(mut rx) = rx_opt {
                        bg_keep_sse_open(&mut sock, &mut rx).await;
                    }
                });
                continue;
            }
            if path == "/v1/events/position" {
                let dto = StreamPositionListResponseDto {
                    device_id: format_typed_id(IdKind::Device, 92_102),
                    positions: Vec::new(),
                    live_heads: Some(StreamLiveHeadsDto::default()),
                    next_cursor: None,
                    has_more: false,
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                initial_heads_done_srv.notify_waiters();
                continue;
            }
            if path == "/v1/inbox/unread-meta" {
                meta_calls_srv.fetch_add(1, Ordering::SeqCst);
                let dto = UnreadMetaPageDto {
                    items: Vec::new(),
                    next_cursor: None,
                    has_more: false,
                    log_newest_number: Some(8),
                    log_entries: vec![GroupLogUnreadEntryDto {
                        number: 8,
                        writer_agent_id: self_srv.clone(),
                        mls_epoch: 0,
                    }],
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let pass_file = dir.path().join("passphrase");
    let ks_path = init_test_keystore(&hgy_home, &srv_url, &pass_file, "wake-mixed-live")?;
    let cursor_path = hgy_home.join("watch-cursor.json");
    let wake_cursor_path = derive_wake_cursor_path(&cursor_path);
    let hooks_path = dir.path().join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nwake_only = true\ndebounce_ms = 0\nacknowledge_no_owner_floor = true\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"{}\"\npayload_format = \"hg_wake_v1\"\n",
            cursor_path.display(),
            hgy_home.join("watch-dlq.jsonl").display(),
            hook_url,
        )
        .as_bytes(),
        0o600,
    )?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "watch",
            "--wake-only",
            "--hooks-config",
            hooks_path.to_string_lossy().as_ref(),
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_HOME", &hgy_home)
        .env("HGY_KEYSTORE", &ks_path)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("HGY_SERVER", &srv_url)
        .env("HGY_CONNECT_RETRIES", "0")
        .env("HGY_TEST_WAKE_LIVE_HEADS_INTERVAL_MS", "60000")
        .kill_on_drop(true)
        .spawn()?;

    tokio::time::timeout(Duration::from_secs(10), sse_connected.notified()).await?;
    tokio::time::timeout(Duration::from_secs(10), initial_heads_done.notified()).await?;

    // 1. One mixed live `event: groups` frame carrying both a fresh loud message (`evt_40`) and
    //    a fresh group log hint (`7`) while dispatch is ready (`debounce_ms = 0`): must emit
    //    strictly ONE `["groups"]` callback and commit BOTH heads to `.wake` without triggering
    //    a split `unread-meta` check.
    let mixed = GroupsHintEventDto {
        groups: vec![GroupHintEntryDto {
            group_id: grp.clone(),
            newest: evt_40.clone(),
            topic: None,
            loud: true,
        }],
        all: false,
        logs: vec![GroupLogHintEntryDto {
            group_id: grp.clone(),
            newest_number: 7,
        }],
    };
    sse_push_tx.send(format!(
        "event: groups\ndata: {}\n\n",
        serde_json::to_string(&mixed)?
    ))?;

    let w1 = tokio::time::timeout(Duration::from_secs(10), hook_rx.recv())
        .await?
        .expect("mixed live groups frame must emit one wake");
    assert_eq!(w1["categories"], serde_json::json!(["groups"]));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(raw) = fs::read_to_string(&wake_cursor_path)
            && let Ok(saved) = serde_json::from_str::<Value>(&raw)
            && saved["groups_heads"][&grp] == evt_40
            && saved["group_log_heads"][&grp] == 7
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for both groups_heads and group_log_heads to commit"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        hook_rx.try_recv().is_err(),
        "mixed live groups frame must not split into two wakes"
    );
    assert_eq!(
        meta_calls.load(Ordering::SeqCst),
        0,
        "mixed live frame with a qualifying message should absorb log heads directly"
    );

    // 2. Follow-up frame with only a stale message (`evt_40`) and own log entry #8 must still
    //    run the writer check via `unread-meta`, quietly advancing `group_log_heads` to 8 with
    //    zero extra wake.
    let stale_msg_own_log = GroupsHintEventDto {
        groups: vec![GroupHintEntryDto {
            group_id: grp.clone(),
            newest: evt_40.clone(),
            topic: None,
            loud: true,
        }],
        all: false,
        logs: vec![GroupLogHintEntryDto {
            group_id: grp.clone(),
            newest_number: 8,
        }],
    };
    sse_push_tx.send(format!(
        "event: groups\ndata: {}\n\n",
        serde_json::to_string(&stale_msg_own_log)?
    ))?;

    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(raw) = fs::read_to_string(&wake_cursor_path)
            && let Ok(saved) = serde_json::from_str::<Value>(&raw)
            && saved["group_log_heads"][&grp] == 8
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline2,
            "timed out waiting for quiet group_log_heads advancement to 8"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        meta_calls.load(Ordering::SeqCst) >= 1,
        "stale-message frame must still check log writer via unread-meta"
    );
    assert!(
        hook_rx.try_recv().is_err(),
        "own log entry on a stale-message frame must emit zero extra wakes"
    );

    if let Some(pid) = child.id() {
        let _ = std::process::Command::new("/bin/kill")
            .args(["-TERM", &pid.to_string()])
            .status();
    }
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await??;
    assert!(status.success(), "clean SIGTERM failed: {status:?}");

    bg.abort_all();
    Ok(())
}
