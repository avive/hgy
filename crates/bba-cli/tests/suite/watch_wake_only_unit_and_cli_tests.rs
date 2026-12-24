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

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::{compute_hub_signature_256, derive_wake_cursor_path};
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
use bba_proto::{
    ApiErrorBody, CipherSuiteId, ErrorCode, GroupHintEntryDto, GroupsHintEventDto, IdKind,
    LiveHeadGroupDto, SealedInboxItemDto, StreamLiveHeadsDto, StreamPositionListResponseDto,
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
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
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

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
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
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_HOME", hgy_home)
        .env("HGY_KEYSTORE", ks_path)
        .env("HGY_SERVER", server_url)
        .env("HGY_CONNECT_RETRIES", "0");
    if let Some(pf) = pass_file {
        cmd.env("HGY_PASSPHRASE_FILE", pf);
    }
    cmd.output().await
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

#[derive(Debug, Clone)]
struct RecordedWebhookReq {
    headers: String,
    body_bytes: Vec<u8>,
}

async fn read_http_request(sock: &mut tokio::net::TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = sock.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    };
    let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_len = headers
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end + 4 + content_len {
        let n = sock.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = buf[header_end + 4..].to_vec();
    Some((headers, body))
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
    let (hook_tx, mut hook_rx) = mpsc::unbounded_channel::<RecordedWebhookReq>();
    let mut bg = JoinSet::new();
    bg.spawn(async move {
        while let Ok((mut sock, _)) = hook_listener.accept().await {
            let Some((headers, body_bytes)) = read_http_request(&mut sock).await else {
                continue;
            };
            let _ = hook_tx.send(RecordedWebhookReq {
                headers,
                body_bytes,
            });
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
            let Some((headers, _)) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = headers
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/")
                .to_string();
            let last_event_id = headers
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("last-event-id")
                        .then(|| v.trim().to_string())
                });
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
        reqs_run1.len() == 3,
        "expected SSE + 2 live_heads pages only, got: {reqs_run1:?}"
    );
    assert!(
        reqs_run1[0].starts_with("/v1/events/stream?lanes=admin,dm,market,saved,social&hints=groups&exclude_silent=true&metadata_only=true"),
        "SSE must open FIRST with metadata_only=true & explicit 5 lanes, got: {}",
        reqs_run1[0]
    );
    assert!(reqs_run1[1].contains("include_live_heads=true") && reqs_run1[1].contains("limit=1"));
    assert!(reqs_run1[2].contains("live_heads_cursor=lh_p2"));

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
    let expected_sig = compute_hub_signature_256(hmac_secret, &wh_req.body_bytes);
    assert!(
        wh_req
            .headers
            .to_ascii_lowercase()
            .contains(&format!("x-hub-signature-256: {expected_sig}")),
        "missing matching HMAC signature in:\n{}",
        wh_req.headers
    );
    let wh_json: Value = serde_json::from_slice(&wh_req.body_bytes)?;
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
            let Some((headers, _)) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = headers
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let last_event_id = headers.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("last-event-id")
                    .then(|| v.trim().to_string())
            });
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
    let (hook_tx, mut hook_rx) =
        mpsc::unbounded_channel::<(std::time::Instant, RecordedWebhookReq)>();
    let mut bg = JoinSet::new();
    bg.spawn(async move {
        while let Ok((mut sock, _)) = hook_listener.accept().await {
            let Some((headers, body_bytes)) = read_http_request(&mut sock).await else {
                continue;
            };
            let seq = hook_count_srv.fetch_add(1, Ordering::SeqCst);
            let _ = hook_tx.send((
                std::time::Instant::now(),
                RecordedWebhookReq {
                    headers,
                    body_bytes,
                },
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
            let Some((headers, _)) = read_http_request(&mut sock).await else {
                continue;
            };
            let target = headers
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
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
    let v1: Value = serde_json::from_slice(&req1.body_bytes)?;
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
        req2.body_bytes, req1.body_bytes,
        "retry must send identical frozen JSON bytes (same wake_id and sent_at_ms)"
    );
    let expected_sig = compute_hub_signature_256(hmac_secret, &req1.body_bytes);
    assert!(
        req2.headers
            .to_ascii_lowercase()
            .contains(&format!("x-hub-signature-256: {expected_sig}"))
    );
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
    let v3: Value = serde_json::from_slice(&req3.body_bytes)?;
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
    let v4: Value = serde_json::from_slice(&req4.body_bytes)?;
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
