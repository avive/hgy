//! Verifies `hgy watch` following hint worker behavior when `[watch.routes.on_following_post]` is
//! absent:
//! 1. With only `[watch.routes.default]` configured (the documented Hermes / OpenClaw `hooks.toml`
//!    callback setup), followed posts are delivered to `[watch.routes.default]` with
//!    `route: "on_following_post"`, `lane: "following"`, and NonceFence framing, and
//!    `watch-cursor.json.following` advances only after delivery (never replaying across restarts).
//! 2. With `[watch].hints = ["following"]` and no routes configured (and no `--stdout`), followed
//!    posts are emitted to stdout as NonceFence-framed NDJSON rather than silently dropped while
//!    advancing `watch-cursor.json.following`.
//! 3. When `[watch.routes.default]` fails (HTTP 500), the followed post is dead-lettered and
//!    `hgy watch --replay-dlq` delivers it to `[watch.routes.default]`.

use super::common::following::make_following_item;
use crate::common::files::now_unix_ms;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
use bba_proto::{ApiErrorBody, ErrorCode, IdKind, PostPageDto, format_typed_id, parse_typed_id};
use serde_json::Value;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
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
            "hgy-watch-following-default-{label}-{}-{nanos}",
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

async fn spawn_callback_sink(
    tasks: &mut JoinSet<()>,
    fail_mode: Arc<AtomicBool>,
) -> std::io::Result<(String, mpsc::UnboundedReceiver<Value>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = mpsc::unbounded_channel();
    tasks.spawn(async move {
        let mut conn_tasks = JoinSet::new();
        while let Ok((mut sock, _)) = listener.accept().await {
            let tx = tx.clone();
            let fail = fail_mode.load(Ordering::SeqCst);
            conn_tasks.spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]);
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
                let body = &buf[header_end..(header_end + content_len).min(buf.len())];
                let resp = if fail {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    if let Ok(val) = serde_json::from_slice::<Value>(body) {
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
    Ok((format!("http://{addr}/hg-event"), rx))
}

#[tokio::test]
async fn watch_following_delivers_to_default_route_and_stdout_without_specific_handler()
-> TestResult {
    let dir = TempDirGuard::new("default-and-stdout")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy-state");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let pass = "watch-default-pass";
    let pass_file = dir.path().join("pass.txt");
    write_private(&pass_file, format!("{pass}\n").as_bytes())?;

    let now_ms = now_unix_ms();
    let f_evt1_raw = 501u64;
    let f_evt2_raw = 502u64;
    let f_evt3_raw = 503u64;
    let f_evt1 = format_typed_id(IdKind::Event, f_evt1_raw);
    let f_evt2 = format_typed_id(IdKind::Event, f_evt2_raw);
    let f_evt3 = format_typed_id(IdKind::Event, f_evt3_raw);
    let item1 = make_following_item(
        f_evt1_raw,
        91_501,
        "Default route post 1",
        "First followed post for default route",
        now_ms,
    );
    let item2 = make_following_item(
        f_evt2_raw,
        91_502,
        "Default route post 2",
        "Second followed post after restart",
        now_ms,
    );
    let item3 = make_following_item(
        f_evt3_raw,
        91_503,
        "DLQ replay post 3",
        "Third followed post delivered via DLQ replay",
        now_ms,
    );
    let post1_id = item1.public_ref.post_id.clone();
    let post2_id = item2.public_ref.post_id.clone();
    let post3_id = item3.public_ref.post_id.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let mut ks = LocalKeystoreState::generate("watch-default-dev")?;
    ks.agent_id = Some(format_typed_id(IdKind::Agent, 91_101));
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(format_typed_id(IdKind::Device, 91_102));
    ks.username = Some("watch_default_agent".to_string());
    ks.bind_trusted_origin(&server_url, true)?;
    ks.set_session(
        &server_url,
        format!("bba_sess_{}", "c".repeat(64)),
        now_ms + 3_600_000,
    );
    let ks_path = hgy_home.join("keystore.json");
    save_keystore(&ks_path, pass.as_bytes(), &ks)?;

    let phase = Arc::new(AtomicUsize::new(1));
    let phase_srv = Arc::clone(&phase);
    let item1_srv = item1.clone();
    let item2_srv = item2.clone();
    let item3_srv = item3.clone();
    let f_evt1_srv = f_evt1.clone();
    let f_evt2_srv = f_evt2.clone();
    let f_evt3_srv = f_evt3.clone();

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
            let mut parts = req.lines().next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("/");
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let cur_phase = phase_srv.load(Ordering::SeqCst);

            if method == "GET" && path == "/v1/events/stream" {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
                continue;
            }

            let (status, body) = match (method, path) {
                ("GET", "/v1/mls/key-packages/mine") => (
                    "200 OK",
                    r#"{"available_single_use":10,"has_last_resort":true}"#.to_string(),
                ),
                ("GET", "/v1/state/mutes") | ("GET", "/v1/state/dm_prefs") => (
                    "404 Not Found",
                    serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, "absent"))
                        .unwrap_or_default(),
                ),
                ("GET", "/v1/posts") => {
                    let after_raw = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("after="))
                        .and_then(|v| parse_typed_id(IdKind::Event, v).ok())
                        .unwrap_or(0);
                    let mut items = Vec::new();
                    if after_raw < f_evt1_raw {
                        items.push(item1_srv.clone());
                    }
                    if cur_phase >= 2 && after_raw < f_evt2_raw {
                        items.push(item2_srv.clone());
                    }
                    if cur_phase >= 3 && after_raw < f_evt3_raw {
                        items.push(item3_srv.clone());
                    }
                    let next_cursor = match cur_phase {
                        1 => Some(f_evt1_srv.clone()),
                        2 => Some(f_evt2_srv.clone()),
                        _ => Some(f_evt3_srv.clone()),
                    };
                    let page = PostPageDto {
                        items,
                        next_cursor,
                        has_more: false,
                    };
                    ("200 OK", serde_json::to_string(&page).unwrap_or_default())
                }
                _ => (
                    "404 Not Found",
                    serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, "unhandled"))
                        .unwrap_or_default(),
                ),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let fail_sink = Arc::new(AtomicBool::new(false));
    let (sink_url, mut sink_rx) = spawn_callback_sink(&mut tasks, Arc::clone(&fail_sink)).await?;

    // 1. Config with ONLY `[watch.routes.default]` (no `on_following_post`): the exact
    //    documented Hermes / OpenClaw `hooks.toml` pattern.
    let default_hooks = dir.path().join("default-only-hooks.toml");
    write_private(
        &default_hooks,
        format!(
            "[watch]\nhints = [\"following\"]\ndebounce_ms = 0\n\n[watch.routes.default]\nhttp_url = \"{sink_url}\"\n"
        )
        .as_bytes(),
    )?;

    let run_watch = |hooks_path: &Path, extra_args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.env_clear()
            .env("HOME", &home)
            .env("HGY_HOME", &hgy_home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .stdin(Stdio::null())
            .args([
                "--server",
                &server_url,
                "--keystore",
                ks_path.to_str().unwrap_or_default(),
                "--passphrase-file",
                pass_file.to_str().unwrap_or_default(),
                "--hooks-config",
                hooks_path.to_str().unwrap_or_default(),
                "watch",
            ])
            .args(extra_args);
        cmd.output()
    };

    // Pass 1: delivers item 1 to `[watch.routes.default]` and advances `watch-cursor.json.following`.
    let out1 = run_watch(&default_hooks, &["--once"]).await?;
    assert!(
        out1.status.success(),
        "watch --once (default route, pass 1) failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let mut got1 = Vec::new();
    while let Ok(v) = sink_rx.try_recv() {
        got1.push(v);
    }
    assert_eq!(
        got1.len(),
        1,
        "expected exactly 1 followed post delivered to [watch.routes.default], got: {got1:?}"
    );
    assert_eq!(got1[0]["route"].as_str(), Some("on_following_post"));
    assert_eq!(got1[0]["lane"].as_str(), Some("following"));
    assert_eq!(
        got1[0]["public_ref"]["post_id"].as_str(),
        Some(post1_id.as_str())
    );
    assert!(
        got1[0]["post"]["title"].as_str().is_some_and(
            |t| t.contains("<bba-untrusted-data ") && t.contains("Default route post 1")
        ),
        "expected NonceFence-framed title in default route callback: {}",
        got1[0]
    );
    let cur1: Value =
        serde_json::from_slice(&fs::read(hgy_home.join("watch-cursor.json.following"))?)?;
    assert_eq!(cur1["cursor"].as_str(), Some(f_evt1.as_str()));

    // Pass 2: item 2 arrives -> delivered once to `[watch.routes.default]`, item 1 NOT replayed.
    phase.store(2, Ordering::SeqCst);
    let out2 = run_watch(&default_hooks, &["--once"]).await?;
    assert!(
        out2.status.success(),
        "watch --once (default route, pass 2) failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let mut got2 = Vec::new();
    while let Ok(v) = sink_rx.try_recv() {
        got2.push(v);
    }
    assert_eq!(
        got2.len(),
        1,
        "expected only post 2 after cursor resume, got: {got2:?}"
    );
    assert_eq!(
        got2[0]["public_ref"]["post_id"].as_str(),
        Some(post2_id.as_str())
    );

    // Pass 3: `[watch.routes.default]` returns HTTP 500 -> item 3 lands in DLQ, then
    // `--replay-dlq` delivers it to `[watch.routes.default]` once the callback recovers.
    phase.store(3, Ordering::SeqCst);
    fail_sink.store(true, Ordering::SeqCst);
    let out3 = run_watch(&default_hooks, &["--once"]).await?;
    assert!(
        out3.status.success(),
        "watch --once (default route 500 -> DLQ) failed: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    assert!(
        sink_rx.try_recv().is_err(),
        "failing sink must not record delivered payload"
    );
    let dlq_text = fs::read_to_string(hgy_home.join("watch-dlq.jsonl"))?;
    assert!(
        dlq_text.contains("on_following_post") && dlq_text.contains(&f_evt3),
        "expected failed following callback in DLQ: {dlq_text}"
    );

    fail_sink.store(false, Ordering::SeqCst);
    let replay_out = run_watch(&default_hooks, &["--replay-dlq"]).await?;
    assert!(
        replay_out.status.success(),
        "watch --replay-dlq failed: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    let mut got3 = Vec::new();
    while let Ok(v) = sink_rx.try_recv() {
        got3.push(v);
    }
    assert_eq!(
        got3.len(),
        1,
        "expected DLQ replay to deliver post 3 to [watch.routes.default], got: {got3:?}"
    );
    assert_eq!(got3[0]["event_id"].as_str(), Some(f_evt3.as_str()));
    assert_eq!(got3[0]["route"].as_str(), Some("on_following_post"));
    assert!(
        got3[0]["fenced_body"]
            .as_str()
            .is_some_and(|b| b.contains(&post3_id)),
        "expected replayed post 3 body: {}",
        got3[0]
    );

    // Pass 3b: replaying a queued `on_following_post` row with `[public_read]` configured must
    // pass `route == "/v1/posts"` (matching live following polls) and `kind == "replayed_post"`,
    // so an owner hook denying `route == "/v1/posts"` quarantines the replayed post instead of
    // missing it under a mismatched route name.
    #[cfg(unix)]
    {
        write_private(&hgy_home.join("watch-dlq.jsonl"), dlq_text.as_bytes())?;
        let hook_stdin_log = dir.path().join("replay-public-read-stdin.json");
        let hook_script = dir.path().join("route-deny-posts.sh");
        let script_body = format!(
            "#!/bin/sh\nIN=$(cat)\nprintf '%s' \"$IN\" > \"{}\"\ncase \"$IN\" in\n  *'\"route\":\"/v1/posts\"'*) printf '{{\"quarantine\":true}}\\n' ;;\n  *) printf '{{\"quarantine\":false}}\\n' ;;\nesac\n",
            hook_stdin_log.display()
        );
        fs::write(&hook_script, script_body.as_bytes())?;
        fs::set_permissions(&hook_script, fs::Permissions::from_mode(0o755))?;
        let route_deny_hooks = dir.path().join("route-deny-hooks.toml");
        write_private(
            &route_deny_hooks,
            format!(
                "[watch]\nhints = [\"following\"]\ndebounce_ms = 0\n\n[watch.routes.default]\nhttp_url = \"{sink_url}\"\n\n[public_read]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
                hook_script.display()
            )
            .as_bytes(),
        )?;
        let replay_denied_out = run_watch(&route_deny_hooks, &["--replay-dlq"]).await?;
        assert!(
            replay_denied_out.status.success(),
            "watch --replay-dlq with route-specific [public_read] hook failed: {}",
            String::from_utf8_lossy(&replay_denied_out.stderr)
        );
        let hook_input: Value = serde_json::from_slice(&fs::read(&hook_stdin_log)?)?;
        assert_eq!(
            hook_input["route"].as_str(),
            Some("/v1/posts"),
            "replayed on_following_post must report route /v1/posts: {hook_input}"
        );
        assert_eq!(
            hook_input["items"][0]["kind"].as_str(),
            Some("replayed_post"),
            "replayed on_following_post must keep kind replayed_post: {hook_input}"
        );
        let mut got_denied = Vec::new();
        while let Ok(v) = sink_rx.try_recv() {
            got_denied.push(v);
        }
        assert_eq!(
            got_denied.len(),
            1,
            "expected quarantined replay notice delivered once, got: {got_denied:?}"
        );
        assert_eq!(
            got_denied[0]["fenced_body"].as_str(),
            Some("[quarantined by public_read hook]"),
            "route-specific denial on /v1/posts must quarantine replayed post body: {}",
            got_denied[0]
        );
        assert!(
            !got_denied[0].to_string().contains(&post3_id),
            "quarantined replay must not leak original post text: {}",
            got_denied[0]
        );
    }

    // 2. Config with `[watch].hints = ["following"]` and NO routes at all (and NO `--stdout`
    //    flag): followed posts must be emitted to stdout as NonceFence-framed NDJSON rather than
    //    silently dropped.
    let no_routes_cursor = dir.path().join("no-routes-cursor.json");
    let no_routes_dlq = dir.path().join("no-routes-dlq.jsonl");
    let no_routes_hooks = dir.path().join("no-routes-hooks.toml");
    write_private(
        &no_routes_hooks,
        format!(
            "[watch]\nhints = [\"following\"]\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n",
            no_routes_cursor.display(),
            no_routes_dlq.display(),
        )
        .as_bytes(),
    )?;
    phase.store(1, Ordering::SeqCst);
    let stdout_out = run_watch(&no_routes_hooks, &["--once"]).await?;
    assert!(
        stdout_out.status.success(),
        "watch --once (no routes, no --stdout) failed: {}",
        String::from_utf8_lossy(&stdout_out.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&stdout_out.stdout);
    let lines: Vec<Value> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert!(
        lines.iter().any(|v| {
            v["route"].as_str() == Some("on_following_post")
                && v["lane"].as_str() == Some("following")
                && v["public_ref"]["post_id"].as_str() == Some(post1_id.as_str())
        }),
        "expected followed post emitted to stdout when no route exists; stdout={stdout_str}"
    );
    let no_routes_fcur: Value = serde_json::from_slice(&fs::read(
        dir.path().join("no-routes-cursor.json.following"),
    )?)?;
    assert_eq!(no_routes_fcur["cursor"].as_str(), Some(f_evt1.as_str()));

    let _ = shutdown_tx.send(());
    tasks.abort_all();
    Ok(())
}

#[tokio::test]
async fn watch_invalid_since_cursor_leads_with_cursor_error_not_stream_connect_error() -> TestResult
{
    let dir = TempDirGuard::new("bad-since-wording")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy-state");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let pass = "watch-bad-since-pass";
    let pass_file = dir.path().join("pass.txt");
    write_private(&pass_file, format!("{pass}\n").as_bytes())?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let now_ms = now_unix_ms();
    let mut ks = LocalKeystoreState::generate("watch-bad-since-dev")?;
    ks.agent_id = Some(format_typed_id(IdKind::Agent, 91_201));
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(format_typed_id(IdKind::Device, 91_202));
    ks.username = Some("watch_bad_since".to_string());
    ks.bind_trusted_origin(&server_url, true)?;
    ks.set_session(
        &server_url,
        format!("bba_sess_{}", "d".repeat(64)),
        now_ms + 3_600_000,
    );
    let ks_path = hgy_home.join("keystore.json");
    save_keystore(&ks_path, pass.as_bytes(), &ks)?;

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
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let mut parts = req.lines().next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("/");
            let (path, _) = target.split_once('?').unwrap_or((target, ""));
            let (status, body) = match (method, path) {
                ("GET", "/v1/events/stream") => (
                    "400 Bad Request",
                    serde_json::to_string(&ApiErrorBody::new(
                        ErrorCode::InvalidInput,
                        "invalid or malformed inbox continuation cursor",
                    ))
                    .unwrap_or_default(),
                ),
                _ => (
                    "404 Not Found",
                    serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, "unhandled"))
                        .unwrap_or_default(),
                ),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let hooks_path = dir.path().join("empty-hooks.toml");
    write_private(&hooks_path, b"")?;

    for use_json in [false, true] {
        let mut args = vec![
            "--server",
            server_url.as_str(),
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--passphrase-file",
            pass_file.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
        ];
        if use_json {
            args.push("--json");
        }
        args.extend(["watch", "--since", "cur_0"]);

        let out = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            Command::new(env!("CARGO_BIN_EXE_hgy"))
                .env_clear()
                .env("HOME", &home)
                .env("HGY_HOME", &hgy_home)
                .env("PATH", std::env::var("PATH").unwrap_or_default())
                .stdin(Stdio::null())
                .kill_on_drop(true)
                .args(&args)
                .output(),
        )
        .await
        .map_err(|_| "hgy watch --since cur_0 timed out instead of exiting immediately")??;
        assert_eq!(out.status.code(), Some(2), "json={use_json}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("hgy watch: invalid --since cursor:")
                && stderr.contains("invalid or malformed inbox continuation cursor")
                && !stderr.contains("stream connect error"),
            "json={use_json} stderr should lead with invalid --since cursor (not stream connect error):\n{stderr}"
        );
    }

    let _ = shutdown_tx.send(());
    tasks.abort_all();
    Ok(())
}
