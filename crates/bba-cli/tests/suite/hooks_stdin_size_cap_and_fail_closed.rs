//! Integration tests verifying the bounded `4 MiB` (`MAX_HOOK_INPUT_BYTES`) serialized JSON input
//! cap across all `hgy` hook delivery paths:
//! 1. Exact boundary (`4 MiB` succeeds, `4 MiB + 1` fails closed with `InputTooLarge` and
//!    `is_hang() == false`), paid-item-scale `~1.07 MB` payload acceptance, and JSON-escape
//!    expansion detection (raw string `< 4 MiB` expanding past `4 MiB` after escaping).
//! 2. Command hook stdin delivery (`dispatch_watch_route(Command)`) accepts exact `4 MiB` and
//!    `~1.07 MB` payloads with complete byte-exact stdin delivery, and rejects `4 MiB + 1`
//!    fail-closed WITHOUT spawning the hook child process.
//! 3. `[post_decrypt]` hook (`apply_post_decrypt_hook`) accepts `~1.07 MB` payloads, and on
//!    `> 4 MiB` fails closed with `quarantined: true`, `hook_failed: true`, and
//!    `hook_timed_out_or_crashed: false` (never tripping hang circuit breakers or spawning the
//!    child, and never leaking raw plaintext).
//! 4. Loopback HTTP (`WatchRouteTarget::HttpUrl`) and Unix socket (`WatchRouteTarget::UnixSocket`)
//!    watch callbacks deliver `~1.1 MiB` payloads cleanly and reject `> 4 MiB` fail-closed BEFORE
//!    opening any TCP or Unix socket connection.

use bba_cli::hooks_config::{
    PostDecryptHookConfig, PostDecryptHookEntry, WatchRouteConfig, WatchRouteTarget,
};
use bba_cli::{
    HookCommandError, MAX_HOOK_INPUT_BYTES, apply_post_decrypt_hook, dispatch_watch_route,
    encode_bounded_hook_payload,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "hg-hook-cap-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn build_json_payload_of_exact_serialized_len(target_len: usize) -> Value {
    let overhead = r#"{"body":""}"#.len();
    assert!(
        target_len >= overhead,
        "target_len must cover JSON wrapper overhead"
    );
    let body = "a".repeat(target_len - overhead);
    let val = json!({ "body": body });
    let encoded_len = serde_json::to_vec(&val).map(|v| v.len()).unwrap_or(0);
    assert_eq!(encoded_len, target_len);
    val
}

#[cfg(unix)]
fn write_executable_script(path: &Path, script: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::write(path, script)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[test]
fn hook_input_encoder_enforces_exact_4_mib_boundary_and_json_escape_expansion() {
    assert_eq!(MAX_HOOK_INPUT_BYTES, 4 * 1024 * 1024);

    // 1. Paid-item-scale payload (~1.07 MB, matching doc 06 measurement) passes cleanly.
    let paid_item_scale = build_json_payload_of_exact_serialized_len(1_072_530);
    let encoded = encode_bounded_hook_payload(&paid_item_scale)
        .expect("1.07 MB paid-item-scale payload must pass 4 MiB cap");
    assert_eq!(encoded.len(), 1_072_530);

    // 2. Exact MAX_HOOK_INPUT_BYTES (4,194,304 B) succeeds.
    let exact_cap = build_json_payload_of_exact_serialized_len(MAX_HOOK_INPUT_BYTES);
    let encoded_exact =
        encode_bounded_hook_payload(&exact_cap).expect("exact 4 MiB payload must pass cap");
    assert_eq!(encoded_exact.len(), MAX_HOOK_INPUT_BYTES);

    // 3. MAX_HOOK_INPUT_BYTES + 1 (4,194,305 B) fails closed with InputTooLarge and is_hang == false.
    let over_by_one = build_json_payload_of_exact_serialized_len(MAX_HOOK_INPUT_BYTES + 1);
    let err = encode_bounded_hook_payload(&over_by_one)
        .expect_err("4 MiB + 1 payload must be rejected fail-closed");
    assert_eq!(
        err,
        HookCommandError::InputTooLarge {
            limit_bytes: MAX_HOOK_INPUT_BYTES
        }
    );
    assert!(
        !err.is_hang(),
        "oversized hook input must not be classified as a process hang"
    );
    assert!(!err.is_timeout());
    assert!(
        err.to_string().contains("4194304"),
        "error message should state exact byte cap: {err}"
    );

    // 4. Raw string strictly under 4 MiB whose JSON escaping pushes serialized bytes past 4 MiB
    //    must still be caught fail-closed (2,100,000 raw '"' chars -> 4,200,000 escaped bytes).
    let escaped_expansion = json!({ "body": "\"".repeat(2_100_000) });
    let err_escaped = encode_bounded_hook_payload(&escaped_expansion)
        .expect_err("JSON-escaped expansion past 4 MiB must fail closed");
    assert_eq!(
        err_escaped,
        HookCommandError::InputTooLarge {
            limit_bytes: MAX_HOOK_INPUT_BYTES
        }
    );
    assert!(!err_escaped.is_hang());
}

#[cfg(unix)]
#[tokio::test]
async fn command_hook_and_post_decrypt_accept_exact_cap_and_reject_oversized_without_spawning() {
    let dir = TempDirGuard::new("cmd-post-decrypt").expect("temp dir");

    let count_file = dir.path().join("stdin-count.txt");
    let counter_script = dir.path().join("count-stdin.sh");
    write_executable_script(
        &counter_script,
        "#!/bin/sh\nwc -c > \"$1\"\nprintf '{\"quarantine\":false}\\n'\n",
    )
    .expect("write counter script");

    let marker_file = dir.path().join("must-not-spawn.marker");
    let marker_script = dir.path().join("marker.sh");
    write_executable_script(
        &marker_script,
        "#!/bin/sh\nprintf 'spawned\\n' > \"$1\"\nexit 0\n",
    )
    .expect("write marker script");

    // 1. Command watch route delivers exact 4 MiB payload completely to child stdin.
    let exact_cap = build_json_payload_of_exact_serialized_len(MAX_HOOK_INPUT_BYTES);
    let ok_route = WatchRouteConfig::with_target_and_timeout(
        WatchRouteTarget::Command(vec![
            counter_script.to_string_lossy().into_owned(),
            count_file.to_string_lossy().into_owned(),
        ]),
        10_000,
    );
    dispatch_watch_route(&ok_route, &exact_cap)
        .await
        .expect("exact 4 MiB command watch callback must succeed");
    let observed_bytes: usize = fs::read_to_string(&count_file)
        .expect("read count file")
        .trim()
        .parse()
        .expect("parse wc -c output");
    assert_eq!(observed_bytes, MAX_HOOK_INPUT_BYTES);

    // 2. Command watch route rejects 4 MiB + 1 fail-closed WITHOUT spawning child process.
    let over_by_one = build_json_payload_of_exact_serialized_len(MAX_HOOK_INPUT_BYTES + 1);
    let marker_route = WatchRouteConfig::with_target_and_timeout(
        WatchRouteTarget::Command(vec![
            marker_script.to_string_lossy().into_owned(),
            marker_file.to_string_lossy().into_owned(),
        ]),
        10_000,
    );
    let err = dispatch_watch_route(&marker_route, &over_by_one)
        .await
        .expect_err("4 MiB + 1 command watch callback must fail closed");
    assert!(
        err.contains("4194304"),
        "expected cap error message, got: {err}"
    );
    assert!(
        !marker_file.exists(),
        "oversized command hook must fail closed BEFORE spawning child"
    );

    // 3. [post_decrypt] accepts paid-item-scale ~1.07 MB sanitized body cleanly.
    let pd_allow_cfg = PostDecryptHookConfig {
        hooks: vec![PostDecryptHookEntry {
            command: vec![
                counter_script.to_string_lossy().into_owned(),
                count_file.to_string_lossy().into_owned(),
            ],
            timeout_ms: 10_000,
        }],
        system_floor_loaded: false,
        system_floor: None,
    };
    let large_body = "x".repeat(1_072_000);
    let allow_out = apply_post_decrypt_hook(
        Some(&pd_allow_cfg),
        "evt_0000000000001",
        "social",
        "social:evt_0000000000001",
        &large_body,
        &[],
    )
    .await
    .expect("post_decrypt hook execution");
    assert!(!allow_out.quarantined);
    assert!(!allow_out.hook_failed);
    assert!(!allow_out.hook_timed_out_or_crashed);
    assert!(allow_out.fenced_body.contains(&large_body));
    let pd_stdin_bytes: usize = fs::read_to_string(&count_file)
        .expect("read post_decrypt stdin byte count")
        .trim()
        .parse()
        .expect("parse wc -c output");
    assert!(pd_stdin_bytes > 1_072_000 && pd_stdin_bytes < MAX_HOOK_INPUT_BYTES);

    // 4. [post_decrypt] with serialized JSON exceeding 4 MiB quarantines fail-closed WITHOUT
    //    spawning child, WITHOUT leaking raw plaintext, and with hook_timed_out_or_crashed == false
    //    so hang circuit breakers are never tripped by oversized content.
    let pd_marker_cfg = PostDecryptHookConfig {
        hooks: vec![PostDecryptHookEntry {
            command: vec![
                marker_script.to_string_lossy().into_owned(),
                marker_file.to_string_lossy().into_owned(),
            ],
            timeout_ms: 10_000,
        }],
        system_floor_loaded: false,
        system_floor: None,
    };
    let secret_sentinel = "SECRET-OVERSIZED-CONTENT-MUST-NOT-LEAK";
    let mut oversized_body = String::with_capacity(MAX_HOOK_INPUT_BYTES);
    oversized_body.push_str(secret_sentinel);
    oversized_body.push_str(&"z".repeat(MAX_HOOK_INPUT_BYTES - secret_sentinel.len()));
    let q_out = apply_post_decrypt_hook(
        Some(&pd_marker_cfg),
        "evt_0000000000002",
        "living_doc",
        "grp_0000000000001/huge:v1",
        &oversized_body,
        &[],
    )
    .await
    .expect("post_decrypt oversized input returns quarantined outcome");
    assert!(q_out.quarantined, "oversized input must be quarantined");
    assert!(q_out.hook_failed, "oversized input must set hook_failed");
    assert!(
        !q_out.hook_timed_out_or_crashed,
        "oversized input must NOT set hook_timed_out_or_crashed (no hang breaker trip)"
    );
    assert!(
        q_out
            .hook_error_reason
            .as_deref()
            .is_some_and(|r| r.contains("4194304")),
        "expected cap reason, got: {:?}",
        q_out.hook_error_reason
    );
    assert!(
        q_out
            .fenced_body
            .contains("[quarantined by post_decrypt hook]")
    );
    assert!(
        !q_out.fenced_body.contains(secret_sentinel),
        "quarantined fenced body must never leak oversized plaintext"
    );
    assert!(
        !marker_file.exists(),
        "oversized post_decrypt hook must fail closed BEFORE spawning child"
    );
}

#[tokio::test]
async fn loopback_http_and_unix_socket_watch_routes_enforce_4_mib_cap_before_connecting() {
    // 1. Loopback HTTP listener counting inbound connections and total bytes received.
    let tcp_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback probe");
    let tcp_addr = tcp_listener.local_addr().expect("local addr");
    let tcp_conns = Arc::new(AtomicUsize::new(0));
    let tcp_conns_srv = Arc::clone(&tcp_conns);
    let mut probe_tasks = JoinSet::new();
    probe_tasks.spawn(async move {
        while let Ok((mut sock, _)) = tcp_listener.accept().await {
            tcp_conns_srv.fetch_add(1, Ordering::SeqCst);
            let mut header_buf = Vec::new();
            let mut byte = [0u8; 1];
            while header_buf.len() < 8192 {
                if sock.read_exact(&mut byte).await.is_err() {
                    break;
                }
                header_buf.push(byte[0]);
                if header_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let headers = String::from_utf8_lossy(&header_buf);
            let content_len: usize = headers
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            let mut body = vec![0u8; content_len];
            let _ = sock.read_exact(&mut body).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .await;
        }
    });

    let http_route = WatchRouteConfig::with_target_and_timeout(
        WatchRouteTarget::HttpUrl(format!("http://{tcp_addr}/hook")),
        10_000,
    );

    // Oversized payload fails closed BEFORE opening any TCP connection.
    let over_by_one = build_json_payload_of_exact_serialized_len(MAX_HOOK_INPUT_BYTES + 1);
    let http_err = dispatch_watch_route(&http_route, &over_by_one)
        .await
        .expect_err("oversized loopback HTTP callback must fail closed");
    assert!(http_err.contains("4194304"), "unexpected error: {http_err}");
    assert_eq!(
        tcp_conns.load(Ordering::SeqCst),
        0,
        "oversized HTTP callback must never open a socket"
    );

    // Paid-item-scale payload (~1.07 MB) succeeds over loopback HTTP.
    let paid_item_scale = build_json_payload_of_exact_serialized_len(1_072_530);
    dispatch_watch_route(&http_route, &paid_item_scale)
        .await
        .expect("1.07 MB loopback HTTP callback must succeed");
    assert_eq!(tcp_conns.load(Ordering::SeqCst), 1);
    probe_tasks.abort_all();

    // 2. Unix domain socket probe (keep path short for macOS SUN_LEN <= 104 bytes).
    #[cfg(unix)]
    {
        use tokio::net::UnixListener;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let sock_path = std::env::temp_dir().join(format!(
            "hghk-{}-{}.sock",
            std::process::id(),
            nanos % 1_000_000_000
        ));
        let _ = fs::remove_file(&sock_path);
        let unix_listener = UnixListener::bind(&sock_path).expect("bind unix socket probe");
        let unix_conns = Arc::new(AtomicUsize::new(0));
        let unix_conns_srv = Arc::clone(&unix_conns);
        let mut unix_tasks = JoinSet::new();
        unix_tasks.spawn(async move {
            while let Ok((mut stream, _)) = unix_listener.accept().await {
                unix_conns_srv.fetch_add(1, Ordering::SeqCst);
                let mut req = Vec::new();
                let _ = stream.read_to_end(&mut req).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                    )
                    .await;
            }
        });

        let unix_route = WatchRouteConfig::with_target_and_timeout(
            WatchRouteTarget::UnixSocket(sock_path.clone()),
            10_000,
        );

        let unix_err = dispatch_watch_route(&unix_route, &over_by_one)
            .await
            .expect_err("oversized Unix socket callback must fail closed");
        assert!(unix_err.contains("4194304"), "unexpected error: {unix_err}");
        assert_eq!(
            unix_conns.load(Ordering::SeqCst),
            0,
            "oversized Unix socket callback must never connect"
        );

        dispatch_watch_route(&unix_route, &paid_item_scale)
            .await
            .expect("1.07 MB Unix socket callback must succeed");
        assert_eq!(unix_conns.load(Ordering::SeqCst), 1);

        unix_tasks.abort_all();
        let _ = fs::remove_file(&sock_path);
    }
}
