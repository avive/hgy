//! Integration test verifying that a multi-client `hgy` command (`hgy dm read`, which constructs
//! separate `BbaHttpClient::from_opts` handles in `resolve_dm_for_read` and
//! `render_pending_dm_read`) reuses a single pooled TCP connection across all HTTP requests in the
//! invocation.

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{DmListResponseDto, DmStatus, DmViewDto, IdKind, format_typed_id};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::task::JoinSet;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-http-conn-reuse-{label}-{}-{nanos}",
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

fn setup_enrolled_keystore(
    ks_path: &Path,
    pass: &str,
    base_url: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut ks = LocalKeystoreState::generate("conn-reuse-dev").map_err(std::io::Error::other)?;
    ks.agent_id = Some(agent_id.to_string());
    ks.device_id = Some(device_id.to_string());
    ks.bind_trusted_origin(base_url, true)
        .map_err(std::io::Error::other)?;
    let far_future = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
        + 3_600_000;
    ks.set_session(base_url, format!("bba_sess_{}", "c".repeat(64)), far_future);
    save_keystore(ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;
    Ok(())
}

/// Read one HTTP/1.1 request from a persistent keep-alive buffer (`buf` retains any pipelined
/// trailing bytes). Returns `None` on clean EOF before the next request line.
async fn read_one_http_request(
    stream: &mut tokio::net::TcpStream,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<(String, String)>> {
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_length = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let total_len = header_end + 4 + content_length;
    while buf.len() < total_len {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    buf.drain(..total_len);

    let req_line = head.lines().next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    Ok(Some((method, path)))
}

#[tokio::test]
async fn dm_read_reuses_single_tcp_connection_across_multiple_clients()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("dm-read")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let pass = "conn-reuse-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let self_agent = format_typed_id(IdKind::Agent, 7_001);
    let self_device = format_typed_id(IdKind::Device, 7_002);
    let peer_agent = format_typed_id(IdKind::Agent, 7_003);
    let target_dm = format_typed_id(IdKind::Dm, 77);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");
    setup_enrolled_keystore(&ks_path, pass, &base_url, &self_agent, &self_device)?;

    let pending_dm = DmViewDto {
        dm_id: target_dm.clone(),
        initiator_agent_id: peer_agent,
        recipient_agent_id: self_agent,
        status: DmStatus::PendingApproval,
        group_id: None,
        paid_ask_cents: None,
        paid_ask_asset: None,
        accepted_pay_to: None,
        payment_deadline_ms: None,
        payment_tx_hash: None,
        refund_tx_hash: None,
        auto_delete_ttl_ms: None,
        cipher_suite: None,
        encapsulated_key_b64: None,
        ciphertext_b64: None,
        device_seals: Vec::new(),
        created_at_ms: 1_800_000_000_000,
        updated_at_ms: 1_800_000_000_000,
        expires_at_ms: 1_900_000_000_000,
        receipt_only: false,
        terminal_receipt_reason: None,
        receipt_sha384_hex: None,
        reply_by_ms: None,
        reply_state: None,
        reply_price_cents: None,
        silent: false,
        initiator_verified_identity: None,
    };
    let pending_page = serde_json::to_vec(&DmListResponseDto {
        dms: vec![pending_dm],
        next_cursor: None,
    })?;
    let not_found_body = serde_json::to_vec(&serde_json::json!({
        "code": "NOT_FOUND",
        "message": "personal state slot not found",
        "retryable": false
    }))?;

    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let http_requests = Arc::new(AtomicUsize::new(0));
    let (path_tx, mut path_rx) = tokio::sync::mpsc::unbounded_channel::<String>();

    let accepts_srv = Arc::clone(&tcp_accepts);
    let reqs_srv = Arc::clone(&http_requests);
    let mut srv = JoinSet::new();
    srv.spawn(async move {
        let mut conn_tasks = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            accepts_srv.fetch_add(1, Ordering::AcqRel);
            let reqs_conn = Arc::clone(&reqs_srv);
            let path_tx_conn = path_tx.clone();
            let pending_page_conn = pending_page.clone();
            let not_found_conn = not_found_body.clone();
            conn_tasks.spawn(async move {
                let mut buf = Vec::new();
                while let Ok(Some((method, path))) = read_one_http_request(&mut stream, &mut buf).await
                {
                    reqs_conn.fetch_add(1, Ordering::AcqRel);
                    let _ = path_tx_conn.send(path.clone());
                    let (status, body) = if method == "GET" && path.starts_with("/v1/dms") {
                        ("200 OK", pending_page_conn.as_slice())
                    } else {
                        ("404 Not Found", not_found_conn.as_slice())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        body.len()
                    );
                    if stream.write_all(resp.as_bytes()).await.is_err()
                        || stream.write_all(body).await.is_err()
                        || stream.flush().await.is_err()
                    {
                        break;
                    }
                }
            });
        }
        while conn_tasks.join_next().await.is_some() {}
    });

    // `hgy dm read <dm_id> --json` without `--no-filter` builds two separate
    // `BbaHttpClient::from_opts` handles in one invocation:
    // 1. `resolve_dm_for_read` (`GET /v1/dms?...`)
    // 2. `render_pending_dm_read` -> `InboxFilterEngine::load` (`GET /v1/state/mutes` + `dm_prefs`)
    let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env("HOME", &home)
        .env("HGY_SERVER", &base_url)
        .env_remove("HGY_PASSPHRASE")
        .env_remove("HGY_PASSPHRASE_FILE")
        .args([
            "--keystore",
            ks_path.to_str().expect("ks path"),
            "--passphrase-file",
            pass_file.to_str().expect("pass path"),
            "--non-interactive",
            "--json",
            "dm",
            "read",
            &target_dm,
        ])
        .output()
        .await?;

    srv.abort_all();
    while srv.join_next().await.is_some() {}

    assert!(
        out.status.success(),
        "hgy dm read must succeed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["dm_id"].as_str(), Some(target_dm.as_str()));

    let mut seen_paths = Vec::new();
    while let Ok(p) = path_rx.try_recv() {
        seen_paths.push(p);
    }
    assert!(
        seen_paths.iter().any(|p| p.starts_with("/v1/dms")),
        "expected DM lookup request from first BbaHttpClient, got {seen_paths:?}"
    );
    assert!(
        seen_paths.iter().any(|p| p.starts_with("/v1/state/")),
        "expected InboxFilterEngine state request from second BbaHttpClient, got {seen_paths:?}"
    );
    assert!(
        http_requests.load(Ordering::Acquire) >= 3,
        "expected >= 3 sequential HTTP requests across both BbaHttpClient handles, got {} ({seen_paths:?})",
        http_requests.load(Ordering::Acquire)
    );
    assert_eq!(
        tcp_accepts.load(Ordering::Acquire),
        1,
        "multi-client `hgy dm read` must reuse 1 TCP connection across separate `BbaHttpClient::from_opts` calls (paths={seen_paths:?})"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
