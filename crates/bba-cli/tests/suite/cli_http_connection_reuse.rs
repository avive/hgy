//! Integration tests verifying pooled transport connection reuse across multi-client `hgy`
//! commands (`hgy dm read`, which constructs separate `BbaHttpClient::from_opts` handles in
//! `resolve_dm_for_read` and `render_pending_dm_read` before loading `/v1/state/mutes` and
//! `/v1/state/dm_prefs` concurrently):
//! 1. PQ TLS 1.3 + HTTP/2 (`h2`) reuses strictly 1 TCP connection across sequential and
//!    concurrent requests.
//! 2. HTTP/1.1 keep-alive fallback completes within `<= 2` TCP connections when two state GETs
//!    issue concurrently after `/v1/dms`.

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::{PqTlsProfile, build_pq_tls_server_config};
use bba_proto::{DmListResponseDto, DmStatus, DmViewDto, IdKind, format_typed_id};
use http::StatusCode;
use hyper::body::Bytes;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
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

fn generate_test_ca_and_leaf() -> Result<(String, String, String), Box<dyn std::error::Error>> {
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "hg conn reuse test root CA");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate()?;
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key)?;

    let mut leaf_params = CertificateParams::new(vec![
        "hg.test".to_string(),
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ])?;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, "hg.test");
    leaf_params.distinguished_name = leaf_dn;
    let leaf_key = KeyPair::generate()?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;

    Ok((issuer.pem(), leaf_cert.pem(), leaf_key.serialize_pem()))
}

fn build_fixture_payloads(
    self_agent: &str,
    peer_agent: &str,
    target_dm: &str,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    let pending_dm = DmViewDto {
        dm_id: target_dm.to_string(),
        initiator_agent_id: peer_agent.to_string(),
        recipient_agent_id: self_agent.to_string(),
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
    Ok((pending_page, not_found_body))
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
async fn dm_read_reuses_single_tls_h2_connection_across_multiple_clients()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("tls-h2")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let pass = "conn-reuse-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let (ca_pem, leaf_pem, leaf_key_pem) = generate_test_ca_and_leaf()?;
    let ca_path = dir.join("ca.pem");
    write_mode(&ca_path, ca_pem.as_bytes(), 0o600)?;
    let mut tls_cfg = build_pq_tls_server_config(
        PqTlsProfile::StrictHybridPq,
        leaf_pem.as_bytes(),
        leaf_key_pem.as_bytes(),
    )?;
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let self_agent = format_typed_id(IdKind::Agent, 7_001);
    let self_device = format_typed_id(IdKind::Device, 7_002);
    let peer_agent = format_typed_id(IdKind::Agent, 7_003);
    let target_dm = format_typed_id(IdKind::Dm, 77);
    let (pending_page, not_found_body) =
        build_fixture_payloads(&self_agent, &peer_agent, &target_dm)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("https://127.0.0.1:{}", addr.port());
    setup_enrolled_keystore(&ks_path, pass, &base_url, &self_agent, &self_device)?;

    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let http_requests = Arc::new(AtomicUsize::new(0));
    let state_in_flight = Arc::new(AtomicUsize::new(0));
    let state_max_in_flight = Arc::new(AtomicUsize::new(0));
    let state_two_ready = Arc::new(Notify::new());
    let saw_alpn_h2 = Arc::new(AtomicBool::new(false));
    let (path_tx, mut path_rx) = tokio::sync::mpsc::unbounded_channel::<String>();

    let accepts_srv = Arc::clone(&tcp_accepts);
    let reqs_srv = Arc::clone(&http_requests);
    let state_in_flight_srv = Arc::clone(&state_in_flight);
    let state_max_srv = Arc::clone(&state_max_in_flight);
    let state_ready_srv = Arc::clone(&state_two_ready);
    let alpn_srv = Arc::clone(&saw_alpn_h2);
    let mut srv = JoinSet::new();
    srv.spawn(async move {
        let mut conn_tasks = JoinSet::new();
        while let Ok((stream, _)) = listener.accept().await {
            accepts_srv.fetch_add(1, Ordering::AcqRel);
            let acceptor = acceptor.clone();
            let reqs_conn = Arc::clone(&reqs_srv);
            let state_cur_conn = Arc::clone(&state_in_flight_srv);
            let state_max_conn = Arc::clone(&state_max_srv);
            let state_ready_conn = Arc::clone(&state_ready_srv);
            let alpn_conn = Arc::clone(&alpn_conn_flag(&alpn_srv));
            let path_tx_conn = path_tx.clone();
            let pending_page_conn = pending_page.clone();
            let not_found_conn = not_found_body.clone();
            conn_tasks.spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                    alpn_conn.store(true, Ordering::Release);
                }
                let Ok(mut h2_conn) = h2::server::handshake(tls).await else {
                    return;
                };
                let mut stream_tasks = JoinSet::new();
                while let Some(res) = h2_conn.accept().await {
                    let Ok((req, mut respond)) = res else {
                        break;
                    };
                    let reqs_stream = Arc::clone(&reqs_conn);
                    let state_cur_stream = Arc::clone(&state_cur_conn);
                    let state_max_stream = Arc::clone(&state_max_conn);
                    let state_ready_stream = Arc::clone(&state_ready_conn);
                    let path_tx_stream = path_tx_conn.clone();
                    let pending_page_stream = pending_page_conn.clone();
                    let not_found_stream = not_found_conn.clone();
                    stream_tasks.spawn(async move {
                        let (parts, mut body_stream) = req.into_parts();
                        while let Some(Ok(chunk)) = body_stream.data().await {
                            let _ = body_stream.flow_control().release_capacity(chunk.len());
                        }
                        let method = parts.method.as_str().to_string();
                        let path = parts
                            .uri
                            .path_and_query()
                            .map(|pq| pq.as_str().to_string())
                            .unwrap_or_else(|| "/".to_string());
                        reqs_stream.fetch_add(1, Ordering::AcqRel);
                        let _ = path_tx_stream.send(path.clone());

                        // Deterministically synchronize `/v1/state/mutes` and `/v1/state/dm_prefs`
                        // to prove both multiplex simultaneously on the pooled H2 connection.
                        if method == "GET" && path.starts_with("/v1/state/") {
                            let cur = state_cur_stream.fetch_add(1, Ordering::AcqRel) + 1;
                            let mut prev = state_max_stream.load(Ordering::Acquire);
                            while cur > prev {
                                match state_max_stream.compare_exchange_weak(
                                    prev,
                                    cur,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                ) {
                                    Ok(_) => break,
                                    Err(actual) => prev = actual,
                                }
                            }
                            if cur >= 2 {
                                state_ready_stream.notify_waiters();
                            } else {
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(2),
                                    state_ready_stream.notified(),
                                )
                                .await;
                            }
                            state_cur_stream.fetch_sub(1, Ordering::AcqRel);
                        }

                        let (status, body) = if method == "GET" && path.starts_with("/v1/dms") {
                            (StatusCode::OK, pending_page_stream)
                        } else {
                            (StatusCode::NOT_FOUND, not_found_stream)
                        };
                        let resp = http::Response::builder()
                            .status(status)
                            .header("content-type", "application/json")
                            .header("content-length", body.len().to_string())
                            .body(())
                            .expect("h2 response");
                        if let Ok(mut send) = respond.send_response(resp, body.is_empty())
                            && !body.is_empty()
                        {
                            let _ = send.send_data(Bytes::from(body), true);
                        }
                    });
                }
                while stream_tasks.join_next().await.is_some() {}
            });
        }
        while conn_tasks.join_next().await.is_some() {}
    });

    let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", &base_url)
        .env("HGY_TLS_CA_FILE", &ca_path)
        .env("HGY_CONNECT_RETRIES", "0")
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
        "hgy dm read over PQ TLS+H2 must succeed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["dm_id"].as_str(), Some(target_dm.as_str()));

    let mut seen_paths = Vec::new();
    while let Ok(p) = path_rx.try_recv() {
        seen_paths.push(p);
    }
    assert!(
        saw_alpn_h2.load(Ordering::Acquire),
        "PQ TLS server must negotiate h2 ALPN"
    );
    assert!(
        seen_paths.iter().any(|p| p.starts_with("/v1/dms")),
        "expected DM lookup request, got {seen_paths:?}"
    );
    assert!(
        seen_paths.iter().any(|p| p == "/v1/state/mutes")
            && seen_paths.iter().any(|p| p == "/v1/state/dm_prefs"),
        "expected both personal state GETs, got {seen_paths:?}"
    );
    assert!(
        http_requests.load(Ordering::Acquire) >= 3,
        "expected >= 3 HTTP/2 requests, got {}",
        http_requests.load(Ordering::Acquire)
    );
    assert_eq!(
        state_max_in_flight.load(Ordering::Acquire),
        2,
        "expected `/v1/state/mutes` and `/v1/state/dm_prefs` to overlap concurrently over h2"
    );
    assert_eq!(
        tcp_accepts.load(Ordering::Acquire),
        1,
        "multi-client `hgy dm read` over PQ TLS 1.3 + h2 must reuse 1 TCP connection (paths={seen_paths:?})"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn alpn_conn_flag(flag: &Arc<AtomicBool>) -> Arc<AtomicBool> {
    Arc::clone(flag)
}

#[tokio::test]
async fn dm_read_over_http11_keep_alive_uses_at_most_two_tcp_connections()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("http11-ka")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let pass = "conn-reuse-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let self_agent = format_typed_id(IdKind::Agent, 7_101);
    let self_device = format_typed_id(IdKind::Device, 7_102);
    let peer_agent = format_typed_id(IdKind::Agent, 7_103);
    let target_dm = format_typed_id(IdKind::Dm, 78);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");
    setup_enrolled_keystore(&ks_path, pass, &base_url, &self_agent, &self_device)?;

    let (pending_page, not_found_body) =
        build_fixture_payloads(&self_agent, &peer_agent, &target_dm)?;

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

    let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", &base_url)
        .env("HGY_CONNECT_RETRIES", "0")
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
        "hgy dm read over HTTP/1.1 must succeed: stderr={}",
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
        "expected DM lookup request, got {seen_paths:?}"
    );
    assert!(
        seen_paths.iter().any(|p| p.starts_with("/v1/state/")),
        "expected InboxFilterEngine state request, got {seen_paths:?}"
    );
    assert!(
        http_requests.load(Ordering::Acquire) >= 3,
        "expected >= 3 HTTP/1.1 requests, got {}",
        http_requests.load(Ordering::Acquire)
    );
    assert!(
        tcp_accepts.load(Ordering::Acquire) <= 2,
        "HTTP/1.1 keep-alive fallback must open at most 2 TCP connections for concurrent state GETs (got {}, paths={seen_paths:?})",
        tcp_accepts.load(Ordering::Acquire)
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
