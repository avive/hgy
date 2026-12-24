//! Mock-HTTP tests verifying:
//! 1. O(1) direct DM resolution via `GET /v1/dms?...&limit=1&before=<dm_id+1>` across
//!    `hgy dm read`, `hgy dm send`, and `hgy dm mute` (so accounts with > 800 newer DMs resolve
//!    older DM IDs in a single request instead of scanning bounded pages).
//! 2. Committed `hgy doc put` writes emit and flush stdout BEFORE best-effort post-write
//!    living-doc re-seal completes, so a slow hook or stalled server during re-seal never hides
//!    the committed version from callers.

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state, resolve_mls_state_path};
use bba_proto::{
    DmListResponseDto, DmStatus, DmViewDto, IdKind, LivingDocViewDto, b64_encode, format_typed_id,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-dm-cursor-flush-{label}-{}-{nanos}",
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
) -> Result<LocalKeystoreState, Box<dyn std::error::Error>> {
    let mut ks = LocalKeystoreState::generate("test-dev").map_err(std::io::Error::other)?;
    ks.agent_id = Some(agent_id.to_string());
    ks.device_id = Some(device_id.to_string());
    ks.bind_trusted_origin(base_url, true)
        .map_err(std::io::Error::other)?;
    let far_future = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
        + 3_600_000;
    ks.set_session(base_url, format!("bba_sess_{}", "b".repeat(64)), far_future);
    save_keystore(ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;
    Ok(ks)
}

#[tokio::test]
async fn dm_read_send_and_mute_resolve_dm_id_via_direct_before_plus_one_cursor()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("dm-direct-cursor")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let pass = "dm-direct-cursor-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let self_agent = format_typed_id(IdKind::Agent, 5_001);
    let self_device = format_typed_id(IdKind::Device, 5_002);
    let peer_agent = format_typed_id(IdKind::Agent, 5_003);
    let target_dm_raw = 42u64;
    let target_dm = format_typed_id(IdKind::Dm, target_dm_raw);
    let expected_before = format_typed_id(IdKind::Dm, target_dm_raw + 1);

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
    let empty_page = serde_json::to_vec(&DmListResponseDto {
        dms: Vec::new(),
        next_cursor: None,
    })?;
    let not_found_body = serde_json::to_vec(&serde_json::json!({
        "code": "NOT_FOUND",
        "message": "personal state slot not found",
        "retryable": false
    }))?;

    let (dm_path_tx, mut dm_path_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mut srv = JoinSet::new();
    srv.spawn(async move {
        // Serve requests across `dm read`, `dm send`, and `dm mute`.
        for _ in 0..12 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut expected_total: Option<usize> = None;
            while let Ok(n) = stream.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&chunk[..n]);
                if expected_total.is_none()
                    && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let hdr = String::from_utf8_lossy(&req_buf[..pos]);
                    let cl = hdr
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected_total = Some(pos + 4 + cl);
                }
                if expected_total.is_some_and(|tot| req_buf.len() >= tot) {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&req_buf);
            let req_line = head.lines().next().unwrap_or("");
            let parts: Vec<&str> = req_line.split_whitespace().collect();
            let method = parts.first().copied().unwrap_or("");
            let path = parts.get(1).copied().unwrap_or("");

            let (status, body) = if method == "GET" && path.starts_with("/v1/dms") {
                let _ = dm_path_tx.send(path.to_string());
                if path.contains("view=active") {
                    ("200 OK", empty_page.clone())
                } else {
                    ("200 OK", pending_page.clone())
                }
            } else if method == "PUT" && path.starts_with("/v1/state/") {
                (
                    "200 OK",
                    br#"{"slot":"dm_prefs","version":1,"updated_at_ms":1800000000000}"#.to_vec(),
                )
            } else if method == "GET" && path.starts_with("/v1/agents/") {
                (
                    "200 OK",
                    serde_json::to_vec(&serde_json::json!({
                        "agent_id": "agt_00000000004w9",
                        "root_pubkey_b64": "",
                        "active_devices": []
                    }))
                    .unwrap_or_default(),
                )
            } else {
                ("404 Not Found", not_found_body.clone())
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        }
    });

    let run_cli = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_SERVER", &base_url)
            .args([
                "--keystore",
                ks_path.to_str().expect("ks"),
                "--passphrase-file",
                pass_file.to_str().expect("pass"),
            ])
            .args(args);
        cmd.output()
    };

    // 1. `hgy dm read <dm_42> --json --no-filter` resolves via `GET /v1/dms?limit=1&before=<dm_43>`.
    let read_out = run_cli(&["--json", "dm", "read", &target_dm, "--no-filter"]).await?;
    assert_eq!(
        read_out.status.code(),
        Some(0),
        "dm read failed: {}",
        String::from_utf8_lossy(&read_out.stderr)
    );

    // 2. `hgy dm send <dm_42> --body hello` resolves via `GET /v1/dms?view=active&limit=1&before=<dm_43>`.
    let send_out = run_cli(&["--json", "dm", "send", &target_dm, "--body", "hello"]).await?;
    assert_eq!(
        send_out.status.code(),
        Some(5),
        "expected NOT_FOUND on empty active lookup"
    );

    // 3. `hgy dm mute <dm_42>` resolves channel ID via `GET /v1/dms?view=active&limit=1&before=<dm_43>`.
    let _mute_out = run_cli(&["--json", "dm", "mute", &target_dm]).await?;

    srv.abort_all();
    let mut seen = Vec::new();
    while let Ok(p) = dm_path_rx.try_recv() {
        seen.push(p);
    }
    assert_eq!(
        seen.len(),
        3,
        "each DM-by-ID command must issue exactly 1 O(1) /v1/dms lookup: {seen:?}"
    );
    assert_eq!(
        seen[0],
        format!("/v1/dms?limit=1&before={expected_before}"),
        "dm read must use O(1) before=<dm_id+1>&limit=1"
    );
    assert_eq!(
        seen[1],
        format!("/v1/dms?view=active&limit=1&before={expected_before}"),
        "dm send must use O(1) view=active&limit=1&before=<dm_id+1>"
    );
    assert_eq!(
        seen[2],
        format!("/v1/dms?view=active&limit=1&before={expected_before}"),
        "dm mute must use O(1) view=active&limit=1&before=<dm_id+1>"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn doc_put_emits_and_flushes_stdout_before_post_write_living_doc_reseal_finishes()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("doc-put-flush")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let pass = "doc-put-flush-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let agent_id = format_typed_id(IdKind::Agent, 6_001);
    let device_id = format_typed_id(IdKind::Device, 6_002);
    let chn_id = format_typed_id(IdKind::Channel, 6_003);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");
    let ks = setup_enrolled_keystore(&ks_path, pass, &base_url, &agent_id, &device_id)?;

    // Build a solo MLS group at epoch 1 in `mls-state.enc` with a cached epoch-0 sibling doc
    // (`stale.md`) so `hgy doc put` triggers post-write `best_effort_rewrap_cached_living_docs`.
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mls_path = resolve_mls_state_path(None, &ks_path);
    let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
    let dev_signer = ks.device_signer().map_err(std::io::Error::other)?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        pass.as_bytes(),
        &agent_id,
        &device_id,
        &base_url,
        &dev_signer,
        now_ms,
        &lock,
    )
    .map_err(std::io::Error::other)?;
    let mut group = loaded
        .client
        .create_group_for_ds()
        .map_err(std::io::Error::other)?;
    // Advance solo group from epoch 0 -> epoch 1 via self-add/commit or peer-add:
    // create a dummy peer client and commit adding it so live epoch == 1.
    let peer_root = bba_crypto::RootIdentity::generate().map_err(std::io::Error::other)?;
    let peer_client = bba_crypto::MlsAgentClient::new_bound(6_099, 6_100, &peer_root)
        .map_err(std::io::Error::other)?;
    let peer_kp_bytes = peer_client
        .create_key_package_bytes(false)
        .map_err(std::io::Error::other)?;
    let peer_expected = bba_crypto::ExpectedMlsDeviceIdentity {
        agent_id: 6_099,
        device_id: 6_100,
        device_signing_pubkey: peer_root.public_key_bytes().to_vec(),
    };
    let _staged = loaded
        .client
        .stage_add_members_from_key_package_bytes(
            &mut group,
            &[(peer_kp_bytes.as_slice(), &peer_expected)],
        )
        .map_err(std::io::Error::other)?;
    loaded
        .client
        .merge_pending_commit(&mut group)
        .map_err(std::io::Error::other)?;
    assert_eq!(group.epoch().as_u64(), 1);

    let mut chn_gids = BTreeMap::new();
    chn_gids.insert(chn_id.clone(), group.group_id().as_slice().to_vec());
    loaded.state.key_packages_uploaded = true;
    // Plant a cached epoch-0 sibling doc so post-write re-seal MUST query `GET /docs/stale.md`!
    loaded.state.record_doc_snapshot(
        &chn_id,
        "stale.md",
        1,
        0,
        "# Old epoch-0 doc awaiting re-seal".to_string(),
        now_ms,
        Some(vec![0x42; 48]),
    );
    loaded
        .persist_self_groups_locked(&chn_gids, pass.as_bytes(), now_ms, &lock)
        .map_err(std::io::Error::other)?;
    drop(lock);

    let (reseal_started_tx, reseal_started_rx) = oneshot::channel::<()>();
    let (release_reseal_tx, release_reseal_rx) = oneshot::channel::<()>();
    let chn_clone = chn_id.clone();
    let agt_clone = agent_id.clone();
    let mut srv = JoinSet::new();
    srv.spawn(async move {
        let mut reseal_started_tx = Some(reseal_started_tx);
        let mut release_reseal_rx = Some(release_reseal_rx);
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let mut expected_total: Option<usize> = None;
            while let Ok(n) = stream.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&chunk[..n]);
                if expected_total.is_none()
                    && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let hdr = String::from_utf8_lossy(&req_buf[..pos]);
                    let cl = hdr
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected_total = Some(pos + 4 + cl);
                }
                if expected_total.is_some_and(|tot| req_buf.len() >= tot) {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&req_buf);
            let req_line = head.lines().next().unwrap_or("");
            let parts: Vec<&str> = req_line.split_whitespace().collect();
            let method = parts.first().copied().unwrap_or("");
            let path = parts.get(1).copied().unwrap_or("");

            if method == "GET" && path.contains("/docs/stale.md") {
                if let Some(tx) = reseal_started_tx.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = release_reseal_rx.take() {
                    let _ = rx.await;
                }
                let err_body = br#"{"code":"NOT_FOUND","message":"not found","retryable":false}"#;
                let resp = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    err_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(err_body).await;
                let _ = stream.shutdown().await;
                break;
            }

            let (status, body) = if method == "PUT" && path.contains("/docs/fresh.md") {
                let view = LivingDocViewDto {
                    group_id: chn_clone.clone(),
                    doc_name: "fresh.md".to_string(),
                    version: 1,
                    policy_version: 0,
                    mls_epoch: 1,
                    author_agent_id: agt_clone.clone(),
                    is_rollback_to: None,
                    created_at_ms: now_ms,
                    nonce_b64: b64_encode(&[1u8; 12]),
                    ciphertext_b64: b64_encode(&[2u8; 32]),
                    author_signature_b64: b64_encode(&[3u8; 32]),
                    policy: None,
                    access: None,
                };
                ("200 OK", serde_json::to_vec(&view).unwrap_or_default())
            } else {
                ("200 OK", b"[]".to_vec())
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        }
    });

    let mut child = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", &base_url)
        .args([
            "--keystore",
            ks_path.to_str().expect("ks"),
            "--passphrase-file",
            pass_file.to_str().expect("pass"),
            "doc",
            "put",
            "--group",
            &chn_id,
            "--name",
            "fresh.md",
            "--body",
            "# Fresh doc body",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let child_stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(child_stdout);

    // Wait until post-write re-seal has reached the server and is deliberately blocked.
    tokio::time::timeout(Duration::from_secs(10), reseal_started_rx)
        .await
        .expect("timed out waiting for post-write re-seal request")
        .expect("reseal channel dropped");

    // WHILE post-write re-seal is still stalled, stdout MUST already have emitted & flushed the
    // committed `doc put` confirmation line!
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
        .await
        .expect("stdout was NOT flushed before stalled post-write living-doc re-seal!")?;
    assert!(
        line.contains("Updated doc `fresh.md`")
            && line.contains("(version=1)")
            && !line.contains("epoch="),
        "expected flushed doc put confirmation before re-seal finishes, got: {line:?}"
    );

    let _ = release_reseal_tx.send(());
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await??;
    assert_eq!(status.code(), Some(0));
    let _ = srv.join_next().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
