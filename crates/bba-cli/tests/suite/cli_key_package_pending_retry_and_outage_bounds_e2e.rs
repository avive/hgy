//! End-to-end regression tests for durable PQ-MLS KeyPackage pending-upload retry, outage pool
//! bounds, zero-usable-local-pool renewal, short-page Welcome pagination, and best-effort read
//! resilience:
//!
//! 1. Failed renewal recovery across process restart: when `key_packages_uploaded == true` and
//!    the local KeyPackage pool is low (`< 2` live single-use), a failed `POST /v1/mls/key-packages`
//!    persists `pending_key_packages_upload` alongside the generated private init keys. An
//!    immediate restart skips re-uploading within the backoff window (0 HTTP calls, 0 new bundles),
//!    and a restart after backoff recovers by uploading the EXACT same 5 KeyPackages even though
//!    `local_key_package_inventory_at` now sees them as live locally.
//! 2. Persistent outage on initial publication (`key_packages_uploaded == false`) retries the
//!    EXACT same persisted batch (respecting backoff on best-effort commands and bypassing backoff
//!    on `--upload-key-packages`) without ever growing the local OpenMLS KeyPackage pool beyond 5.
//! 3. Already-claimed `409 Conflict` recovery clears `pending_key_packages_upload` and marks
//!    `key_packages_uploaded = true` when a previous upload landed before a lost HTTP response.
//! 4. A device with `key_packages_uploaded == true`, no pending batch, and ZERO usable local
//!    KeyPackages (both when all stored bundles are expired and when local storage holds 0 bundles)
//!    counts as low and publishes a fresh 5-package batch.
//! 5. `GET /v1/mls/welcomes` pagination follows every non-empty page by its last `welcome_id` until
//!    an empty response (never stopping early on a byte-capped `< 100`-item short page).
//! 6. Best-effort KeyPackage top-ups on read paths (`hgy group read`) never fail the command when
//!    `POST /v1/mls/key-packages` returns `503`.

use bba_cli::keystore::load_keystore;
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state, save_mls_state_locked};
use bba_crypto::{canonical_auth_challenge_bytes, verify_ml_dsa_87};
use bba_proto::{
    AckMlsWelcomeResponseDto, AuthChallengeRequestDto, AuthChallengeResponseDto,
    AuthSessionRequestDto, AuthSessionResponseDto, DmListResponseDto, EncryptedGroupMessageViewDto,
    IdKind, MlsCommitViewDto, MlsWelcomeViewDto, UploadKeyPackagesRequestDto,
    UploadKeyPackagesResponseDto, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use http::StatusCode;
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

#[derive(Clone, Copy)]
enum KpUploadMode {
    Fail503,
    Ok200,
    ConflictAlreadyClaimed409,
}

#[derive(Clone, Debug)]
struct RecordedKpUpload {
    client_nonce_b64: String,
    items: Vec<(bool, String)>,
}

struct MockKpState {
    agent_id: u64,
    device_id: u64,
    sig_pk: Vec<u8>,
    challenges: HashMap<String, [u8; 32]>,
    session_token: Option<String>,
    kp_mode: KpUploadMode,
    uploads: Vec<RecordedKpUpload>,
    /// Optional byte-limited short-page Welcome fixture: maps `Option<since>` -> page items.
    welcome_pages: Vec<MlsWelcomeViewDto>,
    welcome_page_size: usize,
    welcome_queries: Vec<String>,
    acked_welcomes: Vec<String>,
}

enum ControlMsg {
    SetMode(KpUploadMode, oneshot::Sender<()>),
    SetWelcomes(Vec<MlsWelcomeViewDto>, usize, oneshot::Sender<()>),
    TakeUploads(oneshot::Sender<Vec<RecordedKpUpload>>),
    TakeWelcomeTelemetry(oneshot::Sender<(Vec<String>, Vec<String>)>),
    Shutdown,
}

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "bba-kp-pending-test-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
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

async fn run_bba(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", server_url)
        .env("HGY_KEYSTORE", keystore)
        .env("HGY_PASSPHRASE_FILE", pass_file);
    cmd.output().await
}

fn json_resp(status: StatusCode, body: &impl serde::Serialize) -> (StatusCode, Vec<u8>) {
    (status, serde_json::to_vec(body).unwrap_or_default())
}

fn handle_request(
    method: &str,
    raw_target: &str,
    auth_hdr: Option<&str>,
    body_bytes: &[u8],
    st: &mut MockKpState,
) -> (StatusCode, Vec<u8>) {
    let (path, query) = raw_target
        .split_once('?')
        .map_or((raw_target, ""), |(p, q)| (p, q));
    let authed = auth_hdr
        .and_then(|h| h.strip_prefix("Bearer "))
        .is_some_and(|tok| st.session_token.as_deref() == Some(tok));

    match (method, path) {
        ("POST", "/v1/auth/challenge") => {
            let dto: AuthChallengeRequestDto = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        &json!({ "code": "INVALID_INPUT", "message": e.to_string(), "retryable": false }),
                    );
                }
            };
            let aid = parse_typed_id(IdKind::Agent, &dto.agent_id).unwrap_or(0);
            let did = parse_typed_id(IdKind::Device, &dto.device_id).unwrap_or(0);
            if aid != st.agent_id || did != st.device_id {
                return json_resp(
                    StatusCode::UNAUTHORIZED,
                    &json!({ "code": "UNAUTHORIZED", "message": "unknown device", "retryable": false }),
                );
            }
            let chal_id = format!("chal_{}", st.challenges.len() + 1);
            let chal_bytes = [0x42u8; 32];
            st.challenges.insert(chal_id.clone(), chal_bytes);
            json_resp(
                StatusCode::OK,
                &AuthChallengeResponseDto {
                    challenge_id: chal_id,
                    challenge_b64: b64_encode(&chal_bytes),
                    expires_at_ms: 9_999_999_999_999,
                    agent_id: None,
                },
            )
        }
        ("POST", "/v1/auth/session") => {
            let dto: AuthSessionRequestDto = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        &json!({ "code": "INVALID_INPUT", "message": e.to_string(), "retryable": false }),
                    );
                }
            };
            let Some(chal_bytes) = st.challenges.remove(&dto.challenge_id) else {
                return json_resp(
                    StatusCode::UNAUTHORIZED,
                    &json!({ "code": "UNAUTHORIZED", "message": "missing challenge", "retryable": false }),
                );
            };
            let canonical = canonical_auth_challenge_bytes(
                dto.protocol_version,
                dto.signature_suite,
                st.agent_id,
                st.device_id,
                &dto.challenge_id,
                &chal_bytes,
            );
            let sig = b64_decode(&dto.device_signature_b64).unwrap_or_default();
            if verify_ml_dsa_87(&st.sig_pk, &canonical, &sig).is_err() {
                return json_resp(
                    StatusCode::UNAUTHORIZED,
                    &json!({ "code": "INVALID_SIGNATURE", "message": "invalid sig", "retryable": false }),
                );
            }
            let tok = "bba_mock_kp_pending_tok".to_string();
            st.session_token = Some(tok.clone());
            json_resp(
                StatusCode::OK,
                &AuthSessionResponseDto {
                    session_token: tok,
                    expires_at_ms: 9_999_999_999_999,
                },
            )
        }
        ("GET", "/v1/dms") => {
            if !authed {
                return json_resp(
                    StatusCode::UNAUTHORIZED,
                    &json!({ "code": "UNAUTHORIZED", "message": "missing session", "retryable": false }),
                );
            }
            json_resp(
                StatusCode::OK,
                &DmListResponseDto {
                    dms: Vec::new(),
                    next_cursor: None,
                },
            )
        }
        ("GET", "/v1/mls/welcomes") => {
            if !authed {
                return json_resp(
                    StatusCode::UNAUTHORIZED,
                    &json!({ "code": "UNAUTHORIZED", "message": "missing session", "retryable": false }),
                );
            }
            st.welcome_queries.push(raw_target.to_string());
            let since = query
                .split('&')
                .find_map(|pair| pair.strip_prefix("since="))
                .map(str::to_string);
            let start_idx = match since {
                None => 0,
                Some(ref cur) => st
                    .welcome_pages
                    .iter()
                    .position(|w| w.welcome_id == *cur)
                    .map_or(st.welcome_pages.len(), |idx| idx + 1),
            };
            let page_cap = st.welcome_page_size.max(1);
            let slice: Vec<MlsWelcomeViewDto> = st
                .welcome_pages
                .iter()
                .skip(start_idx)
                .take(page_cap)
                .cloned()
                .collect();
            json_resp(StatusCode::OK, &slice)
        }
        ("POST", p) if p.starts_with("/v1/mls/welcomes/") && p.ends_with("/ack") => {
            if !authed {
                return json_resp(
                    StatusCode::UNAUTHORIZED,
                    &json!({ "code": "UNAUTHORIZED", "message": "missing session", "retryable": false }),
                );
            }
            let wid = p
                .trim_start_matches("/v1/mls/welcomes/")
                .trim_end_matches("/ack")
                .to_string();
            st.acked_welcomes.push(wid.clone());
            json_resp(
                StatusCode::OK,
                &AckMlsWelcomeResponseDto {
                    welcome_id: wid,
                    group_id: format_typed_id(IdKind::Channel, 880_002),
                    epoch: 1,
                    acknowledged: true,
                    released: true,
                },
            )
        }
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/messages") => {
            if !authed {
                return json_resp(
                    StatusCode::UNAUTHORIZED,
                    &json!({ "code": "UNAUTHORIZED", "message": "missing session", "retryable": false }),
                );
            }
            json_resp(StatusCode::OK, &Vec::<EncryptedGroupMessageViewDto>::new())
        }
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/commits") => {
            if !authed {
                return json_resp(
                    StatusCode::UNAUTHORIZED,
                    &json!({ "code": "UNAUTHORIZED", "message": "missing session", "retryable": false }),
                );
            }
            json_resp(StatusCode::OK, &Vec::<MlsCommitViewDto>::new())
        }
        ("POST", "/v1/mls/key-packages") => {
            if !authed {
                return json_resp(
                    StatusCode::UNAUTHORIZED,
                    &json!({ "code": "UNAUTHORIZED", "message": "missing session", "retryable": false }),
                );
            }
            let dto: UploadKeyPackagesRequestDto = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        &json!({ "code": "INVALID_INPUT", "message": e.to_string(), "retryable": false }),
                    );
                }
            };
            st.uploads.push(RecordedKpUpload {
                client_nonce_b64: dto.client_nonce_b64.clone(),
                items: dto
                    .key_packages
                    .iter()
                    .map(|item| (item.is_last_resort, item.key_package_b64.clone()))
                    .collect(),
            });
            match st.kp_mode {
                KpUploadMode::Fail503 => json_resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({
                        "code": "SERVICE_UNAVAILABLE",
                        "message": "temporary key-package store outage",
                        "retryable": true,
                    }),
                ),
                KpUploadMode::ConflictAlreadyClaimed409 => json_resp(
                    StatusCode::CONFLICT,
                    &json!({
                        "code": "CONFLICT",
                        "message": "single-use PQ-MLS KeyPackage was already claimed and cannot be re-uploaded",
                        "hint": "key_package_already_used",
                        "retryable": false,
                    }),
                ),
                KpUploadMode::Ok200 => {
                    let ids: Vec<String> = (1..=dto.key_packages.len())
                        .map(|i| format_typed_id(IdKind::Event, 90_000 + i as u64))
                        .collect();
                    json_resp(
                        StatusCode::OK,
                        &UploadKeyPackagesResponseDto {
                            device_id: format_typed_id(IdKind::Device, st.device_id),
                            uploaded_ids: ids,
                            single_use_available: 4,
                            has_last_resort: true,
                        },
                    )
                }
            }
        }
        _ => json_resp(
            StatusCode::NOT_FOUND,
            &json!({ "code": "NOT_FOUND", "message": format!("unmocked route {method} {path}"), "retryable": false }),
        ),
    }
}

async fn spawn_mock_kp_server(
    mut state: MockKpState,
) -> std::io::Result<(String, mpsc::UnboundedSender<ControlMsg>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ControlMsg>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                ctrl = ctrl_rx.recv() => {
                    match ctrl {
                        Some(ControlMsg::SetMode(mode, ack)) => {
                            state.kp_mode = mode;
                            let _ = ack.send(());
                        }
                        Some(ControlMsg::SetWelcomes(pages, page_size, ack)) => {
                            state.welcome_pages = pages;
                            state.welcome_page_size = page_size;
                            state.welcome_queries.clear();
                            state.acked_welcomes.clear();
                            let _ = ack.send(());
                        }
                        Some(ControlMsg::TakeUploads(reply)) => {
                            let taken = std::mem::take(&mut state.uploads);
                            let _ = reply.send(taken);
                        }
                        Some(ControlMsg::TakeWelcomeTelemetry(reply)) => {
                            let q = std::mem::take(&mut state.welcome_queries);
                            let a = std::mem::take(&mut state.acked_welcomes);
                            let _ = reply.send((q, a));
                        }
                        Some(ControlMsg::Shutdown) | None => break,
                    }
                }
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let mut buf = Vec::with_capacity(4096);
                    let mut tmp = [0u8; 4096];
                    let mut header_end: Option<usize> = None;
                    let mut content_len: usize = 0;
                    loop {
                        match stream.read(&mut tmp).await {
                            Ok(0) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if header_end.is_none()
                                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                                {
                                    header_end = Some(pos + 4);
                                    let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                                    for line in hdr_str.lines().skip(1) {
                                        if let Some((k, v)) = line.split_once(':')
                                            && k.trim().eq_ignore_ascii_case("content-length")
                                        {
                                            content_len = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                                if let Some(end) = header_end
                                    && buf.len() >= end + content_len
                                {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let Some(end) = header_end else {
                        continue;
                    };
                    let hdr_str = String::from_utf8_lossy(&buf[..end - 4]);
                    let mut lines = hdr_str.lines();
                    let Some(req_line) = lines.next() else {
                        continue;
                    };
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("");
                    let mut auth_hdr: Option<String> = None;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("authorization")
                        {
                            auth_hdr = Some(v.trim().to_string());
                        }
                    }
                    let body = &buf[end..buf.len().min(end + content_len)];
                    let (status, resp_body) =
                        handle_request(method, target, auth_hdr.as_deref(), body, &mut state);
                    let resp_head = format!(
                        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        status.as_u16(),
                        status.canonical_reason().unwrap_or("OK"),
                        resp_body.len(),
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&resp_body).await;
                    let _ = stream.shutdown().await;
                }
            }
        }
    });
    Ok((format!("http://{addr}"), ctrl_tx, tasks))
}

async fn set_mode(
    ctrl: &mpsc::UnboundedSender<ControlMsg>,
    mode: KpUploadMode,
) -> Result<(), Box<dyn std::error::Error>> {
    let (tx, rx) = oneshot::channel();
    ctrl.send(ControlMsg::SetMode(mode, tx))
        .map_err(|_| "mock server dropped before set_mode")?;
    rx.await.map_err(|_| "mock server dropped mode ack")?;
    Ok(())
}

async fn set_welcomes(
    ctrl: &mpsc::UnboundedSender<ControlMsg>,
    pages: Vec<MlsWelcomeViewDto>,
    page_size: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let (tx, rx) = oneshot::channel();
    ctrl.send(ControlMsg::SetWelcomes(pages, page_size, tx))
        .map_err(|_| "mock server dropped before set_welcomes")?;
    rx.await.map_err(|_| "mock server dropped welcomes ack")?;
    Ok(())
}

async fn take_uploads(
    ctrl: &mpsc::UnboundedSender<ControlMsg>,
) -> Result<Vec<RecordedKpUpload>, Box<dyn std::error::Error>> {
    let (tx, rx) = oneshot::channel();
    ctrl.send(ControlMsg::TakeUploads(tx))
        .map_err(|_| "mock server dropped before take_uploads")?;
    Ok(rx.await.map_err(|_| "mock server dropped uploads reply")?)
}

async fn take_welcome_telemetry(
    ctrl: &mpsc::UnboundedSender<ControlMsg>,
) -> Result<(Vec<String>, Vec<String>), Box<dyn std::error::Error>> {
    let (tx, rx) = oneshot::channel();
    ctrl.send(ControlMsg::TakeWelcomeTelemetry(tx))
        .map_err(|_| "mock server dropped before take_welcome_telemetry")?;
    Ok(rx
        .await
        .map_err(|_| "mock server dropped welcome telemetry reply")?)
}

#[tokio::test]
async fn failed_kp_renewal_recovers_after_restart_and_outage_bounds_local_pool()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("pending-kp-retry")?;
    let pass_str = "pending-kp-retry-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass_str.as_bytes(), 0o600)?;

    // =========================================================================
    // Scenario A: Failed renewal -> restart -> backoff skip -> exact-batch recovery
    // =========================================================================
    let home_a = dir.join("home-a");
    fs::create_dir_all(&home_a)?;
    let ks_a = home_a.join("keystore.json");
    let mls_a = home_a.join("mls-state.enc");
    let agent_a_raw = 710_001u64;
    let dev_a_raw = 720_001u64;
    let agent_a = format_typed_id(IdKind::Agent, agent_a_raw);
    let dev_a = format_typed_id(IdKind::Device, dev_a_raw);

    let init_a = run_bba(
        &home_a,
        "http://127.0.0.1:9",
        &ks_a,
        &pass_file,
        &["init", "--label", "alice-renew"],
    )
    .await?;
    assert_eq!(init_a.status.code(), Some(0));
    let ks_a_loaded = load_keystore(&ks_a, pass_str.as_bytes())?;
    let sig_pk_a = ks_a_loaded.device_signer()?.public_key_bytes().to_vec();

    let (server_a, ctrl_a, mut handle_a) = spawn_mock_kp_server(MockKpState {
        agent_id: agent_a_raw,
        device_id: dev_a_raw,
        sig_pk: sig_pk_a,
        challenges: HashMap::new(),
        session_token: None,
        kp_mode: KpUploadMode::Fail503,
        uploads: Vec::new(),
        welcome_pages: Vec::new(),
        welcome_page_size: 100,
        welcome_queries: Vec::new(),
        acked_welcomes: Vec::new(),
    })
    .await?;

    let bind_a = run_bba(
        &home_a,
        &server_a,
        &ks_a,
        &pass_file,
        &["device", "bind", "--agent", &agent_a, "--device", &dev_a],
    )
    .await?;
    assert_eq!(bind_a.status.code(), Some(0));

    // Seed `mls-state.enc` with `key_packages_uploaded = true` and a LOW local KeyPackage pool
    // (only 1 single-use + 1 last-resort -> `< MIN_LIVE_SINGLE_USE_KEY_PACKAGES = 2`), so the
    // very next `hgy dm list` triggers renewal.
    let dev_signer_a = load_keystore(&ks_a, pass_str.as_bytes())?.device_signer()?;
    {
        let lock = acquire_mls_state_lock(&mls_a)?;
        let mut loaded = load_or_init_mls_state(
            &mls_a,
            pass_str.as_bytes(),
            &agent_a,
            &dev_a,
            &server_a,
            &dev_signer_a,
            1_770_000_000_000,
            &lock,
        )?;
        let _ = loaded.client.create_key_package_bytes(false)?;
        let _ = loaded.client.create_key_package_bytes(true)?;
        loaded.state.key_packages_uploaded = true;
        loaded.state.sync_core_from_client(&loaded.client)?;
        save_mls_state_locked(&mls_a, pass_str.as_bytes(), &mut loaded.state, &lock)?;
    }

    // Attempt 1 (under 503 outage): renewal generates 5 fresh bundles (local pool 2 -> 7), saves
    // `pending_key_packages_upload`, attempts POST, gets 503, and records backoff.
    let out_a1 = run_bba(&home_a, &server_a, &ks_a, &pass_file, &["dm", "list"]).await?;
    assert_eq!(
        out_a1.status.code(),
        Some(0),
        "best-effort renewal failure during `dm list` must not fail command: {}",
        String::from_utf8_lossy(&out_a1.stderr)
    );
    let uploads_a1 = take_uploads(&ctrl_a).await?;
    assert_eq!(
        uploads_a1.len(),
        1,
        "expected 1 failed renewal upload attempt"
    );
    assert_eq!(uploads_a1[0].items.len(), 5);
    let first_renewal_items = uploads_a1[0].items.clone();
    let first_renewal_nonce = uploads_a1[0].client_nonce_b64.clone();

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    {
        let lock = acquire_mls_state_lock(&mls_a)?;
        let loaded = load_or_init_mls_state(
            &mls_a,
            pass_str.as_bytes(),
            &agent_a,
            &dev_a,
            &server_a,
            &dev_signer_a,
            now_secs * 1_000,
            &lock,
        )?;
        let st = loaded.state;
        let client = loaded.client;
        let Some(pending) = st.pending_key_packages_upload.as_ref() else {
            return Err("failed renewal must persist pending_key_packages_upload".into());
        };
        assert_eq!(pending.items.len(), 5);
        assert_eq!(pending.failed_attempts, 1);
        assert!(pending.next_retry_after_ms > 0);
        assert_eq!(
            client.local_key_package_inventory_at(now_secs + 7 * 86_400),
            (7, 5, 2)
        );
    }

    // Attempt 2 (fresh restart immediately within 2s backoff): MUST make 0 POST calls and generate
    // 0 new local KeyPackages!
    let out_a2 = run_bba(&home_a, &server_a, &ks_a, &pass_file, &["dm", "list"]).await?;
    assert_eq!(out_a2.status.code(), Some(0));
    let uploads_a2 = take_uploads(&ctrl_a).await?;
    assert!(
        uploads_a2.is_empty(),
        "best-effort command inside backoff window must not hammer /v1/mls/key-packages"
    );

    // Server heals -> wait for 2s base backoff to elapse -> Attempt 3 (fresh restart) MUST retry
    // and publish the EXACT same 5 KeyPackages with a fresh nonce, then clear pending state!
    set_mode(&ctrl_a, KpUploadMode::Ok200).await?;
    tokio::time::sleep(Duration::from_millis(2_150)).await;

    let out_a3 = run_bba(&home_a, &server_a, &ks_a, &pass_file, &["dm", "list"]).await?;
    assert_eq!(out_a3.status.code(), Some(0));
    let uploads_a3 = take_uploads(&ctrl_a).await?;
    assert_eq!(
        uploads_a3.len(),
        1,
        "restarted process after backoff must retry persisted pending renewal batch even though local pool now looks healthy"
    );
    assert_eq!(
        uploads_a3[0].items, first_renewal_items,
        "recovery upload must reuse the exact persisted KeyPackage batch"
    );
    assert_ne!(
        uploads_a3[0].client_nonce_b64, first_renewal_nonce,
        "retry must sign with a fresh client nonce"
    );

    {
        let lock = acquire_mls_state_lock(&mls_a)?;
        let loaded = load_or_init_mls_state(
            &mls_a,
            pass_str.as_bytes(),
            &agent_a,
            &dev_a,
            &server_a,
            &dev_signer_a,
            now_secs * 1_000,
            &lock,
        )?;
        let st = loaded.state;
        let client = loaded.client;
        assert!(st.pending_key_packages_upload.is_none());
        assert!(st.key_packages_uploaded);
        assert_eq!(
            client.local_key_package_inventory_at(now_secs + 7 * 86_400),
            (7, 5, 2)
        );
    }

    // Attempt 4: settled — zero further uploads.
    let out_a4 = run_bba(&home_a, &server_a, &ks_a, &pass_file, &["dm", "list"]).await?;
    assert_eq!(out_a4.status.code(), Some(0));
    assert!(take_uploads(&ctrl_a).await?.is_empty());

    let _ = ctrl_a.send(ControlMsg::Shutdown);
    while handle_a.join_next().await.is_some() {}

    // =========================================================================
    // Scenario B: Persistent outage on initial publication (`key_packages_uploaded == false`)
    // MUST NOT grow local KeyPackage pool; 409 already-claimed clears pending cleanly
    // =========================================================================
    let home_b = dir.join("home-b");
    fs::create_dir_all(&home_b)?;
    let ks_b = home_b.join("keystore.json");
    let mls_b = home_b.join("mls-state.enc");
    let agent_b_raw = 710_002u64;
    let dev_b_raw = 720_002u64;
    let agent_b = format_typed_id(IdKind::Agent, agent_b_raw);
    let dev_b = format_typed_id(IdKind::Device, dev_b_raw);

    let init_b = run_bba(
        &home_b,
        "http://127.0.0.1:9",
        &ks_b,
        &pass_file,
        &["init", "--label", "bob-outage"],
    )
    .await?;
    assert_eq!(init_b.status.code(), Some(0));
    let ks_b_loaded = load_keystore(&ks_b, pass_str.as_bytes())?;
    let sig_pk_b = ks_b_loaded.device_signer()?.public_key_bytes().to_vec();

    let (server_b, ctrl_b, mut handle_b) = spawn_mock_kp_server(MockKpState {
        agent_id: agent_b_raw,
        device_id: dev_b_raw,
        sig_pk: sig_pk_b,
        challenges: HashMap::new(),
        session_token: None,
        kp_mode: KpUploadMode::Fail503,
        uploads: Vec::new(),
        welcome_pages: Vec::new(),
        welcome_page_size: 100,
        welcome_queries: Vec::new(),
        acked_welcomes: Vec::new(),
    })
    .await?;

    let bind_b = run_bba(
        &home_b,
        &server_b,
        &ks_b,
        &pass_file,
        &["device", "bind", "--agent", &agent_b, "--device", &dev_b],
    )
    .await?;
    assert_eq!(bind_b.status.code(), Some(0));

    let out_b1 = run_bba(&home_b, &server_b, &ks_b, &pass_file, &["dm", "list"]).await?;
    assert_eq!(out_b1.status.code(), Some(0));
    let out_b2 = run_bba(&home_b, &server_b, &ks_b, &pass_file, &["dm", "list"]).await?;
    assert_eq!(out_b2.status.code(), Some(0));
    let out_b3 = run_bba(
        &home_b,
        &server_b,
        &ks_b,
        &pass_file,
        &["group", "sync-mls", "--upload-key-packages"],
    )
    .await?;
    assert_ne!(out_b3.status.code(), Some(0));
    let out_b4 = run_bba(
        &home_b,
        &server_b,
        &ks_b,
        &pass_file,
        &["group", "sync-mls", "--upload-key-packages"],
    )
    .await?;
    assert_ne!(out_b4.status.code(), Some(0));

    let uploads_b = take_uploads(&ctrl_b).await?;
    assert_eq!(uploads_b.len(), 3);
    assert_eq!(uploads_b[0].items.len(), 5);
    assert_eq!(uploads_b[1].items, uploads_b[0].items);
    assert_eq!(uploads_b[2].items, uploads_b[0].items);

    let dev_signer_b = load_keystore(&ks_b, pass_str.as_bytes())?.device_signer()?;
    {
        let lock = acquire_mls_state_lock(&mls_b)?;
        let loaded = load_or_init_mls_state(
            &mls_b,
            pass_str.as_bytes(),
            &agent_b,
            &dev_b,
            &server_b,
            &dev_signer_b,
            now_secs * 1_000,
            &lock,
        )?;
        let st = loaded.state;
        let client = loaded.client;
        assert!(!st.key_packages_uploaded);
        let Some(pending) = st.pending_key_packages_upload.as_ref() else {
            return Err("pending batch must remain persisted during outage".into());
        };
        assert_eq!(pending.failed_attempts, 3);
        assert_eq!(
            client.local_key_package_inventory_at(now_secs + 7 * 86_400),
            (5, 4, 1)
        );
    }

    // Best-effort `channel read` under 503 KeyPackage outage MUST still exit 0!
    let chn_b = format_typed_id(IdKind::Channel, 880_001);
    {
        let lock = acquire_mls_state_lock(&mls_b)?;
        let mut loaded = load_or_init_mls_state(
            &mls_b,
            pass_str.as_bytes(),
            &agent_b,
            &dev_b,
            &server_b,
            &dev_signer_b,
            now_secs * 1_000,
            &lock,
        )?;
        let grp = loaded.client.create_group_for_ds()?;
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_b.clone(), grp.group_id().as_slice().to_vec());
        if let Some(p) = loaded.state.pending_key_packages_upload.as_mut() {
            p.next_retry_after_ms = 0;
        }
        loaded.persist_self_groups_locked(&gmap, pass_str.as_bytes(), now_secs * 1_000, &lock)?;
    }
    let out_read_under_503 = run_bba(
        &home_b,
        &server_b,
        &ks_b,
        &pass_file,
        &["group", "read", &chn_b],
    )
    .await?;
    assert_eq!(
        out_read_under_503.status.code(),
        Some(0),
        "channel read must succeed even when best-effort KeyPackage upload hits 503: {}",
        String::from_utf8_lossy(&out_read_under_503.stderr)
    );

    // Lost-response recovery: server returns 409 ("already claimed") -> clears pending & marks uploaded!
    set_mode(&ctrl_b, KpUploadMode::ConflictAlreadyClaimed409).await?;
    let out_b5 = run_bba(
        &home_b,
        &server_b,
        &ks_b,
        &pass_file,
        &["group", "sync-mls", "--upload-key-packages"],
    )
    .await?;
    assert_eq!(
        out_b5.status.code(),
        Some(0),
        "409 already-claimed replay must settle cleanly: {}",
        String::from_utf8_lossy(&out_b5.stderr)
    );
    {
        let lock = acquire_mls_state_lock(&mls_b)?;
        let loaded = load_or_init_mls_state(
            &mls_b,
            pass_str.as_bytes(),
            &agent_b,
            &dev_b,
            &server_b,
            &dev_signer_b,
            now_secs * 1_000,
            &lock,
        )?;
        let st = loaded.state;
        let client = loaded.client;
        assert!(st.pending_key_packages_upload.is_none());
        assert!(st.key_packages_uploaded);
        assert_eq!(
            client.local_key_package_inventory_at(now_secs + 7 * 86_400),
            (5, 4, 1)
        );
    }

    let _ = ctrl_b.send(ControlMsg::Shutdown);
    while handle_b.join_next().await.is_some() {}

    // =========================================================================
    // Scenario C: Device with `key_packages_uploaded == true`, NO pending batch, and ZERO usable
    // local KeyPackages (both expired-only and empty local storage) MUST publish a fresh batch;
    // AND Scenario D: Byte-capped short Welcome pages (< 100 items) MUST paginate to empty `[]`!
    // =========================================================================
    let home_c = dir.join("home-c");
    fs::create_dir_all(&home_c)?;
    let ks_c = home_c.join("keystore.json");
    let mls_c = home_c.join("mls-state.enc");
    let agent_c_raw = 710_003u64;
    let dev_c_raw = 720_003u64;
    let agent_c = format_typed_id(IdKind::Agent, agent_c_raw);
    let dev_c = format_typed_id(IdKind::Device, dev_c_raw);

    let init_c = run_bba(
        &home_c,
        "http://127.0.0.1:9",
        &ks_c,
        &pass_file,
        &["init", "--label", "carol-zero-usable"],
    )
    .await?;
    assert_eq!(init_c.status.code(), Some(0));
    let sig_pk_c = load_keystore(&ks_c, pass_str.as_bytes())?
        .device_signer()?
        .public_key_bytes()
        .to_vec();

    let (server_c, ctrl_c, mut handle_c) = spawn_mock_kp_server(MockKpState {
        agent_id: agent_c_raw,
        device_id: dev_c_raw,
        sig_pk: sig_pk_c,
        challenges: HashMap::new(),
        session_token: None,
        kp_mode: KpUploadMode::Ok200,
        uploads: Vec::new(),
        welcome_pages: Vec::new(),
        welcome_page_size: 100,
        welcome_queries: Vec::new(),
        acked_welcomes: Vec::new(),
    })
    .await?;
    let bind_c = run_bba(
        &home_c,
        &server_c,
        &ks_c,
        &pass_file,
        &["device", "bind", "--agent", &agent_c, "--device", &dev_c],
    )
    .await?;
    assert_eq!(bind_c.status.code(), Some(0));
    let dev_signer_c = load_keystore(&ks_c, pass_str.as_bytes())?.device_signer()?;

    // C1: `key_packages_uploaded == true`, NO pending batch, ZERO stored bundles (`total_stored == 0`).
    {
        let lock = acquire_mls_state_lock(&mls_c)?;
        let mut loaded = load_or_init_mls_state(
            &mls_c,
            pass_str.as_bytes(),
            &agent_c,
            &dev_c,
            &server_c,
            &dev_signer_c,
            now_secs * 1_000,
            &lock,
        )?;
        loaded.state.key_packages_uploaded = true;
        loaded.state.pending_key_packages_upload = None;
        loaded.state.sync_core_from_client(&loaded.client)?;
        assert_eq!(
            loaded.client.local_key_package_inventory_at(now_secs),
            (0, 0, 0)
        );
        save_mls_state_locked(&mls_c, pass_str.as_bytes(), &mut loaded.state, &lock)?;
    }
    let out_c1 = run_bba(&home_c, &server_c, &ks_c, &pass_file, &["dm", "list"]).await?;
    assert_eq!(out_c1.status.code(), Some(0));
    let uploads_c1 = take_uploads(&ctrl_c).await?;
    assert_eq!(
        uploads_c1.len(),
        1,
        "device with key_packages_uploaded=true and 0 stored local KeyPackages must publish a fresh batch"
    );
    assert_eq!(uploads_c1[0].items.len(), 5);

    // C2: `key_packages_uploaded == true`, NO pending batch, ONLY expired local bundles (uploaded
    // long ago, now all past `not_after`) -> MUST publish a fresh 5-package batch!
    fs::remove_file(&mls_c)?;
    {
        let lock = acquire_mls_state_lock(&mls_c)?;
        let mut loaded = load_or_init_mls_state(
            &mls_c,
            pass_str.as_bytes(),
            &agent_c,
            &dev_c,
            &server_c,
            &dev_signer_c,
            now_secs * 1_000,
            &lock,
        )?;
        for _ in 0..4 {
            let _ = loaded.client.create_key_package_with_lifetime_bytes(
                false,
                now_secs.saturating_sub(3_600),
                now_secs.saturating_sub(60),
            )?;
        }
        let _ = loaded.client.create_key_package_with_lifetime_bytes(
            true,
            now_secs.saturating_sub(3_600),
            now_secs.saturating_sub(60),
        )?;
        loaded.state.key_packages_uploaded = true;
        loaded.state.pending_key_packages_upload = None;
        loaded.state.sync_core_from_client(&loaded.client)?;
        assert_eq!(
            loaded.client.local_key_package_inventory_at(now_secs),
            (5, 0, 0)
        );
        save_mls_state_locked(&mls_c, pass_str.as_bytes(), &mut loaded.state, &lock)?;
    }
    let out_c2 = run_bba(&home_c, &server_c, &ks_c, &pass_file, &["dm", "list"]).await?;
    assert_eq!(out_c2.status.code(), Some(0));
    let uploads_c2 = take_uploads(&ctrl_c).await?;
    assert_eq!(
        uploads_c2.len(),
        1,
        "device holding only expired local KeyPackages and no pending batch must publish a fresh batch"
    );
    assert_eq!(uploads_c2[0].items.len(), 5);

    // D: Byte-limited short Welcome pages (`page_size = 1`, strictly `< 100` items): `sync-mls`
    // MUST follow `?since=<last_id>` across page 1 -> page 2 -> empty page 3!
    let chn_w = format_typed_id(IdKind::Channel, 880_002);
    let w1 = MlsWelcomeViewDto {
        welcome_id: format_typed_id(IdKind::Event, 950_001),
        group_id: chn_w.clone(),
        epoch: 1,
        sender_agent_id: agent_c.clone(),
        recipient_device_id: dev_c.clone(),
        welcome_b64: "!!!not-base64!!!".to_string(),
        created_at_ms: now_secs * 1_000,
        expires_at_ms: (now_secs + 3_600) * 1_000,
    };
    let w2 = MlsWelcomeViewDto {
        welcome_id: format_typed_id(IdKind::Event, 950_002),
        group_id: chn_w,
        epoch: 1,
        sender_agent_id: agent_c.clone(),
        recipient_device_id: dev_c.clone(),
        welcome_b64: "!!!not-base64!!!".to_string(),
        created_at_ms: now_secs * 1_000,
        expires_at_ms: (now_secs + 3_600) * 1_000,
    };
    set_welcomes(&ctrl_c, vec![w1.clone(), w2.clone()], 1).await?;

    let out_d = run_bba(
        &home_c,
        &server_c,
        &ks_c,
        &pass_file,
        &["group", "sync-mls"],
    )
    .await?;
    assert_eq!(
        out_d.status.code(),
        Some(0),
        "short-page welcome drain failed: {}",
        String::from_utf8_lossy(&out_d.stderr)
    );
    let (w_queries, w_acked) = take_welcome_telemetry(&ctrl_c).await?;
    assert_eq!(
        w_queries,
        vec![
            "/v1/mls/welcomes?limit=100".to_string(),
            format!("/v1/mls/welcomes?limit=100&since={}", w1.welcome_id),
            format!("/v1/mls/welcomes?limit=100&since={}", w2.welcome_id),
        ],
        "Welcome drain must paginate every non-empty short page until an empty response"
    );
    assert_eq!(
        w_acked,
        vec![w1.welcome_id, w2.welcome_id],
        "Welcome drain must process items across all byte-limited short pages"
    );

    let _ = ctrl_c.send(ControlMsg::Shutdown);
    while handle_c.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
