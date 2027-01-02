//! End-to-end CLI outbox drain tests against a loopback mock server for `hgy group log add`,
//! `hgy group log`, other `hgy group` commands, and `hgy inbox`:
//! - Transient errors (offline, 503, 401, 426, unparsed proxy HTML 403, auth-ceremony 403,
//!   400 `signed_at_ms_stale`, 429 with `retry_after_ms` UTC time) keep entries in FIFO order and
//!   exit 0 with the exact `Saved.` message (plain text and `--json`), stopping at the first kept
//!   entry.
//! - `409 NONCE_REPLAYED` retries in the same command with identical `entry_nonce` + `salt` and
//!   fresh `client_nonce`.
//! - `409 CONFLICT` catches up and retries at most 3 times in one command, then keeps the entry
//!   and exits 0 `Saved.`.
//! - `413 PAYLOAD_TOO_LARGE` carrying `details.max_entry_chars` saves the limit, recounts, and
//!   retries once in the same command when the entry fits; otherwise pops the entry and prints
//!   its whole text (continuing to later waiting entries during background drains while keeping
//!   `--json` stdout clean and stderr compact JSON-lines).
//! - Permanent refusals (`400` non-stale, `402`, `403`, `404`, `413` over limit) pop the entry
//!   and report its whole text.
//! - Full outbox (100 waiting entries) refuses `group log add` with `group_log_outbox_full`
//!   without writing or dropping any entry.
//! - State-bundle device pauses on `409 CONFLICT` without moving epoch (`Saved. Run hgy group read
//!   <grp> --unread to send it.` + `hgy bundle pack`) and drains cleanly during `hgy group read`.
//! - `hgy inbox` drains strictly at each group's current epoch (never calls `GET /mls/commits`),
//!   silently skips waiting queues for groups this home has no MLS keys for, and stops draining
//!   all remaining groups after the first network failure or timeout.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test assertions"
)]

use crate::common::certified_keystore::certified_keystore;
use crate::common::files::temp_dir;
use crate::common::http1::read_http_request;
use crate::common::run::hgy_bin;
use crate::common::signed_group::keep_first_statements;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{
    GroupLogCacheFileV1, GroupLogOutboxEntry, HINT_GROUP_LOG_OUTBOX_FULL, MlsGroupStore,
    acquire_mls_state_lock, has_group_log_outbox_fast, load_or_init_mls_state,
};
use bba_crypto::{MlsAgentClient, open_group_log_entry, random_bytes};
use bba_proto::{
    AddGroupLogEntryRequestDto, AddGroupLogEntryResponseDto, CipherSuiteId, ErrorDetailsDto,
    GroupInfoViewDto, GroupPinsResponseDto, IdKind, b64_decode, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::process::Stdio;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;

const PASS: &str = "outbox-drain-test-passphrase";

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after unix epoch")
        .as_millis()
        .try_into()
        .expect("unix ms fits u64")
}

#[derive(Clone)]
enum MockPostReply {
    Created,
    ApiError { status: u16, body: Value },
    RawHtml { status: u16, html: String },
    DropConnection,
}

enum RawHttpReply {
    Json { status: u16, body: Value },
    RawHtml { status: u16, html: String },
    DropConnection,
}

struct MockOutboxServer {
    alice_id: String,
    alice_dev_id: String,
    next_number_by_group: BTreeMap<String, u64>,
    auth_session_override: Option<(u16, Value)>,
    post_replies: BTreeMap<String, VecDeque<MockPostReply>>,
    group_info_replies: BTreeMap<String, VecDeque<RawHttpReply>>,
    received_posts: Vec<(String, AddGroupLogEntryRequestDto)>,
    commits_requests: BTreeMap<String, usize>,
}

impl MockOutboxServer {
    fn new(alice_id: String, alice_dev_id: String) -> Self {
        Self {
            alice_id,
            alice_dev_id,
            next_number_by_group: BTreeMap::new(),
            auth_session_override: None,
            post_replies: BTreeMap::new(),
            group_info_replies: BTreeMap::new(),
            received_posts: Vec::new(),
            commits_requests: BTreeMap::new(),
        }
    }

    fn push_reply(&mut self, group_id: &str, reply: MockPostReply) {
        self.post_replies
            .entry(group_id.to_string())
            .or_default()
            .push_back(reply);
    }

    fn push_group_info_reply(&mut self, group_id: &str, reply: RawHttpReply) {
        self.group_info_replies
            .entry(group_id.to_string())
            .or_default()
            .push_back(reply);
    }

    fn handle(&mut self, method: &str, target: &str, body: &[u8]) -> RawHttpReply {
        let path = target.split('?').next().unwrap_or(target);
        if method == "POST" && path == "/v1/auth/challenge" {
            return RawHttpReply::Json {
                status: 200,
                body: json!({
                    "challenge_id": "chg_outbox_01",
                    "challenge_b64": b64_encode(&[0x33u8; 32]),
                    "expires_at_ms": 4_102_444_800_000u64,
                }),
            };
        }
        if method == "POST" && path == "/v1/auth/session" {
            if let Some((status, body)) = self.auth_session_override.take() {
                return RawHttpReply::Json { status, body };
            }
            return RawHttpReply::Json {
                status: 200,
                body: json!({
                    "session_token": "tok_outbox_test",
                    "expires_at_ms": 4_102_444_800_000u64,
                    "agent_id": self.alice_id,
                    "device_id": self.alice_dev_id,
                }),
            };
        }
        if method == "GET"
            && (path == "/v1/mls/welcomes" || path == "/v1/groups" || path == "/v1/inbox")
        {
            return RawHttpReply::Json {
                status: 200,
                body: json!([]),
            };
        }
        if method == "GET" && path == "/v1/dms" {
            return RawHttpReply::Json {
                status: 200,
                body: json!({ "dms": [] }),
            };
        }
        if method == "GET" && path.starts_with("/v1/me/state/") {
            return RawHttpReply::Json {
                status: 404,
                body: json!({
                    "code": "NOT_FOUND",
                    "message": "personal state slot not found",
                    "retryable": false,
                }),
            };
        }
        if method == "GET"
            && let Some(grp) = path
                .strip_prefix("/v1/groups/")
                .and_then(|s| s.strip_suffix("/mls/group-info"))
            && let Some(reply) = self
                .group_info_replies
                .get_mut(grp)
                .and_then(VecDeque::pop_front)
        {
            return reply;
        }
        if method == "GET" && path.ends_with("/mls/commits") {
            if let Some(grp) = path
                .strip_prefix("/v1/groups/")
                .and_then(|s| s.strip_suffix("/mls/commits"))
            {
                *self.commits_requests.entry(grp.to_string()).or_insert(0) += 1;
            }
            return RawHttpReply::Json {
                status: 200,
                body: json!([]),
            };
        }
        if method == "GET" && path.ends_with("/messages") {
            return RawHttpReply::Json {
                status: 200,
                body: json!([]),
            };
        }
        if method == "GET" && path.ends_with("/pins") {
            let grp = path
                .strip_prefix("/v1/groups/")
                .and_then(|s| s.strip_suffix("/pins"))
                .unwrap_or("grp_unknown")
                .to_string();
            let dto = GroupPinsResponseDto {
                group_id: grp,
                version: 1,
                pins: Vec::new(),
            };
            return RawHttpReply::Json {
                status: 200,
                body: serde_json::to_value(dto).expect("pins dto"),
            };
        }
        if method == "POST"
            && let Some(grp) = path
                .strip_prefix("/v1/groups/")
                .and_then(|s| s.strip_suffix("/log"))
        {
            let req: AddGroupLogEntryRequestDto =
                serde_json::from_slice(body).expect("valid AddGroupLogEntryRequestDto");
            self.received_posts.push((grp.to_string(), req));
            let reply = self
                .post_replies
                .get_mut(grp)
                .and_then(VecDeque::pop_front)
                .unwrap_or(MockPostReply::Created);
            return match reply {
                MockPostReply::Created => {
                    let next = self
                        .next_number_by_group
                        .entry(grp.to_string())
                        .or_insert(0);
                    *next += 1;
                    let resp = AddGroupLogEntryResponseDto {
                        number: *next,
                        created_at_ms: now_unix_ms(),
                    };
                    RawHttpReply::Json {
                        status: 201,
                        body: serde_json::to_value(resp).expect("add resp"),
                    }
                }
                MockPostReply::ApiError { status, body } => RawHttpReply::Json { status, body },
                MockPostReply::RawHtml { status, html } => RawHttpReply::RawHtml { status, html },
                MockPostReply::DropConnection => RawHttpReply::DropConnection,
            };
        }
        RawHttpReply::Json {
            status: 404,
            body: json!({
                "code": "NOT_FOUND",
                "message": format!("unhandled mock route {method} {target}"),
                "retryable": false,
            }),
        }
    }
}

async fn write_raw_reply(stream: &mut tokio::net::TcpStream, reply: RawHttpReply) {
    match reply {
        RawHttpReply::DropConnection => {
            let _ = stream.shutdown().await;
        }
        RawHttpReply::RawHtml { status, html } => {
            let bytes = html.as_bytes();
            let head = format!(
                "HTTP/1.1 {status} Error\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(bytes).await;
            let _ = stream.flush().await;
        }
        RawHttpReply::Json { status, body } => {
            let bytes = serde_json::to_vec(&body).unwrap_or_default();
            let reason = match status {
                200 => "OK",
                201 => "Created",
                400 => "Bad Request",
                401 => "Unauthorized",
                402 => "Payment Required",
                403 => "Forbidden",
                404 => "Not Found",
                409 => "Conflict",
                413 => "Payload Too Large",
                426 => "Upgrade Required",
                429 => "Too Many Requests",
                503 => "Service Unavailable",
                _ => "Error",
            };
            let head = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&bytes).await;
            let _ = stream.flush().await;
        }
    }
}

async fn run_hgy(
    home: &Path,
    ks_path: &Path,
    server_url: &str,
    args: &[&str],
    state: &mut MockOutboxServer,
    listener: &TcpListener,
) -> std::io::Result<std::process::Output> {
    let mut child = tokio::process::Command::new(hgy_bin())
        .env_clear()
        .env("HOME", home)
        .env("HGY_HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", server_url)
        .env("HGY_KEYSTORE", ks_path)
        .env("HGY_PASSPHRASE", PASS)
        .env("HGY_CONNECT_RETRIES", "0")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdout_pipe = child.stdout.take().expect("stdout");
    let mut stderr_pipe = child.stderr.take().expect("stderr");
    let mut out_bytes = Vec::new();
    let mut err_bytes = Vec::new();

    let status = loop {
        tokio::select! {
            res = listener.accept() => {
                if let Ok((mut stream, _)) = res
                    && let Some(req) = read_http_request(&mut stream).await
                {
                    let reply = state.handle(&req.method, &req.target, &req.body);
                    write_raw_reply(&mut stream, reply).await;
                }
            }
            exit = child.wait() => {
                break exit?;
            }
        }
    };
    tokio::io::AsyncReadExt::read_to_end(&mut stdout_pipe, &mut out_bytes).await?;
    tokio::io::AsyncReadExt::read_to_end(&mut stderr_pipe, &mut err_bytes).await?;
    Ok(std::process::Output {
        status,
        stdout: out_bytes,
        stderr: err_bytes,
    })
}

struct LocalFixture {
    home: std::path::PathBuf,
    ks_path: std::path::PathBuf,
    mls_path: std::path::PathBuf,
    alice_raw: u64,
    alice_id: String,
    alice_dev_id: String,
    alice_ks: LocalKeystoreState,
    log_keys: BTreeMap<String, [u8; 32]>,
}

fn setup_local_groups(
    label: &str,
    server_url: &str,
    group_raws: &[u64],
) -> Result<LocalFixture, Box<dyn std::error::Error>> {
    let home = temp_dir(label)?;
    let ks_path = home.join("keystore.json");
    let mls_path = home.join("mls-state.enc");
    let alice_raw = 1101u64;
    let alice_dev_raw = 2201u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_dev_id = format_typed_id(IdKind::Device, alice_dev_raw);

    let mut alice_ks = certified_keystore(&alice_id, &alice_dev_id)?;
    alice_ks.bind_trusted_origin(server_url, true)?;
    save_keystore(&ks_path, PASS.as_bytes(), &alice_ks)?;

    let signer = alice_ks.device_signer()?;
    let mut mls = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &signer)?;
    let mut group_ids = BTreeMap::new();
    let mut log_keys = BTreeMap::new();
    let mut group_id_strs = Vec::new();
    for &grp_raw in group_raws {
        let grp_id = format_typed_id(IdKind::Channel, grp_raw);
        let group = mls.create_group_for_ds()?;
        let log_key = mls.derive_group_log_key(&group, grp_raw)?;
        group_ids.insert(grp_id.clone(), group.group_id().as_slice().to_vec());
        log_keys.insert(grp_id.clone(), *log_key);
        group_id_strs.push(grp_id);
    }

    let lock = acquire_mls_state_lock(&mls_path)?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        PASS.as_bytes(),
        &alice_id,
        &alice_dev_id,
        server_url,
        &signer,
        1_767_089_700_000,
        &lock,
    )?;
    loaded.persist_groups_with_client_locked(
        &mls,
        &group_ids,
        PASS.as_bytes(),
        1_767_089_700_000,
        &lock,
    )?;
    keep_first_statements(&loaded.group_store, &alice_ks, &group_id_strs);
    Ok(LocalFixture {
        home,
        ks_path,
        mls_path,
        alice_raw,
        alice_id,
        alice_dev_id,
        alice_ks,
        log_keys,
    })
}

fn read_outbox_entries(
    fix: &LocalFixture,
    server_url: &str,
    group_id: &str,
) -> Result<Vec<GroupLogOutboxEntry>, Box<dyn std::error::Error>> {
    let signer = fix.alice_ks.device_signer()?;
    let lock = acquire_mls_state_lock(&fix.mls_path)?;
    let loaded = load_or_init_mls_state(
        &fix.mls_path,
        PASS.as_bytes(),
        &fix.alice_id,
        &fix.alice_dev_id,
        server_url,
        &signer,
        1_767_089_700_000,
        &lock,
    )?;
    let store = MlsGroupStore::from_state(&fix.mls_path, &loaded.state)?;
    Ok(store.group_log_outbox().read_entries(group_id)?)
}

fn write_outbox_entries(
    fix: &LocalFixture,
    server_url: &str,
    group_id: &str,
    entries: &[GroupLogOutboxEntry],
) -> Result<(), Box<dyn std::error::Error>> {
    let signer = fix.alice_ks.device_signer()?;
    let lock = acquire_mls_state_lock(&fix.mls_path)?;
    let loaded = load_or_init_mls_state(
        &fix.mls_path,
        PASS.as_bytes(),
        &fix.alice_id,
        &fix.alice_dev_id,
        server_url,
        &signer,
        1_767_089_700_000,
        &lock,
    )?;
    let store = MlsGroupStore::from_state(&fix.mls_path, &loaded.state)?;
    store.group_log_outbox().write_entries(group_id, entries)?;
    Ok(())
}

fn decrypt_posted_entry(
    fix: &LocalFixture,
    group_raw: u64,
    group_id: &str,
    req: &AddGroupLogEntryRequestDto,
) -> ([u8; 32], String) {
    let log_key = fix.log_keys[group_id];
    let entry_nonce: [u8; 16] = b64_decode(&req.entry_nonce_b64)
        .expect("entry_nonce b64")
        .try_into()
        .expect("16-byte entry_nonce");
    let nonce: [u8; 12] = b64_decode(&req.nonce_b64)
        .expect("nonce b64")
        .try_into()
        .expect("12-byte nonce");
    let ct = b64_decode(&req.ciphertext_b64).expect("ct b64");
    open_group_log_entry(
        &log_key,
        group_raw,
        fix.alice_raw,
        &entry_nonce,
        req.mls_epoch,
        &nonce,
        &ct,
    )
    .expect("open posted entry")
}

#[tokio::test]
async fn transient_errors_keep_fifo_order_and_409_nonce_replayed_or_conflict_retries()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server_url = format!("http://127.0.0.1:{port}");
    let group_raw = 7101u64;
    let group_id = format_typed_id(IdKind::Channel, group_raw);
    let fix = setup_local_groups("glo-drain-transient", &server_url, &[group_raw])?;
    let mut mock = MockOutboxServer::new(fix.alice_id.clone(), fix.alice_dev_id.clone());

    // 1. 503 SERVICE_UNAVAILABLE keeps entry #1 and exits 0 `Saved.`.
    mock.push_reply(
        &group_id,
        MockPostReply::ApiError {
            status: 503,
            body: json!({
                "code": "SERVICE_UNAVAILABLE",
                "message": "temporary overload",
                "retryable": true,
            }),
        },
    );
    let out1 = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &["group", "log", "add", &group_id, "--body", "entry one"],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(
        out1.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let expected_prefix = format!(
        "hgy --server {server_url} --keystore {}",
        fix.ks_path.display()
    );
    let expected_transient = format!(
        "Saved locally. Delivery isn't confirmed. Don't add it again. Run {expected_prefix} group log {group_id} to retry."
    );
    let expected_clock_skew = format!(
        "Saved, not sent yet. Don't add it again. This computer's clock is more than 5 minutes off. Set it, then run {expected_prefix} group log {group_id} to retry."
    );
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    assert!(
        stdout1.contains(&expected_transient),
        "unexpected Saved stdout: {stdout1}"
    );
    assert!(
        !stdout1.contains("not sent yet"),
        "transient save must not claim definite non-delivery: {stdout1}"
    );
    assert_eq!(read_outbox_entries(&fix, &server_url, &group_id)?.len(), 1);

    // 2. Adding entry #2 while entry #1 hits 401, 426, proxy HTML 403, dropped connection
    //    (lost reply / delivery_uncertain), auth-ceremony 403, 400 signed_at_ms_stale, and 429
    //    with retry_after_ms keeps entries in FIFO order and never attempts entry #2 before
    //    entry #1 succeeds.
    for (label, reply, auth_override, expect_substring) in [
        (
            "401",
            Some(MockPostReply::ApiError {
                status: 401,
                body: json!({ "code": "UNAUTHORIZED", "message": "expired", "retryable": true }),
            }),
            None,
            expected_transient.as_str(),
        ),
        (
            "426",
            Some(MockPostReply::ApiError {
                status: 426,
                body: json!({ "code": "UPGRADE_REQUIRED", "message": "upgrade", "retryable": false }),
            }),
            None,
            expected_transient.as_str(),
        ),
        (
            "proxy_html_403",
            Some(MockPostReply::RawHtml {
                status: 403,
                html: "<html><body>Corporate Proxy Blocked</body></html>".to_string(),
            }),
            None,
            expected_transient.as_str(),
        ),
        (
            "lost_reply_drop",
            Some(MockPostReply::DropConnection),
            None,
            expected_transient.as_str(),
        ),
        (
            "clock_skew_400",
            Some(MockPostReply::ApiError {
                status: 400,
                body: json!({
                    "code": "INVALID_INPUT",
                    "message": "signed_at_ms outside tolerance",
                    "hint": "signed_at_ms_stale",
                    "retryable": false,
                }),
            }),
            None,
            expected_clock_skew.as_str(),
        ),
        (
            "daily_limit_429",
            Some(MockPostReply::ApiError {
                status: 429,
                body: json!({
                    "code": "RATE_LIMITED",
                    "message": "daily outbound encrypted payload byte quota exceeded",
                    "retry_after_ms": 3_600_000u64,
                    "retryable": true,
                }),
            }),
            None,
            " UTC to retry.",
        ),
        (
            "auth_ceremony_403",
            None,
            Some((
                403,
                json!({ "code": "FORBIDDEN", "message": "device challenge denied", "retryable": false }),
            )),
            expected_transient.as_str(),
        ),
    ] {
        let posts_before = mock.received_posts.len();
        if let Some(r) = reply {
            mock.push_reply(&group_id, r);
        }
        if let Some(ref auth_err) = auth_override {
            // Force a fresh auth ceremony by clearing the cached session token temporarily.
            let mut ks = fix.alice_ks.clone();
            ks.clear_session();
            save_keystore(&fix.ks_path, PASS.as_bytes(), &ks)?;
            mock.auth_session_override = Some(auth_err.clone());
        }
        let body_text = format!("queued after {label}");
        let out = run_hgy(
            &fix.home,
            &fix.ks_path,
            &server_url,
            &["group", "log", "add", &group_id, "--body", &body_text],
            &mut mock,
            &listener,
        )
        .await?;
        if auth_override.is_some() {
            save_keystore(&fix.ks_path, PASS.as_bytes(), &fix.alice_ks)?;
        }
        assert!(
            out.status.success(),
            "case {label} must exit 0 Saved: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(expect_substring),
            "case {label} missing `{expect_substring}` in stdout: {stdout}"
        );
        // FIFO stop-on-first-kept: at most 1 POST attempt (for entry #1, never entry #2).
        assert!(
            mock.received_posts.len() <= posts_before + 1,
            "case {label} sent past first kept entry"
        );
    }

    // Also verify `--json` queued payload for 429 daily limit includes UTC fields.
    mock.push_reply(
        &group_id,
        MockPostReply::ApiError {
            status: 429,
            body: json!({
                "code": "RATE_LIMITED",
                "message": "daily outbound encrypted payload byte quota exceeded",
                "retry_after_ms": 7_200_000u64,
                "retryable": true,
            }),
        },
    );
    let out_429_json = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &group_id,
            "--body",
            "entry json 429",
            "--json",
        ],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(out_429_json.status.success());
    let q_json: Value = serde_json::from_slice(&out_429_json.stdout)?;
    assert_eq!(q_json["queued"], true);
    assert_eq!(q_json["reason"], "rate_limited");
    assert_eq!(q_json["retry_after_ms"], 7_200_000u64);
    assert!(
        q_json["retry_at_utc"]
            .as_str()
            .unwrap_or("")
            .ends_with(" UTC")
    );
    assert_eq!(q_json["bundle_pack_required"], false);

    // 3. `409 NONCE_REPLAYED` retries the head entry with the SAME entry_nonce + salt and a fresh
    //    client_nonce, then drains all 9 queued entries in strict FIFO order.
    let expected_texts: Vec<String> = read_outbox_entries(&fix, &server_url, &group_id)?
        .into_iter()
        .map(|e| e.text.clone())
        .collect();
    assert_eq!(expected_texts.len(), 9);
    mock.received_posts.clear();
    mock.push_reply(
        &group_id,
        MockPostReply::ApiError {
            status: 409,
            body: json!({
                "code": "NONCE_REPLAYED",
                "message": "client nonce replayed",
                "retryable": true,
            }),
        },
    );
    let out_drain = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &["group", "pins", &group_id, "--json"],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(
        out_drain.status.success(),
        "group pins drain failed: stderr={}",
        String::from_utf8_lossy(&out_drain.stderr)
    );
    // Primary stdout stays pure valid `GroupPinsResponseDto` JSON.
    let pins_json: Value = serde_json::from_slice(&out_drain.stdout)?;
    assert_eq!(pins_json["group_id"], group_id);
    // 1 replayed attempt + 9 successful sends = 10 POSTs total.
    assert_eq!(mock.received_posts.len(), 10);
    let first_attempt = &mock.received_posts[0].1;
    let second_attempt = &mock.received_posts[1].1;
    assert_eq!(
        first_attempt.entry_nonce_b64,
        second_attempt.entry_nonce_b64
    );
    assert_ne!(
        first_attempt.client_nonce_b64,
        second_attempt.client_nonce_b64
    );
    let (salt_a, text_a) = decrypt_posted_entry(&fix, group_raw, &group_id, first_attempt);
    let (salt_b, text_b) = decrypt_posted_entry(&fix, group_raw, &group_id, second_attempt);
    assert_eq!(salt_a, salt_b);
    assert_eq!(text_a, "entry one");
    assert_eq!(text_b, "entry one");

    let landed_texts: Vec<String> = mock.received_posts[1..]
        .iter()
        .map(|(_, req)| decrypt_posted_entry(&fix, group_raw, &group_id, req).1)
        .collect();
    assert_eq!(landed_texts, expected_texts);
    assert!(!has_group_log_outbox_fast(
        &fix.mls_path,
        &fix.alice_dev_id,
        &group_id
    )?);

    // 4. Endless `409 CONFLICT` stops after at most 3 tries, keeps the entry, and exits 0 Saved.
    mock.received_posts.clear();
    for _ in 0..5 {
        mock.push_reply(
            &group_id,
            MockPostReply::ApiError {
                status: 409,
                body: json!({
                    "code": "CONFLICT",
                    "message": "mls epoch mismatch",
                    "retryable": true,
                }),
            },
        );
    }
    let out_conflict = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &["group", "log", "add", &group_id, "--body", "conflict entry"],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(out_conflict.status.success());
    assert!(String::from_utf8_lossy(&out_conflict.stdout).contains(&expected_transient));
    assert_eq!(
        mock.received_posts.len(),
        3,
        "409 CONFLICT must stop after at most 3 tries in one command"
    );
    let remaining = read_outbox_entries(&fix, &server_url, &group_id)?;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].text, "conflict entry");
    Ok(())
}

#[tokio::test]
async fn permanent_refusals_pop_with_whole_text_and_413_recounts_before_dropping()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server_url = format!("http://127.0.0.1:{port}");
    let group_raw = 7102u64;
    let group_id = format_typed_id(IdKind::Channel, group_raw);
    let fix = setup_local_groups("glo-drain-refusals", &server_url, &[group_raw])?;
    let mut mock = MockOutboxServer::new(fix.alice_id.clone(), fix.alice_dev_id.clone());

    // 1. Lowered limit recount-and-retry: local cache knows 800, server lowered limit to 200,
    //    member adds 14 characters. First POST sends `max_entry_chars=800`, receives 413 with
    //    `details.max_entry_chars=200`, recounts (`14 <= 200`), persists 200, and retries ONCE in
    //    the same command with `max_entry_chars=200`, identical `entry_nonce`, and a fresh
    //    `client_nonce` -> succeeds on the first try with zero error!
    {
        let signer = fix.alice_ks.device_signer()?;
        let lock = acquire_mls_state_lock(&fix.mls_path)?;
        let loaded = load_or_init_mls_state(
            &fix.mls_path,
            PASS.as_bytes(),
            &fix.alice_id,
            &fix.alice_dev_id,
            &server_url,
            &signer,
            1_767_089_700_000,
            &lock,
        )?;
        let store = MlsGroupStore::from_state(&fix.mls_path, &loaded.state)?;
        store.write_group_log_cache(
            &group_id,
            &GroupLogCacheFileV1 {
                max_entry_chars: Some(800),
                ..Default::default()
            },
        )?;
    }
    let fits_14 = "fourteen chars";
    assert_eq!(fits_14.chars().count(), 14);
    let details_200 = ErrorDetailsDto::group_log_max_entry_chars(200);
    mock.push_reply(
        &group_id,
        MockPostReply::ApiError {
            status: 413,
            body: json!({
                "code": "PAYLOAD_TOO_LARGE",
                "message": "limit lowered to 200",
                "details": details_200,
                "retryable": false,
            }),
        },
    );
    mock.push_reply(&group_id, MockPostReply::Created);
    let out_fit = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &[
            "group", "log", "add", &group_id, "--body", fits_14, "--json",
        ],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(
        out_fit.status.success(),
        "413 fitting retry should succeed on first try: stderr={}",
        String::from_utf8_lossy(&out_fit.stderr)
    );
    assert_eq!(mock.received_posts.len(), 2);
    assert_eq!(mock.received_posts[0].1.max_entry_chars, 800);
    assert_eq!(mock.received_posts[1].1.max_entry_chars, 200);
    assert_eq!(
        mock.received_posts[0].1.entry_nonce_b64,
        mock.received_posts[1].1.entry_nonce_b64
    );
    assert_ne!(
        mock.received_posts[0].1.client_nonce_b64,
        mock.received_posts[1].1.client_nonce_b64
    );
    assert!(!has_group_log_outbox_fast(
        &fix.mls_path,
        &fix.alice_dev_id,
        &group_id
    )?);

    // 1b. Same lowered 200-char server limit with 300 characters: sends `max_entry_chars=1000`
    //     (because 300 > known 200), gets 413 `{ max_entry_chars: 200 }`, does NOT retry (`300 >
    //     200`), pops the entry, and reports the limit and whole 300-char text!
    mock.received_posts.clear();
    let over_300 = format!("OVER300_{}_END300", "k".repeat(285));
    assert_eq!(over_300.chars().count(), 300);
    mock.push_reply(
        &group_id,
        MockPostReply::ApiError {
            status: 413,
            body: json!({
                "code": "PAYLOAD_TOO_LARGE",
                "message": "limit is 200",
                "details": details_200,
                "retryable": false,
            }),
        },
    );
    let out_300 = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &["group", "log", "add", &group_id, "--body", &over_300],
        &mut mock,
        &listener,
    )
    .await?;
    assert_eq!(out_300.status.code(), Some(4));
    assert_eq!(mock.received_posts.len(), 1);
    assert_eq!(mock.received_posts[0].1.max_entry_chars, 1_000);
    let stderr_300 = String::from_utf8_lossy(&out_300.stderr);
    assert!(stderr_300.contains("This group's log takes at most 200 characters. Yours has 300."));
    assert!(stderr_300.contains(&over_300));
    assert!(!has_group_log_outbox_fast(
        &fix.mls_path,
        &fix.alice_dev_id,
        &group_id
    )?);

    // 1c. Raised limit without a GET before add: cache knows 200, server raised to 800, member
    //     adds 650 chars -> sends `max_entry_chars=1000`, gets 413 `{ max_entry_chars: 800 }`,
    //     recounts (`650 <= 800`), retries once with `max_entry_chars=800`, and succeeds!
    mock.received_posts.clear();
    let raised_650 = "r".repeat(650);
    let details_800 = ErrorDetailsDto::group_log_max_entry_chars(800);
    mock.push_reply(
        &group_id,
        MockPostReply::ApiError {
            status: 413,
            body: json!({
                "code": "PAYLOAD_TOO_LARGE",
                "message": "limit is 800",
                "details": details_800,
                "retryable": false,
            }),
        },
    );
    mock.push_reply(&group_id, MockPostReply::Created);
    let out_raised = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &group_id,
            "--body",
            &raised_650,
            "--json",
        ],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(
        out_raised.status.success(),
        "raised-limit recount retry failed: stderr={}",
        String::from_utf8_lossy(&out_raised.stderr)
    );
    assert_eq!(mock.received_posts.len(), 2);
    assert_eq!(mock.received_posts[0].1.max_entry_chars, 1_000);
    assert_eq!(mock.received_posts[1].1.max_entry_chars, 800);

    // 2. Permanent refusals on active `group log add` (400 non-stale, 402, 403, 404) pop the
    //    entry, unlink the outbox, and print the WHOLE entry text in the error.
    for (status, code) in [
        (400, "INVALID_INPUT"),
        (402, "PAYMENT_REQUIRED"),
        (403, "FORBIDDEN"),
        (404, "NOT_FOUND"),
    ] {
        let full_text = format!(
            "HEAD_{status}_{}_TAIL_FULL_ENTRY_VERBATIM_{status}",
            "m".repeat(120)
        );
        mock.push_reply(
            &group_id,
            MockPostReply::ApiError {
                status,
                body: json!({
                    "code": code,
                    "message": format!("refused with {status}"),
                    "retryable": false,
                }),
            },
        );
        let out = run_hgy(
            &fix.home,
            &fix.ks_path,
            &server_url,
            &["group", "log", "add", &group_id, "--body", &full_text],
            &mut mock,
            &listener,
        )
        .await?;
        assert!(!out.status.success(), "status {status} must fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(code), "missing code {code}: {stderr}");
        assert!(
            stderr.contains(&full_text),
            "permanent refusal {status} must print WHOLE entry text: {stderr}"
        );
        assert!(
            !has_group_log_outbox_fast(&fix.mls_path, &fix.alice_dev_id, &group_id)?,
            "permanent refusal {status} must pop entry and unlink empty outbox"
        );
    }

    // 3. Background drain refusal (`hgy group pins <grp> --json`): Entry 1 is 250 chars (over
    //    lowered 200-char limit), Entry 2 is 35 chars. Entry 1 is popped, stderr carries compact
    //    JSON with group, PAYLOAD_TOO_LARGE, exact limit text, and the WHOLE 250-char text;
    //    draining CONTINUES to Entry 2 which lands with 201; stdout stays valid GroupPins JSON!
    let over_250 = format!("START_250_{}_END_MARKER_250", "q".repeat(225));
    assert_eq!(over_250.chars().count(), 250);
    let survivor = "second entry survives after refusal".to_string();
    write_outbox_entries(
        &fix,
        &server_url,
        &group_id,
        &[
            GroupLogOutboxEntry {
                entry_nonce: random_bytes()?,
                salt: random_bytes()?,
                text: over_250.clone(),
            },
            GroupLogOutboxEntry {
                entry_nonce: random_bytes()?,
                salt: random_bytes()?,
                text: survivor.clone(),
            },
        ],
    )?;
    mock.received_posts.clear();
    mock.push_reply(
        &group_id,
        MockPostReply::ApiError {
            status: 413,
            body: json!({
                "code": "PAYLOAD_TOO_LARGE",
                "message": "ciphertext exceeds limit",
                "details": details_200,
                "retryable": false,
            }),
        },
    );
    mock.push_reply(&group_id, MockPostReply::Created);
    let out_bg = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &["group", "pins", &group_id, "--json"],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(out_bg.status.success());
    let pins_val: Value = serde_json::from_slice(&out_bg.stdout)?;
    assert_eq!(pins_val["group_id"], group_id);
    let stderr_str = String::from_utf8_lossy(&out_bg.stderr);
    let notice: Value = stderr_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid JSON-lines stderr under --json"))
        .find(|v| v["event"] == "group_log_outbox_refused")
        .expect("expected group_log_outbox_refused notice on stderr");
    assert_eq!(notice["group_id"], group_id);
    assert_eq!(notice["code"], "PAYLOAD_TOO_LARGE");
    assert_eq!(
        notice["message"],
        "This group's log takes at most 200 characters. Yours has 250."
    );
    assert_eq!(notice["entry_text"], over_250);
    // Entry 2 still landed after Entry 1 was popped!
    assert_eq!(mock.received_posts.len(), 2);
    let (_, landed_second) =
        decrypt_posted_entry(&fix, group_raw, &group_id, &mock.received_posts[1].1);
    assert_eq!(landed_second, survivor);
    assert!(!has_group_log_outbox_fast(
        &fix.mls_path,
        &fix.alice_dev_id,
        &group_id
    )?);

    // 4. Full outbox (100 entries): `group log add` refuses with `group_log_outbox_full`, makes
    //    zero POSTs, and keeps all 100 waiting entries untouched.
    let full_100: Vec<GroupLogOutboxEntry> = (0..100)
        .map(|i| GroupLogOutboxEntry {
            entry_nonce: random_bytes().expect("nonce"),
            salt: random_bytes().expect("salt"),
            text: format!("waiting #{i}"),
        })
        .collect();
    write_outbox_entries(&fix, &server_url, &group_id, &full_100)?;
    mock.received_posts.clear();
    let out_full = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &group_id,
            "--body",
            "entry 101",
            "--json",
        ],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(!out_full.status.success());
    let full_stderr = String::from_utf8_lossy(&out_full.stderr);
    assert!(
        full_stderr.contains(HINT_GROUP_LOG_OUTBOX_FULL),
        "expected {HINT_GROUP_LOG_OUTBOX_FULL}: {full_stderr}"
    );
    assert!(mock.received_posts.is_empty());
    assert_eq!(
        read_outbox_entries(&fix, &server_url, &group_id)?.len(),
        100
    );
    Ok(())
}

#[tokio::test]
async fn bundle_device_pauses_on_epoch_conflict_and_drains_on_group_read()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server_url = format!("http://127.0.0.1:{port}");
    let group_raw = 7103u64;
    let group_id = format_typed_id(IdKind::Channel, group_raw);
    let fix = setup_local_groups("glo-drain-bundle", &server_url, &[group_raw])?;
    let mut mock = MockOutboxServer::new(fix.alice_id.clone(), fix.alice_dev_id.clone());

    let bundle_dir = temp_dir("glo-drain-bundle-out")?;
    let bundle_file = bundle_dir.join("state.hgbundle");
    let bundle_str = bundle_file.to_str().expect("utf8 path");

    // Opt the home into state-bundle mode (`bundle-claim.enc` exists).
    let pack = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &["bundle", "pack", "--first", "--out", bundle_str, "--json"],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(
        pack.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&pack.stderr)
    );
    let unpack = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &["bundle", "unpack", "--in", bundle_str, "--json"],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(
        unpack.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&unpack.stderr)
    );

    // Server returns `409 CONFLICT` on POST /log (epoch moved on server): bundle device NEVER
    // calls GET /mls/commits, keeps the entry, exits 0 with `Saved. Run hgy group read <grp>
    // --unread to send it.` AND names `hgy bundle pack`.
    mock.push_reply(
        &group_id,
        MockPostReply::ApiError {
            status: 409,
            body: json!({
                "code": "CONFLICT",
                "message": "mls epoch mismatch",
                "retryable": true,
            }),
        },
    );
    let out_add = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &["group", "log", "add", &group_id, "--body", "bundle waiting"],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(
        out_add.status.success(),
        "bundle log add must exit 0 Saved: stderr={}",
        String::from_utf8_lossy(&out_add.stderr)
    );
    let expected_prefix = format!(
        "hgy --server {server_url} --keystore {}",
        fix.ks_path.display()
    );
    let stdout = String::from_utf8_lossy(&out_add.stdout);
    assert!(
        stdout.contains(&format!(
            "Saved, not sent yet. Don't add it again. Run {expected_prefix} group read {group_id} --unread to send it."
        )),
        "missing bundle Saved read hint: {stdout}"
    );
    assert!(
        stdout.contains(&format!("{expected_prefix} bundle pack --out <path>")),
        "bundle Saved output must name `{expected_prefix} bundle pack --out <path>`: {stdout}"
    );
    assert_eq!(
        mock.commits_requests.get(&group_id).copied().unwrap_or(0),
        0,
        "bundle device must never fetch/merge commits during `group log add`"
    );
    assert_eq!(read_outbox_entries(&fix, &server_url, &group_id)?.len(), 1);

    // Also check `--json` queued shape for a second bundle entry.
    mock.push_reply(
        &group_id,
        MockPostReply::ApiError {
            status: 409,
            body: json!({
                "code": "CONFLICT",
                "message": "mls epoch mismatch",
                "retryable": true,
            }),
        },
    );
    let out_add_json = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &group_id,
            "--body",
            "bundle waiting 2",
            "--json",
        ],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(out_add_json.status.success());
    let j: Value = serde_json::from_slice(&out_add_json.stdout)?;
    assert_eq!(j["queued"], true);
    assert_eq!(j["reason"], "bundle_read_unread_first");
    assert_eq!(j["bundle_pack_required"], true);
    assert_eq!(
        j["next_command"],
        format!("{expected_prefix} group read {group_id} --unread")
    );

    // Now `hgy group read <grp> --unread` drains BOTH waiting entries in FIFO order and unlinks
    // `<grp>.log-outbox.enc`.
    mock.received_posts.clear();
    let out_read = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &["group", "read", &group_id, "--unread", "--json"],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(
        out_read.status.success(),
        "group read failed: stderr={}",
        String::from_utf8_lossy(&out_read.stderr)
    );
    let _: Value = serde_json::from_slice(&out_read.stdout)?;
    assert_eq!(mock.received_posts.len(), 2);
    let texts: Vec<String> = mock
        .received_posts
        .iter()
        .map(|(_, req)| decrypt_posted_entry(&fix, group_raw, &group_id, req).1)
        .collect();
    assert_eq!(texts, vec!["bundle waiting", "bundle waiting 2"]);
    assert!(!has_group_log_outbox_fast(
        &fix.mls_path,
        &fix.alice_dev_id,
        &group_id
    )?);

    // Unconfirmed newly minted local epoch on a bundle device: mark `group_id` in
    // `claim.unconfirmed_epoch_groups` (the same state `group create` / External Commit / own
    // commit produces before the next `bundle pack` -> save -> `bundle unpack`). Both `log add`
    // and background `inbox` must keep the entry queued with zero POSTs until packed & unpacked.
    {
        let signer = fix.alice_ks.device_signer()?;
        let lock = acquire_mls_state_lock(&fix.mls_path)?;
        let loaded = load_or_init_mls_state(
            &fix.mls_path,
            PASS.as_bytes(),
            &fix.alice_id,
            &fix.alice_dev_id,
            &server_url,
            &signer,
            1_767_089_700_000,
            &lock,
        )?;
        let mls_dir_store = MlsGroupStore::from_state(&fix.mls_path, &loaded.state)?;
        let mut claim = mls_dir_store
            .read_bundle_claim()?
            .expect("bundle-claim.enc exists after unpack");
        claim.unconfirmed_epoch_groups.insert(group_id.clone());
        mls_dir_store.write_bundle_claim(&claim)?;
    }

    mock.received_posts.clear();
    let out_unconf = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &group_id,
            "--body",
            "unconfirmed epoch wait",
        ],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(
        out_unconf.status.success(),
        "unconfirmed epoch log add must exit 0 Saved: stderr={}",
        String::from_utf8_lossy(&out_unconf.stderr)
    );
    let unconf_stdout = String::from_utf8_lossy(&out_unconf.stdout);
    assert_eq!(
        unconf_stdout.trim(),
        format!(
            "Saved, not sent yet. Don't add it again. This group's newest key isn't in a saved state bundle yet. Run {expected_prefix} bundle pack --out <path>, save the bundle, run {expected_prefix} bundle unpack --in <path>, and the entry goes with your next hgy command for this group."
        )
    );
    assert_eq!(
        mock.received_posts.len(),
        0,
        "must never POST under an unconfirmed bundle epoch"
    );

    // Check `--json` shape and confirm background `inbox --unread` also leaves it queued.
    let out_unconf_json = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &group_id,
            "--body",
            "unconfirmed epoch wait 2",
            "--json",
        ],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(out_unconf_json.status.success());
    let uj: Value = serde_json::from_slice(&out_unconf_json.stdout)?;
    assert_eq!(uj["queued"], true);
    assert_eq!(uj["reason"], "bundle_pack_before_send_new_epoch");
    assert_eq!(
        uj["next_command"],
        format!("{expected_prefix} bundle pack --out <path>")
    );
    assert_eq!(uj["bundle_pack_required"], true);
    assert_eq!(mock.received_posts.len(), 0);

    let out_inbox_unconf = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &["inbox", "--lane", "dm", "--json"],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(
        out_inbox_unconf.status.success(),
        "inbox failed: stderr={}",
        String::from_utf8_lossy(&out_inbox_unconf.stderr)
    );
    assert_eq!(
        mock.received_posts.len(),
        0,
        "background inbox drain must also skip unconfirmed bundle epochs"
    );
    assert_eq!(read_outbox_entries(&fix, &server_url, &group_id)?.len(), 2);

    // Pack + unpack clears `unconfirmed_epoch_groups` while preserving the waiting outbox entries,
    // so the next group command drains both in FIFO order.
    let pack2 = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &["bundle", "pack", "--out", bundle_str],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(
        pack2.status.success(),
        "bundle pack 2 failed: stderr={}",
        String::from_utf8_lossy(&pack2.stderr)
    );
    let unpack2 = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &["bundle", "unpack", "--in", bundle_str],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(
        unpack2.status.success(),
        "bundle unpack 2 failed: stderr={}",
        String::from_utf8_lossy(&unpack2.stderr)
    );
    let out_after_unpack = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &["group", "read", &group_id, "--unread", "--json"],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(out_after_unpack.status.success());
    assert_eq!(mock.received_posts.len(), 2);
    let after_texts: Vec<String> = mock
        .received_posts
        .iter()
        .map(|(_, req)| decrypt_posted_entry(&fix, group_raw, &group_id, req).1)
        .collect();
    assert_eq!(
        after_texts,
        vec!["unconfirmed epoch wait", "unconfirmed epoch wait 2"]
    );
    assert!(!has_group_log_outbox_fast(
        &fix.mls_path,
        &fix.alice_dev_id,
        &group_id
    )?);
    Ok(())
}

#[tokio::test]
async fn inbox_drains_at_current_epoch_skips_keyless_groups_and_stops_on_network_error()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server_url = format!("http://127.0.0.1:{port}");
    let grp_behind_raw = 7201u64;
    let grp_ok_raw = 7202u64;
    let grp_keyless_raw = 7200u64;
    let grp_behind = format_typed_id(IdKind::Channel, grp_behind_raw);
    let grp_ok = format_typed_id(IdKind::Channel, grp_ok_raw);
    let grp_keyless = format_typed_id(IdKind::Channel, grp_keyless_raw);

    // Only `grp_behind` and `grp_ok` have local MLS keys; `grp_keyless` has NONE.
    let fix = setup_local_groups(
        "glo-drain-inbox",
        &server_url,
        &[grp_behind_raw, grp_ok_raw],
    )?;
    let mut mock = MockOutboxServer::new(fix.alice_id.clone(), fix.alice_dev_id.clone());

    for (grp, text) in [
        (&grp_keyless, "waiting for keyless group"),
        (&grp_behind, "waiting for behind epoch group"),
        (&grp_ok, "waiting for ready group"),
    ] {
        write_outbox_entries(
            &fix,
            &server_url,
            grp,
            &[GroupLogOutboxEntry {
                entry_nonce: random_bytes()?,
                salt: random_bytes()?,
                text: text.to_string(),
            }],
        )?;
    }

    // `grp_behind` returns 409 CONFLICT; `grp_ok` succeeds with 201.
    mock.push_reply(
        &grp_behind,
        MockPostReply::ApiError {
            status: 409,
            body: json!({
                "code": "CONFLICT",
                "message": "mls epoch mismatch",
                "retryable": true,
            }),
        },
    );
    mock.push_reply(&grp_ok, MockPostReply::Created);

    let out_inbox = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &["inbox", "--lane", "dm", "--json"],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(
        out_inbox.status.success(),
        "inbox failed: stderr={}",
        String::from_utf8_lossy(&out_inbox.stderr)
    );
    let inbox_json: Value = serde_json::from_slice(&out_inbox.stdout)?;
    assert_eq!(inbox_json, json!([]));
    // Keyless group stays silent (zero stderr mention/error for it) and preserves its waiting queue!
    let inbox_stderr = String::from_utf8_lossy(&out_inbox.stderr);
    assert!(
        !inbox_stderr.contains(&grp_keyless)
            && !inbox_stderr.contains("outbox")
            && !inbox_stderr.contains("group log"),
        "keyless group must not print stderr errors: {inbox_stderr}"
    );
    assert_eq!(
        read_outbox_entries(&fix, &server_url, &grp_keyless)?.len(),
        1
    );
    // `hgy inbox` NEVER moves a group's epoch on 409 CONFLICT.
    assert_eq!(
        mock.commits_requests.get(&grp_behind).copied().unwrap_or(0),
        0
    );
    assert_eq!(
        read_outbox_entries(&fix, &server_url, &grp_behind)?.len(),
        1
    );
    // `grp_ok` still drained cleanly!
    assert!(!has_group_log_outbox_fast(
        &fix.mls_path,
        &fix.alice_dev_id,
        &grp_ok
    )?);

    // Now test stopping ALL groups immediately after the first network failure:
    // Both `grp_behind` (lexicographically earlier) and `grp_ok` have waiting entries;
    // `grp_behind` drops the TCP connection -> `grp_ok` must NOT be attempted!
    write_outbox_entries(
        &fix,
        &server_url,
        &grp_ok,
        &[GroupLogOutboxEntry {
            entry_nonce: random_bytes()?,
            salt: random_bytes()?,
            text: "must not be attempted after network drop".to_string(),
        }],
    )?;
    mock.received_posts.clear();
    mock.push_reply(&grp_behind, MockPostReply::DropConnection);
    mock.push_reply(&grp_ok, MockPostReply::Created);

    let out_net = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &["inbox", "--lane", "dm", "--json"],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(out_net.status.success());
    let attempted_groups: Vec<&str> = mock
        .received_posts
        .iter()
        .map(|(g, _)| g.as_str())
        .collect();
    assert_eq!(
        attempted_groups,
        vec![grp_behind.as_str()],
        "inbox must stop draining remaining groups after first network failure"
    );
    assert_eq!(read_outbox_entries(&fix, &server_url, &grp_ok)?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn keyless_group_log_add_refuses_not_found_preserving_earlier_waiting_entries()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server_url = format!("http://127.0.0.1:{port}");
    let grp_joined_raw = 7301u64;
    let grp_keyless_raw = 7302u64;
    let grp_keyless = format_typed_id(IdKind::Channel, grp_keyless_raw);

    // Local home holds MLS keys for `grp_joined_raw`, NOT for `grp_keyless`.
    let fix = setup_local_groups("glo-keyless-add", &server_url, &[grp_joined_raw])?;
    let mut mock = MockOutboxServer::new(fix.alice_id.clone(), fix.alice_dev_id.clone());

    let group_info_200 = || {
        let dto = GroupInfoViewDto {
            group_id: grp_keyless.clone(),
            epoch: 1,
            publisher_agent_id: fix.alice_id.clone(),
            publisher_device_id: fix.alice_dev_id.clone(),
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            group_info_b64: b64_encode(&[0x11u8; 32]),
            ratchet_tree_b64: None,
            signature_suite: CipherSuiteId::MlDsa87,
            signed_at_ms: now_unix_ms(),
            client_nonce_b64: b64_encode(&[0x22u8; 16]),
            updated_at_ms: now_unix_ms(),
            publisher_signature_b64: b64_encode(&[0x33u8; 32]),
            statements_b64: None,
            add_follows: false,
        };
        RawHttpReply::Json {
            status: 200,
            body: serde_json::to_value(dto).expect("GroupInfoViewDto json"),
        }
    };

    // 1. Open-group outsider or member whose home lost its key (`GET /mls/group-info` -> 200 OK,
    //    no local MLS state or Welcome): fails with NOT_FOUND (exit 4), names `hgy group join`,
    //    prints the whole entry text, and leaves nothing in `<grp>.log-outbox.enc`.
    mock.push_group_info_reply(&grp_keyless, group_info_200());
    let out_fresh = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &grp_keyless,
            "--body",
            "OUTSIDER_OR_LOST_KEY_TEXT",
        ],
        &mut mock,
        &listener,
    )
    .await?;
    assert_eq!(
        out_fresh.status.code(),
        Some(5),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out_fresh.stdout),
        String::from_utf8_lossy(&out_fresh.stderr)
    );
    let expected_prefix = format!(
        "hgy --server {server_url} --keystore {}",
        fix.ks_path.display()
    );
    let stderr_fresh = String::from_utf8_lossy(&out_fresh.stderr);
    assert!(
        stderr_fresh.contains(&format!("{expected_prefix} group join {grp_keyless}")),
        "expected join command in error: {stderr_fresh}"
    );
    assert!(
        stderr_fresh.contains("OUTSIDER_OR_LOST_KEY_TEXT"),
        "expected whole entry text in error: {stderr_fresh}"
    );
    assert!(
        !has_group_log_outbox_fast(&fix.mls_path, &fix.alice_dev_id, &grp_keyless)?,
        "keyless refusal must not leave an outbox file behind"
    );

    // 2. When an earlier waiting entry already exists on disk (e.g. a member whose home lost its
    //    key or has not unpacked a bundle yet), a new `log add` refuses with NOT_FOUND + entry
    //    text and pops ONLY the new entry while keeping the earlier waiting entry untouched.
    write_outbox_entries(
        &fix,
        &server_url,
        &grp_keyless,
        &[GroupLogOutboxEntry {
            entry_nonce: random_bytes()?,
            salt: random_bytes()?,
            text: "EARLIER_CARRIED_WAITING_ENTRY".to_string(),
        }],
    )?;
    mock.push_group_info_reply(&grp_keyless, group_info_200());
    let out_with_prior = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &grp_keyless,
            "--body",
            "NEW_KEYLESS_ENTRY_TEXT",
        ],
        &mut mock,
        &listener,
    )
    .await?;
    assert_eq!(out_with_prior.status.code(), Some(5));
    let stderr_prior = String::from_utf8_lossy(&out_with_prior.stderr);
    assert!(
        stderr_prior.contains(&format!("{expected_prefix} group join {grp_keyless}")),
        "expected join command: {stderr_prior}"
    );
    assert!(
        stderr_prior.contains("NEW_KEYLESS_ENTRY_TEXT"),
        "expected new entry text: {stderr_prior}"
    );
    let kept = read_outbox_entries(&fix, &server_url, &grp_keyless)?;
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].text, "EARLIER_CARRIED_WAITING_ENTRY");

    // 3. Transient `503` on `GET /mls/group-info` while keyless must still queue the entry (exit 0
    //    `Saved.`), never drop it.
    mock.push_group_info_reply(
        &grp_keyless,
        RawHttpReply::Json {
            status: 503,
            body: json!({
                "code": "SERVICE_UNAVAILABLE",
                "message": "temporary outage",
                "retryable": true,
            }),
        },
    );
    let out_503 = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &grp_keyless,
            "--body",
            "OFFLINE_WHILE_KEYLESS",
        ],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(
        out_503.status.success(),
        "503 while keyless must exit 0 Saved: stderr={}",
        String::from_utf8_lossy(&out_503.stderr)
    );
    let expected_keyless_transient = format!(
        "Saved locally. Delivery isn't confirmed. Don't add it again. Run hgy --server {server_url} --keystore {} group log {grp_keyless} to retry.",
        fix.ks_path.display()
    );
    assert!(String::from_utf8_lossy(&out_503.stdout).contains(&expected_keyless_transient));
    let after_503 = read_outbox_entries(&fix, &server_url, &grp_keyless)?;
    assert_eq!(after_503.len(), 2);
    assert_eq!(after_503[0].text, "EARLIER_CARRIED_WAITING_ENTRY");
    assert_eq!(after_503[1].text, "OFFLINE_WHILE_KEYLESS");

    // 4. Unparsed proxy HTML `404` on `GET /mls/group-info` while keyless must ALSO save the
    //    entry (exit 0 `Saved.`) and retain earlier waiting entries, never treat a proxy HTML 404
    //    as a local key refusal.
    mock.push_group_info_reply(
        &grp_keyless,
        RawHttpReply::RawHtml {
            status: 404,
            html: "<html><body>404 Not Found</body></html>".to_string(),
        },
    );
    let out_proxy_404 = run_hgy(
        &fix.home,
        &fix.ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &grp_keyless,
            "--body",
            "PROXY_HTML_404_WHILE_KEYLESS",
        ],
        &mut mock,
        &listener,
    )
    .await?;
    assert!(
        out_proxy_404.status.success(),
        "unparsed proxy HTML 404 while keyless must exit 0 Saved: stderr={}",
        String::from_utf8_lossy(&out_proxy_404.stderr)
    );
    assert!(String::from_utf8_lossy(&out_proxy_404.stdout).contains(&expected_keyless_transient));
    let after_proxy_404 = read_outbox_entries(&fix, &server_url, &grp_keyless)?;
    assert_eq!(after_proxy_404.len(), 3);
    assert_eq!(after_proxy_404[0].text, "EARLIER_CARRIED_WAITING_ENTRY");
    assert_eq!(after_proxy_404[1].text, "OFFLINE_WHILE_KEYLESS");
    assert_eq!(after_proxy_404[2].text, "PROXY_HTML_404_WHILE_KEYLESS");
    Ok(())
}
