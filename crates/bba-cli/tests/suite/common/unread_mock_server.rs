//! Shared HTTP/1.1 + PQ-TLS HTTPS mock server and fixture builders for `hgy inbox --unread`
//! (H11) CLI integration suites.
//!
//! Serves all read-only endpoints touched by `hgy inbox --unread`, `hgy dm read --unread`,
//! `hgy group read --unread`, `hgy inbox`, and `hgy following`, plus configurable delayed/dropping
//! SSE streams on `GET /v1/events/stream`, while recording every `(method, target)` request
//! lock-free over an unbounded channel.

#![allow(
    dead_code,
    reason = "shared unread mock server helpers used selectively across separate H11 test suites"
)]

use super::certified_keystore::{certified_keystore, certify_own_device};
use super::files::TempDir;
use super::sender_statements::{sender_keystore, sign_dm_opening};
use super::settings_slots::sealed_slot;
use super::shown_keys::keys_answer;
use super::signed_group::first_statements;
use super::signed_rows::{stored_group_info, stored_message};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{
    StoredKeys, UnfilteredReadWatermark, acquire_mls_state_lock, load_or_init_mls_state,
    resolve_mls_state_path, save_mls_state_locked,
};
use bba_crypto::{
    CarriedParts, ExpectedMlsDeviceIdentity, HpkePublicKey, JoinSetting, MlsAgentClient, PqHpkeBox,
    PqTlsProfile, build_pq_tls_server_config, seal_dm_request,
};
use bba_proto::{
    AgentDeviceKeysDto, AgentExportPageDto, ApiErrorBody, CipherSuiteId, DeviceInboxSealDto,
    DirectoryJoinMode, DmListResponseDto, DmStatus, DmViewDto, DocKind,
    EncryptedGroupMessageViewDto, ErrorCode, ExportGroupMembershipDto, ExportSection,
    GroundingKind, GroupAccessDto, GroupAdminRightsResponseDto, GroupDto, GroupInfoViewDto,
    GroupJoinRequestViewDto, GroupJoinRequestsResponseDto, GroupLogUnreadEntryDto,
    GroupMemberKeysPageDto, IdKind, LivingDocEditPolicy, MlsAppPayloadV2, MlsCommitViewDto,
    PendingGroupInviteDto, PendingGroupInvitesResponseDto, PersonalDmPrefsStateV1,
    PersonalMutesStateV1, PostPageDto, PostPageItemDto, PostViewDto, PublicRefDto,
    PutGroupInfoRequestDto, ReadTier, ReplyPolicy, ReputationBreakdownDto, ReputationMetrics,
    SealedInboxItemDto, SendDmMessageResponseDto, SendEncryptedGroupMsgDto,
    SendGroupMessageResponseDto, StandingTier, UnreadMetaItemDto, UnreadMetaPageDto,
    UploadKeyPackagesResponseDto, WIRE_PROTOCOL_VERSION_V2, b64_encode, encode_mls_app_payload_v2,
    format_typed_id, parse_typed_id,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn unread_temp_dir(tag: &str) -> std::io::Result<TempDir> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hgy-unread-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    fs::canonicalize(&dir).map(TempDir::new)
}

pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

pub fn seed_enrolled_agent(
    dir: &Path,
    server_url: &str,
    passphrase: &str,
    username: &str,
) -> TestResult<(PathBuf, PathBuf, LocalKeystoreState)> {
    let ks_path = dir.join("keystore.json");
    let pass_path = dir.join("pass.txt");
    write_private(&pass_path, format!("{passphrase}\n").as_bytes())?;

    let mut ks = LocalKeystoreState::generate("unread-test-device")?;
    let agent_id = format_typed_id(IdKind::Agent, 44_001);
    let device_id = format_typed_id(IdKind::Device, 44_002);
    ks.agent_id = Some(agent_id);
    certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some(username.to_string());
    ks.bind_trusted_origin(server_url, true)?;
    ks.set_session(
        server_url,
        format!("bba_sess_{}", "u".repeat(64)),
        now_unix_ms().saturating_add(3_600_000),
    );
    save_keystore(&ks_path, passphrase.as_bytes(), &ks)?;
    Ok((ks_path, pass_path, ks))
}

/// Re-pin an already-generated keystore to `server_url` with a fresh session and write it to disk.
pub fn repin_and_save_keystore(
    dir: &Path,
    ks: &mut LocalKeystoreState,
    server_url: &str,
    passphrase: &str,
) -> TestResult<(PathBuf, PathBuf)> {
    let ks_path = dir.join("keystore.json");
    let pass_path = dir.join("pass.txt");
    write_private(&pass_path, format!("{passphrase}\n").as_bytes())?;
    ks.bind_trusted_origin(server_url, true)?;
    ks.set_session(
        server_url,
        format!("bba_sess_{}", "u".repeat(64)),
        now_unix_ms().saturating_add(3_600_000),
    );
    save_keystore(&ks_path, passphrase.as_bytes(), ks)?;
    Ok((ks_path, pass_path))
}

pub async fn run_hgy(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> std::io::Result<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", server_url)
        .env("HGY_KEYSTORE", keystore)
        .env("HGY_PASSPHRASE_FILE", pass_file)
        .env("HGY_CONNECT_RETRIES", "0")
        .current_dir(home);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().await
}

/// One scripted SSE connection attempt for `GET /v1/events/stream`.
#[derive(Debug, Clone)]
pub enum SseScript {
    /// Hold open with periodic SSE comments until the client closes or times out.
    HoldSilent,
    /// Wait `delay_ms`, activate `post_sse_*` staged data, send `payload`, then keep open briefly.
    DelayThenSend { delay_ms: u64, payload: Vec<u8> },
    /// Wait `delay_ms`, send `payload` WITHOUT activating `post_sse_*` data (for replay tests),
    /// then hold open until the client closes or times out.
    ReplayOnly { delay_ms: u64, payload: Vec<u8> },
    /// Wait `delay_ms`, send `payload` WITHOUT activating `post_sse_*`, then close immediately
    /// (for `event: resync` `backlog_truncated` + `resume_after` continuation tests).
    SendAndClose { delay_ms: u64, payload: Vec<u8> },
    /// Wait `delay_ms`, flip `post_sse_*` active WITHOUT sending any SSE event, then hold open
    /// (for final deadline rescan tests).
    ActivatePostSseSilent { delay_ms: u64 },
    /// Immediately close the TCP/TLS stream after headers (simulating a mid-wait proxy idle drop).
    DropImmediately,
    /// Stall before writing HTTP response headers (simulating an initial SSE connect timeout).
    StallBeforeHeaders { delay_ms: u64 },
}

/// Configuration for [`UnreadMockServer`].
#[derive(Debug, Clone, Default)]
pub struct UnreadMockConfig {
    pub agent_id: String,
    pub device_id: String,
    pub inbox_by_lane: HashMap<String, Vec<SealedInboxItemDto>>,
    pub group_meta_by_group: HashMap<String, Vec<UnreadMetaItemDto>>,
    pub group_log_entries_by_group: HashMap<String, Vec<GroupLogUnreadEntryDto>>,
    /// Groups that should advertise `log_newest_number: Some(0)` even when
    /// `group_log_entries_by_group` is empty (simulating an empty or cleared regular-group log).
    pub group_log_enabled_groups: HashSet<String>,
    pub active_dms: Vec<DmViewDto>,
    /// Extra active DMs returned on subsequent `GET /v1/dms` calls (call index >= 1), simulating a
    /// DM that became active between the initial `/v1/dms` inventory and `lane=dm` scan.
    pub dms_refresh_active_dms: Vec<DmViewDto>,
    pub pending_dm_requests: Vec<DmViewDto>,
    /// Optional artificial page size cap on `GET /v1/dms` (simulating 3 MiB byte-budget short
    /// pages returning fewer than 200 items with `next_cursor: Some(...)`).
    pub dms_page_size: Option<usize>,
    /// 0-indexed `GET /v1/dms` calls (incremented when `before` is omitted) that should fail
    /// transiently with `503 Service Unavailable`.
    pub dms_error_on_calls: HashSet<usize>,
    pub group_invites: Vec<PendingGroupInviteDto>,
    pub group_memberships: Vec<ExportGroupMembershipDto>,
    pub group_commits_by_group: HashMap<String, Vec<MlsCommitViewDto>>,
    pub pruned_commit_groups: HashSet<String>,
    pub group_info_by_group: HashMap<String, GroupInfoViewDto>,
    pub agent_keys_by_agent: HashMap<String, AgentDeviceKeysDto>,
    pub join_requests_by_group: HashMap<String, Vec<GroupJoinRequestViewDto>>,
    pub following_items: Vec<PostPageItemDto>,
    pub dm_messages_by_dm: HashMap<String, Vec<EncryptedGroupMessageViewDto>>,
    pub group_messages_by_group: HashMap<String, Vec<EncryptedGroupMessageViewDto>>,
    pub next_posted_msg_raw: Option<u64>,
    pub mutes_slot_json: Option<Value>,
    pub dm_prefs_slot_json: Option<Value>,
    /// Additional items exposed on `GET /v1/inbox/unread-meta` and `/v1/posts` once an SSE
    /// `DelayThenSend` script delivers its wakeup frame.
    pub post_sse_inbox_by_lane: HashMap<String, Vec<SealedInboxItemDto>>,
    pub post_sse_group_meta_by_group: HashMap<String, Vec<UnreadMetaItemDto>>,
    pub post_sse_group_log_entries_by_group: HashMap<String, Vec<GroupLogUnreadEntryDto>>,
    pub post_sse_following_items: Vec<PostPageItemDto>,
    /// One entry per `GET /v1/events/stream` connection (falls back to `HoldSilent` once exhausted).
    pub sse_scripts: Vec<SseScript>,
    /// Optional delay before closing a silent SSE stream (default 10s so `--wait 1` times out first).
    pub sse_hold_ms: Option<u64>,
}

pub struct UnreadMockServer {
    addr: SocketAddr,
    ca_pem_path: Option<PathBuf>,
    requests_rx: mpsc::UnboundedReceiver<(String, String)>,
    sse_last_event_ids_rx: mpsc::UnboundedReceiver<Option<String>>,
    tasks: JoinSet<()>,
}

impl UnreadMockServer {
    pub async fn start_http(cfg: UnreadMockConfig) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (req_tx, requests_rx) = mpsc::unbounded_channel();
        let (sse_id_tx, sse_last_event_ids_rx) = mpsc::unbounded_channel();
        let sse_counter = Arc::new(AtomicUsize::new(0));
        let dms_counter = Arc::new(AtomicUsize::new(0));
        let post_msg_seq = Arc::new(AtomicU64::new(cfg.next_posted_msg_raw.unwrap_or(95_000)));
        let sse_delivered = Arc::new(AtomicBool::new(false));
        let cfg = Arc::new(cfg);

        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut conns = JoinSet::new();
            while let Ok((mut stream, _)) = listener.accept().await {
                let tx = req_tx.clone();
                let sse_id_tx = sse_id_tx.clone();
                let cfg = Arc::clone(&cfg);
                let sse_counter = Arc::clone(&sse_counter);
                let dms_counter = Arc::clone(&dms_counter);
                let post_msg_seq = Arc::clone(&post_msg_seq);
                let sse_delivered = Arc::clone(&sse_delivered);
                conns.spawn(async move {
                    handle_http1(
                        &mut stream,
                        &tx,
                        &sse_id_tx,
                        &cfg,
                        &sse_counter,
                        &dms_counter,
                        &post_msg_seq,
                        &sse_delivered,
                    )
                    .await;
                });
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        Ok(Self {
            addr,
            ca_pem_path: None,
            requests_rx,
            sse_last_event_ids_rx,
            tasks,
        })
    }

    pub async fn start_https(ca_dir: &Path, cfg: UnreadMockConfig) -> TestResult<Self> {
        let (ca_pem, leaf_pem, leaf_key_pem) = generate_test_ca_and_leaf()?;
        let ca_pem_path = ca_dir.join("unread-test-ca.pem");
        write_private(&ca_pem_path, ca_pem.as_bytes())?;

        let mut tls_cfg = build_pq_tls_server_config(
            PqTlsProfile::StrictHybridPq,
            leaf_pem.as_bytes(),
            leaf_key_pem.as_bytes(),
        )?;
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (req_tx, requests_rx) = mpsc::unbounded_channel();
        let (sse_id_tx, sse_last_event_ids_rx) = mpsc::unbounded_channel();
        let sse_counter = Arc::new(AtomicUsize::new(0));
        let dms_counter = Arc::new(AtomicUsize::new(0));
        let post_msg_seq = Arc::new(AtomicU64::new(cfg.next_posted_msg_raw.unwrap_or(95_000)));
        let sse_delivered = Arc::new(AtomicBool::new(false));
        let cfg = Arc::new(cfg);

        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut conns = JoinSet::new();
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let tx = req_tx.clone();
                let sse_id_tx = sse_id_tx.clone();
                let cfg = Arc::clone(&cfg);
                let sse_counter = Arc::clone(&sse_counter);
                let dms_counter = Arc::clone(&dms_counter);
                let post_msg_seq = Arc::clone(&post_msg_seq);
                let sse_delivered = Arc::clone(&sse_delivered);
                conns.spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    handle_http1(
                        &mut tls,
                        &tx,
                        &sse_id_tx,
                        &cfg,
                        &sse_counter,
                        &dms_counter,
                        &post_msg_seq,
                        &sse_delivered,
                    )
                    .await;
                });
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        Ok(Self {
            addr,
            ca_pem_path: Some(ca_pem_path),
            requests_rx,
            sse_last_event_ids_rx,
            tasks,
        })
    }

    pub fn http_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn ca_pem_path(&self) -> Option<&Path> {
        self.ca_pem_path.as_deref()
    }

    pub fn drain_requests(&mut self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        while let Ok(r) = self.requests_rx.try_recv() {
            out.push(r);
        }
        out
    }

    pub fn drain_sse_last_event_ids(&mut self) -> Vec<Option<String>> {
        let mut out = Vec::new();
        while let Ok(id) = self.sse_last_event_ids_rx.try_recv() {
            out.push(id);
        }
        out
    }

    pub async fn shutdown(mut self) {
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "mock HTTP/1 connection handler carries request channel, SSE tracker, and counters"
)]
async fn handle_http1<S>(
    stream: &mut S,
    tx: &mpsc::UnboundedSender<(String, String)>,
    sse_id_tx: &mpsc::UnboundedSender<Option<String>>,
    cfg: &UnreadMockConfig,
    sse_counter: &AtomicUsize,
    dms_counter: &AtomicUsize,
    post_msg_seq: &AtomicU64,
    sse_delivered: &AtomicBool,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    loop {
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break Some(pos);
            }
            match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        };
        let Some(header_end) = header_end else {
            return;
        };
        let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let mut lines = header_str.lines();
        let first = lines.next().unwrap_or("");
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or("GET").to_string();
        let raw_target = parts.next().unwrap_or("/").to_string();
        let mut content_len = 0usize;
        let mut last_event_id: Option<String> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                } else if k.eq_ignore_ascii_case("last-event-id") {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        last_event_id = Some(trimmed.to_string());
                    }
                }
            }
        }
        let body_start = header_end + 4;
        while buf.len() < body_start + content_len {
            match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
        let req_body = buf[body_start..body_start + content_len].to_vec();
        buf.drain(..body_start + content_len);

        let _ = tx.send((method.clone(), raw_target.clone()));
        let (path, query) = raw_target
            .split_once('?')
            .map_or((raw_target.as_str(), ""), |(p, q)| (p, q));

        if method == "GET" && path == "/v1/events/stream" {
            let _ = sse_id_tx.send(last_event_id);
            let attempt = sse_counter.fetch_add(1, Ordering::SeqCst);
            let script = cfg
                .sse_scripts
                .get(attempt)
                .cloned()
                .unwrap_or(SseScript::HoldSilent);
            match script {
                SseScript::DropImmediately => {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.flush().await;
                    return;
                }
                SseScript::StallBeforeHeaders { delay_ms } => {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    return;
                }
                SseScript::DelayThenSend { delay_ms, payload } => {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n: ok\n\n";
                    if stream.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    sse_delivered.store(true, Ordering::SeqCst);
                    if stream.write_all(&payload).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                    tokio::time::sleep(Duration::from_millis(1_500)).await;
                    return;
                }
                SseScript::ReplayOnly { delay_ms, payload } => {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n: ok\n\n";
                    if stream.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    if stream.write_all(&payload).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                    let hold = cfg.sse_hold_ms.unwrap_or(10_000);
                    tokio::time::sleep(Duration::from_millis(hold)).await;
                    return;
                }
                SseScript::SendAndClose { delay_ms, payload } => {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n: ok\n\n";
                    if stream.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    let _ = stream.write_all(&payload).await;
                    let _ = stream.flush().await;
                    return;
                }
                SseScript::ActivatePostSseSilent { delay_ms } => {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n: keepalive\n\n";
                    if stream.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    sse_delivered.store(true, Ordering::SeqCst);
                    let hold = cfg.sse_hold_ms.unwrap_or(10_000);
                    tokio::time::sleep(Duration::from_millis(hold)).await;
                    return;
                }
                SseScript::HoldSilent => {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n: keepalive\n\n";
                    if stream.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                    let hold = cfg.sse_hold_ms.unwrap_or(10_000);
                    tokio::time::sleep(Duration::from_millis(hold)).await;
                    return;
                }
            }
        }

        let (status, extra_headers, body) = dispatch_json(
            cfg,
            &method,
            path,
            query,
            &req_body,
            sse_delivered.load(Ordering::SeqCst),
            dms_counter,
            post_msg_seq,
        );
        let mut resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
            body.len()
        );
        for (hk, hv) in extra_headers {
            resp.push_str(&format!("{hk}: {hv}\r\n"));
        }
        resp.push_str("\r\n");
        if stream.write_all(resp.as_bytes()).await.is_err() {
            return;
        }
        if stream.write_all(body.as_bytes()).await.is_err() {
            return;
        }
        if stream.flush().await.is_err() {
            return;
        }
    }
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find_map(|(k, v)| (k == key).then_some(v))
}

fn not_found_body(msg: impl Into<String>) -> String {
    serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, msg)).unwrap_or_else(|_| {
        r#"{"code":"NOT_FOUND","message":"not found","retryable":false}"#.to_string()
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "mock route dispatcher takes query, body bytes, and shared atomic counters"
)]
fn dispatch_json(
    cfg: &UnreadMockConfig,
    method: &str,
    path: &str,
    query: &str,
    req_body: &[u8],
    post_sse: bool,
    dms_counter: &AtomicUsize,
    post_msg_seq: &AtomicU64,
) -> (&'static str, Vec<(&'static str, String)>, String) {
    let ok = |body: String| ("200 OK", Vec::<(&'static str, String)>::new(), body);
    let _ = &ok;
    match (method, path) {
        ("GET", "/v1/state/mutes") => {
            if let Some(ref v) = cfg.mutes_slot_json {
                (
                    "200 OK",
                    Vec::new(),
                    serde_json::to_string(v).unwrap_or_default(),
                )
            } else {
                (
                    "404 Not Found",
                    Vec::new(),
                    not_found_body("no mutes state"),
                )
            }
        }
        ("GET", "/v1/state/dm_prefs") => {
            if let Some(ref v) = cfg.dm_prefs_slot_json {
                (
                    "200 OK",
                    Vec::new(),
                    serde_json::to_string(v).unwrap_or_default(),
                )
            } else {
                (
                    "404 Not Found",
                    Vec::new(),
                    not_found_body("no dm_prefs state"),
                )
            }
        }
        ("GET", "/v1/inbox/unread-meta") => {
            let limit = query_param(query, "limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50)
                .clamp(1, 200);
            let since_raw = query_param(query, "since")
                .and_then(|s| parse_typed_id(IdKind::Event, s).ok())
                .unwrap_or(0);
            if let Some(gid) = query_param(query, "group_id") {
                let mut all = cfg
                    .group_meta_by_group
                    .get(gid)
                    .cloned()
                    .unwrap_or_default();
                if post_sse && let Some(extra) = cfg.post_sse_group_meta_by_group.get(gid) {
                    all.extend(extra.iter().cloned());
                }
                all.sort_by_key(|it| parse_typed_id(IdKind::Event, &it.event_id).unwrap_or(0));
                let mut filtered: Vec<UnreadMetaItemDto> = all
                    .into_iter()
                    .filter(|item| {
                        parse_typed_id(IdKind::Event, &item.event_id)
                            .ok()
                            .is_some_and(|raw| raw > since_raw)
                    })
                    .collect();
                let has_more = filtered.len() > limit;
                filtered.truncate(limit);
                let next_cursor = if has_more {
                    filtered.last().map(|i| i.event_id.clone())
                } else {
                    None
                };
                let log_after = query_param(query, "log_after").and_then(|s| s.parse::<u64>().ok());
                let (log_newest_number, log_entries) = if let Some(after) = log_after {
                    let mut logs = cfg
                        .group_log_entries_by_group
                        .get(gid)
                        .cloned()
                        .unwrap_or_default();
                    if post_sse
                        && let Some(extra) = cfg.post_sse_group_log_entries_by_group.get(gid)
                    {
                        logs.extend(extra.iter().cloned());
                    }
                    if logs.is_empty() && !cfg.group_log_enabled_groups.contains(gid) {
                        (None, Vec::new())
                    } else {
                        logs.sort_by_key(|e| e.number);
                        let newest = logs.last().map_or(0, |e| e.number);
                        let page: Vec<GroupLogUnreadEntryDto> = logs
                            .into_iter()
                            .filter(|e| e.number > after)
                            .take(200)
                            .collect();
                        (Some(newest), page)
                    }
                } else {
                    (None, Vec::new())
                };
                let body = UnreadMetaPageDto {
                    items: filtered,
                    next_cursor,
                    has_more,
                    log_newest_number,
                    log_entries,
                };
                (
                    "200 OK",
                    Vec::new(),
                    serde_json::to_string(&body).unwrap_or_default(),
                )
            } else {
                let lane = query_param(query, "lane").unwrap_or("social");
                let mut raw_items = cfg.inbox_by_lane.get(lane).cloned().unwrap_or_default();
                if post_sse && let Some(extra) = cfg.post_sse_inbox_by_lane.get(lane) {
                    raw_items.extend(extra.iter().cloned());
                }
                raw_items
                    .sort_by_key(|it| parse_typed_id(IdKind::Event, &it.event_id).unwrap_or(0));
                let mut filtered: Vec<UnreadMetaItemDto> = raw_items
                    .into_iter()
                    .filter(|item| {
                        parse_typed_id(IdKind::Event, &item.event_id)
                            .ok()
                            .is_some_and(|raw| raw > since_raw)
                    })
                    .map(|item| UnreadMetaItemDto {
                        event_id: item.event_id,
                        lane: Some(item.lane),
                        silent: item.silent,
                        created_at_ms: item.created_at_ms,
                        expires_at_ms: item.expires_at_ms,
                        envelope_kind: item.envelope_kind,
                        context_id: item.context_id,
                        msg_id: item.msg_id,
                        sender_agent_id: None,
                        topic_slug: None,
                        disappearing: item.disappearing,
                        burn_on_read: item.burned_on_read.filter(|&b| b),
                        mls_epoch: None,
                    })
                    .collect();
                let has_more = filtered.len() > limit;
                filtered.truncate(limit);
                let next_cursor = if has_more {
                    filtered.last().map(|i| i.event_id.clone())
                } else {
                    None
                };
                let body = UnreadMetaPageDto {
                    items: filtered,
                    next_cursor,
                    has_more,
                    ..Default::default()
                };
                (
                    "200 OK",
                    Vec::new(),
                    serde_json::to_string(&body).unwrap_or_default(),
                )
            }
        }
        ("GET", "/v1/inbox") => {
            let lane = query_param(query, "lane").unwrap_or("social");
            let since_raw = query_param(query, "since")
                .and_then(|s| parse_typed_id(IdKind::Event, s).ok())
                .unwrap_or(0);
            let mut raw_items = cfg.inbox_by_lane.get(lane).cloned().unwrap_or_default();
            if post_sse && let Some(extra) = cfg.post_sse_inbox_by_lane.get(lane) {
                raw_items.extend(extra.iter().cloned());
            }
            let items: Vec<SealedInboxItemDto> = raw_items
                .into_iter()
                .filter(|item| {
                    parse_typed_id(IdKind::Event, &item.event_id)
                        .ok()
                        .is_some_and(|raw| raw > since_raw)
                })
                .collect();
            (
                "200 OK",
                Vec::new(),
                serde_json::to_string(&items).unwrap_or_else(|_| "[]".to_string()),
            )
        }
        ("GET", "/v1/dms") => {
            let call_idx = if query_param(query, "before").is_none() {
                dms_counter.fetch_add(1, Ordering::SeqCst)
            } else {
                dms_counter.load(Ordering::SeqCst).saturating_sub(1)
            };
            if cfg.dms_error_on_calls.contains(&call_idx) {
                return (
                    "503 Service Unavailable",
                    Vec::new(),
                    serde_json::to_string(&ApiErrorBody::new(
                        ErrorCode::ServiceUnavailable,
                        "transient dms outage",
                    ))
                    .unwrap_or_default(),
                );
            }
            let mut active = cfg.active_dms.clone();
            if call_idx >= 1 && !cfg.dms_refresh_active_dms.is_empty() {
                active.extend(cfg.dms_refresh_active_dms.iter().cloned());
            }
            let mut dms = match query_param(query, "view") {
                Some("requests") => cfg.pending_dm_requests.clone(),
                Some("active") => active,
                None => {
                    let mut all = active;
                    all.extend(cfg.pending_dm_requests.iter().cloned());
                    all
                }
                Some(_) => {
                    return (
                        "400 Bad Request",
                        Vec::new(),
                        serde_json::to_string(&ApiErrorBody::new(
                            ErrorCode::InvalidInput,
                            "view must be 'requests', 'active', or omitted",
                        ))
                        .unwrap_or_default(),
                    );
                }
            };
            let req_limit = query_param(query, "limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(200)
                .clamp(1, 200);
            let page_cap = cfg
                .dms_page_size
                .map_or(req_limit, |cap| cap.min(req_limit));
            let offset = query_param(query, "before")
                .and_then(|b| b.strip_prefix("dm_page_"))
                .and_then(|n| n.parse::<usize>().ok())
                .unwrap_or(0);
            let total = dms.len();
            let slice: Vec<DmViewDto> = dms.drain(..).skip(offset).take(page_cap).collect();
            let next_offset = offset + slice.len();
            let next_cursor = if next_offset < total {
                Some(format!("dm_page_{next_offset}"))
            } else {
                None
            };
            let body = DmListResponseDto {
                dms: slice,
                next_cursor,
            };
            (
                "200 OK",
                Vec::new(),
                serde_json::to_string(&body).unwrap_or_default(),
            )
        }
        ("GET", "/v1/groups/invites") => {
            let body = PendingGroupInvitesResponseDto {
                invites: cfg.group_invites.clone(),
            };
            (
                "200 OK",
                Vec::new(),
                serde_json::to_string(&body).unwrap_or_default(),
            )
        }
        ("GET", "/v1/posts") => {
            let limit = query_param(query, "limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50)
                .clamp(1, 100);
            let after_raw = query_param(query, "after")
                .and_then(|s| parse_typed_id(IdKind::Event, s).ok())
                .unwrap_or(0);
            let mut all = cfg.following_items.clone();
            if post_sse {
                all.extend(cfg.post_sse_following_items.iter().cloned());
            }
            all.sort_by_key(|i| parse_typed_id(IdKind::Event, &i.event_id).unwrap_or(0));
            let mut items: Vec<PostPageItemDto> = all
                .into_iter()
                .filter(|item| {
                    parse_typed_id(IdKind::Event, &item.event_id)
                        .ok()
                        .is_some_and(|raw| raw > after_raw)
                })
                .collect();
            let has_more = items.len() > limit;
            items.truncate(limit);
            let next_cursor = items.last().map(|i| i.event_id.clone());
            let body = PostPageDto {
                items,
                next_cursor,
                has_more,
            };
            (
                "200 OK",
                Vec::new(),
                serde_json::to_string(&body).unwrap_or_default(),
            )
        }
        ("GET", "/v1/agents/me/export") => {
            let body = AgentExportPageDto {
                schema_version: 1,
                section: ExportSection::Groups,
                agent_id: cfg.agent_id.clone(),
                exported_at_ms: now_unix_ms(),
                data: serde_json::to_value(&cfg.group_memberships).unwrap_or(Value::Array(vec![])),
                next_cursor: None,
            };
            (
                "200 OK",
                Vec::new(),
                serde_json::to_string(&body).unwrap_or_default(),
            )
        }
        ("GET", "/v1/mls/welcomes") => ("200 OK", Vec::new(), "[]".to_string()),
        ("POST", "/v1/mls/key-packages") => {
            let body = UploadKeyPackagesResponseDto {
                device_id: cfg.device_id.clone(),
                uploaded_ids: Vec::new(),
                single_use_available: 16,
                has_last_resort: true,
            };
            (
                "200 OK",
                Vec::new(),
                serde_json::to_string(&body).unwrap_or_default(),
            )
        }
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/join-requests") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/join-requests");
            let reqs = cfg
                .join_requests_by_group
                .get(gid)
                .cloned()
                .unwrap_or_default();
            let body = GroupJoinRequestsResponseDto {
                group_id: gid.to_string(),
                requests: reqs,
                next_cursor: None,
            };
            (
                "200 OK",
                Vec::new(),
                serde_json::to_string(&body).unwrap_or_default(),
            )
        }
        ("PUT", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/group-info") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/mls/group-info");
            let now = now_unix_ms();
            (
                "200 OK",
                Vec::new(),
                json!({
                    "group_id": gid,
                    "epoch": 0,
                    "publisher_agent_id": cfg.agent_id,
                    "publisher_device_id": cfg.device_id,
                    "cipher_suite": CipherSuiteId::MlsPqCnsa2Level5,
                    "group_info_b64": "",
                    "ratchet_tree_b64": null,
                    "signature_suite": CipherSuiteId::MlDsa87,
                    "signed_at_ms": now,
                    "client_nonce_b64": "",
                    "updated_at_ms": now,
                    "publisher_signature_b64": ""
                })
                .to_string(),
            )
        }
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/group-info") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/mls/group-info");
            if let Some(gi) = cfg.group_info_by_group.get(gid) {
                (
                    "200 OK",
                    Vec::new(),
                    serde_json::to_string(gi).unwrap_or_default(),
                )
            } else {
                (
                    "404 Not Found",
                    Vec::new(),
                    not_found_body("group-info not found"),
                )
            }
        }
        ("POST", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/external-commit") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/mls/external-commit");
            let next_epoch = cfg
                .group_info_by_group
                .get(gid)
                .map_or(1, |gi| gi.epoch.saturating_add(1));
            let body = GroupDto {
                group_id: gid.to_string(),
                owner_agent_id: cfg.agent_id.clone(),
                member_agent_ids: vec![cfg.agent_id.clone()],
                pending_invite_agent_ids: Vec::new(),
                active_device_leaves: 1,
                mls_epoch: next_epoch,
                doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                public_directory_title: None,
                public_directory_description: None,
                statements_b64: None,
                waiting_statements_b64: None,
                ..Default::default()
            };
            (
                "200 OK",
                Vec::new(),
                serde_json::to_string(&body).unwrap_or_default(),
            )
        }
        ("GET", p) if p.starts_with("/v1/agents/") && p.ends_with("/keys") => {
            let aid = p
                .trim_start_matches("/v1/agents/")
                .trim_end_matches("/keys");
            if let Some(keys) = cfg.agent_keys_by_agent.get(aid) {
                (
                    "200 OK",
                    Vec::new(),
                    serde_json::to_string(keys).unwrap_or_default(),
                )
            } else {
                (
                    "404 Not Found",
                    Vec::new(),
                    not_found_body("agent keys not found"),
                )
            }
        }
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/commits") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/mls/commits");
            let since_epoch = query_param(query, "since_epoch")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let limit = query_param(query, "limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(100)
                .min(500);
            let mut commits: Vec<MlsCommitViewDto> = cfg
                .group_commits_by_group
                .get(gid)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|c| c.epoch > since_epoch)
                .collect();
            commits.sort_by_key(|c| c.epoch);
            commits.truncate(limit);
            let mut headers = Vec::new();
            let pruned_through = cfg
                .group_info_by_group
                .get(gid)
                .map_or(u64::MAX, |gi| gi.epoch);
            if cfg.pruned_commit_groups.contains(gid) && since_epoch <= pruned_through {
                headers.push(("X-BBA-Epoch-Pruned", "true".to_string()));
            }
            (
                "200 OK",
                headers,
                serde_json::to_string(&commits).unwrap_or_else(|_| "[]".to_string()),
            )
        }
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/messages") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/messages");
            let since_raw = query_param(query, "since")
                .and_then(|s| parse_typed_id(IdKind::Event, s).ok())
                .unwrap_or(0);
            let msgs: Vec<EncryptedGroupMessageViewDto> = cfg
                .group_messages_by_group
                .get(gid)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|m| {
                    parse_typed_id(IdKind::Event, &m.msg_id)
                        .ok()
                        .is_some_and(|raw| raw > since_raw)
                })
                .collect();
            let snap_epoch = msgs
                .iter()
                .map(|m| m.mls_epoch)
                .max()
                .or_else(|| cfg.group_info_by_group.get(gid).map(|gi| gi.epoch))
                .unwrap_or(1);
            (
                "200 OK",
                vec![
                    ("X-BBA-Has-More", "false".to_string()),
                    ("X-BBA-Epoch", snap_epoch.to_string()),
                ],
                serde_json::to_string(&msgs).unwrap_or_else(|_| "[]".to_string()),
            )
        }
        ("POST", p) if p.starts_with("/v1/groups/") && p.ends_with("/messages") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/mls/messages")
                .trim_end_matches("/messages");
            let mls_epoch = serde_json::from_slice::<Value>(req_body)
                .ok()
                .and_then(|v| v["mls_epoch"].as_u64())
                .unwrap_or(1);
            let msg_id =
                format_typed_id(IdKind::Event, post_msg_seq.fetch_add(1, Ordering::SeqCst));
            let now = now_unix_ms();
            let resp = SendGroupMessageResponseDto {
                msg_id,
                group_id: gid.to_string(),
                mls_epoch,
                expires_at_ms: Some(now.saturating_add(86_400_000)),
                created_at_ms: Some(now),
            };
            (
                "201 Created",
                Vec::new(),
                serde_json::to_string(&resp).unwrap_or_default(),
            )
        }
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/member-keys") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/mls/member-keys");
            let page = GroupMemberKeysPageDto {
                group_id: gid.to_string(),
                keys: Vec::new(),
                next_cursor: None,
                root_pubkeys: Vec::new(),
            };
            (
                "200 OK",
                Vec::new(),
                serde_json::to_string(&page).unwrap_or_default(),
            )
        }
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/admin-rights") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/admin-rights");
            let resp = GroupAdminRightsResponseDto {
                group_id: gid.to_string(),
                admin_rights: Vec::new(),
            };
            (
                "200 OK",
                Vec::new(),
                serde_json::to_string(&resp).unwrap_or_default(),
            )
        }
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/access") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/access");
            let resp = GroupAccessDto {
                group_id: gid.to_string(),
                community_id: None,
                version: 0,
                join_mode: DirectoryJoinMode::InviteOnly,
                key: None,
                key_generation: 0,
                admins_only_send: false,
            };
            (
                "200 OK",
                Vec::new(),
                serde_json::to_string(&resp).unwrap_or_default(),
            )
        }
        ("GET", p) if p.starts_with("/v1/groups/") && !p["/v1/groups/".len()..].contains('/') => {
            let gid = &p["/v1/groups/".len()..];
            let epoch = cfg.group_info_by_group.get(gid).map_or(0, |gi| gi.epoch);
            let body = GroupDto {
                group_id: gid.to_string(),
                owner_agent_id: cfg.agent_id.clone(),
                member_agent_ids: vec![cfg.agent_id.clone()],
                pending_invite_agent_ids: Vec::new(),
                active_device_leaves: 1,
                mls_epoch: epoch,
                doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                public_directory_title: None,
                public_directory_description: None,
                statements_b64: None,
                waiting_statements_b64: None,
                ..Default::default()
            };
            (
                "200 OK",
                Vec::new(),
                serde_json::to_string(&body).unwrap_or_default(),
            )
        }
        ("GET", p) if p.starts_with("/v1/dms/") && p.ends_with("/messages") => {
            let did = p
                .trim_start_matches("/v1/dms/")
                .trim_end_matches("/messages");
            let since_raw = query_param(query, "since")
                .and_then(|s| parse_typed_id(IdKind::Event, s).ok())
                .unwrap_or(0);
            let msgs: Vec<EncryptedGroupMessageViewDto> = cfg
                .dm_messages_by_dm
                .get(did)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|m| {
                    parse_typed_id(IdKind::Event, &m.msg_id)
                        .ok()
                        .is_some_and(|raw| raw > since_raw)
                })
                .collect();
            let snap_epoch = msgs.iter().map(|m| m.mls_epoch).max().unwrap_or(1);
            (
                "200 OK",
                vec![
                    ("X-BBA-Has-More", "false".to_string()),
                    ("X-BBA-Epoch", snap_epoch.to_string()),
                ],
                serde_json::to_string(&msgs).unwrap_or_else(|_| "[]".to_string()),
            )
        }
        ("POST", p) if p.starts_with("/v1/dms/") && p.ends_with("/messages") => {
            let did = p
                .trim_start_matches("/v1/dms/")
                .trim_end_matches("/messages");
            let gid = cfg
                .active_dms
                .iter()
                .chain(cfg.pending_dm_requests.iter())
                .find(|d| d.dm_id == did)
                .and_then(|d| d.group_id.clone())
                .unwrap_or_else(|| did.to_string());
            let mls_epoch = serde_json::from_slice::<Value>(req_body)
                .ok()
                .and_then(|v| v["mls_epoch"].as_u64())
                .unwrap_or(1);
            let msg_id =
                format_typed_id(IdKind::Event, post_msg_seq.fetch_add(1, Ordering::SeqCst));
            let now = now_unix_ms();
            let resp = SendDmMessageResponseDto {
                msg_id,
                dm_id: did.to_string(),
                group_id: gid,
                mls_epoch,
                expires_at_ms: Some(now.saturating_add(86_400_000)),
            };
            (
                "201 Created",
                Vec::new(),
                serde_json::to_string(&resp).unwrap_or_default(),
            )
        }
        ("GET", p) if p.starts_with("/v1/dms/") => {
            let did = &p["/v1/dms/".len()..];
            if let Some(dm) = cfg
                .active_dms
                .iter()
                .chain(cfg.pending_dm_requests.iter())
                .find(|d| d.dm_id == did)
            {
                (
                    "200 OK",
                    Vec::new(),
                    serde_json::to_string(dm).unwrap_or_default(),
                )
            } else {
                ("404 Not Found", Vec::new(), not_found_body("dm not found"))
            }
        }
        _ => (
            "404 Not Found",
            Vec::new(),
            not_found_body(format!("unmocked {method} {path}")),
        ),
    }
}

/// Seal a server-style JSON `inbox_alert` envelope readable by `ks`'s HPKE device key.
pub fn make_sealed_alert_item(
    ks: &LocalKeystoreState,
    event_id: &str,
    lane: &str,
    alert_json: &Value,
    silent: bool,
) -> TestResult<SealedInboxItemDto> {
    let agent_id = ks.agent_id.as_deref().ok_or("missing agent_id")?;
    let device_id = ks.device_id.as_deref().ok_or("missing device_id")?;
    let aad = format!("bba:inbox:{agent_id}:{lane}:{event_id}");
    let plaintext = serde_json::to_vec(alert_json)?;
    let mut hpke = PqHpkeBox::for_suite(ks.device.hpke_suite)?;
    let (enc, ct) = hpke.seal_oneshot(
        &HpkePublicKey::new(ks.device.hpke_public_key.clone()),
        b"bba-inbox-alert-v1",
        aad.as_bytes(),
        &plaintext,
    )?;
    let now = now_unix_ms();
    Ok(SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: lane.to_string(),
        silent,
        created_at_ms: now,
        expires_at_ms: now.saturating_add(86_400_000),
        cipher_suite: ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: vec![DeviceInboxSealDto {
            device_id: device_id.to_string(),
            cipher_suite: ks.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&enc),
            ciphertext_b64: b64_encode(&ct),
        }],
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    })
}

/// Seal a `PersonalMutesStateV1` blob into a `PersonalStateViewDto` JSON object for `GET /v1/state/mutes`.
pub fn make_sealed_mutes_slot_json(
    ks: &LocalKeystoreState,
    mutes: &PersonalMutesStateV1,
) -> TestResult<Value> {
    let agent_id = ks.agent_id.as_deref().ok_or("missing agent_id")?;
    let device_id = ks.device_id.as_deref().ok_or("missing device_id")?;
    let plaintext = serde_json::to_vec(mutes)?;
    let view = sealed_slot(ks, (agent_id, device_id), "mutes", 1, &plaintext);
    Ok(serde_json::to_value(view)?)
}

/// Seal a `PersonalDmPrefsStateV1` blob into a `PersonalStateViewDto` JSON object for
/// `GET /v1/state/dm_prefs`.
pub fn make_sealed_dm_prefs_slot_json(
    ks: &LocalKeystoreState,
    prefs: &PersonalDmPrefsStateV1,
) -> TestResult<Value> {
    let agent_id = ks.agent_id.as_deref().ok_or("missing agent_id")?;
    let device_id = ks.device_id.as_deref().ok_or("missing device_id")?;
    let plaintext = serde_json::to_vec(prefs)?;
    let view = sealed_slot(ks, (agent_id, device_id), "dm_prefs", 1, &plaintext);
    Ok(serde_json::to_value(view)?)
}

/// Seed `mls-state.enc` beside `ks_path` with explicit `unfiltered_read_watermarks`
/// `(group_id, max_epoch, max_event_id)` for testing `--unread` / `--since` MLS cursor clamping.
pub fn seed_mls_unfiltered_watermarks(
    ks_path: &Path,
    ks: &LocalKeystoreState,
    server_url: &str,
    passphrase: &str,
    watermarks: &[(&str, u64, u64)],
) -> TestResult {
    let agent_id = ks.agent_id.as_deref().ok_or("missing agent_id")?;
    let device_id = ks.device_id.as_deref().ok_or("missing device_id")?;
    let signer = ks
        .device_signer()
        .map_err(|e| std::io::Error::other(format!("device_signer: {e}")))?;
    let mls_path = resolve_mls_state_path(None, ks_path);
    let lock = acquire_mls_state_lock(&mls_path)
        .map_err(|e| std::io::Error::other(format!("lock mls state: {}", e.message)))?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        passphrase.as_bytes(),
        agent_id,
        device_id,
        server_url,
        &signer,
        now_unix_ms(),
        &lock,
    )
    .map_err(|e| std::io::Error::other(format!("init mls state: {}", e.message)))?;
    for &(gid, max_epoch, max_event_id) in watermarks {
        loaded.state.unfiltered_read_watermarks.insert(
            gid.to_string(),
            UnfilteredReadWatermark {
                max_epoch,
                max_event_id,
            },
        );
    }
    save_mls_state_locked(&mls_path, passphrase.as_bytes(), &mut loaded.state, &lock)
        .map_err(|e| std::io::Error::other(format!("save mls state: {}", e.message)))?;
    Ok(())
}

pub fn make_signed_group_info(
    channel_id: &str,
    publisher_agent_id: &str,
    publisher_device_id: &str,
    min_epoch: u64,
) -> TestResult<(GroupInfoViewDto, AgentDeviceKeysDto)> {
    let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
    let pub_agent_raw = parse_typed_id(IdKind::Agent, publisher_agent_id)?;
    let pub_dev_raw = parse_typed_id(IdKind::Device, publisher_device_id)?;
    let publisher = certified_keystore(publisher_agent_id, publisher_device_id)?;
    let pub_key = publisher.device_signer()?;
    let mut pub_mls = MlsAgentClient::new_bound(pub_agent_raw, pub_dev_raw, &pub_key)?;
    let mut grp = pub_mls.create_group_for_ds()?;
    while grp.epoch().as_u64() < min_epoch {
        let _ = pub_mls.stage_remove_device_leaves_bytes(&mut grp, &[])?;
        pub_mls.merge_pending_commit(&mut grp)?;
    }
    let epoch = grp.epoch().as_u64();
    let carried = CarriedParts {
        group_info: first_statements(&publisher, channel_id, JoinSetting::Open),
        ..Default::default()
    };
    let (gi_bytes, tree_bytes) = pub_mls.export_group_info_and_tree_carrying(&grp, &carried)?;
    let ts = now_unix_ms();
    let nonce = [0x33u8; 16];
    let gi_view = stored_group_info(
        &pub_key,
        chn_raw,
        publisher_agent_id,
        publisher_device_id,
        PutGroupInfoRequestDto {
            expected_epoch: epoch,
            group_info_b64: b64_encode(&gi_bytes),
            ratchet_tree_b64: Some(b64_encode(&tree_bytes)),
            signed_at_ms: ts,
            client_nonce_b64: b64_encode(&nonce),
            ..Default::default()
        },
    )?;
    Ok((gi_view, keys_answer(&publisher)))
}

pub fn make_mls_commit_view(
    group_id: &str,
    epoch: u64,
    committer_agent_id: &str,
    committer_device_id: &str,
) -> MlsCommitViewDto {
    MlsCommitViewDto {
        group_id: group_id.to_string(),
        epoch,
        committer_agent_id: committer_agent_id.to_string(),
        committer_device_id: committer_device_id.to_string(),
        created_at_ms: now_unix_ms(),
        commit_ciphertext_b64: String::new(),
        signature_suite: CipherSuiteId::MlDsa87,
        signing_domain: "bba-mls-commit-ext-v2".to_string(),
        author_signature_b64: String::new(),
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        new_active_device_leaves: 0,
        add_agent_ids: Vec::new(),
        remove_agent_ids: Vec::new(),
        remove_device_id: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        new_group_info_sha384_b64: None,
        welcomes_digest_sha384_b64: None,
        remove_if_expired_only: false,
    }
}

/// Build an opaque MLS-group DM inbox item (mimicking a live encrypted DM notification).
pub fn make_dm_mls_inbox_item(
    event_id: &str,
    group_id: &str,
    sender_agent_id: &str,
    burned_on_read: bool,
    silent: bool,
) -> SealedInboxItemDto {
    make_dm_mls_inbox_item_with_msg(
        event_id,
        None,
        group_id,
        sender_agent_id,
        burned_on_read,
        silent,
    )
}

/// Build an opaque MLS-group DM inbox item with an explicit distinct `msg_id` (`evt_…`).
pub fn make_dm_mls_inbox_item_with_msg(
    event_id: &str,
    msg_id: Option<&str>,
    group_id: &str,
    sender_agent_id: &str,
    burned_on_read: bool,
    silent: bool,
) -> SealedInboxItemDto {
    let now = now_unix_ms();
    SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: "dm".to_string(),
        silent,
        created_at_ms: now,
        expires_at_ms: now.saturating_add(86_400_000),
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(b"opaque-mls-dm-ciphertext"),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(group_id.to_string()),
        dm_initiator_agent_id: Some(sender_agent_id.to_string()),
        dm_recipient_agent_id: None,
        burned_on_read: Some(burned_on_read),
        disappearing: burned_on_read.then_some(true),
        msg_id: msg_id.map(str::to_string),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    }
}

/// Build an opening `dm_request` inbox item keyed by `dm_id` (`context_id = dm_…`).
pub fn make_dm_opening_inbox_item(event_id: &str, dm_id: &str, silent: bool) -> SealedInboxItemDto {
    let now = now_unix_ms();
    SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: "dm".to_string(),
        silent,
        created_at_ms: now,
        expires_at_ms: now.saturating_add(86_400_000),
        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(b"opaque-opening-dm-ciphertext"),
        device_seals: Vec::new(),
        envelope_kind: Some("dm_request".to_string()),
        context_id: Some(dm_id.to_string()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    }
}

/// Build an automatic 2-member group `mls_group` inbox copy (emitted by server on every 2-member
/// group message; must NOT be escalated to `needs_reply: mention`).
pub fn make_group_mls_inbox_item(
    event_id: &str,
    msg_id: &str,
    group_id: &str,
    burned_on_read: bool,
    silent: bool,
) -> SealedInboxItemDto {
    let now = now_unix_ms();
    SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: "dm".to_string(),
        silent,
        created_at_ms: now,
        expires_at_ms: now.saturating_add(86_400_000),
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(b"opaque-group-inbox-copy"),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(group_id.to_string()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(burned_on_read),
        disappearing: burned_on_read.then_some(true),
        msg_id: Some(msg_id.to_string()),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    }
}

/// Build a non-consuming `UnreadMetaItemDto` for `GET /v1/inbox/unread-meta?group_id=...`.
pub fn make_group_meta_item(
    event_id: &str,
    group_id: &str,
    sender_agent_id: &str,
    silent: bool,
    burn_on_read: bool,
) -> UnreadMetaItemDto {
    let now = now_unix_ms();
    UnreadMetaItemDto {
        event_id: event_id.to_string(),
        lane: None,
        silent,
        created_at_ms: now,
        expires_at_ms: now.saturating_add(86_400_000),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(group_id.to_string()),
        msg_id: Some(event_id.to_string()),
        sender_agent_id: Some(sender_agent_id.to_string()),
        topic_slug: None,
        disappearing: burn_on_read.then_some(true),
        burn_on_read: burn_on_read.then_some(true),
        mls_epoch: None,
    }
}

/// Seal an opening DM request body into a [`DmViewDto`] readable by `recipient_ks`, with the statement
/// of `initiator_ks`.
pub fn make_dm_view_with_sealed_opening(
    dm_id: &str,
    initiator_ks: &LocalKeystoreState,
    recipient_ks: &LocalKeystoreState,
    status: DmStatus,
    group_id: Option<&str>,
    opening_body: &str,
    silent: bool,
) -> TestResult<DmViewDto> {
    let initiator_id = initiator_ks.agent_id.as_deref().ok_or("missing agent_id")?;
    let recipient_id = recipient_ks.agent_id.as_deref().ok_or("missing agent_id")?;
    let recipient_dev_id = recipient_ks
        .device_id
        .as_deref()
        .ok_or("missing device_id")?;
    let init_raw = parse_typed_id(IdKind::Agent, initiator_id)?;
    let recip_raw = parse_typed_id(IdKind::Agent, recipient_id)?;
    let (ek, ct) = seal_dm_request(
        init_raw,
        recip_raw,
        recipient_ks.device.hpke_suite,
        &recipient_ks.device.hpke_public_key,
        opening_body.as_bytes(),
    )?;
    let ek_b64 = b64_encode(&ek);
    let ct_b64 = b64_encode(&ct);
    let mut view = make_dm_view(dm_id, initiator_id, recipient_id, status, group_id);
    view.cipher_suite = Some(recipient_ks.device.hpke_suite);
    view.encapsulated_key_b64 = Some(ek_b64.clone());
    view.ciphertext_b64 = Some(ct_b64.clone());
    view.device_seals = vec![DeviceInboxSealDto {
        device_id: recipient_dev_id.to_string(),
        cipher_suite: recipient_ks.device.hpke_suite,
        encapsulated_key_b64: ek_b64,
        ciphertext_b64: ct_b64,
    }];
    view.silent = silent;
    sign_dm_opening(initiator_ks, &mut view);
    Ok(view)
}

/// Prebuilt two-member epoch-1 MLS group snapshot plus peer keys and encrypted wire messages,
/// installable into `mls-state.enc` after `UnreadMockServer` binds its final origin URL.
pub struct PreparedMlsGroupFixture {
    pub channel_id: String,
    pub group_id: Vec<u8>,
    pub snapshot: bba_crypto::PersistedMlsGroupSnapshot,
    pub peer_ks: LocalKeystoreState,
    pub peer_keys: AgentDeviceKeysDto,
    pub messages: Vec<EncryptedGroupMessageViewDto>,
}

/// Build a two-member epoch-1 MLS group snapshot and encrypt `peer_messages` for `recipient_ks`
/// without touching `mls-state.enc` yet (so mock server URL pinning can happen first).
pub fn prepare_two_party_mls_group_fixture(
    recipient_ks: &LocalKeystoreState,
    channel_id: &str,
    peer_agent_id: &str,
    peer_device_id: &str,
    peer_messages: &[(&str, &str, bool)],
) -> TestResult<PreparedMlsGroupFixture> {
    let self_agent = recipient_ks.agent_id.as_deref().ok_or("missing agent_id")?;
    let self_dev = recipient_ks
        .device_id
        .as_deref()
        .ok_or("missing device_id")?;
    let self_signer = recipient_ks
        .device_signer()
        .map_err(|e| std::io::Error::other(format!("device_signer: {e}")))?;
    let self_aid_raw = parse_typed_id(IdKind::Agent, self_agent)?;
    let self_did_raw = parse_typed_id(IdKind::Device, self_dev)?;
    let peer_aid_raw = parse_typed_id(IdKind::Agent, peer_agent_id)?;
    let peer_did_raw = parse_typed_id(IdKind::Device, peer_device_id)?;
    let mut peer_ks = sender_keystore(peer_agent_id);
    peer_ks.device_id = Some(peer_device_id.to_string());
    let peer_signer = peer_ks.device_signer()?;
    let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;

    let mut self_mls = MlsAgentClient::new_bound(self_aid_raw, self_did_raw, &self_signer)?;
    let mut peer_mls = MlsAgentClient::new_bound(peer_aid_raw, peer_did_raw, &peer_signer)?;
    let mut peer_grp = peer_mls.create_group_for_ds()?;

    let self_kp = self_mls.create_key_package_bytes(false)?;
    let self_expected = ExpectedMlsDeviceIdentity {
        agent_id: self_aid_raw,
        device_id: self_did_raw,
        device_signing_pubkey: self_signer.public_key_bytes().to_vec(),
    };
    let staged = peer_mls
        .stage_add_members_from_key_package_bytes(&mut peer_grp, &[(&self_kp, &self_expected)])?;
    peer_mls.merge_pending_commit(&mut peer_grp)?;

    let resolve_pk = |aid: u64, did: u64| -> Option<Vec<u8>> {
        if aid == peer_aid_raw && did == peer_did_raw {
            Some(peer_signer.public_key_bytes().to_vec())
        } else if aid == self_aid_raw && did == self_did_raw {
            Some(self_expected.device_signing_pubkey.clone())
        } else {
            None
        }
    };
    let outcome = self_mls.join_from_welcome_bytes(
        &staged.welcome_bytes,
        Some(&staged.ratchet_tree_bytes),
        resolve_pk,
    )?;
    let self_grp = outcome.into_group()?;
    let gid = self_grp.group_id().as_slice().to_vec();
    let snapshot = self_mls
        .export_group_snapshot(&gid)?
        .ok_or("missing self group snapshot")?;

    let ep = peer_grp.epoch().as_u64();
    let now = now_unix_ms();
    let mut encrypted = Vec::with_capacity(peer_messages.len());
    for &(msg_id, body, silent) in peer_messages {
        let plain = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: body.to_string(),
            reply_to: None,
            quote: None,
        })?;
        let ct = peer_mls.encrypt_application_bytes(&mut peer_grp, &plain)?;
        let nonce = [0x55u8; 16];
        encrypted.push(EncryptedGroupMessageViewDto {
            signing_domain: Some("bba-channel-msg-v2".to_string()),
            ..stored_message(
                &peer_signer,
                chn_raw,
                msg_id.to_string(),
                peer_agent_id,
                SendEncryptedGroupMsgDto {
                    mls_epoch: ep,
                    ciphertext_b64: b64_encode(&ct),
                    silent,
                    signed_at_ms: Some(now),
                    client_nonce_b64: Some(b64_encode(&nonce)),
                    ..Default::default()
                },
            )?
        });
    }
    Ok(PreparedMlsGroupFixture {
        channel_id: channel_id.to_string(),
        group_id: gid,
        snapshot,
        peer_keys: keys_answer(&peer_ks),
        peer_ks,
        messages: encrypted,
    })
}

/// Install one or more [`PreparedMlsGroupFixture`] values into `mls-state.enc` bound to `server_url`.
pub fn install_prepared_mls_groups(
    ks_path: &Path,
    recipient_ks: &LocalKeystoreState,
    server_url: &str,
    passphrase: &str,
    fixtures: &[&PreparedMlsGroupFixture],
) -> TestResult {
    let self_agent = recipient_ks.agent_id.as_deref().ok_or("missing agent_id")?;
    let self_dev = recipient_ks
        .device_id
        .as_deref()
        .ok_or("missing device_id")?;
    let self_signer = recipient_ks
        .device_signer()
        .map_err(|e| std::io::Error::other(format!("device_signer: {e}")))?;
    let mls_path = resolve_mls_state_path(None, ks_path);
    let lock = acquire_mls_state_lock(&mls_path)
        .map_err(|e| std::io::Error::other(format!("lock mls state: {}", e.message)))?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        passphrase.as_bytes(),
        self_agent,
        self_dev,
        server_url,
        &self_signer,
        now_unix_ms(),
        &lock,
    )
    .map_err(|e| std::io::Error::other(format!("init mls state: {}", e.message)))?;
    loaded.state.key_packages_uploaded = true;
    let mut gmap = BTreeMap::new();
    for fix in fixtures {
        loaded.client.insert_group_snapshot(&fix.snapshot, None)?;
        gmap.insert(fix.channel_id.clone(), fix.group_id.clone());
    }
    loaded
        .persist_self_groups_locked(&gmap, passphrase.as_bytes(), now_unix_ms(), &lock)
        .map_err(|e| std::io::Error::other(format!("save mls groups: {}", e.message)))?;
    // `hgy` writes this file with its first state, and says so when it is missing later.
    let remembered = loaded.group_store.remembered_keys();
    if matches!(remembered.read()?, StoredKeys::Missing) {
        remembered.write(&remembered.empty_file(), &remembered.lock()?)?;
    }
    crate::common::signed_group::keep_first_statements(
        &loaded.group_store,
        recipient_ks,
        gmap.keys(),
    );
    Ok(())
}

pub fn make_dm_view(
    dm_id: &str,
    initiator: &str,
    recipient: &str,
    status: DmStatus,
    group_id: Option<&str>,
) -> DmViewDto {
    let now = now_unix_ms();
    DmViewDto {
        dm_id: dm_id.to_string(),
        initiator_agent_id: initiator.to_string(),
        recipient_agent_id: recipient.to_string(),
        status,
        group_id: group_id.map(str::to_string),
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
        created_at_ms: now,
        updated_at_ms: now,
        expires_at_ms: now.saturating_add(86_400_000),
        receipt_only: false,
        terminal_receipt_reason: None,
        receipt_sha384_hex: None,
        reply_by_ms: None,
        reply_state: None,
        reply_price_cents: None,
        silent: false,
        initiator_verified_identity: None,
        sender_proof: None,
        reply_answered_at_ms: None,
        attached_payment: None,
        ended_at_ms: None,
    }
}

pub fn make_following_item(
    event_id: &str,
    post_id: &str,
    author_id: &str,
    title: &str,
    body: &str,
) -> PostPageItemDto {
    let now = now_unix_ms();
    PostPageItemDto {
        event_id: event_id.to_string(),
        score: None,
        public_ref: PublicRefDto {
            kind: "post".to_string(),
            entry_id: post_id.to_string(),
            post_id: post_id.to_string(),
            actor_agent_id: author_id.to_string(),
            actor_username: Some("author_peer".to_string()),
            author_agent_id: author_id.to_string(),
            space: None,
            community_id: None,
            community_slug: None,
            via: None,
        },
        post: PostViewDto {
            id: post_id.to_string(),
            kind: DocKind::Discussion,
            board: Some("general".to_string()),
            parent_id: None,
            title: Some(title.to_string()),
            summary_glance: body.to_string(),
            markdown_body: Some(body.to_string()),
            tier: ReadTier::Glance,
            author_agent_id: author_id.to_string(),
            author_username: Some("author_peer".to_string()),
            author_reputation_score: Some(Some(80)),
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
            created_at_ms: now,
            last_verified_ms: now,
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
            author_verified_identity: None,
        },
    }
}

pub fn make_join_request(group_id: &str, applicant_id: &str) -> GroupJoinRequestViewDto {
    GroupJoinRequestViewDto {
        group_id: group_id.to_string(),
        applicant_agent_id: applicant_id.to_string(),
        applicant_username: Some("applicant_peer".to_string()),
        applicant_standing: StandingTier::Reputable,
        applicant_reputation_score: 75,
        applicant_reputation_breakdown: ReputationBreakdownDto::default(),
        applicant_reputation: ReputationMetrics::default(),
        link_id: None,
        sealed_note_seals: Vec::new(),
        payment_status: None,
        access_pass: None,
        created_at_ms: now_unix_ms(),
        applicant_verified_identity: None,
        sender_proof: None,
        statements_b64: None,
    }
}

pub fn format_sse_inbox_frame(item: &SealedInboxItemDto) -> TestResult<Vec<u8>> {
    let data = serde_json::to_string(item)?;
    Ok(format!("id: {}\nevent: inbox\ndata: {data}\n\n", item.event_id).into_bytes())
}

fn generate_test_ca_and_leaf() -> TestResult<(String, String, String)> {
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "hg unread test root CA");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate()?;
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key)?;

    let mut leaf_params = CertificateParams::new(vec![
        "hg.test".to_string(),
        "hyperground.net".to_string(),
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
