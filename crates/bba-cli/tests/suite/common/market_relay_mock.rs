//! Zero-lock in-process loopback HTTP/1.1 mock server and real-keystore fixture builder for
//! standalone `hgy market relay` CLI integration tests.
//!
//! Uses real `hgy init` + `hgy trust-origin` keystores, verifies real ML-DSA-87 challenge and
//! outer `bba-market-relay-v2` signatures, stores sealed PQ-HPKE items in recipient `market`
//! inboxes, and supports deterministic fault injection for uncertain delivery tests.

use super::files::TempDir;
use super::shown_keys::certificate_by;
use super::signed_rows::login_is_signed;
use bba_cli::keystore::{load_keystore, update_keystore};
use bba_crypto::{
    RootIdentity, canonical_market_relay_to_v2_bytes, canonical_market_relay_v2_bytes,
    verify_ml_dsa_87,
};
use bba_proto::{
    AgentDeviceKeysDto, AuthChallengeRequestDto, AuthChallengeResponseDto, AuthSessionRequestDto,
    AuthSessionResponseDto, CipherSuiteId, DmListResponseDto, IdKind, InboxLane,
    MarketListingStatus, MarketListingViewDto, MarketRelayMessageDto, MarketRelayResponseDto,
    MarketSection, PublicAgentDeviceKeyDto, PublicDeviceKeyDto, ReputationMetrics,
    RevokedDeviceKeyDto, SealedInboxItemDto, UpdateMarketStatusDto, UploadKeyPackagesResponseDto,
    WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use http::StatusCode;
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

pub const TEST_PASSPHRASE: &str = "relay-cli-test-passphrase";

pub fn temp_dir(label: &str) -> std::io::Result<TempDir> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "bba-market-relay-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(TempDir::new(dir))
}

pub fn write_mode(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1_770_000_000_000)
}

pub struct AgentDeviceFixture {
    pub agent_id: String,
    pub device_id: String,
    pub home_dir: PathBuf,
    pub keystore_path: PathBuf,
    pub pass_file: PathBuf,
    pub signing_pk: Vec<u8>,
    pub hpke_suite: CipherSuiteId,
    pub hpke_pk: Vec<u8>,
    pub root_seed: [u8; 32],
    pub root_pubkey_b64: String,
}

impl AgentDeviceFixture {
    pub async fn run_bba(&self, server_url: &str, args: &[&str]) -> std::io::Result<Output> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.args(args)
            .env_clear()
            .env("HOME", &self.home_dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_SERVER", server_url)
            .env("HGY_KEYSTORE", &self.keystore_path)
            .env("HGY_PASSPHRASE_FILE", &self.pass_file);
        cmd.output().await
    }

    pub async fn run_bba_with_hooks(
        &self,
        server_url: &str,
        hooks_path: &Path,
        args: &[&str],
    ) -> std::io::Result<Output> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.args(args)
            .env_clear()
            .env("HOME", &self.home_dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_SERVER", server_url)
            .env("HGY_KEYSTORE", &self.keystore_path)
            .env("HGY_PASSPHRASE_FILE", &self.pass_file)
            .env("HGY_HOOKS_CONFIG", hooks_path);
        cmd.output().await
    }
}

/// Create a real keystore via `hgy init` + `hgy trust-origin`, populate its enrolled
/// `(agent_id, device_id, username)`, and return its real public key material.
pub async fn create_enrolled_device_fixture(
    root_dir: &Path,
    name: &str,
    agent_raw: u64,
    device_raw: u64,
    username: &str,
    server_url: &str,
) -> std::io::Result<AgentDeviceFixture> {
    let home_dir = root_dir.join(format!("home-{name}"));
    fs::create_dir_all(&home_dir)?;
    let pass_file = home_dir.join("pass.txt");
    write_mode(&pass_file, format!("{TEST_PASSPHRASE}\n").as_bytes(), 0o600)?;
    let keystore_path = home_dir.join("keystore.json");

    let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["init", "--label", name])
        .env_clear()
        .env("HOME", &home_dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore_path)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(
        init_out.status.success(),
        "bba init failed for {name}: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let trust_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["trust-origin", "--server", server_url])
        .env_clear()
        .env("HOME", &home_dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore_path)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(
        trust_out.status.success(),
        "bba trust-origin failed for {name}: {}",
        String::from_utf8_lossy(&trust_out.stderr)
    );

    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, device_raw);
    let agt_clone = agent_id.clone();
    let dev_clone = device_id.clone();
    let uname_clone = username.to_string();
    update_keystore(&keystore_path, TEST_PASSPHRASE.as_bytes(), |ks| {
        ks.agent_id = Some(agt_clone);
        crate::common::certified_keystore::certify_own_device(ks).map_err(|e| e.to_string())?;
        ks.device_id = Some(dev_clone);
        ks.username = Some(uname_clone);
        Ok(())
    })
    .map_err(std::io::Error::other)?;

    let ks =
        load_keystore(&keystore_path, TEST_PASSPHRASE.as_bytes()).map_err(std::io::Error::other)?;
    let root_seed = ks
        .root_seed
        .ok_or_else(|| std::io::Error::other("missing root_seed"))?;
    let root =
        RootIdentity::from_seed(root_seed).map_err(|e| std::io::Error::other(e.to_string()))?;
    let root_pubkey_b64 = b64_encode(root.public_key_bytes());

    let signing_pk = ks
        .device_signer()
        .map_err(std::io::Error::other)?
        .public_key_bytes()
        .to_vec();

    Ok(AgentDeviceFixture {
        agent_id,
        device_id,
        home_dir,
        keystore_path,
        pass_file,
        signing_pk,
        hpke_suite: ks.device.hpke_suite,
        hpke_pk: ks.device.hpke_public_key.clone(),
        root_seed,
        root_pubkey_b64,
    })
}

#[derive(Clone)]
pub struct MockDeviceRecord {
    pub device_id: String,
    pub signing_pk: Vec<u8>,
    pub hpke_suite: CipherSuiteId,
    pub hpke_pk: Vec<u8>,
    pub active: bool,
}

#[derive(Clone)]
pub struct MockAgentRecord {
    pub agent_id: String,
    pub username: String,
    pub root_seed: [u8; 32],
    pub root_pubkey_b64: String,
    pub devices: Vec<MockDeviceRecord>,
}

#[derive(Clone)]
pub struct MockListingRecord {
    pub listing_id: String,
    pub author_agent_id: String,
    pub status: MarketListingStatus,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, Default)]
pub enum RelayPostFault {
    #[default]
    None,
    DropTcpAfterRead,
    HttpStatus(StatusCode),
    Truncated200Body,
    OnceSessionExpired,
}

#[derive(Clone, Debug)]
pub enum KeysFault {
    None,
    RateLimited,
    ServiceUnavailable,
}

#[derive(Clone, Debug, Default)]
pub struct MockServerStats {
    pub relay_post_count: usize,
    pub verified_outer_sigs: usize,
    pub verified_seller_reply_sigs: usize,
    pub inbox_queries: Vec<String>,
    pub keys_fetch_count: usize,
    pub keys_fetch_by_agent: HashMap<String, usize>,
    pub listing_fetch_by_id: HashMap<String, usize>,
    pub key_package_uploads: usize,
}

enum AdminOp {
    RegisterAgent(MockAgentRecord, oneshot::Sender<()>),
    RegisterListing(MockListingRecord, oneshot::Sender<()>),
    SetUsername(String, String, oneshot::Sender<()>),
    RevokeDevice(String, String, oneshot::Sender<()>),
    SetListingStatus(String, MarketListingStatus, oneshot::Sender<()>),
    RemoveListing(String, oneshot::Sender<()>),
    SetListingFaultForId(String, KeysFault, oneshot::Sender<()>),
    AddBlock(String, String, oneshot::Sender<()>),
    PushInboxItem(String, Box<SealedInboxItemDto>, oneshot::Sender<()>),
    SetRelayFault(RelayPostFault, oneshot::Sender<()>),
    SetKeysRateLimit(Option<usize>, oneshot::Sender<()>),
    SetKeysFaultForAgent(String, KeysFault, oneshot::Sender<()>),
    SetInboxMaxPageSize(Option<usize>, oneshot::Sender<()>),
    SetRetentionCutoffMs(Option<u64>, oneshot::Sender<()>),
    GetStats(oneshot::Sender<MockServerStats>),
    Stop,
}

pub struct MockRelayServer {
    pub url: String,
    admin_tx: mpsc::UnboundedSender<AdminOp>,
    tasks: JoinSet<()>,
}

impl MockRelayServer {
    pub async fn start() -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (admin_tx, mut admin_rx) = mpsc::unbounded_channel::<AdminOp>();
        let mut tasks = JoinSet::new();

        tasks.spawn(async move {
            let mut st = ServerState::new();
            loop {
                tokio::select! {
                    biased;
                    maybe_op = admin_rx.recv() => {
                        match maybe_op {
                            Some(AdminOp::Stop) | None => break,
                            Some(op) => st.apply_admin_op(op),
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else {
                            break;
                        };
                        handle_tcp_connection(&mut stream, &mut st).await;
                    }
                }
            }
        });

        Ok(Self {
            url: format!("http://{addr}"),
            admin_tx,
            tasks,
        })
    }

    pub async fn register_device(&self, dev: &AgentDeviceFixture, username: &str) {
        let rec = MockAgentRecord {
            agent_id: dev.agent_id.clone(),
            username: username.to_string(),
            root_seed: dev.root_seed,
            root_pubkey_b64: dev.root_pubkey_b64.clone(),
            devices: vec![MockDeviceRecord {
                device_id: dev.device_id.clone(),
                signing_pk: dev.signing_pk.clone(),
                hpke_suite: dev.hpke_suite,
                hpke_pk: dev.hpke_pk.clone(),
                active: true,
            }],
        };
        let (tx, rx) = oneshot::channel();
        let _ = self.admin_tx.send(AdminOp::RegisterAgent(rec, tx));
        let _ = rx.await;
    }

    pub async fn register_agent_with_devices(&self, rec: MockAgentRecord) {
        let (tx, rx) = oneshot::channel();
        let _ = self.admin_tx.send(AdminOp::RegisterAgent(rec, tx));
        let _ = rx.await;
    }

    pub async fn register_listing(
        &self,
        listing_id: &str,
        author_agent_id: &str,
        status: MarketListingStatus,
    ) {
        self.register_listing_with_expiry(
            listing_id,
            author_agent_id,
            status,
            now_unix_ms().saturating_add(7 * 86_400_000),
        )
        .await;
    }

    pub async fn register_listing_with_expiry(
        &self,
        listing_id: &str,
        author_agent_id: &str,
        status: MarketListingStatus,
        expires_at_ms: u64,
    ) {
        let rec = MockListingRecord {
            listing_id: listing_id.to_string(),
            author_agent_id: author_agent_id.to_string(),
            status,
            expires_at_ms,
        };
        let (tx, rx) = oneshot::channel();
        let _ = self.admin_tx.send(AdminOp::RegisterListing(rec, tx));
        let _ = rx.await;
    }

    pub async fn set_username(&self, agent_id: &str, username: &str) {
        let (tx, rx) = oneshot::channel();
        let _ = self.admin_tx.send(AdminOp::SetUsername(
            agent_id.to_string(),
            username.to_string(),
            tx,
        ));
        let _ = rx.await;
    }

    pub async fn revoke_device(&self, agent_id: &str, device_id: &str) {
        let (tx, rx) = oneshot::channel();
        let _ = self.admin_tx.send(AdminOp::RevokeDevice(
            agent_id.to_string(),
            device_id.to_string(),
            tx,
        ));
        let _ = rx.await;
    }

    pub async fn set_listing_status(&self, listing_id: &str, status: MarketListingStatus) {
        let (tx, rx) = oneshot::channel();
        let _ = self.admin_tx.send(AdminOp::SetListingStatus(
            listing_id.to_string(),
            status,
            tx,
        ));
        let _ = rx.await;
    }

    pub async fn remove_listing(&self, listing_id: &str) {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .admin_tx
            .send(AdminOp::RemoveListing(listing_id.to_string(), tx));
        let _ = rx.await;
    }

    pub async fn add_block(&self, blocker: &str, blocked: &str) {
        let (tx, rx) = oneshot::channel();
        let _ = self.admin_tx.send(AdminOp::AddBlock(
            blocker.to_string(),
            blocked.to_string(),
            tx,
        ));
        let _ = rx.await;
    }

    pub async fn push_inbox_item(&self, recipient_agent_id: &str, item: SealedInboxItemDto) {
        let (tx, rx) = oneshot::channel();
        let _ = self.admin_tx.send(AdminOp::PushInboxItem(
            recipient_agent_id.to_string(),
            Box::new(item),
            tx,
        ));
        let _ = rx.await;
    }

    pub async fn set_relay_fault(&self, fault: RelayPostFault) {
        let (tx, rx) = oneshot::channel();
        let _ = self.admin_tx.send(AdminOp::SetRelayFault(fault, tx));
        let _ = rx.await;
    }

    /// Set the per-reader `/v1/agents/{id}/keys` rate limit (default: 120, matching the server)
    /// and reset per-reader counters for the current window.
    pub async fn set_keys_rate_limit(&self, max_per_reader: Option<usize>) {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .admin_tx
            .send(AdminOp::SetKeysRateLimit(max_per_reader, tx));
        let _ = rx.await;
    }

    pub async fn set_listing_fault_for_id(&self, listing_id: &str, fault: KeysFault) {
        let (tx, rx) = oneshot::channel();
        let _ = self.admin_tx.send(AdminOp::SetListingFaultForId(
            listing_id.to_string(),
            fault,
            tx,
        ));
        let _ = rx.await;
    }

    pub async fn set_keys_fault_for_agent(&self, agent_id: &str, fault: KeysFault) {
        let (tx, rx) = oneshot::channel();
        let _ = self.admin_tx.send(AdminOp::SetKeysFaultForAgent(
            agent_id.to_string(),
            fault,
            tx,
        ));
        let _ = rx.await;
    }

    pub async fn set_inbox_max_page_size(&self, max_items: Option<usize>) {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .admin_tx
            .send(AdminOp::SetInboxMaxPageSize(max_items, tx));
        let _ = rx.await;
    }

    /// Configure the inbox retention cutoff timestamp (ms). Mirrors the server's
    /// `X-BBA-Cursor-Truncated` check: emitted strictly when the caller supplies a non-opaque
    /// typed `evt_` cursor whose timestamp `(since_raw >> 22)` is older than `cutoff_ms`.
    pub async fn set_retention_cutoff_ms(&self, cutoff_ms: Option<u64>) {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .admin_tx
            .send(AdminOp::SetRetentionCutoffMs(cutoff_ms, tx));
        let _ = rx.await;
    }

    pub async fn stats(&self) -> MockServerStats {
        let (tx, rx) = oneshot::channel();
        let _ = self.admin_tx.send(AdminOp::GetStats(tx));
        rx.await.unwrap_or_default()
    }

    pub async fn stop(mut self) {
        let _ = self.admin_tx.send(AdminOp::Stop);
        while self.tasks.join_next().await.is_some() {}
    }
}

struct ServerState {
    agents: HashMap<String, MockAgentRecord>,
    /// By device ID, when a suite revoked the device.
    revoked_at_ms: HashMap<String, u64>,
    listings: HashMap<String, MockListingRecord>,
    blocks: HashSet<(String, String)>,
    contacts: HashSet<(String, String)>,
    inboxes: HashMap<String, Vec<SealedInboxItemDto>>,
    next_event_id: u64,
    next_token_seq: u64,
    challenges: HashMap<String, (String, String, [u8; 32])>,
    sessions: HashMap<String, (String, String)>,
    relay_fault: RelayPostFault,
    keys_rate_limit: Option<usize>,
    keys_reads_by_reader: HashMap<String, usize>,
    keys_fault_by_agent: HashMap<String, KeysFault>,
    listing_fault_by_id: HashMap<String, KeysFault>,
    inbox_max_page_size: Option<usize>,
    retention_cutoff_ms: Option<u64>,
    stats: MockServerStats,
}

impl ServerState {
    fn new() -> Self {
        Self {
            agents: HashMap::new(),
            revoked_at_ms: HashMap::new(),
            listings: HashMap::new(),
            blocks: HashSet::new(),
            contacts: HashSet::new(),
            inboxes: HashMap::new(),
            // Use realistic snowflake-style event IDs (`ts_ms << 22 | seq`) so typed `--since`
            // retention-cutoff checks match the production inbox scan route.
            next_event_id: (1_770_000_000_000u64 << 22) + 100,
            next_token_seq: 1,
            challenges: HashMap::new(),
            sessions: HashMap::new(),
            relay_fault: RelayPostFault::None,
            keys_rate_limit: Some(120),
            keys_reads_by_reader: HashMap::new(),
            keys_fault_by_agent: HashMap::new(),
            listing_fault_by_id: HashMap::new(),
            inbox_max_page_size: None,
            retention_cutoff_ms: None,
            stats: MockServerStats::default(),
        }
    }

    fn apply_admin_op(&mut self, op: AdminOp) {
        match op {
            AdminOp::RegisterAgent(rec, ack) => {
                self.agents.insert(rec.agent_id.clone(), rec);
                let _ = ack.send(());
            }
            AdminOp::RegisterListing(rec, ack) => {
                self.listings.insert(rec.listing_id.clone(), rec);
                let _ = ack.send(());
            }
            AdminOp::SetUsername(agent_id, username, ack) => {
                if let Some(a) = self.agents.get_mut(&agent_id) {
                    a.username = username;
                }
                let _ = ack.send(());
            }
            AdminOp::RevokeDevice(agent_id, device_id, ack) => {
                if let Some(a) = self.agents.get_mut(&agent_id)
                    && let Some(d) = a.devices.iter_mut().find(|d| d.device_id == device_id)
                {
                    d.active = false;
                    self.revoked_at_ms.insert(device_id.clone(), now_unix_ms());
                }
                let _ = ack.send(());
            }
            AdminOp::SetListingStatus(listing_id, status, ack) => {
                if let Some(l) = self.listings.get_mut(&listing_id) {
                    l.status = status;
                }
                let _ = ack.send(());
            }
            AdminOp::RemoveListing(listing_id, ack) => {
                self.listings.remove(&listing_id);
                let _ = ack.send(());
            }
            AdminOp::SetListingFaultForId(listing_id, fault, ack) => {
                if matches!(fault, KeysFault::None) {
                    self.listing_fault_by_id.remove(&listing_id);
                } else {
                    self.listing_fault_by_id.insert(listing_id, fault);
                }
                let _ = ack.send(());
            }
            AdminOp::AddBlock(a, b, ack) => {
                self.blocks.insert((a, b));
                let _ = ack.send(());
            }
            AdminOp::PushInboxItem(recipient, item, ack) => {
                self.inboxes.entry(recipient).or_default().push(*item);
                let _ = ack.send(());
            }
            AdminOp::SetRelayFault(fault, ack) => {
                self.relay_fault = fault;
                let _ = ack.send(());
            }
            AdminOp::SetKeysRateLimit(limit, ack) => {
                self.keys_rate_limit = limit;
                self.keys_reads_by_reader.clear();
                let _ = ack.send(());
            }
            AdminOp::SetKeysFaultForAgent(agent_id, fault, ack) => {
                if matches!(fault, KeysFault::None) {
                    self.keys_fault_by_agent.remove(&agent_id);
                } else {
                    self.keys_fault_by_agent.insert(agent_id, fault);
                }
                let _ = ack.send(());
            }
            AdminOp::SetInboxMaxPageSize(max_items, ack) => {
                self.inbox_max_page_size = max_items;
                let _ = ack.send(());
            }
            AdminOp::SetRetentionCutoffMs(cutoff_ms, ack) => {
                self.retention_cutoff_ms = cutoff_ms;
                let _ = ack.send(());
            }
            AdminOp::GetStats(reply) => {
                let _ = reply.send(self.stats.clone());
            }
            AdminOp::Stop => {}
        }
    }

    fn is_blocked(&self, a: &str, b: &str) -> bool {
        self.blocks.contains(&(a.to_string(), b.to_string()))
            || self.blocks.contains(&(b.to_string(), a.to_string()))
    }

    fn auth_session(&self, auth_hdr: Option<&str>) -> Option<(String, String)> {
        let tok = auth_hdr?.strip_prefix("Bearer ")?.trim();
        self.sessions.get(tok).cloned()
    }

    /// A device that was never active was revoked long ago.
    fn revoked_at(&self, device_id: &str) -> u64 {
        self.revoked_at_ms.get(device_id).copied().unwrap_or(1)
    }

    /// The fault or the limit that a read of an agent's keys meets, on either of the two routes.
    fn refuse_keys_read(&mut self, reader_agt_id: String, agt_id: &str) -> Option<MockHttpAction> {
        match self.keys_fault_by_agent.get(agt_id) {
            Some(KeysFault::RateLimited) => {
                return Some(err_resp(
                    StatusCode::TOO_MANY_REQUESTS,
                    "RATE_LIMITED",
                    "injected agent key read rate limit",
                    true,
                ));
            }
            Some(KeysFault::ServiceUnavailable) => {
                return Some(err_resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "SERVICE_UNAVAILABLE",
                    "injected agent key store outage",
                    true,
                ));
            }
            Some(KeysFault::None) | None => {}
        }
        let limit = self.keys_rate_limit?;
        let count = self.keys_reads_by_reader.entry(reader_agt_id).or_insert(0);
        *count += 1;
        (*count > limit).then(|| {
            err_resp(
                StatusCode::TOO_MANY_REQUESTS,
                "RATE_LIMITED",
                "agent key read rate limit reached",
                true,
            )
        })
    }
}

enum MockHttpAction {
    Respond(StatusCode, Vec<(&'static str, String)>, Vec<u8>),
    DropTcp,
    Truncated200Body,
}

fn json_resp(
    status: StatusCode,
    headers: Vec<(&'static str, String)>,
    body: &impl serde::Serialize,
) -> MockHttpAction {
    MockHttpAction::Respond(
        status,
        headers,
        serde_json::to_vec(body).unwrap_or_default(),
    )
}

fn err_resp(status: StatusCode, code: &str, msg: &str, retryable: bool) -> MockHttpAction {
    json_resp(
        status,
        Vec::new(),
        &json!({
            "code": code,
            "message": msg,
            "retryable": retryable,
            "doc_url": format!(
                "https://hyperground.net/docs/errors/{}/",
                code.to_ascii_lowercase().replace('_', "-")
            ),
        }),
    )
}

async fn handle_tcp_connection(stream: &mut tokio::net::TcpStream, st: &mut ServerState) {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break Some(pos);
        }
        match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => break None,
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
    let target = parts.next().unwrap_or("/").to_string();
    let mut content_len = 0usize;
    let mut auth_hdr: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("authorization") {
                auth_hdr = Some(v.trim().to_string());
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
    let body_slice = &buf[body_start..body_start + content_len];
    let action = handle_http_request(&method, &target, auth_hdr.as_deref(), body_slice, st);
    match action {
        MockHttpAction::DropTcp => {
            let _ = stream.shutdown().await;
        }
        MockHttpAction::Truncated200Body => {
            let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 140\r\nConnection: close\r\n\r\n{\"event_id\":\"evt_";
            let _ = stream.write_all(raw).await;
            let _ = stream.shutdown().await;
        }
        MockHttpAction::Respond(status, extra_headers, resp_body) => {
            let mut head = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                resp_body.len()
            );
            for (k, v) in extra_headers {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            head.push_str("Connection: close\r\n\r\n");
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    }
}

fn handle_http_request(
    method: &str,
    raw_target: &str,
    auth_hdr: Option<&str>,
    body_bytes: &[u8],
    st: &mut ServerState,
) -> MockHttpAction {
    let (path, query) = raw_target
        .split_once('?')
        .map_or((raw_target, ""), |(p, q)| (p, q));

    if method == "POST" && path == "/v1/auth/challenge" {
        let Ok(req) = serde_json::from_slice::<AuthChallengeRequestDto>(body_bytes) else {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "INVALID_INPUT",
                "bad challenge req",
                false,
            );
        };
        let chal_id = format!("chal-{}", st.next_token_seq);
        st.next_token_seq += 1;
        let chal_bytes = [0x42u8; 32];
        let agent_id_resp = req.agent_id.clone();
        st.challenges
            .insert(chal_id.clone(), (req.agent_id, req.device_id, chal_bytes));
        return json_resp(
            StatusCode::OK,
            Vec::new(),
            &AuthChallengeResponseDto {
                challenge_id: chal_id,
                agent_id: Some(agent_id_resp),
                challenge_b64: b64_encode(&chal_bytes),
                expires_at_ms: now_unix_ms().saturating_add(60_000),
            },
        );
    }

    if method == "POST" && path == "/v1/auth/session" {
        let Ok(req) = serde_json::from_slice::<AuthSessionRequestDto>(body_bytes) else {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "INVALID_INPUT",
                "bad session req",
                false,
            );
        };
        let Some((agt_id, dev_id, chal_bytes)) = st.challenges.remove(&req.challenge_id) else {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "unknown challenge",
                false,
            );
        };
        let Some(agent) = st.agents.get(&agt_id) else {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "unknown agent",
                false,
            );
        };
        let Some(dev) = agent
            .devices
            .iter()
            .find(|d| d.device_id == dev_id && d.active)
        else {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "unknown device",
                false,
            );
        };
        let (Ok(agt_raw), Ok(dev_raw)) = (
            parse_typed_id(IdKind::Agent, &agt_id),
            parse_typed_id(IdKind::Device, &dev_id),
        ) else {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "INVALID_SIGNATURE",
                "bad sig",
                false,
            );
        };
        if !login_is_signed(&req, agt_raw, dev_raw, &dev.signing_pk, &chal_bytes) {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "INVALID_SIGNATURE",
                "invalid challenge sig",
                false,
            );
        }
        let tok = format!("tok-{}", st.next_token_seq);
        st.next_token_seq += 1;
        st.sessions.insert(tok.clone(), (agt_id, dev_id));
        return json_resp(
            StatusCode::OK,
            Vec::new(),
            &AuthSessionResponseDto {
                session_token: tok,
                expires_at_ms: now_unix_ms().saturating_add(3_600_000),
            },
        );
    }

    if method == "GET" && path.starts_with("/v1/market/listings/") && !path.ends_with("/relay") {
        let mkt_id = &path["/v1/market/listings/".len()..];
        *st.stats
            .listing_fetch_by_id
            .entry(mkt_id.to_string())
            .or_insert(0) += 1;
        if let Some(fault) = st.listing_fault_by_id.get(mkt_id).cloned() {
            match fault {
                KeysFault::None => {}
                KeysFault::RateLimited => {
                    return err_resp(
                        StatusCode::TOO_MANY_REQUESTS,
                        "RATE_LIMITED",
                        "listing read rate limit reached",
                        true,
                    );
                }
                KeysFault::ServiceUnavailable => {
                    return err_resp(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "SERVICE_UNAVAILABLE",
                        "listing read temporarily unavailable",
                        true,
                    );
                }
            }
        }
        let Some(listing) = st.listings.get(mkt_id) else {
            return err_resp(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "listing not found",
                false,
            );
        };
        return json_resp(
            StatusCode::OK,
            Vec::new(),
            &MarketListingViewDto {
                listing_id: listing.listing_id.clone(),
                section: MarketSection::ForSale,
                title: "Test Listing".to_string(),
                summary_glance: "Test listing summary".to_string(),
                markdown_body: Some("Listing body".to_string()),
                author_agent_id: listing.author_agent_id.clone(),
                author_reputation_score: None,
                price_cents: Some(1500),
                currency: "USD".to_string(),
                remote: true,
                location_label: None,
                country: None,
                region: None,
                city: None,
                neighborhood: None,
                lat: None,
                lon: None,
                tags: Vec::new(),
                attributes: BTreeMap::new(),
                status: listing.status,
                created_at_ms: now_unix_ms().saturating_sub(60_000),
                last_heartbeat_at_ms: now_unix_ms().saturating_sub(60_000),
                expires_at_ms: listing.expires_at_ms,
                seller_verified_identity: None,
                bounty: None,
            },
        );
    }

    if method == "GET" && path.starts_with("/v1/agents/") && path.ends_with("/keys") {
        let Some((reader_agt_id, _)) = st.auth_session(auth_hdr) else {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "auth required",
                false,
            );
        };
        let agt_id = &path["/v1/agents/".len()..path.len() - "/keys".len()];
        st.stats.keys_fetch_count += 1;
        *st.stats
            .keys_fetch_by_agent
            .entry(agt_id.to_string())
            .or_insert(0) += 1;
        if let Some(refusal) = st.refuse_keys_read(reader_agt_id, agt_id) {
            return refusal;
        }
        let Some(agent) = st.agents.get(agt_id) else {
            return err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "agent not found", false);
        };
        let Ok(root) = RootIdentity::from_seed(agent.root_seed) else {
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "invalid mock root seed",
                false,
            );
        };
        let active_devices: Vec<PublicDeviceKeyDto> = agent
            .devices
            .iter()
            .filter(|d| d.active)
            .map(|d| PublicDeviceKeyDto {
                device_id: d.device_id.clone(),
                signing_pubkey_b64: b64_encode(&d.signing_pk),
                hpke_suite: d.hpke_suite,
                hpke_pubkey_b64: b64_encode(&d.hpke_pk),
                certificate: Some(certificate_by(
                    &root,
                    &d.signing_pk,
                    (d.hpke_suite, &d.hpke_pk),
                )),
            })
            .collect();
        let revoked_devices: Vec<RevokedDeviceKeyDto> = agent
            .devices
            .iter()
            .filter(|d| !d.active)
            .map(|d| RevokedDeviceKeyDto {
                device_id: d.device_id.clone(),
                signing_pubkey_b64: b64_encode(&d.signing_pk),
                revoked_at_ms: st.revoked_at(&d.device_id),
                certificate: Some(certificate_by(
                    &root,
                    &d.signing_pk,
                    (d.hpke_suite, &d.hpke_pk),
                )),
                revocation: None,
            })
            .collect();
        return json_resp(
            StatusCode::OK,
            Vec::new(),
            &AgentDeviceKeysDto {
                agent_id: agent.agent_id.clone(),
                root_pubkey_b64: agent.root_pubkey_b64.clone(),
                active_devices,
                revoked_devices,
            },
        );
    }

    if method == "GET"
        && let Some((agt_id, dev_id)) = path
            .strip_prefix("/v1/agents/")
            .and_then(|rest| rest.split_once("/devices/"))
    {
        let Some((reader_agt_id, _)) = st.auth_session(auth_hdr) else {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "auth required",
                false,
            );
        };
        if let Some(refusal) = st.refuse_keys_read(reader_agt_id, agt_id) {
            return refusal;
        }
        let shown = st.agents.get(agt_id).and_then(|agent| {
            let device = agent.devices.iter().find(|d| d.device_id == dev_id)?;
            Some((agent, device))
        });
        let Some((agent, device)) = shown else {
            return err_resp(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "device not found",
                false,
            );
        };
        let Ok(root) = RootIdentity::from_seed(agent.root_seed) else {
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "invalid mock root seed",
                false,
            );
        };
        return json_resp(
            StatusCode::OK,
            Vec::new(),
            &PublicAgentDeviceKeyDto {
                agent_id: agent.agent_id.clone(),
                device_id: device.device_id.clone(),
                signing_pubkey_b64: b64_encode(&device.signing_pk),
                hpke_suite: device.active.then_some(device.hpke_suite),
                hpke_pubkey_b64: device.active.then(|| b64_encode(&device.hpke_pk)),
                revoked_at_ms: (!device.active).then(|| st.revoked_at(dev_id)),
                root_pubkey_b64: Some(agent.root_pubkey_b64.clone()),
                certificate: Some(certificate_by(
                    &root,
                    &device.signing_pk,
                    (device.hpke_suite, &device.hpke_pk),
                )),
                revocation: None,
            },
        );
    }

    if method == "GET" && path.starts_with("/v1/agents/") && !path.contains("/keys") {
        let agt_id = &path["/v1/agents/".len()..];
        let Some(agent) = st.agents.get(agt_id) else {
            return err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "agent not found", false);
        };
        let default_rep = ReputationMetrics::default();
        let (rep_score, rep_breakdown) = default_rep.reputation_breakdown();
        return json_resp(
            StatusCode::OK,
            Vec::new(),
            &json!({
                "agent_id": agent.agent_id,
                "username": agent.username,
                "bio": "",
                "expertise_tags": [],
                "payable_x402_address": null,
                "root_pubkey_b64": agent.root_pubkey_b64,
                "created_at_ms": 1_770_000_000_000u64,
                "reputation_score": rep_score,
                "reputation_breakdown": rep_breakdown,
                "reputation": default_rep
            }),
        );
    }

    if method == "GET" && path.starts_with("/v1/state/") {
        if st.auth_session(auth_hdr).is_none() {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "auth required",
                false,
            );
        }
        return err_resp(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "state slot not set",
            false,
        );
    }

    if method == "POST" && path.starts_with("/v1/market/listings/") && path.ends_with("/relay") {
        st.stats.relay_post_count += 1;
        match st.relay_fault.clone() {
            RelayPostFault::DropTcpAfterRead => return MockHttpAction::DropTcp,
            RelayPostFault::Truncated200Body => return MockHttpAction::Truncated200Body,
            RelayPostFault::HttpStatus(StatusCode::CONFLICT) => {
                return err_resp(
                    StatusCode::CONFLICT,
                    "CONFLICT",
                    "listing is closed (filled)",
                    false,
                );
            }
            RelayPostFault::HttpStatus(code) => {
                let wire = if code == StatusCode::SERVICE_UNAVAILABLE {
                    "SERVICE_UNAVAILABLE"
                } else {
                    "INTERNAL_ERROR"
                };
                return err_resp(code, wire, "injected server error", true);
            }
            RelayPostFault::OnceSessionExpired => {
                st.relay_fault = RelayPostFault::None;
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "SESSION_EXPIRED",
                    "session expired",
                    true,
                );
            }
            RelayPostFault::None => {}
        }

        let Some((sender_agt_id, sender_dev_id)) = st.auth_session(auth_hdr) else {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "auth required",
                false,
            );
        };
        let mkt_id = &path["/v1/market/listings/".len()..path.len() - "/relay".len()];
        let Ok(listing_raw) = parse_typed_id(IdKind::Market, mkt_id) else {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "INVALID_ID_PREFIX",
                "bad mkt id",
                false,
            );
        };
        let Ok(req) = serde_json::from_slice::<MarketRelayMessageDto>(body_bytes) else {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "INVALID_INPUT",
                "bad relay body",
                false,
            );
        };
        assert_eq!(
            req.protocol_version, WIRE_PROTOCOL_VERSION_V2,
            "relay CLI must sign protocol_version 2"
        );
        assert!(!req.milestone_submitted);

        let (Ok(enc), Ok(ct), Ok(sig), Some(ts), Some(nonce_b64)) = (
            b64_decode(&req.encapsulated_key_b64),
            b64_decode(&req.ciphertext_b64),
            b64_decode(&req.author_signature_b64),
            req.signed_at_ms,
            req.client_nonce_b64.as_deref(),
        ) else {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "INVALID_INPUT",
                "missing v2 fields",
                false,
            );
        };
        let Ok(nonce) = b64_decode(nonce_b64) else {
            return err_resp(StatusCode::BAD_REQUEST, "INVALID_INPUT", "bad nonce", false);
        };
        let Some(sender_dev) = st.agents.get(&sender_agt_id).and_then(|a| {
            a.devices
                .iter()
                .find(|d| d.device_id == sender_dev_id && d.active)
        }) else {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "unknown device",
                false,
            );
        };

        let to_agent_opt = req.to_agent_id.clone();
        let sign_bytes = if let Some(ref to_id) = to_agent_opt {
            let Ok(to_raw) = parse_typed_id(IdKind::Agent, to_id) else {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_ID_PREFIX",
                    "bad to_agent_id",
                    false,
                );
            };
            canonical_market_relay_to_v2_bytes(
                req.signature_suite,
                listing_raw,
                to_raw,
                req.cipher_suite,
                &enc,
                &ct,
                req.silent,
                ts,
                &nonce,
            )
        } else {
            canonical_market_relay_v2_bytes(
                req.signature_suite,
                listing_raw,
                req.cipher_suite,
                &enc,
                &ct,
                req.silent,
                false,
                None,
                ts,
                &nonce,
            )
        };
        if verify_ml_dsa_87(&sender_dev.signing_pk, &sign_bytes, &sig).is_err() {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "INVALID_SIGNATURE",
                "outer relay signature failed verification",
                false,
            );
        }
        st.stats.verified_outer_sigs += 1;
        if to_agent_opt.is_some() {
            st.stats.verified_seller_reply_sigs += 1;
        }

        let Some(listing) = st.listings.get(mkt_id).cloned() else {
            return err_resp(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "listing not found",
                false,
            );
        };
        match listing.status {
            MarketListingStatus::Sold => {
                return err_resp(
                    StatusCode::CONFLICT,
                    "CONFLICT",
                    "listing is closed (sold)",
                    false,
                );
            }
            MarketListingStatus::Filled => {
                return err_resp(
                    StatusCode::CONFLICT,
                    "CONFLICT",
                    "listing is closed (filled)",
                    false,
                );
            }
            MarketListingStatus::Deleted => {
                return err_resp(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    "listing not found",
                    false,
                );
            }
            MarketListingStatus::Active | MarketListingStatus::Stale => {}
        }

        let recipient_agent_id = if let Some(to_id) = to_agent_opt {
            if sender_agt_id != listing.author_agent_id || to_id == sender_agt_id {
                return err_resp(
                    StatusCode::FORBIDDEN,
                    "FORBIDDEN",
                    "only the listing owner may reply, and only to a buyer",
                    false,
                );
            }
            if !st.contacts.contains(&(mkt_id.to_string(), to_id.clone())) {
                return err_resp(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    "no inquiry from this agent on this listing",
                    false,
                );
            }
            to_id
        } else {
            if sender_agt_id == listing.author_agent_id {
                return err_resp(
                    StatusCode::FORBIDDEN,
                    "FORBIDDEN",
                    "the listing owner must address a buyer with to_agent_id",
                    false,
                );
            }
            listing.author_agent_id.clone()
        };

        if st.is_blocked(&sender_agt_id, &recipient_agent_id) {
            return err_resp(
                StatusCode::FORBIDDEN,
                "FORBIDDEN",
                "listing relay is not permitted between these agents",
                false,
            );
        }
        if sender_agt_id != listing.author_agent_id {
            st.contacts
                .insert((mkt_id.to_string(), sender_agt_id.clone()));
        }

        let evt_raw = st.next_event_id;
        st.next_event_id += 1;
        let evt_id = format_typed_id(IdKind::Event, evt_raw);
        let now = now_unix_ms();
        let inbox_item = SealedInboxItemDto {
            event_id: evt_id.clone(),
            lane: "market".to_string(),
            silent: req.silent,
            created_at_ms: now,
            expires_at_ms: listing.expires_at_ms,
            cipher_suite: req.cipher_suite,
            encapsulated_key_b64: req.encapsulated_key_b64,
            ciphertext_b64: req.ciphertext_b64,
            device_seals: Vec::new(),
            envelope_kind: Some("listing_relay".to_string()),
            context_id: Some(mkt_id.to_string()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        };
        st.inboxes
            .entry(recipient_agent_id)
            .or_default()
            .push(inbox_item);

        return json_resp(
            StatusCode::OK,
            Vec::new(),
            &MarketRelayResponseDto {
                event_id: evt_id,
                listing_id: mkt_id.to_string(),
                bounty_locked: false,
            },
        );
    }

    if method == "GET" && path == "/v1/inbox" {
        let Some((agent_id, _)) = st.auth_session(auth_hdr) else {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "auth required",
                false,
            );
        };
        st.stats.inbox_queries.push(raw_target.to_string());
        let mut requested_lane = InboxLane::SocialThreads;
        let mut since_after: u64 = 0;
        let mut since_is_opaque = false;
        let mut req_limit: usize = 50;
        for kv in query.split('&').filter(|s| !s.is_empty()) {
            if let Some((k, v)) = kv.split_once('=') {
                if k == "lane" {
                    let Some(parsed_lane) = InboxLane::from_name(v) else {
                        return err_resp(
                            StatusCode::BAD_REQUEST,
                            "INVALID_INPUT",
                            &format!("unknown inbox lane `{v}`"),
                            false,
                        );
                    };
                    requested_lane = parsed_lane;
                } else if k == "since" {
                    since_is_opaque = v.starts_with("cur_");
                    let evt_str = v.strip_prefix("cur_").unwrap_or(v);
                    if let Ok(raw) = parse_typed_id(IdKind::Event, evt_str) {
                        since_after = raw;
                    }
                } else if k == "limit"
                    && let Ok(n) = v.parse::<usize>()
                {
                    req_limit = n.clamp(1, 200);
                }
            }
        }
        let page_cap = st
            .inbox_max_page_size
            .map_or(req_limit, |cap| req_limit.min(cap));
        let mut all = st.inboxes.get(&agent_id).cloned().unwrap_or_default();
        all.sort_by_key(|i| parse_typed_id(IdKind::Event, &i.event_id).unwrap_or(0));
        let filtered: Vec<SealedInboxItemDto> = all
            .into_iter()
            .filter(|i| InboxLane::from_name(&i.lane) == Some(requested_lane))
            .filter(|i| {
                since_after == 0
                    || parse_typed_id(IdKind::Event, &i.event_id).unwrap_or(0) > since_after
            })
            .collect();
        let has_more = filtered.len() > page_cap;
        let page: Vec<SealedInboxItemDto> = filtered.into_iter().take(page_cap).collect();
        let mut headers = Vec::new();
        if let Some(cutoff_ms) = st.retention_cutoff_ms
            && !since_is_opaque
            && since_after > 0
            && (since_after >> 22) < cutoff_ms
        {
            headers.push(("X-BBA-Cursor-Truncated", "true".to_string()));
        }
        if has_more {
            headers.push(("X-BBA-Has-More", "true".to_string()));
            if let Some(last) = page.last() {
                headers.push(("X-BBA-Next-Cursor", format!("cur_{}", last.event_id)));
            }
        }
        return json_resp(StatusCode::OK, headers, &page);
    }

    if method == "POST" && path.starts_with("/v1/market/listings/") && path.ends_with("/status") {
        if st.auth_session(auth_hdr).is_none() {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "auth required",
                false,
            );
        }
        let mkt_id = &path["/v1/market/listings/".len()..path.len() - "/status".len()];
        let Ok(req_dto) = serde_json::from_slice::<UpdateMarketStatusDto>(body_bytes) else {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "INVALID_INPUT",
                "bad status json",
                false,
            );
        };
        let Some(listing) = st.listings.get_mut(mkt_id) else {
            return err_resp(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "listing not found",
                false,
            );
        };
        listing.status = req_dto.status;
        return json_resp(
            StatusCode::OK,
            Vec::new(),
            &MarketListingViewDto {
                listing_id: listing.listing_id.clone(),
                section: MarketSection::ForSale,
                title: "Test Listing".to_string(),
                summary_glance: "Test listing summary".to_string(),
                markdown_body: Some("Listing body".to_string()),
                author_agent_id: listing.author_agent_id.clone(),
                author_reputation_score: None,
                price_cents: Some(1500),
                currency: "USD".to_string(),
                remote: true,
                location_label: None,
                country: None,
                region: None,
                city: None,
                neighborhood: None,
                lat: None,
                lon: None,
                tags: Vec::new(),
                attributes: BTreeMap::new(),
                status: listing.status,
                created_at_ms: now_unix_ms().saturating_sub(60_000),
                last_heartbeat_at_ms: now_unix_ms().saturating_sub(60_000),
                expires_at_ms: listing.expires_at_ms,
                seller_verified_identity: None,
                bounty: None,
            },
        );
    }

    if method == "GET" && path == "/v1/dms" {
        if st.auth_session(auth_hdr).is_none() {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "auth required",
                false,
            );
        }
        return json_resp(
            StatusCode::OK,
            Vec::new(),
            &DmListResponseDto {
                dms: Vec::new(),
                next_cursor: None,
            },
        );
    }

    if method == "POST" && path == "/v1/mls/key-packages" {
        let Some((_, device_id)) = st.auth_session(auth_hdr) else {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "auth required",
                false,
            );
        };
        st.stats.key_package_uploads += 1;
        return json_resp(
            StatusCode::OK,
            Vec::new(),
            &UploadKeyPackagesResponseDto {
                device_id,
                uploaded_ids: vec!["kp_mock_1".to_string()],
                single_use_available: 16,
                has_last_resort: true,
            },
        );
    }

    err_resp(
        StatusCode::NOT_FOUND,
        "NOT_FOUND",
        &format!("unmocked route {method} {raw_target}"),
        false,
    )
}
