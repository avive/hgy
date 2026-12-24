//! Comprehensive mock-HTTP CLI tests for Paid Text Items (`CMY-16`, Design Doc 06 §3.2, §4, §7):
//! 1. `hgy item create`: whole-text invisible-character refusal (including inside fenced code
//!    blocks with exact byte offset), 1 MiB single-line pass, AES-256-GCM body sealing,
//!    `item_keys` personal-state slot merge, staging file cleanup, and `auto_deliver` off note.
//! 2. `items-staging.enc` crash recovery:
//!    - committed item found via `GET /v1/agents/me/items?commitment=` (even when `withdrawn`),
//!    - uncommitted create re-sent bit-for-bit with exact same `Idempotency-Key`,
//!    - stale-signature refusal re-signed under a NEW `Idempotency-Key` persisted before sending,
//!    - foreign-origin staging file refused fail-closed with zero HTTP requests.
//! 3. Buyer `hgy item get`:
//!    - `[post_decrypt]` rejection writes no `--out` file and sends no `/received`,
//!    - invisible characters stored by a modified seller are stripped before `[post_decrypt]`,
//!      `--out` (mode `0600`), and `--print` (`NonceFence`),
//!    - overwrite refused without `--force`,
//!    - failed `/received` persists in `pending_received` without undoing `--out` and retries on
//!      the next `hgy item` command.
//! 4. `[items] auto_deliver` hooks floor/override lockdown, 8 new watch routes, `item_keys` slot
//!    pruning of deleted items, `hgy watch --once` auto-delivery skipping an undeliverable head
//!    row (`item_key_missing`) while sealing & delivering the next buyer's key, and
//!    `hgy account delete --wipe-local` removing owned `items-staging.enc` and
//!    `items-deliver-cursor.json`.
//! 5. `item_keys` slot pruning reads every page of the seller's own items (302 here) and keeps
//!    a removed item's key while it still owes a delivery; an incomplete list prunes nothing.

use bba_cli::hooks_config::KNOWN_WATCH_ROUTES;
#[cfg(feature = "test-doubles")]
use bba_cli::hooks_config::{FloorPaths, load_hooks_config_with_paths};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::resolve_watch_route_name;
use bba_crypto::personal_state::{
    PersonalStateDeviceKey, open_multi_device_personal_state, seal_multi_device_personal_state,
};
use bba_crypto::{
    HpkePrivateKey, item_key_commitment, open_item_content, open_item_key_from_device,
    seal_item_content_with_nonce, seal_item_key_to_device, seal_mls_state, sha384,
};
use bba_proto::{
    AgentDeviceKeysDto, ApiErrorBody, BuyItemRequestDto, CipherSuiteId, CreateItemRequestDto,
    DeliverItemRequestDto, DeliverItemResponseDto, DeliveredBuyerDto, DeviceInboxSealDto,
    ErrorChallengeDetailsDto, ErrorCode, ErrorDetailsDto, IdKind, ItemContentDto, ItemDto,
    ItemFormat, ItemListResponseDto, ItemPurchaseEntitlementDto, ItemPurchaseReceiptDetailsDto,
    ItemPurchaseReceiptDto, ItemPurchaseState, ItemPurchaseSummaryDto, ItemReceivedResponseDto,
    ItemSalesCountersDto, ItemState, MyPurchasesResponseDto, OwedDeliveriesResponseDto,
    OwedDeliveryDto, PersonalStateViewDto, PublicDeviceKeyDto, PutEncryptedPersonalStateDto,
    PutPersonalStateResponseDto, SkippedDeliveryBuyerDto, TerminalReceiptReason,
    WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-paid-items-{label}-{}-{nanos}",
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

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn make_enrolled_keystore(
    dir: &Path,
    filename: &str,
    pass: &str,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    username: &str,
) -> Result<(PathBuf, LocalKeystoreState), Box<dyn std::error::Error>> {
    let mut ks = LocalKeystoreState::generate("test-dev")?;
    ks.agent_id = Some(agent_id.to_string());
    ks.device_id = Some(device_id.to_string());
    ks.username = Some(username.to_string());
    ks.set_session(
        server_url,
        "bba_sess_test_token".to_string(),
        now_ms().saturating_add(3_600_000),
    );
    let ks_path = dir.join(filename);
    save_keystore(&ks_path, pass.as_bytes(), &ks)?;
    Ok((ks_path, ks))
}

fn seal_item_keys_slot(
    ks: &LocalKeystoreState,
    agent_id: &str,
    device_id: &str,
    version: u64,
    plain: &[u8],
) -> Result<PersonalStateViewDto, Box<dyn std::error::Error>> {
    let dev_key = PersonalStateDeviceKey {
        device_id,
        cipher_suite: ks.device.hpke_suite,
        hpke_pubkey: &ks.device.hpke_public_key,
    };
    let sealed = seal_multi_device_personal_state(
        agent_id,
        "item_keys",
        version,
        device_id,
        &[dev_key],
        plain,
    )?;
    Ok(PersonalStateViewDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        cipher_suite: sealed.cipher_suite,
        encapsulated_key_b64: b64_encode(&sealed.encapsulated_key),
        ciphertext_b64: b64_encode(&sealed.ciphertext),
        version,
        expected_version: version,
    })
}

fn open_item_keys_slot(
    ks: &LocalKeystoreState,
    agent_id: &str,
    device_id: &str,
    view: &PersonalStateViewDto,
) -> Result<Value, Box<dyn std::error::Error>> {
    let ct = b64_decode(&view.ciphertext_b64)?;
    let sk = HpkePrivateKey::new(ks.device.hpke_private_key.clone());
    let plain =
        open_multi_device_personal_state(agent_id, "item_keys", view.version, device_id, &sk, &ct)?;
    Ok(serde_json::from_slice(&plain)?)
}

fn device_keys_dto(agent_id: &str, device_id: &str, ks: &LocalKeystoreState) -> AgentDeviceKeysDto {
    let root_pk = ks
        .root_identity()
        .map(|id| id.public_key_bytes().to_vec())
        .unwrap_or_default();
    let dev_pk = ks
        .device_signer()
        .map(|id| id.public_key_bytes().to_vec())
        .unwrap_or_default();
    AgentDeviceKeysDto {
        agent_id: agent_id.to_string(),
        root_pubkey_b64: b64_encode(&root_pk),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: device_id.to_string(),
            signing_pubkey_b64: b64_encode(&dev_pk),
            hpke_suite: ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&ks.device.hpke_public_key),
        }],
        revoked_devices: Vec::new(),
    }
}

struct MockReq {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct MockResp {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

impl MockResp {
    fn json(status: u16, val: &impl serde::Serialize) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: serde_json::to_vec(val).unwrap_or_default(),
        }
    }

    fn err(status: u16, code: ErrorCode, msg: &str) -> Self {
        Self::json(status, &ApiErrorBody::new(code, msg))
    }

    fn sse_empty() -> Self {
        Self {
            status: 200,
            content_type: "text/event-stream",
            body: b": keepalive\n\n".to_vec(),
        }
    }
}

type StateOp<S> = Box<dyn FnOnce(&mut S) + Send>;

struct MockServerHandle<S> {
    url: String,
    op_tx: mpsc::Sender<StateOp<S>>,
    stop_tx: Option<oneshot::Sender<()>>,
    _tasks: JoinSet<()>,
}

impl<S: Send + 'static> MockServerHandle<S> {
    async fn query<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut S) -> R + Send + 'static,
    ) -> std::io::Result<R> {
        let (tx, rx) = oneshot::channel();
        let op: StateOp<S> = Box::new(move |state| {
            let _ = tx.send(f(state));
        });
        self.op_tx
            .send(op)
            .await
            .map_err(|_| std::io::Error::other("mock actor stopped"))?;
        rx.await
            .map_err(|_| std::io::Error::other("mock actor dropped reply"))
    }

    fn stop(mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn start_mock_server<S, F>(
    initial_state: S,
    mut handler: F,
) -> Result<MockServerHandle<S>, std::io::Error>
where
    S: Send + 'static,
    F: FnMut(&mut S, MockReq) -> MockResp + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let url = format!("http://{addr}");
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let (op_tx, mut op_rx) = mpsc::channel::<StateOp<S>>(32);
    let mut tasks = JoinSet::new();

    tasks.spawn(async move {
        let mut state = initial_state;
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                Some(op) = op_rx.recv() => {
                    op(&mut state);
                }
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let mut reader = BufReader::new(stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let mut headers = BTreeMap::new();
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            break;
                        }
                        let trimmed = line.trim_end_matches(['\r', '\n']);
                        if trimmed.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = trimmed.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vv = v.trim().to_string();
                            if kl == "content-length" {
                                content_len = vv.parse::<usize>().unwrap_or(0);
                            }
                            headers.insert(kl, vv);
                        }
                    }
                    let mut body = vec![0u8; content_len];
                    if content_len > 0 && reader.read_exact(&mut body).await.is_err() {
                        continue;
                    }
                    let resp = handler(&mut state, MockReq { method, path, headers, body });
                    let reason = match resp.status {
                        200 => "OK",
                        201 => "Created",
                        400 => "Bad Request",
                        401 => "Unauthorized",
                        402 => "Payment Required",
                        403 => "Forbidden",
                        404 => "Not Found",
                        409 => "Conflict",
                        503 => "Service Unavailable",
                        _ => "Status",
                    };
                    let head = format!(
                        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp.status,
                        reason,
                        resp.content_type,
                        resp.body.len()
                    );
                    let mut socket = reader.into_inner();
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(&resp.body).await;
                    let _ = socket.shutdown().await;
                }
            }
        }
    });

    Ok(MockServerHandle {
        url,
        op_tx,
        stop_tx: Some(stop_tx),
        _tasks: tasks,
    })
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    pass: &str,
    extra_args: &[&str],
) -> Result<std::process::Output, std::io::Error> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("HGY_PASSPHRASE", pass)
        .arg("--server")
        .arg(server_url)
        .arg("--keystore")
        .arg(ks_path);
    for arg in extra_args {
        cmd.arg(arg);
    }
    cmd.output().await
}

#[allow(
    clippy::too_many_arguments,
    reason = "test fixture builder for ItemDto"
)]
fn sample_item_dto(
    item_id: &str,
    seller_id: &str,
    state: ItemState,
    price_cents: u64,
    salt_hex: &str,
    sha_hex: &str,
    commit_hex: &str,
    content_len: u32,
) -> ItemDto {
    ItemDto {
        item_id: item_id.to_string(),
        seller_agent_id: seller_id.to_string(),
        seller_username: Some("seller".to_string()),
        title: Some("Benchmark Pack".to_string()),
        description: Some("Full dataset".to_string()),
        tags: Some(vec!["data".to_string()]),
        format: ItemFormat::Plain,
        price_cents,
        asset: "USDC-BASE".to_string(),
        deliver_within_hours: 72,
        content_len,
        content_salt_hex: salt_hex.to_string(),
        content_sha384_hex: sha_hex.to_string(),
        key_commitment_hex: commit_hex.to_string(),
        state,
        sales: ItemSalesCountersDto::default(),
        version: 1,
        created_at_ms: now_ms(),
        updated_at_ms: now_ms(),
    }
}

#[tokio::test]
async fn paid_item_create_refuses_invisible_chars_and_accepts_one_mib() -> TestResult {
    let dir = temp_dir("create")?;
    let pass = "seller-pass-123";
    let seller_id = format_typed_id(IdKind::Agent, 100);
    let seller_dev = format_typed_id(IdKind::Device, 101);

    #[derive(Default)]
    struct CreateMockState {
        slot: Option<PersonalStateViewDto>,
        posted: Vec<(Option<String>, CreateItemRequestDto)>,
        seller_keys: Option<AgentDeviceKeysDto>,
    }

    let seller_id_c = seller_id.clone();
    let mock = start_mock_server(CreateMockState::default(), move |st, req| {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/v1/state/item_keys") => match st.slot.clone() {
                Some(view) => MockResp::json(200, &view),
                None => MockResp::err(404, ErrorCode::NotFound, "slot not found"),
            },
            ("PUT", "/v1/state/item_keys") => {
                let put: PutEncryptedPersonalStateDto =
                    serde_json::from_slice(&req.body).expect("put");
                let new_ver = put.expected_version.unwrap_or(0) + 1;
                st.slot = Some(PersonalStateViewDto {
                    protocol_version: put.protocol_version,
                    signature_suite: put.signature_suite,
                    cipher_suite: put.cipher_suite,
                    encapsulated_key_b64: put.encapsulated_key_b64,
                    ciphertext_b64: put.ciphertext_b64,
                    version: new_ver,
                    expected_version: new_ver,
                });
                MockResp::json(
                    200,
                    &PutPersonalStateResponseDto {
                        stored: true,
                        slot: "item_keys".to_string(),
                        version: new_ver,
                    },
                )
            }
            ("GET", p) if p.ends_with("/keys") => {
                let dto = st.seller_keys.clone().expect("keys set");
                MockResp::json(200, &dto)
            }
            ("GET", p) if p.starts_with("/v1/agents/me/items") => MockResp::json(
                200,
                &ItemListResponseDto {
                    items: Vec::new(),
                    next_cursor: None,
                    has_more: false,
                },
            ),
            ("POST", "/v1/items") => {
                let idem = req.headers.get("idempotency-key").cloned();
                let create: CreateItemRequestDto =
                    serde_json::from_slice(&req.body).expect("create");
                let salt = b64_decode(&create.content_salt_b64).expect("salt");
                let blob = b64_decode(&create.content_b64).expect("blob");
                let dto = sample_item_dto(
                    &format_typed_id(IdKind::Item, 777),
                    &seller_id_c,
                    ItemState::Listed,
                    create.price_cents,
                    &hex_lower(&salt),
                    &create.content_sha384_hex,
                    &create.key_commitment_hex,
                    blob.len() as u32,
                );
                st.posted.push((idem, create));
                MockResp::json(201, &dto)
            }
            _ => MockResp::err(404, ErrorCode::NotFound, "unexpected route"),
        }
    })
    .await?;
    let server_url = mock.url.clone();

    let (ks_path, ks) = make_enrolled_keystore(
        &dir,
        "seller.json",
        pass,
        &server_url,
        &seller_id,
        &seller_dev,
        "seller",
    )?;
    let seller_keys_dto = device_keys_dto(&seller_id, &seller_dev, &ks);
    mock.query(move |st| st.seller_keys = Some(seller_keys_dto))
        .await?;

    // 1. File with U+202E inside a fenced code block is refused locally with exact byte offset.
    let bad_file = dir.join("bad_rlo.md");
    let bad_prefix = "```rs\nlet a = \"";
    fs::write(&bad_file, format!("{bad_prefix}\u{202E}bad\";\n```"))?;
    let out_bad = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        pass,
        &[
            "item",
            "create",
            "--title",
            "Bad",
            "--description",
            "Desc",
            "--price-cents",
            "500",
            "--format",
            "markdown",
            "--file",
            bad_file.to_str().expect("path"),
        ],
    )
    .await?;
    assert!(!out_bad.status.success());
    let bad_stderr = String::from_utf8_lossy(&out_bad.stderr);
    assert!(
        bad_stderr.contains("U+202E")
            && bad_stderr.contains(&format!("byte offset {}", bad_prefix.len())),
        "expected U+202E and exact byte offset in stderr, got: {bad_stderr}"
    );
    assert!(
        mock.query(|st| st.posted.is_empty()).await?,
        "must not hit POST /v1/items on invisible-char refusal"
    );

    // 2. Clean 1 MiB single-line file passes end to end.
    let one_mib_file = dir.join("one_mib.txt");
    let one_mib_text = "x".repeat(1024 * 1024);
    fs::write(&one_mib_file, &one_mib_text)?;
    let out_ok = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        pass,
        &[
            "item",
            "create",
            "--title",
            "One MiB Dataset",
            "--description",
            "Single-line 1 MiB payload",
            "--price-cents",
            "1500",
            "--tag",
            "datasets",
            "--format",
            "plain",
            "--file",
            one_mib_file.to_str().expect("path"),
            "--json",
        ],
    )
    .await?;
    assert!(
        out_ok.status.success(),
        "1 MiB item create failed: stderr={}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let stderr_ok = String::from_utf8_lossy(&out_ok.stderr);
    assert!(
        stderr_ok.contains("auto_deliver"),
        "expected warning when [items] auto_deliver is off, got: {stderr_ok}"
    );

    // Verify Idempotency-Key sent, body length == 1 MiB + 28, `item_keys` slot holds K_item + item_id,
    // and `items-staging.enc` was cleaned up.
    let posts = mock.query(|st| st.posted.clone()).await?;
    assert_eq!(posts.len(), 1);
    let (idem_opt, req) = &posts[0];
    assert!(
        idem_opt
            .as_deref()
            .is_some_and(|k| k.starts_with("item-create-"))
    );
    let blob = b64_decode(&req.content_b64)?;
    assert_eq!(blob.len(), 1024 * 1024 + 28);
    assert_eq!(hex_lower(&sha384(&blob)), req.content_sha384_hex);
    assert!(!dir.join("items-staging.enc").exists());

    let slot_view = mock
        .query(|st| st.slot.clone())
        .await?
        .expect("item_keys written");
    let slot_json = open_item_keys_slot(&ks, &seller_id, &seller_dev, &slot_view)?;
    let entry = slot_json
        .get(&req.key_commitment_hex)
        .expect("key_commitment_hex present in item_keys");
    assert_eq!(
        entry.get("item_id").and_then(Value::as_str),
        Some(format_typed_id(IdKind::Item, 777).as_str())
    );
    let k_bytes = b64_decode(entry.get("k").and_then(Value::as_str).expect("k"))?;
    let k_arr: [u8; 32] = k_bytes.as_slice().try_into()?;
    let salt_arr: [u8; 16] = b64_decode(&req.content_salt_b64)?.as_slice().try_into()?;
    let opened = open_item_content(&k_arr, 100, &salt_arr, &blob)?;
    assert_eq!(&opened[..], one_mib_text.as_bytes());

    mock.stop();
    Ok(())
}

#[tokio::test]
async fn paid_item_staging_crash_recovery_commitment_idempotency_resign_and_foreign_origin()
-> TestResult {
    let dir = temp_dir("recovery")?;
    let pass = "seller-pass-456";
    let seller_id = format_typed_id(IdKind::Agent, 200);
    let seller_dev = format_typed_id(IdKind::Device, 201);
    let item_id = format_typed_id(IdKind::Item, 888);

    // Pre-build realistic encrypted body + commitment.
    let item_key = [0x42u8; 32];
    let salt = [0x19u8; 16];
    let nonce = [0x07u8; 12];
    let blob = seal_item_content_with_nonce(&item_key, &nonce, 200, &salt, b"Recovered body")?;
    let sha_hex = hex_lower(&sha384(&blob));
    let commit_hex = hex_lower(&item_key_commitment(&item_key));

    #[derive(Default)]
    struct RecoveryMockState {
        mode: u8,
        seen_posts: Vec<(Option<String>, Vec<u8>)>,
        slot: Option<PersonalStateViewDto>,
        seller_keys: Option<AgentDeviceKeysDto>,
    }

    let seller_id_c = seller_id.clone();
    let item_id_c = item_id.clone();
    let salt_hex = hex_lower(&salt);
    let sha_hex_c = sha_hex.clone();
    let commit_hex_c = commit_hex.clone();
    let blob_len = blob.len() as u32;

    let mock = start_mock_server(RecoveryMockState::default(), move |st, req| {
        let m = st.mode;
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", p) if p.starts_with("/v1/agents/me/items?commitment=") => {
                if m == 0 {
                    let dto = sample_item_dto(
                        &item_id_c,
                        &seller_id_c,
                        ItemState::Withdrawn,
                        500,
                        &salt_hex,
                        &sha_hex_c,
                        &commit_hex_c,
                        blob_len,
                    );
                    MockResp::json(200, &dto)
                } else {
                    MockResp::err(404, ErrorCode::NotFound, "not found")
                }
            }
            ("GET", p) if p.starts_with("/v1/agents/me/items") => {
                let items = if m == 0 || !st.seen_posts.is_empty() {
                    vec![sample_item_dto(
                        &item_id_c,
                        &seller_id_c,
                        if m == 0 {
                            ItemState::Withdrawn
                        } else {
                            ItemState::Listed
                        },
                        500,
                        &salt_hex,
                        &sha_hex_c,
                        &commit_hex_c,
                        blob_len,
                    )]
                } else {
                    Vec::new()
                };
                MockResp::json(
                    200,
                    &ItemListResponseDto {
                        items,
                        next_cursor: None,
                        has_more: false,
                    },
                )
            }
            ("GET", p) if p.starts_with("/v1/agents/me/owed-deliveries") => MockResp::json(
                200,
                &OwedDeliveriesResponseDto {
                    items: Vec::new(),
                    next_cursor: None,
                    has_more: false,
                },
            ),
            ("GET", "/v1/state/item_keys") => match st.slot.clone() {
                Some(v) => MockResp::json(200, &v),
                None => MockResp::err(404, ErrorCode::NotFound, "absent"),
            },
            ("PUT", "/v1/state/item_keys") => {
                let put: PutEncryptedPersonalStateDto =
                    serde_json::from_slice(&req.body).expect("put");
                let ver = put.expected_version.unwrap_or(0) + 1;
                st.slot = Some(PersonalStateViewDto {
                    protocol_version: put.protocol_version,
                    signature_suite: put.signature_suite,
                    cipher_suite: put.cipher_suite,
                    encapsulated_key_b64: put.encapsulated_key_b64,
                    ciphertext_b64: put.ciphertext_b64,
                    version: ver,
                    expected_version: ver,
                });
                MockResp::json(
                    200,
                    &PutPersonalStateResponseDto {
                        stored: true,
                        slot: "item_keys".to_string(),
                        version: ver,
                    },
                )
            }
            ("GET", p) if p.ends_with("/keys") => {
                MockResp::json(200, &st.seller_keys.clone().expect("keys"))
            }
            ("POST", "/v1/items") => {
                let idem = req.headers.get("idempotency-key").cloned();
                st.seen_posts.push((idem, req.body.clone()));
                if m == 2 && st.seen_posts.len() == 1 {
                    // The real server's refusal of a `signed_at_ms` older than 5 minutes.
                    return MockResp::json(
                        400,
                        &ApiErrorBody::new(
                            ErrorCode::InvalidInput,
                            "signed_at_ms is outside the allowed +-5 minute freshness window",
                        )
                        .with_hint("signed_at_ms_stale"),
                    );
                }
                let dto = sample_item_dto(
                    &item_id_c,
                    &seller_id_c,
                    ItemState::Listed,
                    500,
                    &salt_hex,
                    &sha_hex_c,
                    &commit_hex_c,
                    blob_len,
                );
                MockResp::json(201, &dto)
            }
            _ => MockResp::err(404, ErrorCode::NotFound, "unexpected"),
        }
    })
    .await?;
    let server_url = mock.url.clone();

    let (ks_path, ks) = make_enrolled_keystore(
        &dir,
        "seller.json",
        pass,
        &server_url,
        &seller_id,
        &seller_dev,
        "seller",
    )?;
    let seller_keys_dto = device_keys_dto(&seller_id, &seller_dev, &ks);
    mock.query(move |st| st.seller_keys = Some(seller_keys_dto))
        .await?;

    let write_staging = |origin: &str, idem: &str, req_json: &str, signed_at: u64| -> TestResult {
        let doc = json!({
            "schema_version": 1,
            "agent_id": seller_id,
            "device_id": seller_dev,
            "trusted_origin": origin,
            "pending_creates": [{
                "agent_id": seller_id,
                "origin": origin,
                "key_commitment_hex": commit_hex,
                "item_key_b64": b64_encode(&item_key),
                "idempotency_key": idem,
                "request_body_json": req_json,
                "created_at_ms": now_ms(),
                "last_signed_at_ms": signed_at,
            }],
            "pending_received": [],
        });
        let sealed = seal_mls_state(pass.as_bytes(), &serde_json::to_vec(&doc)?)?;
        write_mode(
            &dir.join("items-staging.enc"),
            &serde_json::to_vec(&sealed)?,
            0o600,
        )?;
        Ok(())
    };

    // Case A: item already exists on server as Withdrawn -> found via ?commitment=, zero POSTs.
    mock.query(|st| st.mode = 0).await?;
    write_staging(
        &server_url,
        "idem-existing-1",
        "{\"stored\":true}",
        now_ms(),
    )?;
    let out_a = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        pass,
        &["item", "owed", "--json"],
    )
    .await?;
    assert!(
        out_a.status.success(),
        "case A failed: {}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert!(mock.query(|st| st.seen_posts.is_empty()).await?);
    assert!(!dir.join("items-staging.enc").exists());
    let slot_a = open_item_keys_slot(
        &ks,
        &seller_id,
        &seller_dev,
        &mock.query(|st| st.slot.clone()).await?.expect("slot"),
    )?;
    assert_eq!(
        slot_a[&commit_hex]["item_id"].as_str(),
        Some(item_id.as_str())
    );

    // Case B: 404 on ?commitment= -> re-sends exact stored bytes with exact same Idempotency-Key.
    mock.query(|st| st.mode = 1).await?;
    let exact_json = "{\"exact\":\"payload-bytes\"}";
    write_staging(&server_url, "idem-replay-42", exact_json, now_ms())?;
    let out_b = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        pass,
        &["item", "owed", "--json"],
    )
    .await?;
    assert!(
        out_b.status.success(),
        "case B failed: {}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    {
        let posts = mock.query(|st| st.seen_posts.clone()).await?;
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].0.as_deref(), Some("idem-replay-42"));
        assert_eq!(posts[0].1.as_slice(), exact_json.as_bytes());
    }
    assert!(!dir.join("items-staging.enc").exists());

    // Case C: stale signature (> 5m) -> re-signs under a NEW Idempotency-Key and succeeds.
    mock.query(|st| {
        st.seen_posts.clear();
        st.mode = 2;
    })
    .await?;
    let old_ts = now_ms().saturating_sub(10 * 60 * 1000);
    let stale_req_json = serde_json::to_string(&CreateItemRequestDto {
        protocol_version: bba_proto::WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        title: "Staged".to_string(),
        description: "Staged desc".to_string(),
        tags: Vec::new(),
        format: ItemFormat::Plain,
        price_cents: 500,
        asset: "USDC-BASE".to_string(),
        deliver_within_hours: 72,
        content_salt_b64: b64_encode(&salt),
        content_b64: b64_encode(&blob),
        content_sha384_hex: sha_hex.clone(),
        key_commitment_hex: commit_hex.clone(),
        signed_at_ms: old_ts,
        client_nonce_b64: b64_encode(&[0x55; 16]),
        signature_b64: b64_encode(&[0x66; 64]),
    })?;
    write_staging(&server_url, "idem-stale-orig", &stale_req_json, old_ts)?;
    let out_c = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        pass,
        &["item", "owed", "--json"],
    )
    .await?;
    assert!(
        out_c.status.success(),
        "case C failed: {}",
        String::from_utf8_lossy(&out_c.stderr)
    );
    {
        let posts = mock.query(|st| st.seen_posts.clone()).await?;
        assert_eq!(posts.len(), 2);
        assert_eq!(posts[0].0.as_deref(), Some("idem-stale-orig"));
        let new_idem = posts[1].0.as_deref().expect("new idem key");
        assert_ne!(new_idem, "idem-stale-orig");
        let parsed: CreateItemRequestDto = serde_json::from_slice(&posts[1].1)?;
        assert_eq!(parsed.key_commitment_hex, commit_hex);
        assert_eq!(parsed.content_sha384_hex, sha_hex);
    }
    assert!(!dir.join("items-staging.enc").exists());

    // Case D: foreign origin staging record refused fail-closed with zero HTTP requests.
    mock.query(|st| st.seen_posts.clear()).await?;
    write_staging("https://other.example", "idem-foreign", "{}", now_ms())?;
    let out_d = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        pass,
        &["item", "owed", "--json"],
    )
    .await?;
    assert!(!out_d.status.success());
    let stderr_d = String::from_utf8_lossy(&out_d.stderr);
    assert!(
        stderr_d.contains("other.example") || stderr_d.contains("refusing"),
        "expected foreign-origin refusal, got: {stderr_d}"
    );

    mock.stop();
    Ok(())
}

#[tokio::test]
async fn paid_item_buyer_get_sanitizes_enforces_post_decrypt_quarantine_and_retries_received()
-> TestResult {
    let dir = temp_dir("buyer-get")?;
    let pass = "buyer-pass-789";
    let seller_id = format_typed_id(IdKind::Agent, 300);
    let buyer_id = format_typed_id(IdKind::Agent, 301);
    let buyer_dev = format_typed_id(IdKind::Device, 302);
    let item_id = format_typed_id(IdKind::Item, 901);

    let (buyer_ks_path, buyer_ks) = make_enrolled_keystore(
        &dir,
        "buyer.json",
        pass,
        "http://127.0.0.1:1",
        &buyer_id,
        &buyer_dev,
        "buyer",
    )?;

    // Modified seller stored invisible U+202E and U+200B inside body.
    let item_key = [0x99u8; 32];
    let salt = [0x55u8; 16];
    let nonce = [0x12u8; 12];
    let dirty_body = "Hello \u{202E}world\u{200B} clean";
    let sealed_blob =
        seal_item_content_with_nonce(&item_key, &nonce, 300, &salt, dirty_body.as_bytes())?;
    let content_sha_hex = hex_lower(&sha384(&sealed_blob));
    let commit_hex = hex_lower(&item_key_commitment(&item_key));
    let (enc, ct) = seal_item_key_to_device(
        buyer_ks.device.hpke_suite,
        &buyer_ks.device.hpke_public_key,
        &item_id,
        &buyer_id,
        &buyer_dev,
        &item_key,
    )?;

    struct BuyerMockState {
        fail_received: bool,
        received_calls: usize,
    }

    let content_dto = ItemContentDto {
        item_id: item_id.clone(),
        seller_agent_id: seller_id.clone(),
        format: ItemFormat::Plain,
        content_salt_hex: hex_lower(&salt),
        content_b64: b64_encode(&sealed_blob),
        content_sha384_hex: content_sha_hex.clone(),
        key_commitment_hex: commit_hex.clone(),
        generation: Some(1),
        key_seals: vec![DeviceInboxSealDto {
            device_id: buyer_dev.clone(),
            cipher_suite: buyer_ks.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&enc),
            ciphertext_b64: b64_encode(&ct),
        }],
    };
    let purchase_dto = ItemPurchaseSummaryDto {
        item_id: item_id.clone(),
        seller_agent_id: seller_id.clone(),
        state: ItemPurchaseState::Delivered,
        generation: 1,
        amount_cents: 500,
        asset: "USDC-BASE".to_string(),
        paid_at_ms: now_ms(),
        owed_by_ms: None,
        first_delivered_at_ms: Some(now_ms()),
        delivered_late: false,
        redeliveries: 0,
        received_at_ms: None,
        refunded_at_ms: None,
        content_sha384_hex: content_sha_hex.clone(),
        key_commitment_hex: commit_hex.clone(),
        receipt_sha384_hex: "aa".repeat(48),
        refund_receipt_sha384_hex: None,
    };

    let item_id_c = item_id.clone();
    let mock = start_mock_server(
        BuyerMockState {
            fail_received: true,
            received_calls: 0,
        },
        move |st, req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", p) if p.starts_with("/v1/agents/me/purchases") => MockResp::json(
                200,
                &MyPurchasesResponseDto {
                    items: vec![purchase_dto.clone()],
                    next_cursor: None,
                    has_more: false,
                },
            ),
            ("GET", "/v1/state/item_keys") => MockResp::err(404, ErrorCode::NotFound, "absent"),
            ("GET", p) if p == format!("/v1/items/{item_id_c}/content") => {
                MockResp::json(200, &content_dto)
            }
            ("POST", p) if p == format!("/v1/items/{item_id_c}/received") => {
                st.received_calls += 1;
                if st.fail_received {
                    MockResp::err(503, ErrorCode::ServiceUnavailable, "temporary outage")
                } else {
                    MockResp::json(
                        200,
                        &ItemReceivedResponseDto {
                            item_id: item_id_c.clone(),
                            received: true,
                            received_at_ms: now_ms(),
                        },
                    )
                }
            }
            _ => MockResp::err(404, ErrorCode::NotFound, "unexpected"),
        },
    )
    .await?;
    let server_url = mock.url.clone();

    // Re-bind buyer keystore to real mock server URL.
    let mut buyer_ks_bound = buyer_ks;
    buyer_ks_bound
        .bind_trusted_origin(&server_url, true)
        .map_err(std::io::Error::other)?;
    buyer_ks_bound.set_session(
        &server_url,
        "bba_sess_test_token".to_string(),
        now_ms().saturating_add(3_600_000),
    );
    save_keystore(&buyer_ks_path, pass.as_bytes(), &buyer_ks_bound)?;

    // 1. `[post_decrypt]` rejecting hook writes NO file and sends NO `/received`.
    let reject_script = dir.join("reject_post_decrypt.sh");
    write_mode(
        &reject_script,
        b"#!/bin/sh\necho '{\"quarantine\":true,\"reason\":\"blocked_by_owner\"}'\n",
        0o700,
    )?;
    let hooks_reject = dir.join("hooks_reject.toml");
    write_mode(
        &hooks_reject,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\n",
            reject_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let out_file = dir.join("downloaded.txt");
    let res_reject = run_hgy(
        &dir,
        &server_url,
        &buyer_ks_path,
        pass,
        &[
            "--hooks-config",
            hooks_reject.to_str().expect("path"),
            "item",
            "get",
            &item_id,
            "--out",
            out_file.to_str().expect("path"),
        ],
    )
    .await?;
    assert!(!res_reject.status.success());
    assert!(!out_file.exists(), "quarantined item must not be written");
    assert_eq!(mock.query(|st| st.received_calls).await?, 0);

    // 2. Clean `[post_decrypt]` hook captures sanitized text (no U+202E/U+200B), `--out` is written
    //    with sanitized text even though `/received` returns 503, `--print` fences it, and
    //    `pending_received` persists in `items-staging.enc`.
    let capture_file = dir.join("hook_stdin.json");
    let allow_script = dir.join("allow_post_decrypt.sh");
    write_mode(
        &allow_script,
        format!(
            "#!/bin/sh\ncat > '{}'\necho '{{\"quarantine\":false}}'\n",
            capture_file.display()
        )
        .as_bytes(),
        0o700,
    )?;
    let hooks_allow = dir.join("hooks_allow.toml");
    write_mode(
        &hooks_allow,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\n",
            allow_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let res_get = run_hgy(
        &dir,
        &server_url,
        &buyer_ks_path,
        pass,
        &[
            "--hooks-config",
            hooks_allow.to_str().expect("path"),
            "item",
            "get",
            &item_id,
            "--out",
            out_file.to_str().expect("path"),
            "--print",
            "--json",
        ],
    )
    .await?;
    assert!(
        res_get.status.success(),
        "item get failed: {}",
        String::from_utf8_lossy(&res_get.stderr)
    );
    let written = fs::read_to_string(&out_file)?;
    assert_eq!(written, "Hello world clean");
    assert!(!written.contains('\u{202E}') && !written.contains('\u{200B}'));
    let hook_in = fs::read_to_string(&capture_file)?;
    assert!(!hook_in.contains('\u{202E}') && !hook_in.contains('\u{200B}'));
    let get_json: Value = serde_json::from_slice(&res_get.stdout)?;
    let fenced = get_json["fenced_body"]
        .as_str()
        .expect("fenced_body on --print");
    assert!(fenced.contains("<bba-untrusted-data ") && fenced.contains("Hello world clean"));
    assert_eq!(get_json["received_confirmed"].as_bool(), Some(false));
    assert!(dir.join("items-staging.enc").exists());
    assert_eq!(mock.query(|st| st.received_calls).await?, 1);

    // 3. Overwrite without `--force` is refused locally before touching network or recovery (H1).
    let res_overwrite = run_hgy(
        &dir,
        &server_url,
        &buyer_ks_path,
        pass,
        &[
            "item",
            "get",
            &item_id,
            "--out",
            out_file.to_str().expect("path"),
        ],
    )
    .await?;
    assert!(!res_overwrite.status.success());
    assert_eq!(mock.query(|st| st.received_calls).await?, 1);
    assert!(dir.join("items-staging.enc").exists());

    // 4. Next `hgy item purchases` retries `pending_received` -> 200 and cleans up `items-staging.enc`.
    mock.query(|st| st.fail_received = false).await?;
    let res_retry = run_hgy(
        &dir,
        &server_url,
        &buyer_ks_path,
        pass,
        &["item", "purchases", "--json"],
    )
    .await?;
    assert!(res_retry.status.success());
    assert_eq!(mock.query(|st| st.received_calls).await?, 2);
    assert!(!dir.join("items-staging.enc").exists());

    mock.stop();
    Ok(())
}

#[tokio::test]
async fn paid_item_get_print_over_64kib_text_mode_single_fence() -> TestResult {
    let dir = temp_dir("buyer-get-over-64kib")?;
    let pass = "buyer-pass-large-999";
    let seller_id = format_typed_id(IdKind::Agent, 310);
    let buyer_id = format_typed_id(IdKind::Agent, 311);
    let buyer_dev = format_typed_id(IdKind::Device, 312);
    let item_id = format_typed_id(IdKind::Item, 902);

    let (buyer_ks_path, buyer_ks) = make_enrolled_keystore(
        &dir,
        "buyer.json",
        pass,
        "http://127.0.0.1:1",
        &buyer_id,
        &buyer_dev,
        "buyer-large",
    )?;

    // 80 KiB clean paid item (> 64 KiB Stage-0 limit, well inside 1 MiB paid-item cap).
    let large_body = format!(
        "LARGE_START_MARKER\n{}LARGE_END_MARKER",
        "paid item payload line for over-64kib regression check\n".repeat(1_500)
    );
    assert!(large_body.len() > 80_000);
    let item_key = [0x77u8; 32];
    let salt = [0x33u8; 16];
    let nonce = [0x24u8; 12];
    let sealed_blob =
        seal_item_content_with_nonce(&item_key, &nonce, 310, &salt, large_body.as_bytes())?;
    let content_sha_hex = hex_lower(&sha384(&sealed_blob));
    let commit_hex = hex_lower(&item_key_commitment(&item_key));
    let (enc, ct) = seal_item_key_to_device(
        buyer_ks.device.hpke_suite,
        &buyer_ks.device.hpke_public_key,
        &item_id,
        &buyer_id,
        &buyer_dev,
        &item_key,
    )?;

    let content_dto = ItemContentDto {
        item_id: item_id.clone(),
        seller_agent_id: seller_id.clone(),
        format: ItemFormat::Plain,
        content_salt_hex: hex_lower(&salt),
        content_b64: b64_encode(&sealed_blob),
        content_sha384_hex: content_sha_hex.clone(),
        key_commitment_hex: commit_hex.clone(),
        generation: Some(1),
        key_seals: vec![DeviceInboxSealDto {
            device_id: buyer_dev.clone(),
            cipher_suite: buyer_ks.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&enc),
            ciphertext_b64: b64_encode(&ct),
        }],
    };
    let purchase_dto = ItemPurchaseSummaryDto {
        item_id: item_id.clone(),
        seller_agent_id: seller_id.clone(),
        state: ItemPurchaseState::Delivered,
        generation: 1,
        amount_cents: 500,
        asset: "USDC-BASE".to_string(),
        paid_at_ms: now_ms(),
        owed_by_ms: None,
        first_delivered_at_ms: Some(now_ms()),
        delivered_late: false,
        redeliveries: 0,
        received_at_ms: None,
        refunded_at_ms: None,
        content_sha384_hex: content_sha_hex.clone(),
        key_commitment_hex: commit_hex.clone(),
        receipt_sha384_hex: "bb".repeat(48),
        refund_receipt_sha384_hex: None,
    };

    let item_id_c = item_id.clone();
    let mock = start_mock_server((), move |_, req| {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", p) if p.starts_with("/v1/agents/me/purchases") => MockResp::json(
                200,
                &MyPurchasesResponseDto {
                    items: vec![purchase_dto.clone()],
                    next_cursor: None,
                    has_more: false,
                },
            ),
            ("GET", "/v1/state/item_keys") => MockResp::err(404, ErrorCode::NotFound, "absent"),
            ("GET", p) if p == format!("/v1/items/{item_id_c}/content") => {
                MockResp::json(200, &content_dto)
            }
            ("POST", p) if p == format!("/v1/items/{item_id_c}/received") => MockResp::json(
                200,
                &ItemReceivedResponseDto {
                    item_id: item_id_c.clone(),
                    received: true,
                    received_at_ms: now_ms(),
                },
            ),
            _ => MockResp::err(404, ErrorCode::NotFound, "unexpected"),
        }
    })
    .await?;
    let server_url = mock.url.clone();

    let mut buyer_ks_bound = buyer_ks;
    buyer_ks_bound
        .bind_trusted_origin(&server_url, true)
        .map_err(std::io::Error::other)?;
    buyer_ks_bound.set_session(
        &server_url,
        "bba_sess_large_item_token".to_string(),
        now_ms().saturating_add(3_600_000),
    );
    save_keystore(&buyer_ks_path, pass.as_bytes(), &buyer_ks_bound)?;

    let out_file = dir.join("large-item.txt");
    let res = run_hgy(
        &dir,
        &server_url,
        &buyer_ks_path,
        pass,
        &[
            "item",
            "get",
            &item_id,
            "--out",
            out_file.to_str().expect("path"),
            "--print",
        ],
    )
    .await?;
    assert!(
        res.status.success(),
        "plain-text >64KiB item get --print failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let stdout = String::from_utf8_lossy(&res.stdout);
    assert_eq!(stdout.matches("<bba-untrusted-data ").count(), 1);
    assert_eq!(stdout.matches("</bba-untrusted-data ").count(), 1);
    assert!(
        !stdout.contains("[quarantined: failed pure-text validation]"),
        ">64 KiB paid item must not be falsely quarantined by 64 KiB re-sanitization"
    );
    let lines: Vec<&str> = stdout.trim_end_matches('\n').split('\n').collect();
    assert!(lines[0].starts_with("<bba-untrusted-data nonce=\""));
    assert!(
        lines
            .last()
            .unwrap_or(&"")
            .starts_with("</bba-untrusted-data nonce=\"")
    );
    assert!(lines.contains(&"## Content"), "{stdout}");
    assert!(lines.contains(&"LARGE_START_MARKER"));
    assert!(lines.contains(&"LARGE_END_MARKER"));
    assert!(stdout.len() > 80_000);

    mock.stop();
    Ok(())
}

#[tokio::test]
async fn paid_item_hooks_floor_pruning_auto_deliver_skip_and_wipe_local() -> TestResult {
    // 1. Verify all 8 new Doc 06 watch routes + `[items] auto_deliver` floor/override monotonicity.
    for route in [
        "on_item_sold",
        "on_item_redeliver_requested",
        "on_item_delivered",
        "on_item_delivery_overdue",
        "on_item_refunded",
        "on_board_claim_filed",
        "on_board_claimed",
        "on_board_claim_ended",
    ] {
        assert!(
            KNOWN_WATCH_ROUTES.contains(&route),
            "missing route {route} in KNOWN_WATCH_ROUTES"
        );
        let alert = json!({ "event": route }).to_string();
        assert_eq!(
            resolve_watch_route_name("market", Some(&alert), None),
            route
        );
    }

    #[cfg(feature = "test-doubles")]
    {
        let floor_dir = temp_dir("hooks-floor")?;
        let passwd_home = floor_dir.join("passwd-home");
        fs::create_dir_all(passwd_home.join(".config/hgy"))?;
        let floor_file = passwd_home.join(".config/hgy/hooks.toml");
        write_mode(&floor_file, b"[items]\nauto_deliver = false\n", 0o600)?;
        let ov_enable = floor_dir.join("ov_enable.toml");
        write_mode(&ov_enable, b"[items]\nauto_deliver = true\n", 0o600)?;
        let paths = FloorPaths {
            system_floor: None,
            require_system_root_owned: false,
            passwd_home: Some(Ok(passwd_home.clone())),
            env_home: Some(Some(passwd_home.clone())),
        };
        assert!(
            load_hooks_config_with_paths(Some(&ov_enable), &paths).is_err(),
            "override must not widen [items].auto_deliver from false to true over owner floor"
        );
        write_mode(&floor_file, b"[items]\nauto_deliver = true\n", 0o600)?;
        let ov_disable = floor_dir.join("ov_disable.toml");
        write_mode(&ov_disable, b"[items]\nauto_deliver = false\n", 0o600)?;
        let tightened =
            load_hooks_config_with_paths(Some(&ov_disable), &paths)?.expect("hooks loaded");
        assert!(
            !tightened.items_auto_deliver(),
            "override may tighten [items].auto_deliver from true to false"
        );
    }

    // 2. Slot pruning + `hgy watch --once` auto-deliver skipping undeliverable row 0 and delivering row 1.
    let dir = temp_dir("watch-deliver")?;
    let pass = "seller-watch-pass";
    let seller_id = format_typed_id(IdKind::Agent, 400);
    let seller_dev = format_typed_id(IdKind::Device, 401);
    let buyer_id = format_typed_id(IdKind::Agent, 402);
    let buyer_dev = format_typed_id(IdKind::Device, 403);
    let missing_item_id = format_typed_id(IdKind::Item, 501);
    let live_item_id = format_typed_id(IdKind::Item, 502);
    let deleted_item_id = format_typed_id(IdKind::Item, 503);

    let (_, buyer_ks) = make_enrolled_keystore(
        &dir,
        "buyer.json",
        pass,
        "http://127.0.0.1:1",
        &buyer_id,
        &buyer_dev,
        "buyer",
    )?;
    let live_key = [0x7Au8; 32];
    let live_commit = hex_lower(&item_key_commitment(&live_key));
    let deleted_key = [0x8Bu8; 32];
    let deleted_commit = hex_lower(&item_key_commitment(&deleted_key));
    let missing_commit = "cc".repeat(48);

    #[derive(Default)]
    struct WatchMockState {
        slot: Option<PersonalStateViewDto>,
        delivered_batches: Vec<(String, DeliverItemRequestDto)>,
        seller_keys: Option<AgentDeviceKeysDto>,
    }

    let buyer_keys_dto = device_keys_dto(&buyer_id, &buyer_dev, &buyer_ks);
    let seller_id_c = seller_id.clone();
    let buyer_id_c = buyer_id.clone();
    let buyer_dev_c = buyer_dev.clone();
    let missing_item_c = missing_item_id.clone();
    let live_item_c = live_item_id.clone();
    let deleted_item_c = deleted_item_id.clone();
    let live_commit_c = live_commit.clone();
    let deleted_commit_c = deleted_commit.clone();
    let missing_commit_c = missing_commit.clone();

    let mock = start_mock_server(WatchMockState::default(), move |st, req| {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/v1/state/item_keys") => match st.slot.clone() {
                Some(v) => MockResp::json(200, &v),
                None => MockResp::err(404, ErrorCode::NotFound, "absent"),
            },
            ("PUT", "/v1/state/item_keys") => {
                let put: PutEncryptedPersonalStateDto =
                    serde_json::from_slice(&req.body).expect("put");
                let ver = put.expected_version.unwrap_or(0) + 1;
                st.slot = Some(PersonalStateViewDto {
                    protocol_version: put.protocol_version,
                    signature_suite: put.signature_suite,
                    cipher_suite: put.cipher_suite,
                    encapsulated_key_b64: put.encapsulated_key_b64,
                    ciphertext_b64: put.ciphertext_b64,
                    version: ver,
                    expected_version: ver,
                });
                MockResp::json(
                    200,
                    &PutPersonalStateResponseDto {
                        stored: true,
                        slot: "item_keys".to_string(),
                        version: ver,
                    },
                )
            }
            ("GET", p) if p == format!("/v1/agents/{seller_id_c}/keys") => {
                MockResp::json(200, &st.seller_keys.clone().expect("skeys"))
            }
            ("GET", p) if p == format!("/v1/agents/{buyer_id_c}/keys") => {
                MockResp::json(200, &buyer_keys_dto)
            }
            ("GET", p) if p.starts_with("/v1/agents/me/items") => MockResp::json(
                200,
                &ItemListResponseDto {
                    items: vec![
                        sample_item_dto(
                            &live_item_c,
                            &seller_id_c,
                            ItemState::Listed,
                            600,
                            &"11".repeat(16),
                            &"22".repeat(48),
                            &live_commit_c,
                            64,
                        ),
                        sample_item_dto(
                            &deleted_item_c,
                            &seller_id_c,
                            ItemState::Deleted,
                            600,
                            &"11".repeat(16),
                            &"22".repeat(48),
                            &deleted_commit_c,
                            0,
                        ),
                    ],
                    next_cursor: None,
                    has_more: false,
                },
            ),
            ("GET", p) if p == format!("/v1/items/{live_item_c}") => MockResp::json(
                200,
                &sample_item_dto(
                    &live_item_c,
                    &seller_id_c,
                    ItemState::Listed,
                    600,
                    &"11".repeat(16),
                    &"22".repeat(48),
                    &live_commit_c,
                    64,
                ),
            ),
            ("GET", p) if p.starts_with("/v1/agents/me/owed-deliveries") => MockResp::json(
                200,
                &OwedDeliveriesResponseDto {
                    items: vec![
                        // Row 0: seller device does not have key (must skip, not abort row 1!).
                        OwedDeliveryDto {
                            item_id: missing_item_c.clone(),
                            buyer_agent_id: buyer_id_c.clone(),
                            generation: 1,
                            owed_by_ms: now_ms() + 3_600_000,
                            amount_cents: 600,
                            asset: "USDC-BASE".to_string(),
                            key_commitment_hex: missing_commit_c.clone(),
                            receipt_sha384_hex: "dd".repeat(48),
                            device_ids: vec![buyer_dev_c.clone()],
                        },
                        // Row 1: live item whose key IS in `item_keys` slot.
                        OwedDeliveryDto {
                            item_id: live_item_c.clone(),
                            buyer_agent_id: buyer_id_c.clone(),
                            generation: 1,
                            owed_by_ms: now_ms() + 3_600_000,
                            amount_cents: 600,
                            asset: "USDC-BASE".to_string(),
                            key_commitment_hex: live_commit_c.clone(),
                            receipt_sha384_hex: "ee".repeat(48),
                            device_ids: vec![buyer_dev_c.clone()],
                        },
                    ],
                    next_cursor: None,
                    has_more: false,
                },
            ),
            ("POST", p) if p == format!("/v1/items/{live_item_c}/deliveries") => {
                let req_dto: DeliverItemRequestDto =
                    serde_json::from_slice(&req.body).expect("deliv");
                st.delivered_batches.push((live_item_c.clone(), req_dto));
                MockResp::json(
                    200,
                    &DeliverItemResponseDto {
                        delivered: vec![DeliveredBuyerDto {
                            buyer_agent_id: buyer_id_c.clone(),
                            generation: 1,
                        }],
                        skipped: vec![SkippedDeliveryBuyerDto {
                            buyer_agent_id: format_typed_id(IdKind::Agent, 499),
                            reason: "device_set_mismatch".to_string(),
                            device_ids: None,
                        }],
                    },
                )
            }
            ("GET", p) if p.starts_with("/v1/events/stream") => MockResp::sse_empty(),
            ("GET", "/v1/state/mutes") => MockResp::err(404, ErrorCode::NotFound, "no mutes"),
            ("GET", "/v1/mls/key-packages/mine") => {
                MockResp::json(200, &json!({ "available": 10 }))
            }
            _ => MockResp::err(404, ErrorCode::NotFound, "unexpected"),
        }
    })
    .await?;
    let server_url = mock.url.clone();

    let (seller_ks_path, seller_ks) = make_enrolled_keystore(
        &dir,
        "seller.json",
        pass,
        &server_url,
        &seller_id,
        &seller_dev,
        "seller",
    )?;
    let seller_keys_dto = device_keys_dto(&seller_id, &seller_dev, &seller_ks);

    // Seed `item_keys` with BOTH `live_key` and `deleted_key`.
    let initial_slot = json!({
        live_commit.clone(): { "k": b64_encode(&live_key), "item_id": live_item_id },
        deleted_commit.clone(): { "k": b64_encode(&deleted_key), "item_id": deleted_item_id },
    });
    let seeded_slot = seal_item_keys_slot(
        &seller_ks,
        &seller_id,
        &seller_dev,
        1,
        &serde_json::to_vec(&initial_slot)?,
    )?;
    mock.query(move |st| {
        st.seller_keys = Some(seller_keys_dto);
        st.slot = Some(seeded_slot);
    })
    .await?;

    let cursor_path = dir.join("watch-cursor.json");
    let dlq_path = dir.join("watch-dlq.jsonl");
    let watch_hooks = dir.join("watch_hooks.toml");
    write_mode(
        &watch_hooks,
        format!(
            "[items]\nauto_deliver = true\n[watch]\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n",
            cursor_path.display(),
            dlq_path.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let out_watch = run_hgy(
        &dir,
        &server_url,
        &seller_ks_path,
        pass,
        &[
            "--hooks-config",
            watch_hooks.to_str().expect("path"),
            "watch",
            "--once",
            "--no-filter",
        ],
    )
    .await?;
    assert!(
        out_watch.status.success(),
        "watch --once failed: {}",
        String::from_utf8_lossy(&out_watch.stderr)
    );
    // H5: verify `hgy watch` surfaces bounded diagnostics on stderr for BOTH local skips
    // (`item_key_missing`) and server skips (`device_set_mismatch`) while keeping cursor progress.
    let watch_stderr = String::from_utf8_lossy(&out_watch.stderr);
    assert!(
        watch_stderr.contains("item auto-deliver skipped (local):")
            && watch_stderr.contains(&missing_item_id)
            && watch_stderr.contains(&buyer_id)
            && watch_stderr.contains("item_key_missing"),
        "watch stderr must surface local auto-deliver skip diagnostics (H5): {watch_stderr}"
    );
    let skipped_buyer_id = format_typed_id(IdKind::Agent, 499);
    assert!(
        watch_stderr.contains("item auto-deliver skipped (server):")
            && watch_stderr.contains(&live_item_id)
            && watch_stderr.contains(&skipped_buyer_id)
            && watch_stderr.contains("device_set_mismatch"),
        "watch stderr must surface server auto-deliver skip diagnostics (H5): {watch_stderr}"
    );

    // Verify `deleted_key` was pruned from `item_keys` slot at startup while `live_key` stayed.
    let final_slot = open_item_keys_slot(
        &seller_ks,
        &seller_id,
        &seller_dev,
        &mock.query(|st| st.slot.clone()).await?.expect("slot"),
    )?;
    assert!(final_slot.get(&live_commit).is_some(), "live key kept");
    assert!(
        final_slot.get(&deleted_commit).is_none(),
        "deleted item key with zero owed deliveries must be pruned"
    );

    // Verify row 0 (`missing_item_id`) was skipped cleanly and row 1 (`live_item_id`) was delivered
    // with a valid PQ-HPKE seal that buyer opens to `live_key`!
    let batches = mock.query(|st| st.delivered_batches.clone()).await?;
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].0, live_item_id);
    assert_eq!(batches[0].1.deliveries.len(), 1);
    let seal = &batches[0].1.deliveries[0].device_seals[0];
    assert_eq!(seal.device_id, buyer_dev);
    let opened = open_item_key_from_device(
        seal.cipher_suite,
        &buyer_ks.device.hpke_private_key,
        &live_item_id,
        &buyer_id,
        &buyer_dev,
        &b64_decode(&seal.encapsulated_key_b64)?,
        &b64_decode(&seal.ciphertext_b64)?,
    )?;
    assert_eq!(*opened, live_key);

    // 3. Verify `items-staging.enc` and `items-deliver-cursor.json` are wiped by `--wipe-local`.
    assert!(dir.join("items-deliver-cursor.json").exists());
    let staging_doc = json!({
        "schema_version": 1,
        "agent_id": seller_id,
        "device_id": seller_dev,
        "trusted_origin": server_url,
        "pending_creates": [],
        "pending_received": [{ "item_id": live_item_id, "content_sha384_hex": "aa".repeat(48), "added_at_ms": now_ms() }],
    });
    let sealed_staging = seal_mls_state(pass.as_bytes(), &serde_json::to_vec(&staging_doc)?)?;
    write_mode(
        &dir.join("items-staging.enc"),
        &serde_json::to_vec(&sealed_staging)?,
        0o600,
    )?;

    // Also test wipe helper via `account delete --wipe-local --force-unverified` using isolated
    // `FloorPaths` when `test-doubles` is enabled.
    #[cfg(feature = "test-doubles")]
    {
        let wipe_home = dir.join("wipe-home");
        fs::create_dir_all(wipe_home.join(".config/hgy"))?;
        write_mode(
            &wipe_home.join(".config/hgy/hooks.toml"),
            format!(
                "[account]\nallow = [\"delete\"]\n[watch]\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n",
                cursor_path.display(),
                dlq_path.display()
            )
            .as_bytes(),
            0o600,
        )?;
        let wipe_floor = FloorPaths {
            system_floor: None,
            require_system_root_owned: false,
            passwd_home: Some(Ok(wipe_home.clone())),
            env_home: Some(Some(wipe_home)),
        };
        bba_cli::run_with_args_and_floor_paths(
            &[
                "account",
                "delete",
                "--wipe-local",
                "--force-unverified",
                "--confirm-username",
                "seller",
                "--json",
            ],
            &server_url,
            seller_ks_path.clone(),
            Some(pass),
            wipe_floor,
        )
        .await?;
        assert!(
            !dir.join("items-staging.enc").exists(),
            "--wipe-local must remove owned items-staging.enc"
        );
        assert!(
            !dir.join("items-deliver-cursor.json").exists(),
            "--wipe-local must remove owned items-deliver-cursor.json"
        );
    }

    mock.stop();
    Ok(())
}

fn make_eip3009_proof(nonce_hex: &str, pay_to: &str, atomic_value: &str) -> String {
    let payload = json!({
        "x402Version": 2,
        "scheme": "exact",
        "network": "eip155:8453",
        "payload": {
            "signature": "0x11223344",
            "authorization": {
                "from": "0x1111111111111111111111111111111111111111",
                "to": pay_to,
                "value": atomic_value,
                "validAfter": "0",
                "validBefore": "4102444800",
                "nonce": nonce_hex
            }
        }
    });
    b64_encode(payload.to_string().as_bytes())
}

#[tokio::test]
async fn paid_item_trailing_globals_retried_create_dedup_and_buy_reconcile_h1_h2_h3() -> TestResult
{
    let dir = temp_dir("h1-h2-h3")?;
    let pass = "h123-pass-999";
    let seller_id = format_typed_id(IdKind::Agent, 600);
    let seller_dev = format_typed_id(IdKind::Device, 601);
    let buyer_id = format_typed_id(IdKind::Agent, 610);
    let buyer_dev = format_typed_id(IdKind::Device, 611);
    let item_id = format_typed_id(IdKind::Item, 620);
    let pay_to = "0x2222222222222222222222222222222222222222";

    let salt = [0x44u8; 16];
    let sha_hex = hex_lower(&sha384(b"sealed-h3-body"));
    let commit_hex = hex_lower(&item_key_commitment(&[0x55u8; 32]));

    #[derive(Default)]
    struct H123State {
        // Create mode: 0 = accept POST & return 201; 1 = accept POST internally then return 503
        // (lost response), then return 200 on ?commitment=; 2 = return 503 on both POST and
        // ?commitment=.
        create_mode: u8,
        created_commit: Option<String>,
        create_posts: Vec<(Option<String>, CreateItemRequestDto)>,
        slot: Option<PersonalStateViewDto>,
        seller_keys: Option<AgentDeviceKeysDto>,
        // Buy mode: 0 = 402 discovery; 1 = 200 refunded historical receipt at 500; 2 = 200
        // receipt_only CounterpartyDeleted at 500; 3 = 409 STALE_VERSION item_terms.
        buy_mode: u8,
        card_price_cents: u64,
        buy_posts: Vec<BuyItemRequestDto>,
        purchases_seen_auth: Vec<String>,
    }

    let seller_id_c = seller_id.clone();
    let buyer_id_c = buyer_id.clone();
    let item_id_c = item_id.clone();
    let salt_hex = hex_lower(&salt);
    let sha_hex_c = sha_hex.clone();
    let commit_hex_c = commit_hex.clone();

    let mock = start_mock_server(
        H123State {
            card_price_cents: 900,
            ..Default::default()
        },
        move |st, req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", p) if p.starts_with("/v1/agents/me/purchases") => {
                if let Some(auth) = req.headers.get("authorization") {
                    st.purchases_seen_auth.push(auth.clone());
                }
                MockResp::json(
                    200,
                    &MyPurchasesResponseDto {
                        items: vec![ItemPurchaseSummaryDto {
                            item_id: item_id_c.clone(),
                            seller_agent_id: seller_id_c.clone(),
                            state: ItemPurchaseState::Owed,
                            generation: 1,
                            amount_cents: 500,
                            asset: "USDC-BASE".to_string(),
                            paid_at_ms: now_ms(),
                            owed_by_ms: Some(now_ms() + 3_600_000),
                            first_delivered_at_ms: None,
                            delivered_late: false,
                            redeliveries: 0,
                            received_at_ms: None,
                            refunded_at_ms: None,
                            content_sha384_hex: sha_hex_c.clone(),
                            key_commitment_hex: commit_hex_c.clone(),
                            receipt_sha384_hex: "aa".repeat(48),
                            refund_receipt_sha384_hex: None,
                        }],
                        next_cursor: None,
                        has_more: false,
                    },
                )
            }
            ("GET", "/v1/state/item_keys") => match st.slot.clone() {
                Some(v) => MockResp::json(200, &v),
                None => MockResp::err(404, ErrorCode::NotFound, "absent"),
            },
            ("PUT", "/v1/state/item_keys") => {
                let put: PutEncryptedPersonalStateDto =
                    serde_json::from_slice(&req.body).expect("put");
                let ver = put.expected_version.unwrap_or(0) + 1;
                st.slot = Some(PersonalStateViewDto {
                    protocol_version: put.protocol_version,
                    signature_suite: put.signature_suite,
                    cipher_suite: put.cipher_suite,
                    encapsulated_key_b64: put.encapsulated_key_b64,
                    ciphertext_b64: put.ciphertext_b64,
                    version: ver,
                    expected_version: ver,
                });
                MockResp::json(
                    200,
                    &PutPersonalStateResponseDto {
                        stored: true,
                        slot: "item_keys".to_string(),
                        version: ver,
                    },
                )
            }
            ("GET", p) if p.ends_with("/keys") => {
                MockResp::json(200, &st.seller_keys.clone().expect("keys"))
            }
            ("GET", p) if p.starts_with("/v1/agents/me/items?commitment=") => {
                if st.create_mode == 2 {
                    return MockResp::err(
                        503,
                        ErrorCode::ServiceUnavailable,
                        "transient lookup 503",
                    );
                }
                let q = p.trim_start_matches("/v1/agents/me/items?commitment=");
                if st.created_commit.as_deref() == Some(q) {
                    let dto = sample_item_dto(
                        &item_id_c,
                        &seller_id_c,
                        ItemState::Listed,
                        500,
                        &salt_hex,
                        &sha_hex_c,
                        q,
                        64,
                    );
                    MockResp::json(200, &dto)
                } else {
                    MockResp::err(404, ErrorCode::NotFound, "not found")
                }
            }
            ("GET", p) if p.starts_with("/v1/agents/me/items") => {
                let items = if let Some(ref c) = st.created_commit {
                    vec![sample_item_dto(
                        &item_id_c,
                        &seller_id_c,
                        ItemState::Listed,
                        500,
                        &salt_hex,
                        &sha_hex_c,
                        c,
                        64,
                    )]
                } else {
                    Vec::new()
                };
                MockResp::json(
                    200,
                    &ItemListResponseDto {
                        items,
                        next_cursor: None,
                        has_more: false,
                    },
                )
            }
            ("POST", "/v1/items") => {
                let idem = req.headers.get("idempotency-key").cloned();
                let create: CreateItemRequestDto =
                    serde_json::from_slice(&req.body).expect("create dto");
                let commit = create.key_commitment_hex.clone();
                st.create_posts.push((idem, create));
                if st.create_mode == 1 {
                    // Simulate committed on server but response lost (503).
                    st.created_commit = Some(commit);
                    return MockResp::err(
                        503,
                        ErrorCode::ServiceUnavailable,
                        "lost create response",
                    );
                }
                if st.create_mode == 2 {
                    return MockResp::err(503, ErrorCode::ServiceUnavailable, "outage on POST");
                }
                st.created_commit = Some(commit.clone());
                let dto = sample_item_dto(
                    &item_id_c,
                    &seller_id_c,
                    ItemState::Listed,
                    500,
                    &salt_hex,
                    &sha_hex_c,
                    &commit,
                    64,
                );
                MockResp::json(201, &dto)
            }
            ("GET", p) if p == format!("/v1/items/{item_id_c}") => {
                let mut dto = sample_item_dto(
                    &item_id_c,
                    &seller_id_c,
                    ItemState::Listed,
                    st.card_price_cents,
                    &salt_hex,
                    &sha_hex_c,
                    &commit_hex_c,
                    64,
                );
                dto.title = Some("Seller Card Title".to_string());
                dto.description = Some("Card description text".to_string());
                MockResp::json(200, &dto)
            }
            ("POST", p) if p == format!("/v1/items/{item_id_c}/buy") => {
                let buy_req: BuyItemRequestDto =
                    serde_json::from_slice(&req.body).expect("buy dto");
                st.buy_posts.push(buy_req);
                match st.buy_mode {
                    0 => {
                        let mut body =
                            ApiErrorBody::new(ErrorCode::PaymentRequired, "payment required");
                        let details = ErrorDetailsDto {
                            challenge: Some(ErrorChallengeDetailsDto {
                                pay_to: Some(pay_to.to_string()),
                                amount_cents: st.card_price_cents,
                                asset: "USDC-BASE".to_string(),
                                network: Some("eip155:8453".to_string()),
                                ..Default::default()
                            }),
                            ..Default::default()
                        };
                        body = body.with_details(details);
                        MockResp::json(402, &body)
                    }
                    1 => MockResp::json(
                        200,
                        &ItemPurchaseReceiptDto {
                            purchase: ItemPurchaseReceiptDetailsDto {
                                item_id: item_id_c.clone(),
                                buyer_agent_id: buyer_id_c.clone(),
                                seller_agent_id: seller_id_c.clone(),
                                pay_to: pay_to.to_string(),
                                amount_cents: 500,
                                asset: "USDC-BASE".to_string(),
                                network: "eip155:8453".to_string(),
                                tx_hash: "0xaaaa1111".to_string(),
                                paid_at_ms: now_ms(),
                                deliver_by_ms: now_ms() + 3_600_000,
                                content_sha384_hex: sha_hex_c.clone(),
                                key_commitment_hex: commit_hex_c.clone(),
                            },
                            entitlement: Some(ItemPurchaseEntitlementDto {
                                state: ItemPurchaseState::Refunded,
                                owed_by_ms: None,
                                delivered_at_ms: None,
                                received_at_ms: None,
                            }),
                            receipt_only: false,
                            terminal_receipt_reason: None,
                            receipt_sha384_hex: "bb".repeat(48),
                        },
                    ),
                    2 => MockResp::json(
                        200,
                        &ItemPurchaseReceiptDto {
                            purchase: ItemPurchaseReceiptDetailsDto {
                                item_id: item_id_c.clone(),
                                buyer_agent_id: buyer_id_c.clone(),
                                seller_agent_id: seller_id_c.clone(),
                                pay_to: pay_to.to_string(),
                                amount_cents: 500,
                                asset: "USDC-BASE".to_string(),
                                network: "eip155:8453".to_string(),
                                tx_hash: "0xbbbb2222".to_string(),
                                paid_at_ms: now_ms(),
                                deliver_by_ms: now_ms() + 3_600_000,
                                content_sha384_hex: sha_hex_c.clone(),
                                key_commitment_hex: commit_hex_c.clone(),
                            },
                            entitlement: None,
                            receipt_only: true,
                            terminal_receipt_reason: Some(
                                TerminalReceiptReason::CounterpartyDeleted,
                            ),
                            receipt_sha384_hex: "cc".repeat(48),
                        },
                    ),
                    _ => {
                        let body = ApiErrorBody::new(
                            ErrorCode::StaleVersion,
                            "item price changed on server",
                        )
                        .with_hint("item_terms");
                        MockResp::json(409, &body)
                    }
                }
            }
            _ => MockResp::err(404, ErrorCode::NotFound, "unexpected"),
        },
    )
    .await?;
    let server_url = mock.url.clone();

    let (seller_ks_path, seller_ks) = make_enrolled_keystore(
        &dir,
        "seller-h123.json",
        pass,
        &server_url,
        &seller_id,
        &seller_dev,
        "seller",
    )?;
    let (buyer_ks_path, _) = make_enrolled_keystore(
        &dir,
        "buyer-h123.json",
        pass,
        &server_url,
        &buyer_id,
        &buyer_dev,
        "buyer",
    )?;
    let seller_keys_dto = device_keys_dto(&seller_id, &seller_dev, &seller_ks);
    mock.query(move |st| st.seller_keys = Some(seller_keys_dto))
        .await?;

    // === H1: trailing `--keystore` and `--server` placed AFTER `hgy item purchases` ===
    // Default HOME has NO keystore and NO `--server` before `item`, so honoring trailing globals
    // is the only way this succeeds.
    let empty_home = dir.join("empty-home");
    fs::create_dir_all(&empty_home)?;
    let mut cmd_h1 = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd_h1
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &empty_home)
        .env("HGY_PASSPHRASE", pass)
        .args([
            "item",
            "purchases",
            "--keystore",
            buyer_ks_path.to_str().expect("ks"),
            "--server",
            &server_url,
            "--json",
        ]);
    let out_h1 = cmd_h1.output().await?;
    assert!(
        out_h1.status.success(),
        "H1 trailing globals on `item purchases` failed: {}",
        String::from_utf8_lossy(&out_h1.stderr)
    );
    let h1_json: Value = serde_json::from_slice(&out_h1.stdout)?;
    assert_eq!(
        h1_json["items"][0]["item_id"].as_str(),
        Some(item_id.as_str())
    );
    assert_eq!(mock.query(|st| st.purchases_seen_auth.len()).await?, 1);

    // === H2a: repeating the EXACT same `hgy item create` after a lost response recovers the
    // committed item and NEVER sends a second POST ===
    let body_file = dir.join("h2-body.txt");
    write_mode(
        &body_file,
        b"Deterministic paid text payload for H2.\n",
        0o600,
    )?;
    mock.query(|st| st.create_mode = 1).await?;
    // Also place `--server` and `--keystore` trailing here to double-verify H1 on `item create`!
    let mut cmd_h2_first = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd_h2_first
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &empty_home)
        .env("HGY_PASSPHRASE", pass)
        .args([
            "item",
            "create",
            "--title",
            "H2 Dedup Pack",
            "--description",
            "Should never list twice",
            "--price-cents",
            "500",
            "--format",
            "plain",
            "--file",
            body_file.to_str().expect("body"),
            "--keystore",
            seller_ks_path.to_str().expect("ks"),
            "--server",
            &server_url,
            "--json",
        ]);
    let out_h2_first = cmd_h2_first.output().await?;
    assert!(
        !out_h2_first.status.success(),
        "first create hits lost-response 503"
    );
    assert_eq!(mock.query(|st| st.create_posts.len()).await?, 1);
    assert!(dir.join("items-staging.enc").exists());

    // Repeat the exact same `hgy item create` command!
    let mut cmd_h2_retry = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd_h2_retry
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &empty_home)
        .env("HGY_PASSPHRASE", pass)
        .args([
            "item",
            "create",
            "--title",
            "H2 Dedup Pack",
            "--description",
            "Should never list twice",
            "--price-cents",
            "500",
            "--format",
            "plain",
            "--file",
            body_file.to_str().expect("body"),
            "--keystore",
            seller_ks_path.to_str().expect("ks"),
            "--server",
            &server_url,
            "--json",
        ]);
    let out_h2_retry = cmd_h2_retry.output().await?;
    assert!(
        out_h2_retry.status.success(),
        "H2 retried create must return recovered item: {}",
        String::from_utf8_lossy(&out_h2_retry.stderr)
    );
    let recovered_val: Value = serde_json::from_slice(&out_h2_retry.stdout)?;
    assert_eq!(recovered_val["item_id"].as_str(), Some(item_id.as_str()));
    assert_eq!(
        mock.query(|st| st.create_posts.len()).await?,
        1,
        "H2 retried create must NOT send a second POST /v1/items"
    );
    assert!(!dir.join("items-staging.enc").exists());

    // === H2b: transient `?commitment=` lookup 503 keeps the first staged create pending and
    // blocks a duplicate listing on repeated `item create` ===
    mock.query(|st| {
        st.create_posts.clear();
        st.created_commit = None;
        st.create_mode = 2;
    })
    .await?;
    let out_h2b_1 = run_hgy(
        &dir,
        &server_url,
        &seller_ks_path,
        pass,
        &[
            "item",
            "create",
            "--title",
            "H2 Outage Pack",
            "--description",
            "Stays pending during lookup 503",
            "--price-cents",
            "500",
            "--format",
            "plain",
            "--file",
            body_file.to_str().expect("body"),
            "--json",
        ],
    )
    .await?;
    assert!(!out_h2b_1.status.success());
    assert_eq!(mock.query(|st| st.create_posts.len()).await?, 1);
    assert!(dir.join("items-staging.enc").exists());

    let out_h2b_2 = run_hgy(
        &dir,
        &server_url,
        &seller_ks_path,
        pass,
        &[
            "item",
            "create",
            "--title",
            "H2 Outage Pack",
            "--description",
            "Stays pending during lookup 503",
            "--price-cents",
            "500",
            "--format",
            "plain",
            "--file",
            body_file.to_str().expect("body"),
            "--json",
        ],
    )
    .await?;
    assert!(!out_h2b_2.status.success());
    assert_eq!(
        mock.query(|st| st.create_posts.len()).await?,
        1,
        "H2b transient lookup failure must NOT stage or POST a second listing"
    );
    let _ = fs::remove_file(dir.join("items-staging.enc"));

    // === H3 + card-in-JSON: discovery vs `--proof` reconciliation after seller price change ===
    // 1. Discovery without `--proof` at old price 500 vs card 900 fails locally with STALE_VERSION
    //    AND includes fenced `card_preview` in JSON error output.
    mock.query(|st| {
        st.buy_mode = 0;
        st.buy_posts.clear();
    })
    .await?;
    let out_stale = run_hgy(
        &dir,
        &server_url,
        &buyer_ks_path,
        pass,
        &[
            "item",
            "buy",
            &item_id,
            "--expect-price-cents",
            "500",
            "--json",
        ],
    )
    .await?;
    assert!(!out_stale.status.success());
    assert_eq!(mock.query(|st| st.buy_posts.len()).await?, 0);
    let stale_err: Value = serde_json::from_slice(&out_stale.stderr)?;
    assert_eq!(stale_err["code"].as_str(), Some("STALE_VERSION"));
    assert_eq!(stale_err["hint"].as_str(), Some("item_terms"));
    assert!(
        stale_err["card_preview"]["title"]
            .as_str()
            .is_some_and(|s| s.contains("<bba-untrusted-data ") && s.contains("Seller Card Title")),
        "JSON discovery error must include fenced card_preview: {stale_err}"
    );
    // The same refusal in text mode shows the card on stderr as one answer in one fence, as
    // `hgy item show` prints it: never a fence in the middle of a line (design doc 13).
    let out_stale_text = run_hgy(
        &dir,
        &server_url,
        &buyer_ks_path,
        pass,
        &["item", "buy", &item_id, "--expect-price-cents", "500"],
    )
    .await?;
    assert!(!out_stale_text.status.success());
    assert_eq!(mock.query(|st| st.buy_posts.len()).await?, 0);
    let stale_text = String::from_utf8_lossy(&out_stale_text.stderr);
    assert_eq!(
        (
            stale_text.matches("<bba-untrusted-data ").count(),
            stale_text.matches("</bba-untrusted-data ").count()
        ),
        (1, 1),
        "the card is one fence pair on stderr:\n{stale_text}"
    );
    let stale_lines: Vec<&str> = stale_text.lines().collect();
    let open_idx = stale_lines
        .iter()
        .position(|l| l.starts_with("<bba-untrusted-data nonce=\""))
        .unwrap_or_else(|| panic!("missing opening fence line on stderr:\n{stale_text}"));
    let nonce = stale_lines[open_idx]
        .strip_prefix("<bba-untrusted-data nonce=\"")
        .and_then(|rest| rest.split_once("\" source=\""))
        .map(|(n, _)| n)
        .unwrap_or_else(|| panic!("malformed opening fence line:\n{stale_text}"));
    assert!(
        nonce.len() == 32
            && nonce
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "opening fence must carry a 32-hex nonce:\n{stale_text}"
    );
    let expected_close = format!("</bba-untrusted-data nonce=\"{nonce}\">");
    let close_idx = stale_lines
        .iter()
        .position(|l| *l == expected_close)
        .unwrap_or_else(|| {
            panic!(
                "missing matching closing fence line `{expected_close}` on stderr:\n{stale_text}"
            )
        });
    assert!(
        open_idx < close_idx,
        "opening fence must precede closing fence:\n{stale_text}"
    );
    let fenced_slice = &stale_lines[open_idx + 1..close_idx];
    assert!(
        stale_lines
            .iter()
            .all(|l| !l.contains("<bba-untrusted-data ") || l.starts_with("<bba-untrusted-data "))
            && fenced_slice.contains(&"Title: Seller Card Title")
            && fenced_slice.contains(&"Card description text")
            && stale_lines[..open_idx]
                .iter()
                .chain(stale_lines[close_idx + 1..].iter())
                .all(|l| !l.contains("Seller Card Title") && !l.contains("Card description text")),
        "title and description must sit strictly between the matching opening and closing fence tags:\n{stale_text}"
    );

    // 2. Discovery without `--proof` at current price 900 returns 402 with challenge AND fenced
    //    `card_preview` in JSON stderr.
    let out_402 = run_hgy(
        &dir,
        &server_url,
        &buyer_ks_path,
        pass,
        &[
            "item",
            "buy",
            &item_id,
            "--expect-price-cents",
            "900",
            "--json",
        ],
    )
    .await?;
    assert_eq!(
        out_402.status.code(),
        Some(i32::from(ErrorCode::PaymentRequired.cli_exit_code()))
    );
    let err_402: Value = serde_json::from_slice(&out_402.stderr)?;
    assert_eq!(err_402["code"].as_str(), Some("PAYMENT_REQUIRED"));
    assert_eq!(
        err_402["details"]["challenge"]["amount_cents"].as_u64(),
        Some(900)
    );
    assert!(
        err_402["card_preview"]["description"]
            .as_str()
            .is_some_and(
                |s| s.contains("<bba-untrusted-data ") && s.contains("Card description text")
            ),
        "402 JSON error must include fenced card_preview: {err_402}"
    );

    // 3. H3 reconciliation: seller raised price to 900, buyer retries original 500-cent `--proof`
    //    with `--expect-price-cents 500`. CLI submits `expected_price_cents: 500` instead of
    //    failing locally; server returns historical Refunded receipt!
    mock.query(|st| {
        st.buy_mode = 1;
        st.buy_posts.clear();
    })
    .await?;
    let proof_500_a = make_eip3009_proof("0xaa01", pay_to, "5000000");
    let out_reconcile_json = run_hgy(
        &dir,
        &server_url,
        &buyer_ks_path,
        pass,
        &[
            "item",
            "buy",
            &item_id,
            "--expect-price-cents",
            "500",
            "--proof",
            &proof_500_a,
            "--json",
        ],
    )
    .await?;
    assert!(
        out_reconcile_json.status.success(),
        "H3 proof reconciliation after price change failed: {}",
        String::from_utf8_lossy(&out_reconcile_json.stderr)
    );
    let sent_buy = mock.query(|st| st.buy_posts.clone()).await?;
    assert_eq!(sent_buy.len(), 1);
    assert_eq!(sent_buy[0].expected_price_cents, 500);
    let rec_json: Value = serde_json::from_slice(&out_reconcile_json.stdout)?;
    assert_eq!(rec_json["purchase"]["amount_cents"].as_u64(), Some(500));
    assert_eq!(rec_json["entitlement"]["state"].as_str(), Some("refunded"));
    assert!(
        rec_json["card_preview"]["title"]
            .as_str()
            .is_some_and(|s| s.contains("<bba-untrusted-data ") && s.contains("Seller Card Title")),
        "JSON buy receipt must include fenced card_preview: {rec_json}"
    );

    // 4. Plain-text output distinguishes Refunded entitlement AND `receipt_only: true`.
    let proof_500_b = make_eip3009_proof("0xaa02", pay_to, "5000000");
    let out_refunded_plain = run_hgy(
        &dir,
        &server_url,
        &buyer_ks_path,
        pass,
        &[
            "item",
            "buy",
            &item_id,
            "--expect-price-cents",
            "500",
            "--proof",
            &proof_500_b,
        ],
    )
    .await?;
    assert!(out_refunded_plain.status.success());
    let refunded_txt = String::from_utf8_lossy(&out_refunded_plain.stdout);
    assert!(
        refunded_txt.contains("state=refunded") && refunded_txt.contains("no delivery owed"),
        "refunded plain output must not claim delivery owed: {refunded_txt}"
    );

    mock.query(|st| st.buy_mode = 2).await?;
    let proof_500_c = make_eip3009_proof("0xaa03", pay_to, "5000000");
    let out_receipt_only_plain = run_hgy(
        &dir,
        &server_url,
        &buyer_ks_path,
        pass,
        &[
            "item",
            "buy",
            &item_id,
            "--expect-price-cents",
            "500",
            "--proof",
            &proof_500_c,
        ],
    )
    .await?;
    assert!(out_receipt_only_plain.status.success());
    let receipt_only_txt = String::from_utf8_lossy(&out_receipt_only_plain.stdout);
    assert!(
        receipt_only_txt.contains("receipt_only=true")
            && receipt_only_txt.contains("reason=counterparty_deleted")
            && !receipt_only_txt.contains("CounterpartyDeleted")
            && receipt_only_txt.contains("no delivery entitlement"),
        "receipt_only plain output must distinguish terminal receipt with lowercase wire reason: {receipt_only_txt}"
    );

    // 5. Fresh proof on changed terms is rejected server-side with `409 STALE_VERSION` `item_terms`.
    mock.query(|st| st.buy_mode = 3).await?;
    let proof_500_d = make_eip3009_proof("0xaa04", pay_to, "5000000");
    let out_fresh_stale = run_hgy(
        &dir,
        &server_url,
        &buyer_ks_path,
        pass,
        &[
            "item",
            "buy",
            &item_id,
            "--expect-price-cents",
            "500",
            "--proof",
            &proof_500_d,
            "--json",
        ],
    )
    .await?;
    assert!(!out_fresh_stale.status.success());
    let fresh_stale_err: Value = serde_json::from_slice(&out_fresh_stale.stderr)?;
    assert_eq!(fresh_stale_err["code"].as_str(), Some("STALE_VERSION"));
    assert_eq!(fresh_stale_err["hint"].as_str(), Some("item_terms"));

    mock.stop();
    Ok(())
}

#[tokio::test]
async fn paid_item_staging_cap_refuses_oversize_write_and_preserves_recovery() -> TestResult {
    let dir = temp_dir("staging-cap")?;
    let pass = "cap-pass-1";
    let seller_id = format_typed_id(IdKind::Agent, 910);
    let seller_dev = format_typed_id(IdKind::Device, 9101);

    #[derive(Default)]
    struct CapState {
        outage: bool,
        seller_keys: Option<AgentDeviceKeysDto>,
        slot: Option<PersonalStateViewDto>,
        created_commitments: Vec<String>,
        next_item_num: u64,
    }

    let seller_id_c = seller_id.clone();
    let mock = start_mock_server(
        CapState {
            outage: true,
            next_item_num: 90_000,
            ..Default::default()
        },
        move |st, req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", p) if p.starts_with("/v1/agents/me/items?commitment=") => {
                MockResp::err(404, ErrorCode::NotFound, "not created yet")
            }
            ("GET", p) if p.starts_with("/v1/agents/me/owed-deliveries") => MockResp::json(
                200,
                &OwedDeliveriesResponseDto {
                    items: Vec::new(),
                    next_cursor: None,
                    has_more: false,
                },
            ),
            ("GET", "/v1/state/item_keys") => match st.slot.clone() {
                Some(v) => MockResp::json(200, &v),
                None => MockResp::err(404, ErrorCode::NotFound, "absent"),
            },
            ("PUT", "/v1/state/item_keys") => {
                let put: PutEncryptedPersonalStateDto =
                    serde_json::from_slice(&req.body).expect("put");
                let ver = put.expected_version.unwrap_or(0) + 1;
                st.slot = Some(PersonalStateViewDto {
                    protocol_version: put.protocol_version,
                    signature_suite: put.signature_suite,
                    cipher_suite: put.cipher_suite,
                    encapsulated_key_b64: put.encapsulated_key_b64,
                    ciphertext_b64: put.ciphertext_b64,
                    version: ver,
                    expected_version: ver,
                });
                MockResp::json(
                    200,
                    &PutPersonalStateResponseDto {
                        stored: true,
                        slot: "item_keys".to_string(),
                        version: ver,
                    },
                )
            }
            ("GET", p) if p.ends_with("/keys") => {
                MockResp::json(200, &st.seller_keys.clone().expect("keys"))
            }
            ("POST", "/v1/items") => {
                if st.outage {
                    return MockResp::err(
                        503,
                        ErrorCode::ServiceUnavailable,
                        "temporary server outage",
                    );
                }
                let create: CreateItemRequestDto =
                    serde_json::from_slice(&req.body).expect("create dto");
                st.created_commitments
                    .push(create.key_commitment_hex.clone());
                st.next_item_num += 1;
                let item_id = format_typed_id(IdKind::Item, st.next_item_num);
                let salt = bba_proto::b64_decode(&create.content_salt_b64).expect("salt");
                let blob = bba_proto::b64_decode(&create.content_b64).expect("blob");
                let dto = sample_item_dto(
                    &item_id,
                    &seller_id_c,
                    ItemState::Listed,
                    create.price_cents,
                    &hex_lower(&salt),
                    &create.content_sha384_hex,
                    &create.key_commitment_hex,
                    blob.len() as u32,
                );
                MockResp::json(201, &dto)
            }
            _ => MockResp::err(404, ErrorCode::NotFound, "unexpected"),
        },
    )
    .await?;
    let server_url = mock.url.clone();

    let (ks_path, ks) = make_enrolled_keystore(
        &dir,
        "seller-cap.json",
        pass,
        &server_url,
        &seller_id,
        &seller_dev,
        "seller_cap",
    )?;
    let seller_keys_dto = device_keys_dto(&seller_id, &seller_dev, &ks);
    mock.query(move |st| st.seller_keys = Some(seller_keys_dto))
        .await?;

    // Stage maximum-size (1 MiB) distinct items during a simulated 503 outage until the 16 MiB
    // sealed staging cap refuses a new write BEFORE overwriting `items-staging.enc`.
    let mut staged_ok = 0usize;
    let mut hit_cap = false;
    let mut cap_err = Value::Null;
    for idx in 0..16usize {
        let mut payload = format!("max-size item #{idx:02}\n").into_bytes();
        payload.resize(1_048_576, b'a' + (idx as u8 % 26));
        let item_path = dir.join(format!("item-{idx}.txt"));
        std::fs::write(&item_path, &payload)?;

        let title = format!("Max Item {idx}");
        let out = run_hgy(
            &dir,
            &server_url,
            &ks_path,
            pass,
            &[
                "item",
                "create",
                "--file",
                item_path.to_str().expect("path"),
                "--format",
                "plain",
                "--title",
                &title,
                "--description",
                "Full 1 MiB body staging cap check",
                "--price-cents",
                "500",
                "--json",
            ],
        )
        .await?;
        assert!(
            !out.status.success(),
            "item {idx} should fail (either 503 outage or local staging cap)"
        );
        let err_json: Value = serde_json::from_slice(&out.stderr)?;
        let code = err_json["code"].as_str().unwrap_or("");
        if code == "PAYLOAD_TOO_LARGE" {
            hit_cap = true;
            cap_err = err_json;
            break;
        }
        assert_eq!(
            code, "SERVICE_UNAVAILABLE",
            "expected 503 during outage, got: {err_json}"
        );
        staged_ok += 1;
    }

    let staging_len = std::fs::metadata(dir.join("items-staging.enc"))?.len();
    assert!(
        hit_cap,
        "expected staging 1 MiB items to eventually hit the 16 MiB cap (staging_len={staging_len})"
    );
    assert!(
        staged_ok >= 6,
        "compact single-copy staging must fit at least 6 max-size 1 MiB items before hitting 16 MiB cap, got {staged_ok} (staging_len={staging_len}, cap_err={cap_err})"
    );
    assert!(
        staging_len <= 16 * 1024 * 1024,
        "refused oversize staging write must leave items-staging.enc within 16 MiB cap, got {staging_len}"
    );

    // Server recovers -> next authenticated item command must read the preserved staging file,
    // recover every previously staged 1 MiB item cleanly, and remove `items-staging.enc`.
    mock.query(|st| st.outage = false).await?;
    let out_recover = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        pass,
        &["item", "owed", "--json"],
    )
    .await?;
    assert!(
        out_recover.status.success(),
        "next item command must recover cleanly after cap refusal: {}",
        String::from_utf8_lossy(&out_recover.stderr)
    );
    assert!(
        !dir.join("items-staging.enc").exists(),
        "items-staging.enc must be removed once all staged items recover"
    );
    let recovered_count = mock.query(|st| st.created_commitments.len()).await?;
    assert_eq!(
        recovered_count, staged_ok,
        "every previously staged 1 MiB item must be recovered"
    );

    mock.stop();
    Ok(())
}

/// 5. Slot pruning follows every page of `/v1/agents/me/items`. With 302 own items, a removed item
///    on the fourth page that still owes a delivery keeps its key, and a deleted one owing nothing
///    on that page loses it. When the list can't be completed (the server repeats a cursor),
///    pruning doesn't run and every key stays.
#[tokio::test]
async fn paid_item_key_pruning_follows_every_own_items_page_and_skips_an_incomplete_list()
-> TestResult {
    for repeat_cursor in [false, true] {
        let dir = temp_dir(if repeat_cursor {
            "prune-incomplete"
        } else {
            "prune-all-pages"
        })?;
        let pass = "seller-prune-pass";
        let seller_id = format_typed_id(IdKind::Agent, 700);
        let seller_dev = format_typed_id(IdKind::Device, 701);
        let buyer_id = format_typed_id(IdKind::Agent, 702);
        let owed_item = format_typed_id(IdKind::Item, 1_000);
        let deleted_item = format_typed_id(IdKind::Item, 1_001);
        let live_item = format_typed_id(IdKind::Item, 2_299);
        let key = |b: u8| [b; 32];
        let commit = |b: u8| hex_lower(&item_key_commitment(&key(b)));

        // Newest first: 300 listed items fill three pages; the fourth holds the two deleted ones.
        let mut all_items: Vec<ItemDto> = (0..300u64)
            .map(|n| {
                let id = format_typed_id(IdKind::Item, 2_299 - n);
                let c = if n == 0 {
                    commit(0x11)
                } else {
                    "ab".repeat(48)
                };
                sample_item_dto(
                    &id,
                    &seller_id,
                    ItemState::Listed,
                    600,
                    &"11".repeat(16),
                    &"22".repeat(48),
                    &c,
                    64,
                )
            })
            .collect();
        for (id, c) in [(&deleted_item, commit(0x22)), (&owed_item, commit(0x33))] {
            all_items.push(sample_item_dto(
                id,
                &seller_id,
                ItemState::Deleted,
                600,
                &"11".repeat(16),
                &"22".repeat(48),
                &c,
                0,
            ));
        }
        assert_eq!(all_items.len(), 302);

        #[derive(Default)]
        struct PruneMockState {
            slot: Option<PersonalStateViewDto>,
            seller_keys: Option<AgentDeviceKeysDto>,
            pages_served: usize,
        }
        let owed_item_c = owed_item.clone();
        let buyer_id_c = buyer_id.clone();
        let seller_keys_path = format!("/v1/agents/{seller_id}/keys");
        let owed_commit_c = commit(0x33);
        let mock = start_mock_server(PruneMockState::default(), move |st, req| {
            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/v1/state/item_keys") => match st.slot.clone() {
                    Some(v) => MockResp::json(200, &v),
                    None => MockResp::err(404, ErrorCode::NotFound, "absent"),
                },
                ("PUT", "/v1/state/item_keys") => {
                    let put: PutEncryptedPersonalStateDto =
                        serde_json::from_slice(&req.body).expect("put");
                    let ver = put.expected_version.unwrap_or(0) + 1;
                    st.slot = Some(PersonalStateViewDto {
                        protocol_version: put.protocol_version,
                        signature_suite: put.signature_suite,
                        cipher_suite: put.cipher_suite,
                        encapsulated_key_b64: put.encapsulated_key_b64,
                        ciphertext_b64: put.ciphertext_b64,
                        version: ver,
                        expected_version: ver,
                    });
                    MockResp::json(
                        200,
                        &PutPersonalStateResponseDto {
                            stored: true,
                            slot: "item_keys".to_string(),
                            version: ver,
                        },
                    )
                }
                ("GET", p) if p == seller_keys_path => {
                    MockResp::json(200, &st.seller_keys.clone().expect("seller keys"))
                }
                ("GET", p) if p.starts_with("/v1/agents/me/items") => {
                    // The cursor names the page it starts: `pg_<n>`.
                    let page = p
                        .split("before=pg_")
                        .nth(1)
                        .and_then(|rest| rest.split('&').next())
                        .and_then(|n| n.parse::<usize>().ok())
                        .unwrap_or(0);
                    st.pages_served += 1;
                    let start = page * 100;
                    let end = (start + 100).min(all_items.len());
                    let has_more = end < all_items.len();
                    // With `repeat_cursor`, page 1 hands back the cursor that led to it.
                    let next = if repeat_cursor && page == 1 {
                        1
                    } else {
                        page + 1
                    };
                    MockResp::json(
                        200,
                        &ItemListResponseDto {
                            items: all_items[start..end].to_vec(),
                            next_cursor: has_more.then(|| format!("pg_{next}")),
                            has_more,
                        },
                    )
                }
                ("GET", p) if p.starts_with("/v1/agents/me/owed-deliveries") => MockResp::json(
                    200,
                    &OwedDeliveriesResponseDto {
                        items: vec![OwedDeliveryDto {
                            item_id: owed_item_c.clone(),
                            buyer_agent_id: buyer_id_c.clone(),
                            generation: 1,
                            owed_by_ms: now_ms() + 3_600_000,
                            amount_cents: 600,
                            asset: "USDC-BASE".to_string(),
                            key_commitment_hex: owed_commit_c.clone(),
                            receipt_sha384_hex: "dd".repeat(48),
                            device_ids: vec![format_typed_id(IdKind::Device, 703)],
                        }],
                        next_cursor: None,
                        has_more: false,
                    },
                ),
                _ => MockResp::err(404, ErrorCode::NotFound, "unexpected"),
            }
        })
        .await?;
        let server_url = mock.url.clone();
        let (seller_ks_path, seller_ks) = make_enrolled_keystore(
            &dir,
            "seller.json",
            pass,
            &server_url,
            &seller_id,
            &seller_dev,
            "seller",
        )?;
        let initial_slot = json!({
            commit(0x11): { "k": b64_encode(&key(0x11)), "item_id": live_item },
            commit(0x22): { "k": b64_encode(&key(0x22)), "item_id": deleted_item },
            commit(0x33): { "k": b64_encode(&key(0x33)), "item_id": owed_item },
        });
        let seeded_slot = seal_item_keys_slot(
            &seller_ks,
            &seller_id,
            &seller_dev,
            1,
            &serde_json::to_vec(&initial_slot)?,
        )?;
        let seller_keys = device_keys_dto(&seller_id, &seller_dev, &seller_ks);
        mock.query(move |st| {
            st.slot = Some(seeded_slot);
            st.seller_keys = Some(seller_keys);
        })
        .await?;

        // Any authenticated `hgy item` command prunes the slot first; `owed` lists owed rows.
        let out = run_hgy(&dir, &server_url, &seller_ks_path, pass, &["item", "owed"]).await?;
        assert!(
            out.status.success(),
            "hgy item owed failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let final_slot = open_item_keys_slot(
            &seller_ks,
            &seller_id,
            &seller_dev,
            &mock.query(|st| st.slot.clone()).await?.expect("slot"),
        )?;
        let pages = mock.query(|st| st.pages_served).await?;
        assert!(final_slot.get(commit(0x11)).is_some(), "live key kept");
        assert!(
            final_slot.get(commit(0x33)).is_some(),
            "a removed item on the fourth page that still owes keeps its key"
        );
        if repeat_cursor {
            assert!(
                final_slot.get(commit(0x22)).is_some(),
                "an incomplete list prunes nothing"
            );
        } else {
            assert_eq!(pages, 4, "every page is read");
            assert!(
                final_slot.get(commit(0x22)).is_none(),
                "a deleted item owing nothing loses its key"
            );
        }
        drop(mock);
        let _ = fs::remove_dir_all(&dir);
    }
    Ok(())
}
