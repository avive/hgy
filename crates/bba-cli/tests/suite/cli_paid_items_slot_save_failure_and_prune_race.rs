//! Regression tests for Paid Text Items (`CMY-16`) key-durability fixes (triage #4):
//! 1. Post-create `item_keys` slot-save failure in `exec_item_create` (even when a concurrent
//!    pruner wiped the pre-create slot entry) propagates the error and keeps `items-staging.enc`
//!    with `item_id` recorded instead of silently dropping `K_item`.
//! 2. Recovery (`recover_pending_staging_with_match`) also preserves `items-staging.enc` if its
//!    own `PUT /v1/state/item_keys` fails, and removes `items-staging.enc` only after the slot
//!    save succeeds — with the recovered key decrypting the live item's AES-256-GCM body and zero
//!    duplicate items created.
//! 3. `prune_item_keys_slot` reads `items-staging.enc`, `/v1/agents/me/items`, and
//!    `/v1/agents/me/owed-deliveries` INSIDE its CAS loop so a `409 STALE_VERSION` conflict caused
//!    by a concurrently created live item OR a concurrently staged local item never prunes the
//!    newly added key against stale pre-CAS snapshots.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test assertions"
)]

use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::personal_state::{
    PersonalStateDeviceKey, open_multi_device_personal_state, seal_multi_device_personal_state,
};
use bba_crypto::{
    HpkePrivateKey, ITEM_CONTENT_SALT_BYTES, ITEM_KEY_BYTES, SealedKeystore, item_key_commitment,
    open_item_content, open_mls_state, seal_mls_state,
};
use bba_proto::{
    AgentDeviceKeysDto, ApiErrorBody, CipherSuiteId, CreateItemRequestDto, ErrorCode, IdKind,
    ItemDto, ItemFormat, ItemListResponseDto, ItemSalesCountersDto, ItemState,
    OwedDeliveriesResponseDto, PersonalStateViewDto, PublicDeviceKeyDto,
    PutEncryptedPersonalStateDto, PutPersonalStateResponseDto, WIRE_PROTOCOL_VERSION_V2,
    b64_decode, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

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
    pass: &str,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<(PathBuf, LocalKeystoreState), Box<dyn std::error::Error>> {
    let mut ks = LocalKeystoreState::generate("seller-dev")?;
    ks.agent_id = Some(agent_id.to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id.to_string());
    ks.username = Some("seller_test".to_string());
    ks.bind_trusted_origin(server_url, true)?;
    ks.set_session(
        server_url,
        format!("bba_sess_{}", "b".repeat(64)),
        now_unix_ms().saturating_add(3_600_000),
    );
    let ks_path = dir.join("keystore.enc");
    save_keystore(&ks_path, pass.as_bytes(), &ks)?;
    Ok((ks_path, ks))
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
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    }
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
        writer: None,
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

fn make_item_dto(
    item_id: &str,
    seller_id: &str,
    commitment_hex: &str,
    state: ItemState,
    created_at_ms: u64,
) -> ItemDto {
    ItemDto {
        item_id: item_id.to_string(),
        seller_agent_id: seller_id.to_string(),
        seller_username: Some("seller_test".to_string()),
        title: Some("Paid note".to_string()),
        description: Some("Desc".to_string()),
        tags: Some(vec!["rust".to_string()]),
        format: ItemFormat::Markdown,
        price_cents: 500,
        asset: "USDC-BASE".to_string(),
        deliver_within_hours: 24,
        content_len: 32,
        content_salt_hex: "11".repeat(ITEM_CONTENT_SALT_BYTES),
        content_sha384_hex: "22".repeat(48),
        key_commitment_hex: commitment_hex.to_string(),
        state,
        sales: ItemSalesCountersDto {
            sold: 0,
            delivered_on_time: 0,
            delivered_late: 0,
            overdue: 0,
            refunded: 0,
        },
        version: 1,
        created_at_ms,
        updated_at_ms: created_at_ms,
    }
}

async fn run_hgy(
    dir: &Path,
    server: &str,
    ks_path: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    HgyRun::new(dir)
        .env("XDG_CONFIG_HOME", dir.join("xdg-config"))
        .env("XDG_DATA_HOME", dir.join("xdg-data"))
        .env("XDG_STATE_HOME", dir.join("xdg-state"))
        .env("PATH", "/usr/bin:/bin")
        .server_env(server)
        .keystore_env(ks_path)
        .env("HGY_MLS_STATE", dir.join("mls-state.enc"))
        .passphrase_file_env(pass_file)
        .output(args)
        .await
}

struct MockReq {
    method: String,
    path: String,
    body: Vec<u8>,
}

struct MockResp {
    status: u16,
    body: Vec<u8>,
}

impl MockResp {
    fn json(status: u16, val: &impl serde::Serialize) -> Self {
        Self {
            status,
            body: serde_json::to_vec(val).unwrap_or_default(),
        }
    }

    fn err(status: u16, code: ErrorCode, msg: &str) -> Self {
        Self::json(status, &ApiErrorBody::new(code, msg))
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
                        if let Some((k, v)) = trimmed.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                    let mut body = vec![0u8; content_len];
                    if content_len > 0 && reader.read_exact(&mut body).await.is_err() {
                        continue;
                    }
                    let resp = handler(&mut state, MockReq { method, path, body });
                    let reason = match resp.status {
                        200 => "OK",
                        201 => "Created",
                        404 => "Not Found",
                        409 => "Conflict",
                        503 => "Service Unavailable",
                        _ => "Error",
                    };
                    let head = format!(
                        "HTTP/1.1 {} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp.status,
                        resp.body.len()
                    );
                    let mut stream = reader.into_inner();
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&resp.body).await;
                    let _ = stream.shutdown().await;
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

#[tokio::test]
async fn item_create_and_recovery_keep_staging_until_post_create_slot_save_succeeds() -> TestResult
{
    let dir = temp_dir("slot-save-fail")?;
    let pass = "seller-slot-fail-pass-2026";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let body_text = "# Crash-safe paid text\n\nSecret analysis payload that must survive a transient slot-save outage.\n";
    let body_file = dir.join("paid.md");
    fs::write(&body_file, body_text)?;

    let seller_raw = 940_001u64;
    let seller_id = format_typed_id(IdKind::Agent, seller_raw);
    let seller_dev = format_typed_id(IdKind::Device, 940_002);
    let created_item_id = format_typed_id(IdKind::Item, 940_010);

    struct State {
        seller_id: String,
        seller_dev: String,
        created_item_id: String,
        dev_keys: Option<AgentDeviceKeysDto>,
        ks: Option<LocalKeystoreState>,
        slot: Option<PersonalStateViewDto>,
        fail_slot_put_after_create: bool,
        slot_put_failures_served: usize,
        post_item_count: usize,
        created_item: Option<ItemDto>,
        created_req: Option<CreateItemRequestDto>,
    }

    let srv = start_mock_server(
        State {
            seller_id: seller_id.clone(),
            seller_dev: seller_dev.clone(),
            created_item_id: created_item_id.clone(),
            dev_keys: None,
            ks: None,
            slot: None,
            fail_slot_put_after_create: true,
            slot_put_failures_served: 0,
            post_item_count: 0,
            created_item: None,
            created_req: None,
        },
        |st, req| {
            let path_only = req.path.split('?').next().unwrap_or(&req.path);
            let query = req.path.split_once('?').map(|(_, q)| q).unwrap_or("");
            match (req.method.as_str(), path_only) {
                ("GET", p) if p == format!("/v1/agents/{}/keys", st.seller_id) => {
                    MockResp::json(200, st.dev_keys.as_ref().unwrap())
                }
                ("GET", "/v1/state/item_keys") => match st.slot.clone() {
                    Some(v) => MockResp::json(200, &v),
                    None => MockResp::err(404, ErrorCode::NotFound, "slot absent"),
                },
                ("PUT", "/v1/state/item_keys") => {
                    if st.created_item.is_some() && st.fail_slot_put_after_create {
                        st.slot_put_failures_served += 1;
                        return MockResp::err(
                            503,
                            ErrorCode::ServiceUnavailable,
                            "injected post-create slot write outage",
                        );
                    }
                    let dto: PutEncryptedPersonalStateDto =
                        serde_json::from_slice(&req.body).unwrap();
                    let cur_ver = st.slot.as_ref().map_or(0, |v| v.version);
                    if dto.expected_version != Some(cur_ver) {
                        return MockResp::err(409, ErrorCode::StaleVersion, "stale version");
                    }
                    let new_ver = cur_ver + 1;
                    st.slot = Some(PersonalStateViewDto {
                        protocol_version: dto.protocol_version,
                        signature_suite: dto.signature_suite,
                        cipher_suite: dto.cipher_suite,
                        encapsulated_key_b64: dto.encapsulated_key_b64,
                        ciphertext_b64: dto.ciphertext_b64,
                        version: new_ver,
                        expected_version: new_ver,
                        writer: None,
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
                ("POST", "/v1/items") => {
                    st.post_item_count += 1;
                    let req_dto: CreateItemRequestDto = serde_json::from_slice(&req.body).unwrap();
                    let salt_bytes = b64_decode(&req_dto.content_salt_b64).unwrap();
                    let item = ItemDto {
                        item_id: st.created_item_id.clone(),
                        seller_agent_id: st.seller_id.clone(),
                        seller_username: Some("seller_test".to_string()),
                        title: Some(req_dto.title.clone()),
                        description: Some(req_dto.description.clone()),
                        tags: Some(req_dto.tags.clone()),
                        format: req_dto.format,
                        price_cents: req_dto.price_cents,
                        asset: req_dto.asset.clone(),
                        deliver_within_hours: req_dto.deliver_within_hours,
                        content_len: b64_decode(&req_dto.content_b64).unwrap().len() as u32,
                        content_salt_hex: hex_lower(&salt_bytes),
                        content_sha384_hex: req_dto.content_sha384_hex.clone(),
                        key_commitment_hex: req_dto.key_commitment_hex.clone(),
                        state: ItemState::Listed,
                        sales: ItemSalesCountersDto {
                            sold: 0,
                            delivered_on_time: 0,
                            delivered_late: 0,
                            overdue: 0,
                            refunded: 0,
                        },
                        version: 1,
                        created_at_ms: now_unix_ms(),
                        updated_at_ms: now_unix_ms(),
                    };
                    // Simulate a concurrent device pruning the pre-create slot entry right before
                    // post-create `merge_item_key_into_slot` runs: if `exec_item_create` ignored
                    // the subsequent 503 and deleted `items-staging.enc`, K_item would be lost
                    // forever while the item is live on `/v1/items`.
                    if let Some(ref ks) = st.ks {
                        let cur_ver = st.slot.as_ref().map_or(0, |v| v.version);
                        st.slot = Some(
                            seal_item_keys_slot(
                                ks,
                                &st.seller_id,
                                &st.seller_dev,
                                cur_ver + 1,
                                b"{}",
                            )
                            .unwrap(),
                        );
                    }
                    st.created_item = Some(item.clone());
                    st.created_req = Some(req_dto);
                    MockResp::json(201, &item)
                }
                ("GET", "/v1/agents/me/items") => {
                    if let Some(commit) = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("commitment="))
                    {
                        match st.created_item.as_ref() {
                            Some(item) if item.key_commitment_hex.eq_ignore_ascii_case(commit) => {
                                MockResp::json(200, item)
                            }
                            _ => MockResp::err(404, ErrorCode::NotFound, "no matching item"),
                        }
                    } else {
                        let items = st.created_item.clone().into_iter().collect();
                        MockResp::json(
                            200,
                            &ItemListResponseDto {
                                items,
                                next_cursor: None,
                                has_more: false,
                            },
                        )
                    }
                }
                ("GET", "/v1/agents/me/owed-deliveries") => MockResp::json(
                    200,
                    &OwedDeliveriesResponseDto {
                        items: Vec::new(),
                        next_cursor: None,
                        has_more: false,
                    },
                ),
                _ => MockResp::err(404, ErrorCode::NotFound, &format!("unhandled {}", req.path)),
            }
        },
    )
    .await?;

    let (ks_path, ks) = make_enrolled_keystore(&dir, pass, &srv.url, &seller_id, &seller_dev)?;
    let dev_keys = device_keys_dto(&seller_id, &seller_dev, &ks);
    let ks_clone = ks.clone();
    srv.query(move |st| {
        st.dev_keys = Some(dev_keys);
        st.ks = Some(ks_clone);
    })
    .await?;

    let create_args = [
        "item",
        "create",
        "--title",
        "Crash-safe paid text",
        "--description",
        "Key durability test",
        "--price-cents",
        "500",
        "--format",
        "markdown",
        "--file",
        body_file.to_str().unwrap(),
        "--json",
    ];

    // 1. First `hgy item create`: POST /v1/items succeeds (item is LIVE), concurrent prune empties
    //    `item_keys`, and post-create `PUT /v1/state/item_keys` fails with 503. `hgy` MUST fail
    //    non-zero AND preserve `items-staging.enc` with `item_id` recorded.
    let out1 = run_hgy(&dir, &srv.url, &ks_path, &pass_file, &create_args).await?;
    assert!(
        !out1.status.success(),
        "item create must propagate post-create slot-save failure instead of silently succeeding"
    );
    let staging_path = dir.join("items-staging.enc");
    assert!(
        staging_path.exists(),
        "items-staging.enc must stay on disk when post-create slot save fails"
    );
    let sealed_stage: SealedKeystore = serde_json::from_slice(&fs::read(&staging_path)?)?;
    let plain_stage = open_mls_state(pass.as_bytes(), &sealed_stage)?;
    let stage_json: Value = serde_json::from_slice(&plain_stage)?;
    assert_eq!(stage_json["pending_creates"].as_array().unwrap().len(), 1);
    assert_eq!(
        stage_json["pending_creates"][0]["item_id"],
        Value::String(created_item_id.clone()),
        "staging record should note created item_id on post-create slot failure"
    );
    let (posts_after_1, fail_puts_after_1) = srv
        .query(|st| (st.post_item_count, st.slot_put_failures_served))
        .await?;
    assert_eq!(posts_after_1, 1);
    assert!(
        fail_puts_after_1 >= 1,
        "expected post-create slot PUT failure to be hit"
    );

    // 2. Retry while `PUT /v1/state/item_keys` is STILL returning 503: recovery (`?commitment=`)
    //    finds the live item, attempts the slot save, and MUST ALSO keep `items-staging.enc`
    //    instead of dropping `K_item` on a failed recovery slot save.
    let out2 = run_hgy(&dir, &srv.url, &ks_path, &pass_file, &create_args).await?;
    assert!(
        !out2.status.success(),
        "recovery must also propagate slot-save failure rather than silently dropping K_item"
    );
    assert!(
        staging_path.exists(),
        "items-staging.enc must remain on disk when recovery slot save fails"
    );
    let posts_after_2 = srv.query(|st| st.post_item_count).await?;
    assert_eq!(
        posts_after_2, 1,
        "retried create must match staged commitment and never create a duplicate item"
    );

    // 3. Slot endpoint recovers: re-running the same `hgy item create --json` succeeds, writes
    //    `{ k, item_id }` into `item_keys`, removes `items-staging.enc`, creates zero duplicates,
    //    and the recovered `K_item` decrypts the live AES-256-GCM body verbatim.
    srv.query(|st| {
        st.fail_slot_put_after_create = false;
    })
    .await?;
    let out3 = run_hgy(&dir, &srv.url, &ks_path, &pass_file, &create_args).await?;
    assert!(
        out3.status.success(),
        "recovered item create failed: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    let out3_json: Value = serde_json::from_slice(&out3.stdout)?;
    assert_eq!(out3_json["item_id"], created_item_id);
    assert!(
        !staging_path.exists(),
        "items-staging.enc must be cleaned up once post-create slot save succeeds"
    );
    let (posts_after_3, final_slot, created_req) = srv
        .query(|st| (st.post_item_count, st.slot.clone(), st.created_req.clone()))
        .await?;
    assert_eq!(posts_after_3, 1);
    let req_dto = created_req.expect("created item request");
    let slot_view = final_slot.expect("final item_keys slot");
    let slot_json = open_item_keys_slot(&ks, &seller_id, &seller_dev, &slot_view)?;
    let entry = slot_json
        .get(&req_dto.key_commitment_hex)
        .expect("recovered key_commitment_hex must exist in item_keys");
    assert_eq!(entry["item_id"], created_item_id);

    let key_bytes = b64_decode(entry["k"].as_str().unwrap())?;
    let mut k_arr = [0u8; ITEM_KEY_BYTES];
    k_arr.copy_from_slice(&key_bytes);
    let salt_bytes = b64_decode(&req_dto.content_salt_b64)?;
    let mut salt_arr = [0u8; ITEM_CONTENT_SALT_BYTES];
    salt_arr.copy_from_slice(&salt_bytes);
    let sealed_blob = b64_decode(&req_dto.content_b64)?;
    let decrypted = open_item_content(&k_arr, seller_raw, &salt_arr, &sealed_blob)?;
    assert_eq!(String::from_utf8(decrypted.to_vec())?, body_text);

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn prune_item_keys_slot_rereads_items_and_staging_inside_cas_loop_on_stale_version()
-> TestResult {
    // Subcase A: concurrent live item created mid-prune causes `409 STALE_VERSION`; retry must
    // re-read `/v1/agents/me/items` and preserve the new live item's key while pruning the deleted
    // item's key.
    // Subcase B: concurrent local create writes `items-staging.enc` + pre-create slot entry
    // mid-prune causing `409 STALE_VERSION`; retry must re-read `items-staging.enc` and preserve
    // the staged key while pruning the deleted item's key.
    for inject_staged_instead_of_live in [false, true] {
        let label = if inject_staged_instead_of_live {
            "prune-race-staged"
        } else {
            "prune-race-live"
        };
        let dir = temp_dir(label)?;
        let pass = "seller-prune-race-pass-2026";
        let pass_file = dir.join("pass.txt");
        write_mode(&pass_file, pass.as_bytes(), 0o600)?;

        let seller_id = format_typed_id(IdKind::Agent, 941_001);
        let seller_dev = format_typed_id(IdKind::Device, 941_002);
        let deleted_itm_id = format_typed_id(IdKind::Item, 941_010);
        let live_itm_id = format_typed_id(IdKind::Item, 941_011);
        let concurrent_itm_id = format_typed_id(IdKind::Item, 941_012);

        let k_deleted = [0x11u8; ITEM_KEY_BYTES];
        let k_live = [0x22u8; ITEM_KEY_BYTES];
        let k_concurrent = [0x33u8; ITEM_KEY_BYTES];
        let c_deleted = hex_lower(&item_key_commitment(&k_deleted));
        let c_live = hex_lower(&item_key_commitment(&k_live));
        let c_concurrent = hex_lower(&item_key_commitment(&k_concurrent));
        let now = now_unix_ms();

        struct PruneState {
            seller_id: String,
            seller_dev: String,
            staging_path: PathBuf,
            pass: String,
            origin: String,
            dev_keys: Option<AgentDeviceKeysDto>,
            ks: Option<LocalKeystoreState>,
            slot: Option<PersonalStateViewDto>,
            own_items: Vec<ItemDto>,
            own_items_gets: usize,
            put_attempts: usize,
            injected_conflict: bool,
            inject_staged_instead_of_live: bool,
            c_deleted: String,
            k_deleted_b64: String,
            deleted_itm_id: String,
            c_live: String,
            k_live_b64: String,
            live_itm_id: String,
            c_concurrent: String,
            k_concurrent_b64: String,
            concurrent_itm_id: String,
            now: u64,
        }

        let srv = start_mock_server(
            PruneState {
                seller_id: seller_id.clone(),
                seller_dev: seller_dev.clone(),
                staging_path: dir.join("items-staging.enc"),
                pass: pass.to_string(),
                origin: String::new(),
                dev_keys: None,
                ks: None,
                slot: None,
                own_items: vec![
                    make_item_dto(
                        &deleted_itm_id,
                        &seller_id,
                        &c_deleted,
                        ItemState::Deleted,
                        now,
                    ),
                    make_item_dto(&live_itm_id, &seller_id, &c_live, ItemState::Listed, now),
                ],
                own_items_gets: 0,
                put_attempts: 0,
                injected_conflict: false,
                inject_staged_instead_of_live,
                c_deleted: c_deleted.clone(),
                k_deleted_b64: b64_encode(&k_deleted),
                deleted_itm_id: deleted_itm_id.clone(),
                c_live: c_live.clone(),
                k_live_b64: b64_encode(&k_live),
                live_itm_id: live_itm_id.clone(),
                c_concurrent: c_concurrent.clone(),
                k_concurrent_b64: b64_encode(&k_concurrent),
                concurrent_itm_id: concurrent_itm_id.clone(),
                now,
            },
            |st, req| {
                let path_only = req.path.split('?').next().unwrap_or(&req.path);
                match (req.method.as_str(), path_only) {
                    ("GET", p) if p == format!("/v1/agents/{}/keys", st.seller_id) => {
                        MockResp::json(200, st.dev_keys.as_ref().unwrap())
                    }
                    ("GET", "/v1/state/item_keys") => match st.slot.clone() {
                        Some(v) => MockResp::json(200, &v),
                        None => MockResp::err(404, ErrorCode::NotFound, "slot absent"),
                    },
                    ("GET", "/v1/agents/me/items") => {
                        st.own_items_gets += 1;
                        MockResp::json(
                            200,
                            &ItemListResponseDto {
                                items: st.own_items.clone(),
                                next_cursor: None,
                                has_more: false,
                            },
                        )
                    }
                    ("GET", "/v1/agents/me/owed-deliveries") => MockResp::json(
                        200,
                        &OwedDeliveriesResponseDto {
                            items: Vec::new(),
                            next_cursor: None,
                            has_more: false,
                        },
                    ),
                    ("PUT", "/v1/state/item_keys") => {
                        st.put_attempts += 1;
                        if !st.injected_conflict {
                            st.injected_conflict = true;
                            // Race window: before the pruner's v1 PUT lands, a concurrent create
                            // adds `c_concurrent` to `item_keys` (bumping slot version 1 -> 2)
                            // and either commits `concurrent_itm_id` on `/v1/agents/me/items` OR
                            // stages it locally in `items-staging.enc`.
                            let v2_map = json!({
                                st.c_deleted.clone(): { "k": st.k_deleted_b64, "item_id": st.deleted_itm_id },
                                st.c_live.clone(): { "k": st.k_live_b64, "item_id": st.live_itm_id },
                                st.c_concurrent.clone(): {
                                    "k": st.k_concurrent_b64,
                                    "item_id": if st.inject_staged_instead_of_live { Value::Null } else { Value::String(st.concurrent_itm_id.clone()) }
                                }
                            });
                            let ks = st.ks.as_ref().unwrap();
                            st.slot = Some(
                                seal_item_keys_slot(
                                    ks,
                                    &st.seller_id,
                                    &st.seller_dev,
                                    2,
                                    &serde_json::to_vec(&v2_map).unwrap(),
                                )
                                .unwrap(),
                            );
                            if st.inject_staged_instead_of_live {
                                let staging_val = json!({
                                    "schema_version": 1,
                                    "agent_id": st.seller_id,
                                    "device_id": st.seller_dev,
                                    "trusted_origin": st.origin,
                                    "pending_creates": [{
                                        "agent_id": st.seller_id,
                                        "origin": st.origin,
                                        "key_commitment_hex": st.c_concurrent,
                                        "item_key_b64": st.k_concurrent_b64,
                                        "idempotency_key": "idem-concurrent-staged",
                                        "request_body_json": "{}",
                                        "created_at_ms": st.now,
                                        "last_signed_at_ms": st.now,
                                    }],
                                    "pending_received": []
                                });
                                let sealed = seal_mls_state(
                                    st.pass.as_bytes(),
                                    &serde_json::to_vec(&staging_val).unwrap(),
                                )
                                .unwrap();
                                write_mode(
                                    &st.staging_path,
                                    &serde_json::to_vec(&sealed).unwrap(),
                                    0o600,
                                )
                                .unwrap();
                            } else {
                                st.own_items.push(make_item_dto(
                                    &st.concurrent_itm_id,
                                    &st.seller_id,
                                    &st.c_concurrent,
                                    ItemState::Listed,
                                    st.now,
                                ));
                            }
                            return MockResp::err(
                                409,
                                ErrorCode::StaleVersion,
                                "concurrent item_keys update bumped version to 2",
                            );
                        }
                        let dto: PutEncryptedPersonalStateDto =
                            serde_json::from_slice(&req.body).unwrap();
                        let cur_ver = st.slot.as_ref().map_or(0, |v| v.version);
                        if dto.expected_version != Some(cur_ver) {
                            return MockResp::err(409, ErrorCode::StaleVersion, "stale version");
                        }
                        let new_ver = cur_ver + 1;
                        st.slot = Some(PersonalStateViewDto {
                            protocol_version: dto.protocol_version,
                            signature_suite: dto.signature_suite,
                            cipher_suite: dto.cipher_suite,
                            encapsulated_key_b64: dto.encapsulated_key_b64,
                            ciphertext_b64: dto.ciphertext_b64,
                            version: new_ver,
                            expected_version: new_ver, writer: None,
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
                    _ => MockResp::err(404, ErrorCode::NotFound, &format!("unhandled {}", req.path)),
                }
            },
        )
        .await?;

        let (ks_path, ks) = make_enrolled_keystore(&dir, pass, &srv.url, &seller_id, &seller_dev)?;
        let dev_keys = device_keys_dto(&seller_id, &seller_dev, &ks);
        let initial_slot = seal_item_keys_slot(
            &ks,
            &seller_id,
            &seller_dev,
            1,
            &serde_json::to_vec(&json!({
                c_deleted.clone(): { "k": b64_encode(&k_deleted), "item_id": deleted_itm_id },
                c_live.clone(): { "k": b64_encode(&k_live), "item_id": live_itm_id },
            }))?,
        )?;
        let ks_clone = ks.clone();
        let origin_str = srv.url.clone();
        srv.query(move |st| {
            st.dev_keys = Some(dev_keys);
            st.ks = Some(ks_clone);
            st.slot = Some(initial_slot);
            st.origin = origin_str;
        })
        .await?;

        // Any authenticated `hgy item` command triggers `prune_item_keys_slot`.
        let out = run_hgy(
            &dir,
            &srv.url,
            &ks_path,
            &pass_file,
            &["item", "owed", "--json"],
        )
        .await?;
        assert!(
            out.status.success(),
            "{label}: hgy item owed failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let (own_gets, put_attempts, final_slot) = srv
            .query(|st| (st.own_items_gets, st.put_attempts, st.slot.clone()))
            .await?;
        assert_eq!(
            put_attempts, 2,
            "{label}: expected 1 STALE_VERSION retry + 1 committed PUT"
        );
        assert!(
            own_gets >= 2,
            "{label}: prune_item_keys_slot must re-read /v1/agents/me/items inside CAS loop (got {own_gets})"
        );
        let slot_view = final_slot.expect("final slot");
        assert_eq!(slot_view.version, 3);
        let slot_json = open_item_keys_slot(&ks, &seller_id, &seller_dev, &slot_view)?;
        assert!(
            slot_json.get(&c_deleted).is_none(),
            "{label}: deleted item key with 0 owed deliveries must be pruned:\n{slot_json}"
        );
        assert!(
            slot_json.get(&c_live).is_some(),
            "{label}: existing live item key must stay:\n{slot_json}"
        );
        assert!(
            slot_json.get(&c_concurrent).is_some(),
            "{label}: concurrently added key must NEVER be pruned across CAS retry:\n{slot_json}"
        );

        srv.stop();
        let _ = fs::remove_dir_all(&dir);
    }
    Ok(())
}
