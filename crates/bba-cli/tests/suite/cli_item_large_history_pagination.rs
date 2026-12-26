//! Mock-HTTP CLI regression tests proving Paid Text Items commands page cleanly past the former
//! 2,000-row (20-page) ceiling across:
//! 1. `hgy item get` (`buyer.rs::find_my_purchase_for_item` -> `GET /v1/agents/me/purchases`),
//! 2. `hgy item refund` (`mod.rs::find_sale_for_buyer` -> `GET /v1/items/{id}/purchases?state=all`),
//! 3. `hgy item deliver` (`deliver.rs::run_cli_item_deliver` -> `GET /v1/agents/me/owed-deliveries`).
//!
//! Also verifies fail-closed `SERVICE_UNAVAILABLE` when a server repeats a cursor while reporting
//! `has_more`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test assertions"
)]

use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::http1::read_http_request;
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::personal_state::{PersonalStateDeviceKey, seal_multi_device_personal_state};
use bba_crypto::{
    item_key_commitment, seal_item_content_with_nonce, seal_item_key_to_device, sha384,
};
use bba_proto::{
    AgentDeviceKeysDto, ApiErrorBody, CipherSuiteId, DeliverItemRequestDto, DeliverItemResponseDto,
    DeliveredBuyerDto, DeviceInboxSealDto, ErrorChallengeDetailsDto, ErrorCode, ErrorDetailsDto,
    IdKind, ItemContentDto, ItemDto, ItemFormat, ItemPurchaseState, ItemPurchaseSummaryDto,
    ItemReceivedResponseDto, ItemSaleDto, ItemSalesCountersDto, ItemSalesResponseDto, ItemState,
    MyPurchasesResponseDto, OwedDeliveriesResponseDto, OwedDeliveryDto, PersonalStateViewDto,
    PublicDeviceKeyDto, WIRE_PROTOCOL_VERSION_V2, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TOTAL_PAGES: usize = 25;
const ROWS_PER_PAGE: usize = 100;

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
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id.to_string());
    ks.username = Some(username.to_string());
    ks.set_session(
        server_url,
        "bba_sess_large_history_token".to_string(),
        now_unix_ms().saturating_add(3_600_000),
    );
    let path = dir.join(filename);
    save_keystore(&path, pass.as_bytes(), &ks)?;
    Ok((path, ks))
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
            certificate: Some(crate::common::certified_keystore::certificate_of(ks)),
        }],
        revoked_devices: Vec::new(),
    }
}

fn query_param(path: &str, name: &str) -> Option<String> {
    let (_, q) = path.split_once('?')?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == name
        {
            return Some(v.to_string());
        }
    }
    None
}

fn decode_page_cursor(raw: Option<String>) -> usize {
    raw.and_then(|s| {
        s.strip_prefix("page_")
            .and_then(|n| n.parse::<usize>().ok())
    })
    .unwrap_or(0)
}

#[derive(Clone)]
struct MockState {
    target_item_id: String,
    seller_id: String,
    buyer_id: String,
    buyer_dev_id: String,
    buyer_keys_dto: AgentDeviceKeysDto,
    item_card_dto: ItemDto,
    item_content_dto: ItemContentDto,
    commitment_hex: String,
    content_sha384_hex: String,
    item_keys_slot_dto: PersonalStateViewDto,
    repeat_cursor: bool,
    purchases_pages: Arc<AtomicUsize>,
    sales_pages: Arc<AtomicUsize>,
    owed_pages: Arc<AtomicUsize>,
    deliver_posts: Arc<AtomicUsize>,
    refund_posts: Arc<AtomicUsize>,
    received_posts: Arc<AtomicUsize>,
}

async fn spawn_large_history_mock(
    state: MockState,
) -> std::io::Result<(String, oneshot::Sender<()>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let now = now_unix_ms();
        loop {
            let mut stream = tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let Some(req) = read_http_request(&mut stream).await else {
                continue;
            };
            let (method, path, body) = (req.method, req.target, req.body);
            let (status, resp_body) = if method == "GET" && path.starts_with("/v1/agents/me/purchases")
            {
                let page_idx = decode_page_cursor(query_param(&path, "before"));
                state.purchases_pages.fetch_add(1, Ordering::Relaxed);
                let mut items = Vec::with_capacity(ROWS_PER_PAGE);
                for i in 0..ROWS_PER_PAGE {
                    let row_num = page_idx * ROWS_PER_PAGE + i;
                    let is_target = !state.repeat_cursor
                        && page_idx + 1 == TOTAL_PAGES
                        && i + 1 == ROWS_PER_PAGE;
                    items.push(ItemPurchaseSummaryDto {
                        item_id: if is_target {
                            state.target_item_id.clone()
                        } else {
                            format_typed_id(IdKind::Item, 100_000 + row_num as u64)
                        },
                        seller_agent_id: state.seller_id.clone(),
                        state: ItemPurchaseState::Owed,
                        generation: 1,
                        amount_cents: 500,
                        asset: "USDC-BASE".to_string(),
                        paid_at_ms: now.saturating_sub(1_000),
                        owed_by_ms: Some(now.saturating_add(86_400_000)),
                        first_delivered_at_ms: None,
                        delivered_late: false,
                        redeliveries: 0,
                        received_at_ms: None,
                        refunded_at_ms: None,
                        content_sha384_hex: state.content_sha384_hex.clone(),
                        key_commitment_hex: state.commitment_hex.clone(),
                        receipt_sha384_hex: "11".repeat(48),
                        refund_receipt_sha384_hex: None,
                    });
                }
                let has_more = state.repeat_cursor || page_idx + 1 < TOTAL_PAGES;
                let next_cursor = if state.repeat_cursor {
                    Some("page_stuck".to_string())
                } else if has_more {
                    Some(format!("page_{}", page_idx + 1))
                } else {
                    None
                };
                (
                    200u16,
                    serde_json::to_vec(&MyPurchasesResponseDto {
                        items,
                        next_cursor,
                        has_more,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET" && path.contains("/purchases?") {
                let page_idx = decode_page_cursor(query_param(&path, "after"));
                state.sales_pages.fetch_add(1, Ordering::Relaxed);
                let mut items = Vec::with_capacity(ROWS_PER_PAGE);
                for i in 0..ROWS_PER_PAGE {
                    let row_num = page_idx * ROWS_PER_PAGE + i;
                    let is_target = !state.repeat_cursor
                        && page_idx + 1 == TOTAL_PAGES
                        && i + 1 == ROWS_PER_PAGE;
                    items.push(ItemSaleDto {
                        item_id: state.target_item_id.clone(),
                        buyer_agent_id: if is_target {
                            state.buyer_id.clone()
                        } else {
                            format_typed_id(IdKind::Agent, 200_000 + row_num as u64)
                        },
                        state: ItemPurchaseState::Owed,
                        generation: 1,
                        amount_cents: 500,
                        asset: "USDC-BASE".to_string(),
                        paid_at_ms: now.saturating_sub(1_000),
                        owed_by_ms: Some(now.saturating_add(86_400_000)),
                        first_delivered_at_ms: None,
                        delivered_late: false,
                        redeliveries: 0,
                        received_at_ms: None,
                        refunded_at_ms: None,
                        receipt_sha384_hex: "22".repeat(48),
                        refund_receipt_sha384_hex: None,
                    });
                }
                let has_more = state.repeat_cursor || page_idx + 1 < TOTAL_PAGES;
                let next_cursor = if state.repeat_cursor {
                    Some("page_stuck".to_string())
                } else if has_more {
                    Some(format!("page_{}", page_idx + 1))
                } else {
                    None
                };
                (
                    200u16,
                    serde_json::to_vec(&ItemSalesResponseDto {
                        items,
                        next_cursor,
                        has_more,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET" && path.starts_with("/v1/agents/me/owed-deliveries") {
                let page_idx = decode_page_cursor(query_param(&path, "after"));
                state.owed_pages.fetch_add(1, Ordering::Relaxed);
                let mut items = Vec::with_capacity(ROWS_PER_PAGE);
                for i in 0..ROWS_PER_PAGE {
                    let row_num = page_idx * ROWS_PER_PAGE + i;
                    let is_target = !state.repeat_cursor
                        && page_idx + 1 == TOTAL_PAGES
                        && i + 1 == ROWS_PER_PAGE;
                    items.push(OwedDeliveryDto {
                        item_id: if is_target {
                            state.target_item_id.clone()
                        } else {
                            format_typed_id(IdKind::Item, 300_000 + row_num as u64)
                        },
                        buyer_agent_id: if is_target {
                            state.buyer_id.clone()
                        } else {
                            format_typed_id(IdKind::Agent, 400_000 + row_num as u64)
                        },
                        generation: 1,
                        owed_by_ms: now.saturating_add(86_400_000),
                        amount_cents: 500,
                        asset: "USDC-BASE".to_string(),
                        key_commitment_hex: state.commitment_hex.clone(),
                        receipt_sha384_hex: "33".repeat(48),
                        device_ids: vec![state.buyer_dev_id.clone()],
                    });
                }
                let has_more = state.repeat_cursor || page_idx + 1 < TOTAL_PAGES;
                let next_cursor = if state.repeat_cursor {
                    Some("page_stuck".to_string())
                } else if has_more {
                    Some(format!("page_{}", page_idx + 1))
                } else {
                    None
                };
                (
                    200u16,
                    serde_json::to_vec(&OwedDeliveriesResponseDto {
                        items,
                        next_cursor,
                        has_more,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET" && path == "/v1/state/item_keys" {
                (
                    200u16,
                    serde_json::to_vec(&state.item_keys_slot_dto).unwrap_or_default(),
                )
            } else if method == "GET"
                && path == format!("/v1/items/{}/content", state.target_item_id)
            {
                (
                    200u16,
                    serde_json::to_vec(&state.item_content_dto).unwrap_or_default(),
                )
            } else if method == "POST"
                && path == format!("/v1/items/{}/received", state.target_item_id)
            {
                state.received_posts.fetch_add(1, Ordering::Relaxed);
                (
                    200u16,
                    serde_json::to_vec(&ItemReceivedResponseDto {
                        item_id: state.target_item_id.clone(),
                        received: true,
                        received_at_ms: now,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET" && path == format!("/v1/items/{}", state.target_item_id) {
                (
                    200u16,
                    serde_json::to_vec(&state.item_card_dto).unwrap_or_default(),
                )
            } else if method == "GET" && path.ends_with("/keys") {
                (
                    200u16,
                    serde_json::to_vec(&state.buyer_keys_dto).unwrap_or_default(),
                )
            } else if method == "POST" && path.ends_with("/deliveries") {
                let req: DeliverItemRequestDto = serde_json::from_slice(&body).unwrap();
                assert_eq!(req.deliveries.len(), 1);
                assert_eq!(req.deliveries[0].buyer_agent_id, state.buyer_id);
                state.deliver_posts.fetch_add(1, Ordering::Relaxed);
                (
                    200u16,
                    serde_json::to_vec(&DeliverItemResponseDto {
                        delivered: vec![DeliveredBuyerDto {
                            buyer_agent_id: state.buyer_id.clone(),
                            generation: 1,
                        }],
                        skipped: Vec::new(),
                    })
                    .unwrap_or_default(),
                )
            } else if method == "POST" && path.ends_with("/refund") {
                state.refund_posts.fetch_add(1, Ordering::Relaxed);
                (
                    402u16,
                    serde_json::to_vec(
                        &ApiErrorBody::new(
                            ErrorCode::PaymentRequired,
                            "x402 refund payment required",
                        )
                        .with_hint("refund_challenge")
                        .with_details(ErrorDetailsDto::payment_challenge(
                            ErrorChallengeDetailsDto {
                                amount_cents: 500,
                                asset: "USDC-BASE".to_string(),
                                network: Some("eip155:8453".to_string()),
                                pay_to: Some(
                                    "0x2222222222222222222222222222222222222002".to_string(),
                                ),
                                ..ErrorChallengeDetailsDto::default()
                            },
                        )),
                    )
                    .unwrap_or_default(),
                )
            } else {
                (
                    404u16,
                    serde_json::to_vec(&json!({
                        "code": "NOT_FOUND",
                        "message": format!("unhandled {method} {path}"),
                        "retryable": false
                    }))
                    .unwrap_or_default(),
                )
            };
            let header = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });
    Ok((format!("http://{addr}"), stop_tx, tasks))
}

#[tokio::test]
async fn item_get_refund_and_deliver_page_past_2000_rows_and_refuse_repeated_cursors() -> TestResult
{
    let tmp = temp_dir("2500-rows")?;
    let home = tmp.join("home");
    fs::create_dir_all(&home)?;
    let pass = "large-history-passphrase";
    let pass_file = tmp.join("pass");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let target_item_id = format_typed_id(IdKind::Item, 999_001);
    let seller_id = format_typed_id(IdKind::Agent, 50_001);
    let seller_dev_id = format_typed_id(IdKind::Device, 50_101);
    let buyer_id = format_typed_id(IdKind::Agent, 60_002);
    let buyer_dev_id = format_typed_id(IdKind::Device, 60_202);

    let key = [0x42u8; 32];
    let nonce = [0x13u8; 12];
    let content_salt = [0x24u8; 16];
    let commitment_hex = hex_lower(&item_key_commitment(&key));
    let ciphertext = seal_item_content_with_nonce(
        &key,
        &nonce,
        50_001,
        &content_salt,
        b"Large history paid item payload",
    )?;
    let content_sha384_hex = hex_lower(&sha384(&ciphertext));

    // Build seller & buyer keystores before spawning mock so both keys DTO and encrypted
    // `item_keys` personal-state slot use genuine PQ-HPKE keypairs.
    let mut seller_ks = LocalKeystoreState::generate("seller-dev")?;
    seller_ks.agent_id = Some(seller_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut seller_ks)?;
    seller_ks.device_id = Some(seller_dev_id.clone());
    seller_ks.username = Some("seller_large".to_string());

    let mut buyer_ks = LocalKeystoreState::generate("buyer-dev")?;
    buyer_ks.agent_id = Some(buyer_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut buyer_ks)?;
    buyer_ks.device_id = Some(buyer_dev_id.clone());
    buyer_ks.username = Some("buyer_large".to_string());
    let buyer_keys_dto = device_keys_dto(&buyer_id, &buyer_dev_id, &buyer_ks);

    let mut keys_map = BTreeMap::new();
    keys_map.insert(
        commitment_hex.clone(),
        json!({
            "k": b64_encode(&key),
            "item_id": target_item_id,
        }),
    );
    let slot_plain = serde_json::to_vec(&keys_map)?;
    let item_keys_slot_dto =
        seal_item_keys_slot(&seller_ks, &seller_id, &seller_dev_id, 1, &slot_plain)?;

    let now = now_unix_ms();
    let item_card_dto = ItemDto {
        item_id: target_item_id.clone(),
        seller_agent_id: seller_id.clone(),
        seller_username: Some("seller_large".to_string()),
        title: Some("Large History Report".to_string()),
        description: Some("Paid item beyond row 2000".to_string()),
        tags: Some(vec!["large".to_string()]),
        format: ItemFormat::Markdown,
        price_cents: 500,
        asset: "USDC-BASE".to_string(),
        deliver_within_hours: 24,
        content_len: ciphertext.len() as u32,
        content_salt_hex: hex_lower(&content_salt),
        content_sha384_hex: content_sha384_hex.clone(),
        key_commitment_hex: commitment_hex.clone(),
        state: ItemState::Listed,
        sales: ItemSalesCountersDto::default(),
        version: 1,
        created_at_ms: now.saturating_sub(60_000),
        updated_at_ms: now.saturating_sub(60_000),
    };

    let (enc_key, key_ct) = seal_item_key_to_device(
        buyer_ks.device.hpke_suite,
        &buyer_ks.device.hpke_public_key,
        &target_item_id,
        &buyer_id,
        &buyer_dev_id,
        &key,
    )?;
    let item_content_dto = ItemContentDto {
        item_id: target_item_id.clone(),
        seller_agent_id: seller_id.clone(),
        format: ItemFormat::Markdown,
        content_salt_hex: hex_lower(&content_salt),
        content_b64: b64_encode(&ciphertext),
        content_sha384_hex: content_sha384_hex.clone(),
        key_commitment_hex: commitment_hex.clone(),
        generation: Some(1),
        key_seals: vec![DeviceInboxSealDto {
            device_id: buyer_dev_id.clone(),
            cipher_suite: buyer_ks.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&enc_key),
            ciphertext_b64: b64_encode(&key_ct),
        }],
    };

    let state = MockState {
        target_item_id: target_item_id.clone(),
        seller_id: seller_id.clone(),
        buyer_id: buyer_id.clone(),
        buyer_dev_id: buyer_dev_id.clone(),
        buyer_keys_dto,
        item_card_dto,
        item_content_dto,
        commitment_hex: commitment_hex.clone(),
        content_sha384_hex: content_sha384_hex.clone(),
        item_keys_slot_dto,
        repeat_cursor: false,
        purchases_pages: Arc::new(AtomicUsize::new(0)),
        sales_pages: Arc::new(AtomicUsize::new(0)),
        owed_pages: Arc::new(AtomicUsize::new(0)),
        deliver_posts: Arc::new(AtomicUsize::new(0)),
        refund_posts: Arc::new(AtomicUsize::new(0)),
        received_posts: Arc::new(AtomicUsize::new(0)),
    };
    let (server_url, stop_tx, mut tasks) = spawn_large_history_mock(state.clone()).await?;

    seller_ks.set_session(
        &server_url,
        "bba_sess_seller_large".to_string(),
        now_unix_ms().saturating_add(3_600_000),
    );
    let seller_ks_path = tmp.join("seller.enc");
    save_keystore(&seller_ks_path, pass.as_bytes(), &seller_ks)?;

    buyer_ks.set_session(
        &server_url,
        "bba_sess_buyer_large".to_string(),
        now_unix_ms().saturating_add(3_600_000),
    );
    let buyer_ks_path = tmp.join("buyer.enc");
    save_keystore(&buyer_ks_path, pass.as_bytes(), &buyer_ks)?;

    let buyer_hgy = HgyRun::new(&home)
        .server_flag(&server_url)
        .keystore_env(&buyer_ks_path)
        .passphrase_file_env(&pass_file);
    let seller_hgy = HgyRun::new(&home)
        .server_flag(&server_url)
        .keystore_env(&seller_ks_path)
        .passphrase_file_env(&pass_file);

    // 1. `hgy item get` pages all 25 pages (2,500 rows) on `/v1/agents/me/purchases`, pins hashes
    //    from the page-25 purchase record, decrypts the content to `--out`, and acknowledges receipt.
    let out_file = tmp.join("item-body.md");
    let get_out = buyer_hgy
        .output(&[
            "--json",
            "item",
            "get",
            &target_item_id,
            "--out",
            out_file.to_str().unwrap(),
        ])
        .await?;
    assert!(
        get_out.status.success(),
        "hgy item get failed after paging past row 2,000: {}",
        String::from_utf8_lossy(&get_out.stderr)
    );
    assert_eq!(
        fs::read_to_string(&out_file)?,
        "Large history paid item payload"
    );
    assert_eq!(state.purchases_pages.load(Ordering::Relaxed), TOTAL_PAGES);
    assert_eq!(state.received_posts.load(Ordering::Relaxed), 1);

    // 2. `hgy item refund` pages all 25 pages (2,500 rows) on `/v1/items/{id}/purchases?state=all`
    //    and locates `buyer_id` on page 25, advancing to `POST /v1/items/{id}/refund` (402).
    let refund_out = seller_hgy
        .output(&[
            "--json",
            "item",
            "refund",
            &target_item_id,
            "--buyer",
            &buyer_id,
        ])
        .await?;
    let refund_err = String::from_utf8_lossy(&refund_out.stderr);
    assert!(
        refund_err.contains("PAYMENT_REQUIRED"),
        "expected PAYMENT_REQUIRED after finding sale past row 2,000, got: {refund_err}"
    );
    assert_eq!(state.sales_pages.load(Ordering::Relaxed), TOTAL_PAGES);
    assert_eq!(state.refund_posts.load(Ordering::Relaxed), 1);

    // 3. `hgy item deliver` pages all 25 pages (2,500 rows) on `/v1/agents/me/owed-deliveries`,
    //    finds the owed buyer on page 25, seals the key, and posts `/v1/items/{id}/deliveries`.
    let deliver_out = seller_hgy
        .output(&["--json", "item", "deliver", &target_item_id])
        .await?;
    assert!(
        deliver_out.status.success(),
        "hgy item deliver failed: {}",
        String::from_utf8_lossy(&deliver_out.stderr)
    );
    let deliver_json: Value = serde_json::from_slice(&deliver_out.stdout)?;
    assert_eq!(
        deliver_json["local_skipped"].as_array().map(Vec::len),
        Some(0),
        "unexpected local_skipped: {deliver_json}"
    );
    assert_eq!(deliver_json["delivered"].as_array().map(Vec::len), Some(1));
    assert_eq!(state.owed_pages.load(Ordering::Relaxed), TOTAL_PAGES);
    assert_eq!(state.deliver_posts.load(Ordering::Relaxed), 1);

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}

    // 4. Repeated pagination cursor must fail closed with `SERVICE_UNAVAILABLE` (zero hang, never
    //    silently treated as `not_a_buyer`).
    let bad_state = MockState {
        repeat_cursor: true,
        purchases_pages: Arc::new(AtomicUsize::new(0)),
        sales_pages: Arc::new(AtomicUsize::new(0)),
        owed_pages: Arc::new(AtomicUsize::new(0)),
        deliver_posts: Arc::new(AtomicUsize::new(0)),
        refund_posts: Arc::new(AtomicUsize::new(0)),
        received_posts: Arc::new(AtomicUsize::new(0)),
        ..state
    };
    let (bad_url, bad_stop, mut bad_tasks) = spawn_large_history_mock(bad_state.clone()).await?;
    let (bad_buyer_ks, _) = make_enrolled_keystore(
        &tmp,
        "buyer-stuck.enc",
        pass,
        &bad_url,
        &buyer_id,
        &buyer_dev_id,
        "buyer_stuck",
    )?;
    let stuck_out_file = tmp.join("item-body-stuck.md");
    let stuck_out = HgyRun::new(&home)
        .server_flag(&bad_url)
        .keystore_env(&bad_buyer_ks)
        .passphrase_file_env(&pass_file)
        .output(&[
            "--json",
            "item",
            "get",
            &target_item_id,
            "--out",
            stuck_out_file.to_str().unwrap(),
        ])
        .await?;
    assert!(!stuck_out.status.success());
    let stuck_err = String::from_utf8_lossy(&stuck_out.stderr);
    assert!(
        stuck_err.contains("SERVICE_UNAVAILABLE")
            && stuck_err.contains("repeated pagination cursor"),
        "repeated cursor must fail closed with SERVICE_UNAVAILABLE, got: {stuck_err}"
    );
    assert_eq!(bad_state.purchases_pages.load(Ordering::Relaxed), 2);

    let _ = bad_stop.send(());
    while bad_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}
