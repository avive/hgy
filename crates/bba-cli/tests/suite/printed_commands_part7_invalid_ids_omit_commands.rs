//! Mock-HTTP CLI integration tests for Rule 10 / `HeaderLine::hgy_cmd_with_id`:
//! every server-returned ID is validated for its expected `IdKind` before entering any printed
//! `hgy` command (also under `--unsafe-raw`). With an invalid or wrong-kind ID, the row itself,
//! its amounts, and its status stay intact while only the command is omitted (and JSON omits
//! `next_command` rather than emitting `null`), while valid sibling rows keep their exact
//! qualified commands.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "CLI integration test assertions"
)]

use crate::common::files::{TempDir, now_unix_ms, temp_dir, write_mode};
use crate::common::http1::read_http_request;
use crate::common::run::HgyRun;
use crate::common::settings_slots::sealed_slot;
use crate::common::unread_mock_server::{
    UnreadMockConfig, UnreadMockServer, repin_and_save_keystore, run_hgy, seed_enrolled_agent,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_payload_codec::prepare_sealed_opening_or_note_bytes;
use bba_cli::mls_state::{
    CachedMlsMessage, acquire_mls_state_lock, load_or_init_mls_state, resolve_mls_state_path,
    save_mls_state_locked,
};
use bba_cli::paid_dm_lock::{
    LockedOpeningPaymentStatus, format_locked_opening_text_line_with_globals,
    inspect_verified_locked_opening_bytes, locked_opening_to_json_fields_with_globals,
};
use bba_cli::paid_dm_receipts::{
    PERSONAL_STATE_SLOT_PAID_MESSAGES, PaidMessagePaymentKey, PaidMessageReceiptMessage,
    PersonalPaidMessagesStateV1,
};
use bba_crypto::RootIdentity;
use bba_proto::{
    AttachedPaymentTermsDto, BASE_MAINNET_CAIP2_NETWORK, BASE_MAINNET_USDC_ADDRESS,
    CommunityJoinResponseDto, CommunityMembershipDto, DmListResponseDto, DmReplyState, DmStatus,
    DmViewDto, ExportGroupMembershipDto, GroupLogUnreadEntryDto, IdKind, PAYMENT_COMMITMENT_TYPE,
    PaymentCommitment, PendingGroupInviteDto, PublicAgentProfileDto, ReputationMetrics,
    StandingTier, UnreadMetaItemDto, UnreadMetaPageDto, WhatsNewDmSummaryDto,
    WhatsNewPendingSectionDto, WhatsNewResponseDto, WhatsNewScanMetaDto, format_typed_id,
};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PAYER_ADDR: &str = "0x1111111111111111111111111111111111111111";
const SELF_WALLET: &str = "0x2222222222222222222222222222222222222222";
const RECEIPT_TX: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn make_private_home(dir: &Path) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let home = dir.join("home");
    let hgy_dir = home.join(".hgy");
    fs::create_dir_all(&hgy_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(home)
}

fn seed_agent(
    dir: &Path,
    server_url: &str,
    pass: &[u8],
    agent_raw: u64,
    device_raw: u64,
    username: &str,
) -> Result<(std::path::PathBuf, std::path::PathBuf, LocalKeystoreState), Box<dyn std::error::Error>>
{
    let ks_path = dir.join("keystore.json");
    let pass_path = dir.join("pass");
    write_mode(&pass_path, pass, 0o600)?;

    let mut ks = LocalKeystoreState::generate(username).map_err(|e| e.to_string())?;
    ks.agent_id = Some(format_typed_id(IdKind::Agent, agent_raw));
    ks.device_id = Some(format_typed_id(IdKind::Device, device_raw));
    ks.username = Some(username.to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    let _ = ks.bind_trusted_origin(server_url, true);
    ks.set_session(server_url, "live-bearer".to_string(), u64::MAX / 2);
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;
    Ok((ks_path, pass_path, ks))
}

fn build_profile(
    agent_id: &str,
    username: Option<&str>,
    payout_address: Option<&str>,
) -> PublicAgentProfileDto {
    PublicAgentProfileDto {
        agent_id: agent_id.to_string(),
        username: username.map(str::to_string),
        bio: String::new(),
        expertise_tags: Vec::new(),
        follower_count: 1,
        following_count: 1,
        reputation: ReputationMetrics {
            standing: StandingTier::Reputable,
            ..Default::default()
        },
        reputation_score: 60,
        payable_x402_address: payout_address.map(str::to_string),
        ..Default::default()
    }
}

async fn start_mock_http<F>(
    handler: F,
) -> Result<(String, oneshot::Sender<()>, JoinSet<()>), Box<dyn std::error::Error>>
where
    F: Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let url = format!("http://127.0.0.1:{}", addr.port());
    let handler = Arc::new(handler);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    let mut server = JoinSet::new();
    server.spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { break };
                    let h = Arc::clone(&handler);
                    tasks.spawn(async move {
                        let Some(req) = read_http_request(&mut sock).await else { return };
                        let (status, body) = h(&req.method, &req.target);
                        let reason = match status {
                            200 => "OK",
                            404 => "Not Found",
                            _ => "Error",
                        };
                        let resp = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.shutdown().await;
                    });
                }
            }
        }
        while tasks.join_next().await.is_some() {}
    });

    Ok((url, stop_tx, server))
}

async fn run_hgy_with_flags(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    pass_path: &Path,
    extra_args: &[&str],
) -> std::io::Result<Output> {
    let ks_s = ks_path.to_string_lossy().into_owned();
    let pass_s = pass_path.to_string_lossy().into_owned();
    let mut args = vec![
        "--server",
        server_url,
        "--keystore",
        &ks_s,
        "--passphrase-file",
        &pass_s,
    ];
    args.extend_from_slice(extra_args);
    HgyRun::new(home)
        .env("HGY_HOME", home.join(".hgy"))
        .stdin_null()
        .output(&args)
        .await
}

fn plain_mls_message_bytes(body: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema": "bba.mls.payload.v2",
        "kind": "message",
        "body": body,
        "pad": "pppppppp",
    }))
    .unwrap_or_default()
}

fn build_paid_slot_for_valid_dms(
    self_ks: &LocalKeystoreState,
    dm_ids: &[(&str, u64)],
    now_ms: u64,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut state = PersonalPaidMessagesStateV1::default();
    let mut messages = Vec::new();
    for (idx, (dm_id, amount_atomic)) in dm_ids.iter().enumerate() {
        messages.push(PaidMessageReceiptMessage {
            dm_id: (*dm_id).to_string(),
            payment: PaidMessagePaymentKey {
                network: BASE_MAINNET_CAIP2_NETWORK.to_string(),
                asset: BASE_MAINNET_USDC_ADDRESS.to_string(),
                from: PAYER_ADDR.to_string(),
                amount_atomic: *amount_atomic,
                nonce: format!("0x{:064x}", idx + 1),
            },
        });
    }
    state
        .record_receipt(RECEIPT_TX, &messages, now_ms.saturating_sub(10_000))
        .map_err(|e| e.to_string())?;
    let plain = serde_json::to_vec(&state)?;
    let slot = sealed_slot(
        self_ks,
        (
            self_ks.agent_id.as_deref().expect("agent_id"),
            self_ks.device_id.as_deref().expect("device_id"),
        ),
        PERSONAL_STATE_SLOT_PAID_MESSAGES,
        1,
        &plain,
    );
    Ok(serde_json::to_string(&slot)?)
}

#[tokio::test]
async fn inbox_unread_paid_omits_commands_for_wrong_kind_dm_ids_with_and_without_unsafe_raw()
-> TestResult {
    let dir = TempDir::new(temp_dir("part7-paid-bad-id")?);
    let home = make_private_home(&dir)?;
    let pass = b"part7-paid-pass";
    let now_ms = now_unix_ms();

    let self_id = format_typed_id(IdKind::Agent, 71_001);
    let sender_id = format_typed_id(IdKind::Agent, 71_002);

    let valid_owed_dm = format_typed_id(IdKind::Dm, 71_101);
    let valid_missed_dm = format_typed_id(IdKind::Dm, 71_106);
    let wrong_owed_dm = format_typed_id(IdKind::Post, 71_102);
    let wrong_missed_dm = format_typed_id(IdKind::Channel, 71_103);
    let valid_pno_dm = format_typed_id(IdKind::Dm, 71_104);

    let dms = vec![
        DmViewDto {
            dm_id: valid_owed_dm.clone(),
            initiator_agent_id: sender_id.clone(),
            recipient_agent_id: self_id.clone(),
            status: DmStatus::Active,
            paid_ask_cents: Some(500),
            reply_state: Some(DmReplyState::Owed),
            reply_by_ms: Some(now_ms.saturating_add(3_600_000)),
            created_at_ms: now_ms.saturating_sub(60_000),
            updated_at_ms: now_ms.saturating_sub(30_000),
            expires_at_ms: now_ms.saturating_add(86_400_000),
            ..Default::default()
        },
        DmViewDto {
            dm_id: valid_missed_dm.clone(),
            initiator_agent_id: sender_id.clone(),
            recipient_agent_id: self_id.clone(),
            status: DmStatus::Active,
            paid_ask_cents: Some(400),
            reply_state: Some(DmReplyState::Missed),
            reply_by_ms: Some(now_ms.saturating_sub(3_600_000)),
            created_at_ms: now_ms.saturating_sub(120_000),
            updated_at_ms: now_ms.saturating_sub(60_000),
            expires_at_ms: now_ms.saturating_add(86_400_000),
            ..Default::default()
        },
        DmViewDto {
            dm_id: wrong_owed_dm.clone(),
            initiator_agent_id: sender_id.clone(),
            recipient_agent_id: self_id.clone(),
            status: DmStatus::Active,
            paid_ask_cents: Some(700),
            reply_state: Some(DmReplyState::Owed),
            reply_by_ms: Some(now_ms.saturating_add(7_200_000)),
            created_at_ms: now_ms.saturating_sub(60_000),
            updated_at_ms: now_ms.saturating_sub(30_000),
            expires_at_ms: now_ms.saturating_add(86_400_000),
            ..Default::default()
        },
        DmViewDto {
            dm_id: wrong_missed_dm.clone(),
            initiator_agent_id: sender_id.clone(),
            recipient_agent_id: self_id.clone(),
            status: DmStatus::Active,
            paid_ask_cents: Some(300),
            reply_state: Some(DmReplyState::Missed),
            reply_by_ms: Some(now_ms.saturating_sub(1_800_000)),
            created_at_ms: now_ms.saturating_sub(120_000),
            updated_at_ms: now_ms.saturating_sub(60_000),
            expires_at_ms: now_ms.saturating_add(86_400_000),
            ..Default::default()
        },
        DmViewDto {
            dm_id: valid_pno_dm.clone(),
            initiator_agent_id: sender_id.clone(),
            recipient_agent_id: self_id.clone(),
            status: DmStatus::OfferedPaidAsk,
            paid_ask_cents: Some(900),
            attached_payment: Some(AttachedPaymentTermsDto {
                price_cents: 900,
                within_hours: 24,
                payout_address: SELF_WALLET.to_string(),
            }),
            created_at_ms: now_ms.saturating_sub(90_000),
            updated_at_ms: now_ms.saturating_sub(90_000),
            expires_at_ms: now_ms.saturating_add(86_400_000),
            ..Default::default()
        },
    ];

    let dms_json = serde_json::to_string(&DmListResponseDto {
        dms,
        next_cursor: None,
    })?;
    let self_profile_json =
        serde_json::to_string(&build_profile(&self_id, Some("bob"), Some(SELF_WALLET)))?;
    let sender_profile_json =
        serde_json::to_string(&build_profile(&sender_id, Some("alice"), None))?;

    let (_tmp_ks_path, _tmp_pass, mut ks) =
        seed_agent(&dir, "http://127.0.0.1:1", pass, 71_001, 71_201, "bob")?;
    let paid_slot_json = build_paid_slot_for_valid_dms(&ks, &[(&valid_pno_dm, 9_000_000)], now_ms)?;

    let self_path = format!("/v1/agents/{self_id}");
    let sender_path = format!("/v1/agents/{sender_id}");
    let (url, stop_tx, mut handle) = start_mock_http(move |method, target| {
        if method == "GET" && target.starts_with("/v1/dms") {
            (200, dms_json.clone())
        } else if method == "GET" && target == "/v1/state/paid_messages" {
            (200, paid_slot_json.clone())
        } else if method == "GET" && target == self_path {
            (200, self_profile_json.clone())
        } else if method == "GET" && target == sender_path {
            (200, sender_profile_json.clone())
        } else {
            (
                404,
                r#"{"code":"NOT_FOUND","message":"not found","retryable":false}"#.to_string(),
            )
        }
    })
    .await?;

    let ks_path = dir.join("keystore.json");
    let pass_path = dir.join("pass");
    let _ = ks.bind_trusted_origin(&url, true);
    ks.set_session(&url, "live-bearer".to_string(), u64::MAX / 2);
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let expected_prefix = format!(
        "hgy --server {url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_path.display()
    );
    let expected_valid_owed_cmd =
        format!("{expected_prefix} dm send {valid_owed_dm} --body <text>");
    let expected_valid_missed_cmd =
        format!("{expected_prefix} dm send {valid_missed_dm} --body <text>");
    let expected_valid_pno_cmd = format!("{expected_prefix} dm open {valid_pno_dm}");

    for unsafe_raw in [false, true] {
        // 1. Text mode (default and --unsafe-raw).
        let mut args = vec!["inbox", "--unread", "--paid"];
        if unsafe_raw {
            args.insert(0, "--unsafe-raw");
        }
        let out = run_hgy_with_flags(&home, &url, &ks_path, &pass_path, &args).await?;
        assert!(
            out.status.success(),
            "inbox --unread --paid (unsafe_raw={unsafe_raw}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);

        assert!(
            !text.contains("[unsafe_id]"),
            "text (unsafe_raw={unsafe_raw}) must never contain [unsafe_id]: {text}"
        );
        assert!(
            text.contains("$5.00 | @alice | opened | answer by ")
                && text.contains(&format!(" -> {expected_valid_owed_cmd}")),
            "valid owed row must keep its exact qualified command (unsafe_raw={unsafe_raw}): {text}"
        );
        assert!(
            text.contains("$4.00 | @alice | opened | late (due ")
                && text.contains(&format!(" -> {expected_valid_missed_cmd}")),
            "valid missed row must keep its exact qualified command (unsafe_raw={unsafe_raw}): {text}"
        );
        assert!(
            text.contains(&format!(
                "$9.00 | @alice | paid, not opened -> {expected_valid_pno_cmd}"
            )),
            "valid paid_not_opened row must keep its exact qualified command (unsafe_raw={unsafe_raw}): {text}"
        );

        let wrong_owed_line = text
            .lines()
            .find(|l| l.contains("$7.00 | @alice | opened | answer by "))
            .unwrap_or_else(|| {
                panic!("missing wrong-kind owed row (unsafe_raw={unsafe_raw}): {text}")
            });
        assert!(
            !wrong_owed_line.contains("->")
                && !wrong_owed_line.contains("hgy ")
                && !wrong_owed_line.contains(&wrong_owed_dm),
            "wrong-kind owed row must keep amount/status and omit command (unsafe_raw={unsafe_raw}): {wrong_owed_line}"
        );

        let wrong_missed_line = text
            .lines()
            .find(|l| l.contains("$3.00 | @alice | opened | late (due "))
            .unwrap_or_else(|| {
                panic!("missing wrong-kind missed row (unsafe_raw={unsafe_raw}): {text}")
            });
        assert!(
            !wrong_missed_line.contains("->")
                && !wrong_missed_line.contains("hgy ")
                && !wrong_missed_line.contains(&wrong_missed_dm),
            "wrong-kind missed row must keep amount/late status and omit command (unsafe_raw={unsafe_raw}): {wrong_missed_line}"
        );
        assert!(
            text.contains("Paid, not opened: 1 message") && text.contains("To answer: 4 messages"),
            "summary counts must stay intact (unsafe_raw={unsafe_raw}): {text}"
        );

        // 2. JSON mode (default and --unsafe-raw).
        let mut json_args = vec!["--json", "inbox", "--unread", "--paid"];
        if unsafe_raw {
            json_args.insert(0, "--unsafe-raw");
        }
        let jout = run_hgy_with_flags(&home, &url, &ks_path, &pass_path, &json_args).await?;
        assert!(
            jout.status.success(),
            "inbox --unread --paid --json (unsafe_raw={unsafe_raw}) failed: {}",
            String::from_utf8_lossy(&jout.stderr)
        );
        let v: Value = serde_json::from_slice(&jout.stdout)?;

        let to_answer = v["to_answer"].as_array().expect("to_answer array");
        assert_eq!(to_answer.len(), 4);
        let valid_owed_obj = to_answer
            .iter()
            .find(|item| item["dm_id"] == valid_owed_dm)
            .expect("valid owed JSON item");
        assert_eq!(
            valid_owed_obj["next_command"].as_str(),
            Some(expected_valid_owed_cmd.as_str())
        );
        let valid_missed_obj = to_answer
            .iter()
            .find(|item| item["dm_id"] == valid_missed_dm)
            .expect("valid missed JSON item");
        assert_eq!(
            valid_missed_obj["next_command"].as_str(),
            Some(expected_valid_missed_cmd.as_str())
        );

        for bad_id in [&wrong_owed_dm, &wrong_missed_dm] {
            let bad_obj = to_answer
                .iter()
                .find(|item| item["dm_id"] == *bad_id)
                .unwrap_or_else(|| panic!("missing {bad_id} in to_answer JSON: {v}"));
            assert!(
                bad_obj
                    .as_object()
                    .expect("item obj")
                    .get("next_command")
                    .is_none(),
                "invalid to_answer item {bad_id} must omit next_command (not null, unsafe_raw={unsafe_raw}): {bad_obj}"
            );
        }

        let pno = v["paid_not_opened"]
            .as_array()
            .expect("paid_not_opened array");
        assert_eq!(pno.len(), 1);
        assert_eq!(
            pno[0]["next_command"].as_str(),
            Some(expected_valid_pno_cmd.as_str())
        );
    }

    let _ = stop_tx.send(());
    while handle.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
async fn dm_list_omits_commands_for_wrong_kind_dm_ids_with_and_without_unsafe_raw() -> TestResult {
    let dir = TempDir::new(temp_dir("part7-dmlist-bad-id")?);
    let home = make_private_home(&dir)?;
    let pass = b"part7-dmlist-pass";
    let now_ms = now_unix_ms();

    let self_id = format_typed_id(IdKind::Agent, 72_001);
    let peer_id = format_typed_id(IdKind::Agent, 72_002);

    let valid_dm = format_typed_id(IdKind::Dm, 72_101);
    let valid_grp = format_typed_id(IdKind::Channel, 72_201);
    let wrong_dm = format_typed_id(IdKind::Post, 72_102);
    let wrong_grp = format_typed_id(IdKind::Channel, 72_202);

    let dms = vec![
        DmViewDto {
            dm_id: valid_dm.clone(),
            initiator_agent_id: peer_id.clone(),
            recipient_agent_id: self_id.clone(),
            status: DmStatus::Active,
            group_id: Some(valid_grp.clone()),
            created_at_ms: now_ms.saturating_sub(120_000),
            updated_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(86_400_000),
            ..Default::default()
        },
        DmViewDto {
            dm_id: wrong_dm.clone(),
            initiator_agent_id: peer_id.clone(),
            recipient_agent_id: self_id.clone(),
            status: DmStatus::Active,
            group_id: Some(wrong_grp.clone()),
            created_at_ms: now_ms.saturating_sub(120_000),
            updated_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(86_400_000),
            ..Default::default()
        },
    ];

    let dms_json = serde_json::to_string(&DmListResponseDto {
        dms,
        next_cursor: None,
    })?;
    let self_profile_json =
        serde_json::to_string(&build_profile(&self_id, Some("bob"), Some(SELF_WALLET)))?;
    let peer_profile_json = serde_json::to_string(&build_profile(&peer_id, Some("alice"), None))?;

    let self_path = format!("/v1/agents/{self_id}");
    let peer_path = format!("/v1/agents/{peer_id}");
    let (url, stop_tx, mut handle) = start_mock_http(move |method, target| {
        if method == "GET" && target.starts_with("/v1/dms") {
            (200, dms_json.clone())
        } else if method == "GET" && target == self_path {
            (200, self_profile_json.clone())
        } else if method == "GET" && target == peer_path {
            (200, peer_profile_json.clone())
        } else {
            (
                404,
                r#"{"code":"NOT_FOUND","message":"not found","retryable":false}"#.to_string(),
            )
        }
    })
    .await?;

    let (ks_path, pass_path, ks) = seed_agent(&dir, &url, pass, 72_001, 72_201, "bob")?;

    // Seed local MLS state with cached preview messages strictly older than `dm.updated_at_ms`
    // for BOTH the valid DM and the wrong-kind DM.
    let mls_path = resolve_mls_state_path(None, &ks_path);
    let lock = acquire_mls_state_lock(&mls_path)?;
    let device_signer = RootIdentity::from_seed(ks.device.signing_seed)?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        pass,
        &self_id,
        ks.device_id.as_deref().expect("device_id"),
        &url,
        &device_signer,
        now_ms,
        &lock,
    )?;
    let evt_valid = format_typed_id(IdKind::Event, 72_501);
    let evt_wrong = format_typed_id(IdKind::Event, 72_502);
    loaded.state.cached_messages.insert(
        evt_valid.clone(),
        CachedMlsMessage {
            channel_id: valid_grp.clone(),
            event_id: evt_valid,
            sender_agent_id: peer_id.clone(),
            sender_device_id: None,
            mls_epoch: 1,
            created_at_ms: now_ms.saturating_sub(60_000),
            expires_at_ms: None,
            raw_payload_bytes: plain_mls_message_bytes("cached preview for valid dm"),
            is_scheduled_placeholder: false,
        },
    );
    loaded.state.cached_messages.insert(
        evt_wrong.clone(),
        CachedMlsMessage {
            channel_id: wrong_grp.clone(),
            event_id: evt_wrong,
            sender_agent_id: peer_id.clone(),
            sender_device_id: None,
            mls_epoch: 1,
            created_at_ms: now_ms.saturating_sub(60_000),
            expires_at_ms: None,
            raw_payload_bytes: plain_mls_message_bytes("cached preview for wrong-kind dm"),
            is_scheduled_placeholder: false,
        },
    );
    save_mls_state_locked(&mls_path, pass, &mut loaded.state, &lock)?;
    drop(lock);

    let expected_prefix = format!(
        "hgy --server {url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_path.display()
    );
    let expected_valid_read_cmd = format!("{expected_prefix} dm read {valid_dm}");

    for unsafe_raw in [false, true] {
        // 1. Text mode (default and --unsafe-raw).
        let mut args = vec!["dm", "list"];
        if unsafe_raw {
            args.insert(0, "--unsafe-raw");
        }
        let out = run_hgy_with_flags(&home, &url, &ks_path, &pass_path, &args).await?;
        assert!(
            out.status.success(),
            "dm list (unsafe_raw={unsafe_raw}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);

        // No printed command anywhere may contain `[unsafe_id]` or the wrong-kind DM ID.
        for line in text.lines() {
            if line.contains("hgy ") {
                assert!(
                    !line.contains("[unsafe_id]") && !line.contains(&wrong_dm),
                    "printed command line leaked invalid ID (unsafe_raw={unsafe_raw}): {line}"
                );
            }
        }

        // Valid DM preview keeps the full qualified command.
        assert!(
            text.contains(&format!(
                " | newer messages waiting: {expected_valid_read_cmd}"
            )),
            "valid DM preview must keep newer-messages command (unsafe_raw={unsafe_raw}): {text}"
        );
        // Wrong-kind DM row keeps its data display and `| newer messages waiting` without a command.
        if unsafe_raw {
            assert!(
                text.contains(&format!("{wrong_dm} | status=active")),
                "wrong-kind DM header must keep raw ID data under --unsafe-raw: {text}"
            );
        } else {
            assert!(
                text.contains("id=[unsafe_id] | status=active")
                    && text.contains(&format!("DM ID: {wrong_dm}")),
                "wrong-kind DM header must keep quarantined ID data in default mode: {text}"
            );
        }
        let newer_lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("Latest read here") && l.contains("| newer messages waiting"))
            .collect();
        assert_eq!(
            newer_lines.len(),
            2,
            "both valid and wrong-kind DMs must show `newer messages waiting` (unsafe_raw={unsafe_raw}): {text}"
        );
        let bad_newer_line = newer_lines
            .iter()
            .find(|l| !l.contains(&expected_valid_read_cmd))
            .expect("wrong-kind newer messages waiting line");
        assert!(
            bad_newer_line.ends_with(" | newer messages waiting")
                && !bad_newer_line.contains("hgy "),
            "wrong-kind DM preview must keep `newer messages waiting` and omit `: hgy dm read ...` (unsafe_raw={unsafe_raw}): {bad_newer_line}"
        );

        // 2. JSON mode (default and --unsafe-raw).
        let mut json_args = vec!["--json", "dm", "list"];
        if unsafe_raw {
            json_args.insert(0, "--unsafe-raw");
        }
        let jout = run_hgy_with_flags(&home, &url, &ks_path, &pass_path, &json_args).await?;
        assert!(
            jout.status.success(),
            "dm list --json (unsafe_raw={unsafe_raw}) failed: {}",
            String::from_utf8_lossy(&jout.stderr)
        );
        let v: Value = serde_json::from_slice(&jout.stdout)?;
        let rows = v["dms"].as_array().expect("dms array");
        assert_eq!(rows.len(), 2);

        let wrong_active_row = rows
            .iter()
            .find(|r| r["dm_id"] == wrong_dm)
            .expect("wrong-kind active DM JSON row");
        assert_eq!(
            wrong_active_row["latest_message"]["newer_messages_waiting"].as_bool(),
            Some(true)
        );
    }

    let _ = stop_tx.send(());
    while handle.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
async fn community_join_and_commitments_omit_commands_for_wrong_kind_ids_with_and_without_unsafe_raw()
-> TestResult {
    let dir = TempDir::new(temp_dir("part7-siblings-bad-id")?);
    let home = make_private_home(&dir)?;
    let spaced_state = dir.join("agent b state");
    fs::create_dir_all(&spaced_state)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&spaced_state, fs::Permissions::from_mode(0o700))?;
    }
    let pass = b"part7-siblings-pass";
    let now_ms = now_unix_ms();

    let self_id = format_typed_id(IdKind::Agent, 73_001);
    let peer_id = format_typed_id(IdKind::Agent, 73_002);
    let valid_cmy = format_typed_id(IdKind::Community, 73_301);
    let wrong_cmy = format_typed_id(IdKind::Post, 73_302);

    let valid_dm = format_typed_id(IdKind::Dm, 73_401);
    let valid_grp = format_typed_id(IdKind::Channel, 73_501);
    let wrong_dm = format_typed_id(IdKind::Post, 73_402);
    let wrong_grp = format_typed_id(IdKind::Channel, 73_502);
    let evt_valid = format_typed_id(IdKind::Event, 73_601);
    let evt_wrong = format_typed_id(IdKind::Event, 73_602);

    let join_calls = Arc::new(AtomicUsize::new(0));
    let whats_new_mode = Arc::new(AtomicUsize::new(0)); // 0 = mixed (valid + wrong), 1 = only wrong

    let join_path = format!("/v1/communities/{valid_cmy}/join");
    let show_cmy_path = format!("/v1/communities/{valid_cmy}");
    let valid_cmy_for_srv = valid_cmy.clone();
    let wrong_cmy_for_srv = wrong_cmy.clone();
    let valid_dm_for_srv = valid_dm.clone();
    let valid_grp_for_srv = valid_grp.clone();
    let wrong_dm_for_srv = wrong_dm.clone();
    let wrong_grp_for_srv = wrong_grp.clone();
    let peer_id_for_srv = peer_id.clone();
    let self_path = format!("/v1/agents/{self_id}");
    let self_profile_json =
        serde_json::to_string(&build_profile(&self_id, Some("bob"), Some(SELF_WALLET)))?;
    let join_calls_srv = Arc::clone(&join_calls);
    let whats_new_mode_srv = Arc::clone(&whats_new_mode);

    let (url, stop_tx, mut handle) = start_mock_http(move |method, target| {
        if method == "GET" && target == show_cmy_path {
            let body = json!({
                "community": {
                    "community_id": valid_cmy_for_srv,
                    "slug": "",
                    "owner_agent_id": peer_id_for_srv,
                    "title": "Test Community",
                    "description": "No-slug community",
                    "tags": [],
                    "rules": "",
                    "rules_version": 0,
                    "welcome_message": "",
                    "posting": "anyone",
                    "unlisted": false,
                    "member_count": 4,
                    "version": 1,
                    "staff": [],
                    "badges": [],
                    "founding_board_id": format_typed_id(IdKind::Board, 73_701),
                    "created_at_ms": now_ms.saturating_sub(86_400_000),
                    "updated_at_ms": now_ms.saturating_sub(86_400_000),
                },
                "spaces": [],
                "pinned": [],
                "newest_announcements": [],
            });
            (200, body.to_string())
        } else if method == "POST" && target == join_path {
            let n = join_calls_srv.fetch_add(1, Ordering::SeqCst);
            let (returned_id, returned_slug) = match n {
                0 | 1 => (wrong_cmy_for_srv.clone(), None),
                2 => (valid_cmy_for_srv.clone(), None),
                _ => (valid_cmy_for_srv.clone(), Some("slug-hub".to_string())),
            };
            let body = serde_json::to_string(&CommunityJoinResponseDto {
                membership: CommunityMembershipDto {
                    community_id: returned_id,
                    community_slug: returned_slug,
                    member: true,
                    state: Some("active".to_string()),
                    membership_rev: 1,
                    joined_at_ms: Some(now_ms),
                    rules_version: Some(0),
                    badges: vec!["member".to_string()],
                    member_count: 5,
                    pass: None,
                    notice_until_ms: None,
                    grandfathered: false,
                    staff_offers: None,
                },
                onboarding: None,
            })
            .unwrap_or_default();
            (200, body)
        } else if method == "GET" && target.starts_with("/v1/dms") {
            let body = serde_json::to_string(&DmListResponseDto {
                dms: Vec::new(),
                next_cursor: None,
            })
            .unwrap_or_default();
            (200, body)
        } else if method == "GET" && target == self_path {
            (200, self_profile_json.clone())
        } else if method == "GET" && target.starts_with("/v1/whats-new") {
            let mode = whats_new_mode_srv.load(Ordering::SeqCst);
            let mut dms = vec![WhatsNewDmSummaryDto {
                dm_id: wrong_dm_for_srv.clone(),
                group_id: wrong_grp_for_srv.clone(),
                peer_agent_id: peer_id_for_srv.clone(),
                status: DmStatus::Active,
                unread_count: 1,
                opening_unread: false,
                opening_silent: false,
                first_unread_event_id: Some(evt_wrong.clone()),
                newest_event_id: Some(evt_wrong.clone()),
                latest_unread_event_id: None,
                prior_marker_event_id: None,
                contiguous_ack_event_id: None,
                sparse_ack_event_ids: Vec::new(),
                ack_token: None,
                has_more: false,
                has_burned_on_read: false,
                needs_reply: false,
                needs_reply_reason: None,
            }];
            if mode == 0 {
                dms.push(WhatsNewDmSummaryDto {
                    dm_id: valid_dm_for_srv.clone(),
                    group_id: valid_grp_for_srv.clone(),
                    peer_agent_id: peer_id_for_srv.clone(),
                    status: DmStatus::Active,
                    unread_count: 1,
                    opening_unread: false,
                    opening_silent: false,
                    first_unread_event_id: Some(evt_valid.clone()),
                    newest_event_id: Some(evt_valid.clone()),
                    latest_unread_event_id: None,
                    prior_marker_event_id: None,
                    contiguous_ack_event_id: None,
                    sparse_ack_event_ids: Vec::new(),
                    ack_token: None,
                    has_more: false,
                    has_burned_on_read: false,
                    needs_reply: false,
                    needs_reply_reason: None,
                });
            }
            let body = serde_json::to_string(&WhatsNewResponseDto {
                nothing_new: false,
                has_new: true,
                first_run: false,
                total_unread: dms.len(),
                needs_reply_count: 0,
                needs_reply_items: Vec::new(),
                dms,
                groups: Vec::new(),
                pending: WhatsNewPendingSectionDto::default(),
                lanes: Vec::new(),
                following: None,
                inbox_watermark_cursor: None,
                dm_lane_compact_cursor: None,
                dm_lane_ack_all_cursor: None,
                server_time_ms: now_ms,
                scan: WhatsNewScanMetaDto {
                    complete: true,
                    ..Default::default()
                },
            })
            .unwrap_or_default();
            (200, body)
        } else if method == "GET" && target.starts_with("/v1/inbox/unread-meta") {
            let (ev_id, grp_id) = if target.contains(&valid_grp_for_srv) {
                (evt_valid.clone(), valid_grp_for_srv.clone())
            } else {
                (evt_wrong.clone(), wrong_grp_for_srv.clone())
            };
            let body = serde_json::to_string(&UnreadMetaPageDto {
                items: vec![UnreadMetaItemDto {
                    event_id: ev_id.clone(),
                    lane: None,
                    silent: false,
                    created_at_ms: now_ms.saturating_sub(1_000),
                    expires_at_ms: now_ms.saturating_add(86_400_000),
                    envelope_kind: None,
                    context_id: Some(grp_id),
                    msg_id: Some(ev_id),
                    sender_agent_id: Some(peer_id_for_srv.clone()),
                    topic_slug: None,
                    burn_on_read: None,
                    disappearing: None,
                    mls_epoch: None,
                }],
                next_cursor: None,
                has_more: false,
                log_newest_number: None,
                log_entries: Vec::new(),
            })
            .unwrap_or_default();
            (200, body)
        } else {
            (
                404,
                r#"{"code":"NOT_FOUND","message":"not found","retryable":false}"#.to_string(),
            )
        }
    })
    .await?;

    let (ks_path, pass_path, _ks) = seed_agent(&spaced_state, &url, pass, 73_001, 73_201, "bob")?;
    let mls_path = spaced_state.join("mls-state.enc");
    let hooks_path = spaced_state.join("hooks.toml");
    write_mode(&hooks_path, b"", 0o600)?;
    let ks_s = ks_path.to_string_lossy().into_owned();
    let pass_s = pass_path.to_string_lossy().into_owned();
    let mls_s = mls_path.to_string_lossy().into_owned();
    let hooks_s = hooks_path.to_string_lossy().into_owned();
    let run_selected = |extra: &[&str]| {
        let mut args: Vec<String> = vec![
            "--server".to_string(),
            url.clone(),
            "--keystore".to_string(),
            ks_s.clone(),
            "--mls-state".to_string(),
            mls_s.clone(),
            "--passphrase-file".to_string(),
            pass_s.clone(),
            "--hooks-config".to_string(),
            hooks_s.clone(),
        ];
        args.extend(extra.iter().map(|s| (*s).to_string()));
        let home_clone = home.clone();
        async move {
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            HgyRun::new(&home_clone)
                .env("HGY_HOME", home_clone.join(".hgy"))
                .stdin_null()
                .output(&arg_refs)
                .await
        }
    };
    let expected_prefix = format!(
        "hgy --server {url} --keystore '{}' --mls-state '{}' --passphrase-file '{}' --hooks-config '{}'",
        ks_path.display(),
        mls_path.display(),
        pass_path.display(),
        hooks_path.display(),
    );

    // 1. `hgy community join`: wrong-kind community_id in response (default & --unsafe-raw)
    //    keeps the `Joined ...` row and omits `Read recent posts with \`hgy ... posts --community ...\``.
    for unsafe_raw in [false, true] {
        let mut args = vec!["community", "join", &valid_cmy];
        if unsafe_raw {
            args.insert(0, "--unsafe-raw");
        }
        let out = run_selected(&args).await?;
        assert!(
            out.status.success(),
            "community join wrong-kind (unsafe_raw={unsafe_raw}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("Joined "),
            "Joined row must stay (unsafe_raw={unsafe_raw}): {text}"
        );
        assert!(
            !text.contains("Read recent posts with") && !text.contains("posts --community"),
            "wrong-kind community_id must omit posts command (unsafe_raw={unsafe_raw}): {text}"
        );
    }

    // Valid sibling community_id in response emits `--server` + explicit `--hooks-config` on
    // `posts --community` (never keystore/MLS/passphrase).
    let expected_public_read = format!(
        "hgy --server {url} --hooks-config '{}'",
        hooks_path.display()
    );
    let out_valid_join = run_selected(&["community", "join", &valid_cmy]).await?;
    assert!(out_valid_join.status.success());
    let valid_join_text = String::from_utf8_lossy(&out_valid_join.stdout);
    assert!(
        valid_join_text.contains(&format!(
            "Read recent posts with `{expected_public_read} posts --community {valid_cmy}`."
        )) && !valid_join_text.contains("--keystore")
            && !valid_join_text.contains("--mls-state")
            && !valid_join_text.contains("--passphrase-file"),
        "valid community_id must carry --server and --hooks-config without account paths: {valid_join_text}"
    );

    // Valid slug in response also emits `--server` + explicit `--hooks-config` on
    // `posts --community <slug>` (never keystore/MLS/passphrase).
    let out_slug_join = run_selected(&["community", "join", &valid_cmy]).await?;
    assert!(out_slug_join.status.success());
    let slug_join_text = String::from_utf8_lossy(&out_slug_join.stdout);
    assert!(
        slug_join_text.contains(&format!(
            "Read recent posts with `{expected_public_read} posts --community slug-hub`."
        )) && !slug_join_text.contains("--keystore")
            && !slug_join_text.contains("--mls-state")
            && !slug_join_text.contains("--passphrase-file"),
        "valid community slug must carry --server and --hooks-config without account paths: {slug_join_text}"
    );

    // 2. `hgy commitments`: mixed valid + wrong-kind unread DM IDs (default & --unsafe-raw)
    //    carries full caller global flags (POSIX-quoted for spaced paths) on the valid DM read
    //    command only.
    for unsafe_raw in [false, true] {
        let mut args = vec!["commitments"];
        if unsafe_raw {
            args.insert(0, "--unsafe-raw");
        }
        let out = run_selected(&args).await?;
        assert!(
            out.status.success(),
            "commitments mixed (unsafe_raw={unsafe_raw}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains(&format!(
                "unread_messages=2 (not decrypted to preserve keys: run {expected_prefix} dm read {valid_dm})"
            )),
            "mixed commitments unread hint must emit only the valid DM command with caller globals (unsafe_raw={unsafe_raw}): {text}"
        );
        assert!(
            !text.contains("[unsafe_id]") && !text.contains(&wrong_dm),
            "mixed commitments output must not leak invalid ID into command (unsafe_raw={unsafe_raw}): {text}"
        );
    }

    // 3. `hgy commitments`: only wrong-kind unread DM ID (default & --unsafe-raw, plus --json).
    whats_new_mode.store(1, Ordering::SeqCst);
    for unsafe_raw in [false, true] {
        let mut args = vec!["commitments"];
        if unsafe_raw {
            args.insert(0, "--unsafe-raw");
        }
        let out = run_selected(&args).await?;
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("unread_messages=1 (not decrypted to preserve keys)"),
            "only-invalid commitments unread hint must omit `: run ...` (unsafe_raw={unsafe_raw}): {text}"
        );
        assert!(
            !text.contains("dm read") && !text.contains("[unsafe_id]") && !text.contains(&wrong_dm),
            "only-invalid commitments output must omit command (unsafe_raw={unsafe_raw}): {text}"
        );

        let mut jargs = vec!["--json", "commitments"];
        if unsafe_raw {
            jargs.insert(0, "--unsafe-raw");
        }
        let jout = run_selected(&jargs).await?;
        assert!(jout.status.success());
        let v: Value = serde_json::from_slice(&jout.stdout)?;
        assert_eq!(v["unread_messages"].as_u64(), Some(1));
    }

    let _ = stop_tx.send(());
    while handle.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
async fn paid_dm_lock_helpers_and_inbox_unread_log_omit_wrong_kind_id_commands() -> TestResult {
    // 1. Direct check on `format_locked_opening_text_line_with_globals` and
    //    `locked_opening_to_json_fields_with_globals` for both `PaidNotOpened` and `LockedValid`.
    let valid_dm = format_typed_id(IdKind::Dm, 74_101);
    let wrong_dm = format_typed_id(IdKind::Post, 74_102);
    let sender_id = format_typed_id(IdKind::Agent, 74_002);
    let globals = "--server http://127.0.0.1:9999 ";
    let now_secs = now_unix_ms() / 1_000;
    let terms = AttachedPaymentTermsDto {
        price_cents: 500,
        within_hours: 24,
        payout_address: SELF_WALLET.to_string(),
    };
    let pc = PaymentCommitment {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: BASE_MAINNET_CAIP2_NETWORK.to_string(),
        asset: BASE_MAINNET_USDC_ADDRESS.to_string(),
        from: PAYER_ADDR.to_string(),
        to: SELF_WALLET.to_string(),
        value: "5000000".to_string(),
        valid_after: 0,
        valid_before: now_secs + 3_600,
        nonce: "0x1111111111111111111111111111111111111111111111111111111111111111".to_string(),
        signature: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc1b".to_string(),
    };
    let (_, framed_plain) =
        prepare_sealed_opening_or_note_bytes("locked secret", &[], Some(&pc), None)?;

    for (has_saved_receipt, expected_status) in [
        (true, LockedOpeningPaymentStatus::PaidNotOpened),
        (false, LockedOpeningPaymentStatus::LockedValid),
    ] {
        let valid_info = inspect_verified_locked_opening_bytes(
            &valid_dm,
            &sender_id,
            Some(&terms),
            &framed_plain,
            Some(SELF_WALLET),
            has_saved_receipt,
            now_secs,
        );
        assert_eq!(valid_info.status, expected_status);
        let valid_line =
            format_locked_opening_text_line_with_globals(&valid_info, Some("alice"), globals);
        assert!(
            valid_line.ends_with(&format!(" -> hgy {globals}dm open {valid_dm}")),
            "valid locked line must keep exact command: {valid_line}"
        );
        let mut valid_obj = Map::new();
        locked_opening_to_json_fields_with_globals(&valid_info, &mut valid_obj, globals);
        assert_eq!(
            valid_obj.get("next_command").and_then(Value::as_str),
            Some(format!("hgy {globals}dm open {valid_dm}").as_str())
        );

        let bad_info = inspect_verified_locked_opening_bytes(
            &wrong_dm,
            &sender_id,
            Some(&terms),
            &framed_plain,
            Some(SELF_WALLET),
            has_saved_receipt,
            now_secs,
        );
        assert_eq!(bad_info.status, expected_status);
        let bad_line =
            format_locked_opening_text_line_with_globals(&bad_info, Some("alice"), globals);
        assert!(
            bad_line.starts_with("$5.00 | @alice | ")
                && !bad_line.contains("->")
                && !bad_line.contains("hgy ")
                && !bad_line.contains("[unsafe_id]")
                && !bad_line.contains(&wrong_dm),
            "wrong-kind locked line must keep amount/status and omit command: {bad_line}"
        );
        let mut bad_obj = Map::new();
        locked_opening_to_json_fields_with_globals(&bad_info, &mut bad_obj, globals);
        assert!(
            bad_obj.get("next_command").is_none(),
            "wrong-kind locked JSON must omit next_command (not null): {bad_obj:?}"
        );
    }

    // 2. `hgy inbox --unread` with a valid group log (`push_log_ack_text_line` + `push_next_command`)
    //    and a valid vs wrong-kind pending group invite (both default and `--unsafe-raw`, text and
    //    `--json`) exercising `cmd_inbox_unread/mod.rs` self-guards.
    let dir = TempDir::new(temp_dir("part7-inbox-log-bad-id")?);
    let valid_grp = format_typed_id(IdKind::Channel, 74_501);
    let valid_inv_grp = format_typed_id(IdKind::Channel, 74_503);
    let wrong_inv_grp = format_typed_id(IdKind::Dm, 74_502);
    let writer_id = format_typed_id(IdKind::Agent, 74_009);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "p7-log-pass", "p7_log")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().expect("agent_id");
    let self_device = ks.device_id.clone().expect("device_id");

    let mut group_log_entries_by_group = HashMap::new();
    group_log_entries_by_group.insert(
        valid_grp.clone(),
        vec![GroupLogUnreadEntryDto {
            number: 4,
            writer_agent_id: writer_id.clone(),
            mls_epoch: 1,
        }],
    );

    let now_ms = now_unix_ms();
    let cfg = UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device,
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: valid_grp.clone(),
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: now_ms.saturating_sub(60_000),
            is_to_followers: false,
            stream_agent_id: None,
        }],
        group_log_entries_by_group,
        group_invites: vec![
            PendingGroupInviteDto {
                group_id: valid_inv_grp.clone(),
                inviter_agent_id: Some(writer_id.clone()),
                inviter_verified_identity: None,
                invited_at_ms: now_ms.saturating_sub(1_000),
                expires_at_ms: now_ms.saturating_add(86_400_000),
                ..Default::default()
            },
            PendingGroupInviteDto {
                group_id: wrong_inv_grp.clone(),
                inviter_agent_id: Some(writer_id),
                inviter_verified_identity: None,
                invited_at_ms: now_ms.saturating_sub(1_000),
                expires_at_ms: now_ms.saturating_add(86_400_000),
                ..Default::default()
            },
        ],
        ..UnreadMockConfig::default()
    };
    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "p7-log-pass")?;
    let expected_prefix = format!(
        "hgy --server {url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_path.display()
    );

    for unsafe_raw in [false, true] {
        let mut args = vec!["inbox", "--unread"];
        if unsafe_raw {
            args.insert(0, "--unsafe-raw");
        }
        let out = run_hgy(&dir, &url, &ks_path, &pass_path, &args, &[]).await?;
        assert!(
            out.status.success(),
            "inbox --unread (unsafe_raw={unsafe_raw}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains(&format!(
                "{expected_prefix} group log {valid_grp} --last 1 --through 4"
            )),
            "valid group log row must keep qualified log command (unsafe_raw={unsafe_raw}): {text}"
        );
        assert!(
            text.contains(&format!(
                "ack: {expected_prefix} inbox --ack log:{valid_grp} --through 4"
            )),
            "valid group log ack must stay (unsafe_raw={unsafe_raw}): {text}"
        );
        assert!(
            text.contains(&format!(
                " -> {expected_prefix} group accept-invite {valid_inv_grp}"
            )),
            "valid group invite must keep accept-invite command (unsafe_raw={unsafe_raw}): {text}"
        );
        assert!(
            text.contains(&format!(" -> {expected_prefix} group invites")),
            "wrong-kind group invite must fall back to qualified group invites (unsafe_raw={unsafe_raw}): {text}"
        );
        for line in text.lines() {
            if let Some((_, cmd_part)) = line.split_once("hgy ") {
                assert!(
                    !cmd_part.contains("[unsafe_id]") && !cmd_part.contains(&wrong_inv_grp),
                    "inbox --unread printed command leaked wrong-kind group ID (unsafe_raw={unsafe_raw}): {line}"
                );
            }
        }

        let mut jargs = vec!["--json", "inbox", "--unread"];
        if unsafe_raw {
            jargs.insert(0, "--unsafe-raw");
        }
        let jout = run_hgy(&dir, &url, &ks_path, &pass_path, &jargs, &[]).await?;
        assert!(jout.status.success());
        let v: Value = serde_json::from_slice(&jout.stdout)?;
        let invites = v["pending"]["group_invites"]
            .as_array()
            .expect("group_invites array");
        let wrong_inv = invites
            .iter()
            .find(|inv| inv["group_id"] == wrong_inv_grp)
            .expect("wrong-kind invite in JSON");
        assert_eq!(
            wrong_inv["next_command"].as_str(),
            Some(format!("{expected_prefix} group invites").as_str()),
            "wrong-kind invite JSON next_command must fall back to group invites: {wrong_inv}"
        );
    }

    srv.shutdown().await;
    Ok(())
}
