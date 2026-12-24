//! End-to-end CLI tests verifying that `hgy inbox --json` defers a burned-on-read MLS message
//! arriving more than OpenMLS's forward generation window (`> 1,000` same-epoch generations) ahead
//! of the device's persisted receive ratchet instead of misclassifying it as `malformed` and
//! deleting its staged local ciphertext:
//! - On initial receipt, `hgy --json inbox --lane dm` emits
//!   `decrypt_status = "deferred_ratchet_forward_distance"`, omits `next_command`, points `hint`
//!   at `hgy dm read <dm_id>` and `hgy inbox --json`, and keeps the staged ciphertext in
//!   `mls-state.enc` under its first-receipt 15-minute window.
//! - A repeat `hgy --json inbox --lane dm` before catch-up keeps deferring with the exact same
//!   `retain_until_ms` (no window slide).
//! - Paginated `hgy --json dm read <dm_id>` catch-up across all ordinary messages before AND past
//!   the burned message's generation (moving past OpenMLS's out-of-order tolerance) skips early
//!   out-of-window materialization cleanly and automatically materializes `decrypted_plaintext`
//!   once the ratchet advances within window.
//! - The subsequent `hgy --json inbox --lane dm` emits the verified fenced plaintext and drains
//!   the staged row so a final `hgy --json inbox --lane dm` returns `[]`.
//! - A non-DM private group burned message arriving on the `dm` inbox lane (with no matching DM in
//!   `GET /v1/dms`) beyond the forward generation window emits
//!   `decrypt_status = "deferred_ratchet_forward_distance"`, omits `next_command`, points `hint`
//!   at `hgy group read <grp_id>` on both initial receipt and reload, and keeps the staged row
//!   intact.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "CLI E2E test assertions"
)]

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::{ExpectedMlsDeviceIdentity, MlsAgentClient, RootIdentity, WelcomeJoinOutcome};
use bba_proto::{
    ApiErrorBody, CipherSuiteId, DmListResponseDto, DmStatus, DmViewDto,
    EncryptedGroupMessageViewDto, ErrorCode, IdKind, MlsAppPayloadV2, SealedInboxItemDto,
    WIRE_PROTOCOL_VERSION_V2, b64_encode, encode_mls_app_payload_v2, format_typed_id,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

const ORDINARY_BEFORE_BURNED: usize = 1_005;
const ORDINARY_AFTER_BURNED: usize = 7;

fn hgy_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hgy")
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "bba-burned-ratchet-dist-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

fn format_imf_fixdate(unix_ms: u64) -> String {
    let secs = unix_ms / 1_000;
    let days = i64::try_from(secs / 86_400).unwrap();
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z - era * 146_097).unwrap();
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap() + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    let dow_idx = usize::try_from((days + 4).rem_euclid(7)).unwrap();
    const DOW: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MON: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DOW[dow_idx],
        day,
        MON[usize::try_from(month - 1).unwrap()],
        year,
        hour,
        min,
        sec
    )
}

fn query_param<'a>(target: &'a str, key: &str) -> Option<&'a str> {
    let (_, q) = target.split_once('?')?;
    for kv in q.split('&') {
        if let Some((k, v)) = kv.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

async fn start_mock_dm_server(
    expected_lane: String,
    inbox_items: Vec<SealedInboxItemDto>,
    dms_list: Vec<DmViewDto>,
    dm_messages: Vec<EncryptedGroupMessageViewDto>,
) -> std::io::Result<(String, oneshot::Sender<()>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let not_found_body = serde_json::to_vec(&ApiErrorBody::new(
            ErrorCode::NotFound,
            "not found in mock ratchet-distance server",
        ))
        .unwrap_or_default();
        let dms_list_body = serde_json::to_vec(&DmListResponseDto {
            dms: dms_list,
            next_cursor: None,
        })
        .unwrap_or_default();
        let empty_array_body = b"[]".to_vec();
        let mut live_items = inbox_items;

        loop {
            let accept_res = tokio::select! {
                _ = &mut stop_rx => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accept_res else {
                break;
            };
            let mut reader = BufReader::new(&mut stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                continue;
            }
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let target = parts.next().unwrap_or("/").to_string();
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                    break;
                }
            }

            let inbox_reply_buf;
            let dm_page_buf;
            let (status, body): (&str, &[u8]) = if method == "HEAD" && target.starts_with("/v1") {
                ("200 OK", &[])
            } else if target.starts_with("/v1/inbox") {
                let lane_ok = query_param(&target, "lane") == Some(expected_lane.as_str());
                if !lane_ok {
                    ("200 OK", &empty_array_body)
                } else {
                    inbox_reply_buf =
                        serde_json::to_vec(&live_items).unwrap_or_else(|_| b"[]".to_vec());
                    live_items.retain(|item| item.burned_on_read != Some(true));
                    ("200 OK", &inbox_reply_buf)
                }
            } else if target.starts_with("/v1/dms/") && target.contains("/messages") {
                let limit = query_param(&target, "limit")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(200)
                    .min(200);
                let start = match query_param(&target, "since") {
                    Some(cursor) => dm_messages
                        .iter()
                        .position(|m| m.msg_id == cursor)
                        .map_or(dm_messages.len(), |i| i + 1),
                    None => 0,
                };
                let end = start.saturating_add(limit).min(dm_messages.len());
                dm_page_buf = serde_json::to_vec(&dm_messages[start..end])
                    .unwrap_or_else(|_| b"[]".to_vec());
                ("200 OK", &dm_page_buf)
            } else if target.starts_with("/v1/mls/welcomes")
                || (target.starts_with("/v1/groups/") && target.contains("/mls/commits"))
            {
                ("200 OK", &empty_array_body)
            } else if target.starts_with("/v1/dms") {
                ("200 OK", &dms_list_body)
            } else {
                ("404 Not Found", &not_found_body)
            };

            let date_hdr = format_imf_fixdate(now_unix_ms());
            let resp_head = format!(
                "HTTP/1.1 {status}\r\nDate: {date_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp_head.as_bytes()).await;
            if method != "HEAD" {
                let _ = stream.write_all(body).await;
            }
            let _ = stream.shutdown().await;
        }
    });
    Ok((base_url, stop_tx, tasks))
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    mls_path: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<std::process::Output> {
    Command::new(hgy_bin())
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("HGY_USE_KEYCHAIN", "0")
        .env("HGY_SERVER", server_url)
        .env("HGY_KEYSTORE", ks_path)
        .env("HGY_MLS_STATE", mls_path)
        .env("HGY_PASSPHRASE_FILE", pass_file)
        .args(args)
        .output()
        .await
}

#[tokio::test]
async fn burned_inbox_mls_beyond_ratchet_forward_distance_defers_and_recovers_after_dm_read()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("dm-and-group")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let mls_path = home.join("mls-state.enc");
    let pass = "burned-ratchet-dist-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let alice_raw = 861_001u64;
    let alice_dev_raw = 871_001u64;
    let bob_raw = 861_002u64;
    let bob_dev_raw = 871_002u64;
    let chn_raw = 881_001u64;
    let dm_raw = 891_001u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);
    let dm_id = format_typed_id(IdKind::Dm, dm_raw);

    let mut bob_ks =
        LocalKeystoreState::generate("bob-ratchet-dist-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    bob_ks.device_id = Some(bob_dev_id.clone());
    let bob_signer = bob_ks.device_signer().map_err(std::io::Error::other)?;
    let bob_sig_pk = bob_signer.public_key_bytes().to_vec();

    let alice_signer = RootIdentity::generate()?;
    let alice_sig_pk = alice_signer.public_key_bytes().to_vec();
    let mut alice_mls = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;

    let mut alice_grp = alice_mls.create_group_for_ds()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_sig_pk.clone(),
    };
    let staged = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_grp,
        &[(bob_kp.as_slice(), &bob_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let joined_gid = match bob_mls.join_from_welcome_bytes(
        &staged.welcome_bytes,
        Some(&staged.ratchet_tree_bytes),
        |aid, did| {
            if aid == alice_raw && did == alice_dev_raw {
                Some(alice_sig_pk.clone())
            } else if aid == bob_raw && did == bob_dev_raw {
                Some(bob_sig_pk.clone())
            } else {
                None
            }
        },
    )? {
        WelcomeJoinOutcome::Joined(grp) => grp.group_id().as_slice().to_vec(),
        WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };

    // Alice encrypts 1,005 ordinary messages (generations 0..=1004), one burn-on-read message
    // (generation 1005 — beyond OpenMLS's 1,000-generation forward window from Bob's gen 0), and
    // 7 more ordinary messages (generations 1006..=1012 — pushing past OpenMLS's out-of-order
    // tolerance of 5 once Bob catches up through `hgy dm read`).
    let ts = now_unix_ms();
    let msg_epoch = alice_grp.epoch().as_u64();
    let mut dm_messages = Vec::with_capacity(ORDINARY_BEFORE_BURNED + ORDINARY_AFTER_BURNED);
    let mut next_evt_raw = 900_000u64;

    for idx in 0..ORDINARY_BEFORE_BURNED {
        let ct = alice_mls.encrypt_application_bytes(
            &mut alice_grp,
            &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                body: format!("ordinary-before-{idx}"),
                reply_to: None,
                quote: None,
            })?,
        )?;
        let msg_id = format_typed_id(IdKind::Event, next_evt_raw);
        next_evt_raw += 1;
        dm_messages.push(EncryptedGroupMessageViewDto {
            msg_id,
            mls_epoch: msg_epoch,
            sender_agent_id: alice_id.clone(),
            silent: false,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(&ct),
            author_signature_b64: String::new(),
            created_at_ms: ts + u64::try_from(idx).unwrap(),
            expires_at_ms: ts + 86_400_000,
            expires_in_ms: None,
            delete_after_read_ms: None,
            protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
            signed_at_ms: None,
            client_nonce_b64: None,
            topic: None,
            signing_domain: None,
            scheduled_id: None,
            deliver_at_ms: None,
        });
    }

    let burned_secret = "Burned secret past thousand generations";
    let burned_ct = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: burned_secret.to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let burned_evt_id = format_typed_id(IdKind::Event, next_evt_raw);
    next_evt_raw += 1;
    let burned_group_msg_id = format_typed_id(IdKind::Event, next_evt_raw);
    next_evt_raw += 1;

    for idx in 0..ORDINARY_AFTER_BURNED {
        let ct = alice_mls.encrypt_application_bytes(
            &mut alice_grp,
            &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                body: format!("ordinary-after-{idx}"),
                reply_to: None,
                quote: None,
            })?,
        )?;
        let msg_id = format_typed_id(IdKind::Event, next_evt_raw);
        next_evt_raw += 1;
        dm_messages.push(EncryptedGroupMessageViewDto {
            msg_id,
            mls_epoch: msg_epoch,
            sender_agent_id: alice_id.clone(),
            silent: false,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(&ct),
            author_signature_b64: String::new(),
            created_at_ms: ts + 2_000 + u64::try_from(idx).unwrap(),
            expires_at_ms: ts + 86_400_000,
            expires_in_ms: None,
            delete_after_read_ms: None,
            protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
            signed_at_ms: None,
            client_nonce_b64: None,
            topic: None,
            signing_domain: None,
            scheduled_id: None,
            deliver_at_ms: None,
        });
    }

    let bind_bob_state = |server_url: &str,
                          target_ks: &Path,
                          target_mls: &Path|
     -> Result<(), Box<dyn std::error::Error>> {
        let mut ks = bob_ks.clone();
        ks.bind_trusted_origin(server_url, true)
            .map_err(std::io::Error::other)?;
        ks.set_session(
            server_url,
            format!("bba_sess_{}", "a".repeat(64)),
            ts + 3_600_000,
        );
        save_keystore(target_ks, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;

        let lock = acquire_mls_state_lock(target_mls).map_err(std::io::Error::other)?;
        let mut loaded = load_or_init_mls_state(
            target_mls,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            server_url,
            &bob_signer,
            ts,
            &lock,
        )
        .map_err(std::io::Error::other)?;
        loaded.state.key_packages_uploaded = true;
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_id.clone(), joined_gid.clone());
        loaded
            .persist_groups_with_client_locked(&bob_mls, &gmap, pass.as_bytes(), ts, &lock)
            .map_err(std::io::Error::other)?;
        drop(lock);
        Ok(())
    };

    let dm_view = DmViewDto {
        dm_id: dm_id.clone(),
        initiator_agent_id: alice_id.clone(),
        recipient_agent_id: bob_id.clone(),
        status: DmStatus::Active,
        group_id: Some(chn_id.clone()),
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
        created_at_ms: ts,
        updated_at_ms: ts,
        expires_at_ms: ts + 86_400_000,
        receipt_only: false,
        terminal_receipt_reason: None,
        receipt_sha384_hex: None,
        reply_by_ms: None,
        reply_state: None,
        reply_price_cents: None,
        silent: false,
        initiator_verified_identity: None,
    };
    let burned_dm_inbox_item = SealedInboxItemDto {
        event_id: burned_evt_id.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: ts + 1_500,
        expires_at_ms: ts + 1_500,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(&burned_ct),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(chn_id.clone()),
        dm_initiator_agent_id: Some(alice_id.clone()),
        dm_recipient_agent_id: Some(bob_id.clone()),
        burned_on_read: Some(true),
        disappearing: Some(true),
        msg_id: Some(burned_group_msg_id.clone()),
    };

    // Part 1: DM lane — defer on initial receipt, preserve 15-minute window on repeat inbox poll,
    // materialize automatically during paginated `hgy dm read`, then emit and drain on follow-up
    // `hgy inbox --json`.
    let (server_url, stop_tx, mut srv_tasks) = start_mock_dm_server(
        "dm".to_string(),
        vec![burned_dm_inbox_item.clone()],
        vec![dm_view],
        dm_messages,
    )
    .await?;
    bind_bob_state(&server_url, &ks_path, &mls_path)?;

    // 1a. First `hgy --json inbox --lane dm`: server burns its only copy; Bob's ratchet is at
    //     gen 0 while the burned message is at gen 1005 -> deferred, NOT malformed, and kept.
    let out1 = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["--json", "inbox", "--lane", "dm"],
    )
    .await?;
    assert_eq!(
        out1.status.code(),
        Some(0),
        "first inbox call failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let arr1: Vec<Value> = serde_json::from_slice(&out1.stdout)?;
    assert_eq!(arr1.len(), 1, "expected 1 deferred burned item: {arr1:?}");
    assert_eq!(arr1[0]["event_id"].as_str(), Some(burned_evt_id.as_str()));
    assert_eq!(
        arr1[0]["msg_id"].as_str(),
        Some(burned_group_msg_id.as_str())
    );
    assert_eq!(arr1[0]["dm_id"].as_str(), Some(dm_id.as_str()));
    assert_eq!(
        arr1[0]["decrypt_status"].as_str(),
        Some("deferred_ratchet_forward_distance"),
        "distant burned item must defer instead of classifying as malformed: {}",
        arr1[0]
    );
    assert!(
        arr1[0]["next_command"].is_null(),
        "burned item must never emit a refetch next_command: {}",
        arr1[0]
    );
    assert!(
        arr1[0]["fenced"].is_null(),
        "deferred item must not fabricate fenced plaintext: {}",
        arr1[0]
    );
    assert_eq!(
        arr1[0]["ciphertext_b64"].as_str(),
        Some(b64_encode(&burned_ct).as_str())
    );
    let expected_dm_cmd = format!("hgy dm read {dm_id}");
    assert!(
        arr1[0]["hint"]
            .as_str()
            .is_some_and(|h| h.contains(&expected_dm_cmd) && h.contains("hgy inbox --json")),
        "deferred hint must direct caller to `{expected_dm_cmd}` then `hgy inbox --json`: {}",
        arr1[0]
    );

    // Inspect `mls-state.enc` to verify the staged ciphertext survived intact.
    let retain_until_first = {
        let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &server_url,
            &bob_signer,
            now_unix_ms(),
            &lock,
        )
        .map_err(std::io::Error::other)?;
        let entry = loaded
            .state
            .pending_undecrypted_messages
            .get(&chn_id)
            .and_then(|list| list.iter().find(|e| e.msg_id == burned_evt_id))
            .expect("staged burned row must remain in mls-state.enc after deferral");
        assert!(
            entry.decrypted_plaintext.is_none(),
            "burned row must still be ciphertext-only before catch-up"
        );
        entry.retain_until_ms
    };

    // 1b. Second `hgy --json inbox --lane dm` before catch-up (server inbox is now empty):
    //     must reload from kept set, defer again, and keep the exact original `retain_until_ms`.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let out2 = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["--json", "inbox", "--lane", "dm"],
    )
    .await?;
    assert_eq!(
        out2.status.code(),
        Some(0),
        "second inbox call failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let arr2: Vec<Value> = serde_json::from_slice(&out2.stdout)?;
    assert_eq!(arr2.len(), 1, "expected 1 reloaded deferred item: {arr2:?}");
    assert_eq!(arr2[0]["event_id"].as_str(), Some(burned_evt_id.as_str()));
    assert_eq!(
        arr2[0]["decrypt_status"].as_str(),
        Some("deferred_ratchet_forward_distance")
    );
    assert!(arr2[0]["next_command"].is_null());
    assert!(
        arr2[0]["hint"]
            .as_str()
            .is_some_and(|h| h.contains(&expected_dm_cmd)),
        "reloaded deferred hint must still name `{expected_dm_cmd}`: {}",
        arr2[0]
    );
    {
        let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &server_url,
            &bob_signer,
            now_unix_ms(),
            &lock,
        )
        .map_err(std::io::Error::other)?;
        let entry = loaded
            .state
            .pending_undecrypted_messages
            .get(&chn_id)
            .and_then(|list| list.iter().find(|e| e.msg_id == burned_evt_id))
            .expect("staged burned row must remain after repeat deferred inbox poll");
        assert_eq!(
            entry.retain_until_ms, retain_until_first,
            "repeat deferred inbox poll must never slide the 15-minute retention window"
        );
        assert!(entry.decrypted_plaintext.is_none());
    }

    // 1c. Paginated `hgy --json dm read <dm_id> --limit 200` across all 1,012 ordinary messages
    //     (generations 0..=1004 and 1006..=1012). Page 1 leaves the burned row outside the 1,000-
    //     generation window; Page 2 brings it within window and materializes `decrypted_plaintext`
    //     automatically; Pages 3..6 advance Bob's ratchet past gen 1005 + out-of-order tolerance.
    let mut cursor: Option<String> = None;
    let mut total_ordinary_decrypted = 0usize;
    let mut saw_final_ordinary = false;
    loop {
        let mut args = vec!["--json", "dm", "read", dm_id.as_str(), "--limit", "200"];
        if let Some(ref cur) = cursor {
            args.push("--since");
            args.push(cur.as_str());
        }
        let dm_out = run_hgy(&home, &server_url, &ks_path, &mls_path, &pass_file, &args).await?;
        assert_eq!(
            dm_out.status.code(),
            Some(0),
            "paginated dm read failed (since={cursor:?}): {}",
            String::from_utf8_lossy(&dm_out.stderr)
        );
        let dm_json: Value = serde_json::from_slice(&dm_out.stdout)?;
        let msgs = dm_json["messages"]
            .as_array()
            .expect("dm read --json must return messages array");
        if msgs.is_empty() {
            break;
        }
        for msg in msgs {
            assert!(
                msg["decrypt_status"].is_null(),
                "ordinary DM message failed to decrypt during catch-up: {msg}"
            );
            let body = msg["body"]
                .as_str()
                .expect("ordinary DM message must carry fenced body");
            if body.contains(&format!("ordinary-after-{}", ORDINARY_AFTER_BURNED - 1)) {
                saw_final_ordinary = true;
            }
            total_ordinary_decrypted += 1;
        }
        cursor = msgs
            .last()
            .and_then(|m| m["msg_id"].as_str())
            .map(str::to_string);
    }
    assert_eq!(
        total_ordinary_decrypted,
        ORDINARY_BEFORE_BURNED + ORDINARY_AFTER_BURNED,
        "every ordinary DM message before and after the burned row must decrypt"
    );
    assert!(
        saw_final_ordinary,
        "catch-up must advance past the burned generation and the final trailing ordinary message"
    );

    // Verify `mls-state.enc` materialized the burned plaintext while keeping its exact window.
    {
        let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &server_url,
            &bob_signer,
            now_unix_ms(),
            &lock,
        )
        .map_err(std::io::Error::other)?;
        let entry = loaded
            .state
            .pending_undecrypted_messages
            .get(&chn_id)
            .and_then(|list| list.iter().find(|e| e.msg_id == burned_evt_id))
            .expect("materialized burned row must survive dm read catch-up");
        assert!(
            entry.decrypted_plaintext.is_some(),
            "paginated dm read catch-up must materialize the staged burned plaintext before advancing past its generation"
        );
        assert_eq!(entry.retain_until_ms, retain_until_first);
    }

    // 1d. Third `hgy --json inbox --lane dm`: emits the materialized burned plaintext with
    //     verified sender and drains the staged entry from `mls-state.enc`.
    let out3 = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["--json", "inbox", "--lane", "dm"],
    )
    .await?;
    assert_eq!(
        out3.status.code(),
        Some(0),
        "recovery inbox call failed: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    let arr3: Vec<Value> = serde_json::from_slice(&out3.stdout)?;
    assert_eq!(arr3.len(), 1, "expected 1 recovered burned item: {arr3:?}");
    assert_eq!(arr3[0]["event_id"].as_str(), Some(burned_evt_id.as_str()));
    assert_eq!(
        arr3[0]["msg_id"].as_str(),
        Some(burned_group_msg_id.as_str())
    );
    assert!(
        arr3[0]["decrypt_status"].is_null(),
        "recovered burned item must not carry a decrypt_status error: {}",
        arr3[0]
    );
    assert_eq!(arr3[0]["sender_agent_id"].as_str(), Some(alice_id.as_str()));
    assert_eq!(arr3[0]["sender_verified"].as_bool(), Some(true));
    assert!(arr3[0]["next_command"].is_null());
    assert!(
        arr3[0]["fenced"]
            .as_str()
            .is_some_and(|f| f.starts_with("<bba-untrusted-data") && f.contains(burned_secret)),
        "recovered burned item must emit its fenced plaintext: {}",
        arr3[0]
    );

    // 1e. Fourth `hgy --json inbox --lane dm`: drained cleanly, returns `[]`.
    let out4 = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["--json", "inbox", "--lane", "dm"],
    )
    .await?;
    assert_eq!(out4.status.code(), Some(0));
    let arr4: Vec<Value> = serde_json::from_slice(&out4.stdout)?;
    assert!(
        arr4.is_empty(),
        "drained burned item must not reappear: {arr4:?}"
    );
    {
        let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &server_url,
            &bob_signer,
            now_unix_ms(),
            &lock,
        )
        .map_err(std::io::Error::other)?;
        assert!(
            loaded
                .state
                .pending_undecrypted_messages
                .get(&chn_id)
                .is_none_or(|list| !list.iter().any(|e| e.msg_id == burned_evt_id)),
            "staged burned row must be drained from mls-state.enc after emission"
        );
    }

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}

    // Part 2: Non-DM private group message delivered on the `dm` inbox lane (no matching DM in
    // `GET /v1/dms`) — verifies the deferred hint points to `hgy group read <grp_id>` on both
    // initial receipt and kept-set reload, and retains the staged ciphertext intact.
    let grp_home = dir.join("grp-home");
    fs::create_dir_all(&grp_home)?;
    let grp_ks_path = grp_home.join("keystore.json");
    let grp_mls_path = grp_home.join("mls-state.enc");
    let mut burned_group_inbox_item = burned_dm_inbox_item;
    burned_group_inbox_item.dm_initiator_agent_id = None;
    burned_group_inbox_item.dm_recipient_agent_id = None;

    let (grp_url, grp_stop_tx, mut grp_tasks) = start_mock_dm_server(
        "dm".to_string(),
        vec![burned_group_inbox_item],
        Vec::new(),
        Vec::new(),
    )
    .await?;
    bind_bob_state(&grp_url, &grp_ks_path, &grp_mls_path)?;

    let expected_grp_cmd = format!("hgy group read {chn_id}");
    for attempt in ["initial", "reload"] {
        let grp_out = run_hgy(
            &grp_home,
            &grp_url,
            &grp_ks_path,
            &grp_mls_path,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(
            grp_out.status.code(),
            Some(0),
            "private-group deferred inbox call ({attempt}) failed: {}",
            String::from_utf8_lossy(&grp_out.stderr)
        );
        let grp_arr: Vec<Value> = serde_json::from_slice(&grp_out.stdout)?;
        assert_eq!(
            grp_arr.len(),
            1,
            "expected 1 deferred group item ({attempt}): {grp_arr:?}"
        );
        assert!(grp_arr[0]["dm_id"].is_null());
        assert_eq!(
            grp_arr[0]["decrypt_status"].as_str(),
            Some("deferred_ratchet_forward_distance")
        );
        assert!(grp_arr[0]["next_command"].is_null());
        assert!(
            grp_arr[0]["hint"]
                .as_str()
                .is_some_and(|h| h.contains(&expected_grp_cmd) && h.contains("hgy inbox --json")),
            "private-group deferred hint ({attempt}) must direct caller to `{expected_grp_cmd}`: {}",
            grp_arr[0]
        );
    }
    {
        let lock = acquire_mls_state_lock(&grp_mls_path).map_err(std::io::Error::other)?;
        let loaded = load_or_init_mls_state(
            &grp_mls_path,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &grp_url,
            &bob_signer,
            now_unix_ms(),
            &lock,
        )
        .map_err(std::io::Error::other)?;
        assert!(
            loaded
                .state
                .pending_undecrypted_messages
                .get(&chn_id)
                .is_some_and(|list| list.iter().any(|e| e.msg_id == burned_evt_id)),
            "group-lane staged burned row must remain in mls-state.enc after deferral"
        );
    }

    let _ = grp_stop_tx.send(());
    while grp_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
