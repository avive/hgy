//! End-to-end regression test verifying that a burn-on-read MLS message sitting ONLY in
//! `inbox-filtered-recovery.enc` for the next epoch stays readable when `hgy dm read` catches up
//! the epoch-advancing commit and immediately drains six ordinary messages from the same sender in
//! that newly entered epoch (pushing past OpenMLS's 5-generation out-of-order receive window), and
//! that `hgy inbox --lane dm` then delivers it exactly once.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "CLI E2E test assertions"
)]

use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::http1::format_imf_fixdate;
use crate::common::run::HgyRun;
use crate::common::shown_keys::write_met_devices;
use bba_cli::inbox_recovery::{
    InboxRecoveryContext, UNSTAGED_BURNED_REASON, save_suppressed_inbox_items,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, MlsAgentClient, MlsCommitExtV2SignInput, RootIdentity,
    WelcomeJoinOutcome, canonical_mls_commit_ext_v2_bytes,
};
use bba_proto::{
    ApiErrorBody, CipherSuiteId, DmListResponseDto, DmStatus, DmViewDto,
    EncryptedGroupMessageViewDto, ErrorCode, IdKind, MlsAppPayloadV2, MlsCommitViewDto,
    SealedInboxItemDto, WIRE_PROTOCOL_VERSION_V2, b64_encode, encode_mls_app_payload_v2,
    format_typed_id,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

const ORDINARY_IN_NEW_EPOCH: usize = 6;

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

async fn start_mock_server(
    dms_list: Vec<DmViewDto>,
    commits: Vec<MlsCommitViewDto>,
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
            "not found in mock burned-recovery epoch-change server",
        ))
        .unwrap_or_default();
        let dms_list_body = serde_json::to_vec(&DmListResponseDto {
            dms: dms_list,
            next_cursor: None,
        })
        .unwrap_or_default();
        let empty_array_body = b"[]".to_vec();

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

            let commits_buf;
            let dm_page_buf;
            let (status, body): (&str, &[u8]) = if method == "HEAD" && target.starts_with("/v1") {
                ("200 OK", &[])
            } else if target.starts_with("/v1/inbox") || target.starts_with("/v1/mls/welcomes") {
                ("200 OK", &empty_array_body)
            } else if target.starts_with("/v1/groups/") && target.contains("/mls/commits") {
                let since_epoch = query_param(&target, "since_epoch")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                let filtered: Vec<&MlsCommitViewDto> =
                    commits.iter().filter(|c| c.epoch > since_epoch).collect();
                commits_buf = serde_json::to_vec(&filtered).unwrap_or_else(|_| b"[]".to_vec());
                ("200 OK", &commits_buf)
            } else if target.starts_with("/v1/dms/") && target.contains("/messages") {
                let start = match query_param(&target, "since") {
                    Some(cursor) => dm_messages
                        .iter()
                        .position(|m| m.msg_id == cursor)
                        .map_or(dm_messages.len(), |i| i + 1),
                    None => 0,
                };
                dm_page_buf =
                    serde_json::to_vec(&dm_messages[start..]).unwrap_or_else(|_| b"[]".to_vec());
                ("200 OK", &dm_page_buf)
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
    HgyRun::new(home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("HGY_USE_KEYCHAIN", "0")
        .server_env(server_url)
        .keystore_env(ks_path)
        .env("HGY_MLS_STATE", mls_path)
        .passphrase_file_env(pass_file)
        .output(args)
        .await
}

#[tokio::test]
async fn burned_recovery_item_for_next_epoch_survives_epoch_change_plus_six_messages_and_delivers_once()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("burned-epoch-change")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let mls_path = home.join("mls-state.enc");
    let pass = "burned-epoch-change-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let alice_raw = 862_001u64;
    let alice_dev1_raw = 872_001u64;
    let alice_dev2_raw = 872_002u64;
    let bob_raw = 862_002u64;
    let bob_dev_raw = 872_003u64;
    let chn_raw = 882_001u64;
    let dm_raw = 892_001u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_dev1_id = format_typed_id(IdKind::Device, alice_dev1_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);
    let dm_id = format_typed_id(IdKind::Dm, dm_raw);

    let mut bob_ks =
        LocalKeystoreState::generate("bob-burned-epoch-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev_id.clone());
    let bob_signer = bob_ks.device_signer().map_err(std::io::Error::other)?;
    let bob_sig_pk = bob_signer.public_key_bytes().to_vec();

    let alice_signer = RootIdentity::generate()?;
    let alice_sig_pk = alice_signer.public_key_bytes().to_vec();
    let alice_dev2_signer = RootIdentity::generate()?;
    let alice_dev2_sig_pk = alice_dev2_signer.public_key_bytes().to_vec();

    let mut alice_mls = MlsAgentClient::new_bound(alice_raw, alice_dev1_raw, &alice_signer)?;
    let alice_dev2_mls = MlsAgentClient::new_bound(alice_raw, alice_dev2_raw, &alice_dev2_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let alice_dev2_kp = alice_dev2_mls.create_key_package_bytes(false)?;

    // Epoch 0 -> Epoch 1: Alice adds Bob; Bob joins at epoch 1.
    let mut alice_grp = alice_mls.create_group_for_ds()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_sig_pk.clone(),
    };
    let staged_bob = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_grp,
        &[(bob_kp.as_slice(), &bob_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let joined_gid = match bob_mls.join_from_welcome_bytes(
        &staged_bob.welcome_bytes,
        Some(&staged_bob.ratchet_tree_bytes),
        |aid, did| {
            if aid == alice_raw && did == alice_dev1_raw {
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

    // Epoch 1 -> Epoch 2: Alice adds her second device, advancing the group to epoch 2.
    let ts = now_unix_ms();
    let expected_epoch = alice_grp.epoch().as_u64();
    assert_eq!(expected_epoch, 1);
    let alice_dev2_expected = ExpectedMlsDeviceIdentity {
        agent_id: alice_raw,
        device_id: alice_dev2_raw,
        device_signing_pubkey: alice_dev2_sig_pk.clone(),
    };
    let staged_ep2 = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_grp,
        &[(alice_dev2_kp.as_slice(), &alice_dev2_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let new_epoch = alice_grp.epoch().as_u64();
    assert_eq!(new_epoch, 2);

    let commit_nonce = [0x42u8; 16];
    let commit_sign_bytes = canonical_mls_commit_ext_v2_bytes(&MlsCommitExtV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        channel_id: chn_raw,
        expected_epoch,
        add_agent_ids: &[alice_raw],
        remove_agent_ids: &[],
        remove_device_id: None,
        commit_ciphertext: &staged_ep2.commit_bytes,
        new_group_info_sha384: None,
        welcomes_digest_sha384: None,
        signed_at_ms: ts,
        client_nonce: &commit_nonce,
    });
    let commit_sig = alice_signer.sign_bytes(&commit_sign_bytes)?;
    let ep2_commit_view = MlsCommitViewDto {
        group_id: chn_id.clone(),
        epoch: new_epoch,
        committer_agent_id: alice_id.clone(),
        committer_device_id: alice_dev1_id.clone(),
        created_at_ms: ts,
        commit_ciphertext_b64: b64_encode(&staged_ep2.commit_bytes),
        signature_suite: CipherSuiteId::MlDsa87,
        signing_domain: "bba-mls-commit-ext-v2".to_string(),
        author_signature_b64: b64_encode(&commit_sig),
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        new_active_device_leaves: 3,
        add_agent_ids: vec![alice_id.clone()],
        remove_agent_ids: Vec::new(),
        remove_device_id: None,
        signed_at_ms: Some(ts),
        client_nonce_b64: Some(b64_encode(&commit_nonce)),
        new_group_info_sha384_b64: None,
        welcomes_digest_sha384_b64: None,
        remove_if_expired_only: false,
    };

    // At epoch 2, Alice writes one burn-on-read message (generation 0) followed by six ordinary
    // messages (generations 1..=6, moving past OpenMLS's 5-generation out-of-order receive window).
    let burned_secret = "Burned secret imported right at epoch change";
    let burned_ct = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: burned_secret.to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let mut next_evt_raw = 910_000u64;
    let burned_evt_id = format_typed_id(IdKind::Event, next_evt_raw);
    next_evt_raw += 1;
    let burned_group_msg_id = format_typed_id(IdKind::Event, next_evt_raw);
    next_evt_raw += 1;

    let mut dm_messages = Vec::with_capacity(ORDINARY_IN_NEW_EPOCH);
    for idx in 0..ORDINARY_IN_NEW_EPOCH {
        let ct = alice_mls.encrypt_application_bytes(
            &mut alice_grp,
            &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                body: format!("ordinary-epoch2-{idx}"),
                reply_to: None,
                quote: None,
            })?,
        )?;
        let msg_id = format_typed_id(IdKind::Event, next_evt_raw);
        next_evt_raw += 1;
        dm_messages.push(EncryptedGroupMessageViewDto {
            msg_id,
            mls_epoch: new_epoch,
            sender_agent_id: alice_id.clone(),
            silent: false,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(&ct),
            author_signature_b64: String::new(),
            created_at_ms: ts + 100 + u64::try_from(idx).unwrap(),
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
        sender_proof: None,
        reply_answered_at_ms: None,
        attached_payment: None,
        ended_at_ms: None,
    };

    let (server_url, stop_tx, mut srv_tasks) =
        start_mock_server(vec![dm_view], vec![ep2_commit_view], dm_messages).await?;

    // Save Bob's keystore and MLS state still at epoch 1 (zero pending_undecrypted_messages).
    bob_ks
        .bind_trusted_origin(&server_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &server_url,
        format!("bba_sess_{}", "c".repeat(64)),
        ts + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        pass.as_bytes(),
        &bob_id,
        &bob_dev_id,
        &server_url,
        &bob_signer,
        ts,
        &lock,
    )
    .map_err(std::io::Error::other)?;
    loaded.state.key_packages_uploaded = true;
    loaded
        .state
        .cached_device_keys
        .insert((alice_raw, alice_dev1_raw), alice_sig_pk.clone());
    loaded
        .state
        .cached_device_keys
        .insert((alice_raw, alice_dev2_raw), alice_dev2_sig_pk.clone());
    let mut gmap = BTreeMap::new();
    gmap.insert(chn_id.clone(), joined_gid.clone());
    loaded
        .persist_groups_with_client_locked(&bob_mls, &gmap, pass.as_bytes(), ts, &lock)
        .map_err(std::io::Error::other)?;
    write_met_devices(
        &loaded.group_store.remembered_keys(),
        &[
            (alice_raw, alice_dev1_raw, alice_signer.public_key_bytes()),
            (
                alice_raw,
                alice_dev2_raw,
                alice_dev2_signer.public_key_bytes(),
            ),
        ],
    )
    .map_err(std::io::Error::other)?;
    assert!(loaded.state.pending_undecrypted_messages.is_empty());
    drop(lock);

    // Seed the epoch-2 burn-on-read item ONLY in `inbox-filtered-recovery.enc` (as left by an
    // earlier `hgy inbox` run while Bob's MLS state was still at epoch 1 or busy).
    let burned_dm_inbox_item = SealedInboxItemDto {
        event_id: burned_evt_id.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: ts + 50,
        expires_at_ms: ts + 50,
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
        msg_id: Some(burned_group_msg_id),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let seed_ctx = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass.as_bytes(),
        agent_id: &bob_id,
        device_id: &bob_dev_id,
        trusted_origin: &server_url,
        now_ms: ts,
    };
    let seeded = save_suppressed_inbox_items(
        &seed_ctx,
        &[(burned_dm_inbox_item, UNSTAGED_BURNED_REASON.to_string())],
    )
    .map_err(std::io::Error::other)?;
    assert_eq!(seeded.retained_total, 1);

    // 1. `hgy --json dm read` catches up epoch 1 -> epoch 2 (importing the recovery item right as
    //    epoch 2 opens) and drains all six ordinary epoch-2 messages past generation 0.
    let read_out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["--json", "dm", "read", &dm_id],
    )
    .await?;
    assert_eq!(
        read_out.status.code(),
        Some(0),
        "dm read failed: {}",
        String::from_utf8_lossy(&read_out.stderr)
    );
    let read_stdout = String::from_utf8(read_out.stdout)?;
    for idx in 0..ORDINARY_IN_NEW_EPOCH {
        assert!(
            read_stdout.contains(&format!("ordinary-epoch2-{idx}")),
            "expected ordinary-epoch2-{idx} in dm read output: {read_stdout}"
        );
    }

    // 2. First `hgy --json inbox --lane dm` must deliver the materialized burned message once.
    let inbox1 = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["--json", "inbox", "--lane", "dm"],
    )
    .await?;
    assert_eq!(
        inbox1.status.code(),
        Some(0),
        "first inbox call failed: {}",
        String::from_utf8_lossy(&inbox1.stderr)
    );
    let inbox1_json: Value = serde_json::from_slice(&inbox1.stdout)?;
    let items1 = inbox1_json
        .as_array()
        .expect("inbox JSON output must be an array");
    assert_eq!(
        items1.len(),
        1,
        "expected exactly one recovered burned item, got: {inbox1_json}"
    );
    assert_eq!(
        items1[0].get("event_id").and_then(Value::as_str),
        Some(burned_evt_id.as_str())
    );
    assert_eq!(
        items1[0].get("decrypt_status").and_then(Value::as_str),
        None,
        "expected burned recovery item to decrypt cleanly (no error decrypt_status) after epoch change + 6 messages, got: {inbox1_json}"
    );
    assert_eq!(
        items1[0].get("sender_verified").and_then(Value::as_bool),
        Some(true),
        "expected verified sender on decrypted burned recovery item, got: {inbox1_json}"
    );
    let fenced_text = items1[0]
        .get("fenced")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        fenced_text.contains(burned_secret),
        "expected decrypted fenced body containing `{burned_secret}`, got: {inbox1_json}"
    );

    // 3. Second `hgy --json inbox --lane dm` must be empty (delivered exactly once).
    let inbox2 = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["--json", "inbox", "--lane", "dm"],
    )
    .await?;
    assert_eq!(
        inbox2.status.code(),
        Some(0),
        "second inbox call failed: {}",
        String::from_utf8_lossy(&inbox2.stderr)
    );
    let inbox2_json: Value = serde_json::from_slice(&inbox2.stdout)?;
    assert_eq!(
        inbox2_json.as_array().map(Vec::len),
        Some(0),
        "expected burned item to be drained after first delivery, got: {inbox2_json}"
    );

    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while srv_tasks.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}
