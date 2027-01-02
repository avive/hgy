//! Proves two core invariants for printed continuation commands in inbox & DM paths:
//! 1. With default settings (`https://hyperground.net` reached through local `HTTPS_PROXY` +
//!    `HGY_TLS_CA_FILE`, default `$HOME/.hgy/keystore.json`, default MLS state, and `HGY_PASSPHRASE`
//!    without any global CLI flags), `hgy inbox --unread` (plain text and `--json`) and
//!    `hgy inbox --lane social` keep byte-for-byte bare `hgy ...` commands with zero extra flags.
//! 2. Local file paths NEVER leave this computer or enter hook callbacks, `hgy export --decrypt`,
//!    or cross-device ("read it on that other device") instructions, while local CLI outputs for
//!    the same invocation DO carry the caller's safe non-secret global flags.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "CLI integration test assertions"
)]

use crate::common::callback_capture::CallbackCapture;
use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::run::HgyRun;
use crate::common::sender_statements::{sender_keystore, sign_dm_opening, sign_inbox_request};
use crate::common::shown_keys::keys_answer;
use crate::common::unread_mock_server::{
    UnreadMockConfig, UnreadMockServer, make_dm_mls_inbox_item, make_dm_view, make_following_item,
    make_sealed_alert_item, seed_enrolled_agent, unread_temp_dir,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_payload_codec::prepare_sealed_opening_or_note_bytes;
use bba_crypto::{seal_dm_request, seal_ephemeral_inbox_alert};
use bba_proto::{
    AgentExportPageDto, ApiErrorBody, AttachedPaymentTermsDto, BASE_MAINNET_CAIP2_NETWORK,
    BASE_MAINNET_USDC_ADDRESS, CipherSuiteId, DeviceInboxSealDto, DmListResponseDto, DmStatus,
    DmViewDto, ENVELOPE_KIND_DM_REQUEST_LOCKED, ErrorCode, ExportGroupMembershipDto, ExportSection,
    GroupLogUnreadEntryDto, IdKind, PAYMENT_COMMITMENT_TYPE, PaymentCommitment,
    ReputationBreakdownDto, ReputationMetrics, SealedInboxItemDto, StandingTier, b64_encode,
    format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ALICE_ADDR: &str = "0x1111111111111111111111111111111111111111";
const BOB_ADDR: &str = "0x2222222222222222222222222222222222222222";
const NONCE_HEX: &str = "0x5555555555555555555555555555555555555555555555555555555555555555";
const SIG_HEX: &str = concat!(
    "0x",
    "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
    "1b"
);

#[tokio::test]
async fn default_settings_inbox_unread_and_inbox_stay_byte_for_byte_bare() -> TestResult {
    let dir = unread_temp_dir("default-bare")?;
    let default_home = dir.join("default-home");
    fs::create_dir_all(default_home.join(".hgy"))?;
    let passphrase = "default-bare-passphrase";

    let (_, _, mut ks) = seed_enrolled_agent(
        &dir,
        "https://hyperground.net",
        passphrase,
        "default_bare_agt",
    )?;
    let self_agent = ks.agent_id.clone().ok_or("missing agent_id")?;
    let self_device = ks.device_id.clone().ok_or("missing device_id")?;
    let peer_agent = format_typed_id(IdKind::Agent, 71_001);
    let dm_id = format_typed_id(IdKind::Dm, 71_101);
    let dm_grp_id = format_typed_id(IdKind::Channel, 71_102);
    let dm_bad_id = format_typed_id(IdKind::Dm, 71_103);
    let grp_id = format_typed_id(IdKind::Channel, 71_201);
    let post_id = format_typed_id(IdKind::Post, 71_301);
    let following_post_id = format_typed_id(IdKind::Post, 71_302);
    let social_evt = format_typed_id(IdKind::Event, 71_401);
    let dm_evt = format_typed_id(IdKind::Event, 71_402);
    let dm_bad_evt = format_typed_id(IdKind::Event, 71_403);
    let following_evt = format_typed_id(IdKind::Event, 71_404);

    let now = now_unix_ms();
    ks.bind_trusted_origin("https://hyperground.net", true)?;
    ks.set_session(
        "https://hyperground.net",
        format!("bba_sess_{}", "d".repeat(64)),
        now.saturating_add(3_600_000),
    );
    let default_ks = default_home.join(".hgy").join("keystore.json");
    save_keystore(&default_ks, passphrase.as_bytes(), &ks)?;

    let mention_alert = make_sealed_alert_item(
        &ks,
        &social_evt,
        "social",
        &json!({
            "event": "on_mention",
            "post_id": post_id,
            "author_agent_id": peer_agent,
            "author_username": "peer_bare",
            "post_title": "Bare command check",
        }),
        false,
    )?;

    // Build an expired locked paid DM so `locked_without_valid_payment_next_command` appears too.
    let expired_dm_item = SealedInboxItemDto {
        event_id: dm_bad_evt.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now.saturating_sub(10_000),
        expires_at_ms: now.saturating_add(86_400_000),
        cipher_suite: ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(b"ek"),
        ciphertext_b64: b64_encode(b"ct"),
        device_seals: Vec::new(),
        envelope_kind: Some(ENVELOPE_KIND_DM_REQUEST_LOCKED.to_string()),
        context_id: Some(dm_bad_id.clone()),
        dm_initiator_agent_id: Some(peer_agent.clone()),
        dm_recipient_agent_id: Some(self_agent.clone()),
        burned_on_read: None,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let mut bad_dm = make_dm_view(
        &dm_bad_id,
        &peer_agent,
        &self_agent,
        DmStatus::PendingApproval,
        None,
    );
    bad_dm.attached_payment = Some(AttachedPaymentTermsDto {
        price_cents: 1_000,
        within_hours: 24,
        payout_address: BOB_ADDR.to_string(),
    });

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device,
        active_dms: vec![make_dm_view(
            &dm_id,
            &peer_agent,
            &self_agent,
            DmStatus::Active,
            Some(&dm_grp_id),
        )],
        pending_dm_requests: vec![bad_dm],
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: now.saturating_sub(60_000),
            is_to_followers: false,
            stream_agent_id: None,
        }],
        following_items: vec![make_following_item(
            &following_evt,
            &following_post_id,
            &peer_agent,
            "Followed update",
            "Body text",
        )],
        ..Default::default()
    };
    cfg.inbox_by_lane
        .insert("social".to_string(), vec![mention_alert]);
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![
            make_dm_mls_inbox_item(&dm_evt, &dm_grp_id, &peer_agent, false, false),
            expired_dm_item,
        ],
    );
    cfg.group_log_entries_by_group.insert(
        grp_id.clone(),
        vec![GroupLogUnreadEntryDto {
            number: 1,
            mls_epoch: 1,
            writer_agent_id: peer_agent.clone(),
        }],
    );

    let srv = UnreadMockServer::start_https(&dir, cfg).await?;
    let ca_pem = srv.ca_pem_path().ok_or("missing ca_pem_path")?;
    let proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: srv.addr(),
        required_auth: None,
    })
    .await?;

    let hgy_default = HgyRun::new(&default_home)
        .env("HGY_PASSPHRASE", passphrase)
        .env("HTTPS_PROXY", proxy.http_url())
        .env("HGY_TLS_CA_FILE", ca_pem);
    let run_default = |args: &[&str]| {
        let hgy_default = hgy_default.clone();
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        async move {
            let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
            hgy_default.output(&refs).await
        }
    };

    // 0. Before any scan, cold `inbox --ack all` (text and `--json`), missing-frontier `--ack`,
    //    and paid flag-correction hints all stay byte-for-byte bare with default settings.
    let cold_ack_txt = run_default(&["inbox", "--ack", "all"]).await?;
    assert!(
        cold_ack_txt.status.success(),
        "default cold inbox --ack all failed: {}",
        String::from_utf8_lossy(&cold_ack_txt.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&cold_ack_txt.stdout).trim(),
        "No reported items to acknowledge. Run `hgy inbox --unread` first."
    );
    let cold_ack_json = run_default(&["--json", "inbox", "--ack", "all"]).await?;
    assert!(cold_ack_json.status.success());
    let cold_ack_v: Value = serde_json::from_slice(&cold_ack_json.stdout)?;
    assert_eq!(
        cold_ack_v["message"],
        "No reported items to acknowledge. Run `hgy inbox --unread` first."
    );
    let missing_frontier = run_default(&["--json", "inbox", "--ack", "lane:social"]).await?;
    assert_eq!(missing_frontier.status.code(), Some(2));
    let mf_err: Value = serde_json::from_slice(&missing_frontier.stderr)?;
    assert_eq!(
        mf_err["message"],
        "no reported event frontier for `lane:social`; run `hgy inbox --unread` first"
    );
    let bad_unread_all = run_default(&["--json", "inbox", "--unread", "--all"]).await?;
    assert_eq!(bad_unread_all.status.code(), Some(2));
    let bad_unread_all_err: Value = serde_json::from_slice(&bad_unread_all.stderr)?;
    assert_eq!(
        bad_unread_all_err["hint"],
        "run `hgy inbox --unread --paid --all` to include expired and invalid locked messages"
    );
    let bad_paid_ack = run_default(&["--json", "inbox", "--unread", "--paid", "--ack"]).await?;
    assert_eq!(bad_paid_ack.status.code(), Some(2));
    let bad_paid_ack_err: Value = serde_json::from_slice(&bad_paid_ack.stderr)?;
    assert_eq!(
        bad_paid_ack_err["hint"],
        "run `hgy inbox --unread --paid` or `hgy inbox --unread --paid --all`"
    );

    // 1. Plain-text `hgy inbox --unread` with default settings stays byte-for-byte bare.
    let txt_out = run_default(&["inbox", "--unread"]).await?;
    assert!(
        txt_out.status.success(),
        "default inbox --unread text failed: {}",
        String::from_utf8_lossy(&txt_out.stderr)
    );
    let txt = String::from_utf8_lossy(&txt_out.stdout);
    let txt_err = String::from_utf8_lossy(&txt_out.stderr);
    for forbidden in [
        "--server",
        "--keystore",
        "--mls-state",
        "--passphrase-file",
        "--hooks-config",
    ] {
        assert!(
            !txt.contains(forbidden) && !txt_err.contains(forbidden),
            "default settings must never emit `{forbidden}` in text mode:\nstdout:\n{txt}\nstderr:\n{txt_err}"
        );
    }
    assert!(
        txt.contains(&format!(
            "ack: hgy inbox --ack dm:{dm_id} --through {dm_evt}"
        )),
        "missing bare dm ack line:\n{txt}"
    );
    assert!(
        txt.contains(&format!(
            "ack: hgy inbox --ack lane:social --through {social_evt}"
        )),
        "missing bare social ack line:\n{txt}"
    );
    assert!(
        txt.contains(&format!("ack: hgy inbox --ack log:{grp_id} --through 1")),
        "missing bare log ack line:\n{txt}"
    );
    assert!(
        txt.contains(&format!(
            "ack: hgy inbox --ack following --through {following_evt}"
        )),
        "missing bare following ack line:\n{txt}"
    );
    assert!(
        txt.contains("1 locked message without a valid payment -> hgy inbox --unread --paid --all"),
        "missing bare invalid-paid-dm line:\n{txt}"
    );
    assert!(
        txt.contains("`hgy inbox --ack all`"),
        "missing bare first-run ack guidance note:\n{txt}"
    );

    // 2. JSON `hgy --json inbox --unread` with default settings stays byte-for-byte bare.
    let json_out = run_default(&["--json", "inbox", "--unread"]).await?;
    assert!(
        json_out.status.success(),
        "default inbox --unread --json failed: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let json_raw = String::from_utf8_lossy(&json_out.stdout);
    for forbidden in [
        "--server",
        "--keystore",
        "--mls-state",
        "--passphrase-file",
        "--hooks-config",
    ] {
        assert!(
            !json_raw.contains(forbidden),
            "default settings must never emit `{forbidden}` in --json:\n{json_raw}"
        );
    }
    let v: Value = serde_json::from_str(&json_raw)?;
    assert_eq!(
        v["dms"][0]["ack_command"],
        format!("hgy inbox --ack dm:{dm_id} --through {dm_evt}")
    );
    assert_eq!(
        v["lanes"]
            .as_array()
            .and_then(|arr| arr.iter().find(|l| l["lane"] == "social"))
            .and_then(|l| l["ack_command"].as_str()),
        Some(format!("hgy inbox --ack lane:social --through {social_evt}").as_str())
    );
    assert_eq!(
        v["groups"][0]["log_ack_command"],
        format!("hgy inbox --ack log:{grp_id} --through 1")
    );
    assert_eq!(
        v["following"]["ack_command"],
        format!("hgy inbox --ack following --through {following_evt}")
    );
    assert_eq!(
        v["locked_without_valid_payment_next_command"],
        "hgy inbox --unread --paid --all"
    );

    // After saving one baseline ack, the steady-state `--through` guidance note stays bare too.
    let ack_out = run_default(&["inbox", "--ack", "lane:social", "--through", &social_evt]).await?;
    assert!(
        ack_out.status.success(),
        "default social ack failed: {}",
        String::from_utf8_lossy(&ack_out.stderr)
    );
    let steady_txt_out = run_default(&["inbox", "--unread"]).await?;
    assert!(steady_txt_out.status.success());
    let steady_txt = String::from_utf8_lossy(&steady_txt_out.stdout);
    assert!(
        steady_txt.contains("`hgy inbox --ack <target> --through <id>`")
            && !steady_txt.contains("--server")
            && !steady_txt.contains("--keystore"),
        "steady-state default ack note must stay bare:\n{steady_txt}"
    );

    // 3. Plain-text `hgy inbox --lane social` with default settings emits bare `hgy read`.
    let inbox_social = run_default(&["inbox", "--lane", "social"]).await?;
    assert!(
        inbox_social.status.success(),
        "default inbox --lane social failed: {}",
        String::from_utf8_lossy(&inbox_social.stderr)
    );
    let social_txt = String::from_utf8_lossy(&inbox_social.stdout);
    assert!(
        social_txt.contains(&format!("— read with `hgy read {post_id} --tree`")),
        "default inbox --lane social must emit bare read command:\n{social_txt}"
    );
    assert!(
        !social_txt.contains("--server") && !social_txt.contains("--keystore"),
        "default inbox --lane social must not carry flags:\n{social_txt}"
    );

    drop(proxy);
    srv.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn watch_hooks_export_and_other_device_alerts_never_leak_local_paths() -> TestResult {
    let dir = temp_dir("part1-rule3-bare")?;
    let secret_dir = dir.join("LOCAL_ONLY_SECRET_7482");
    fs::create_dir_all(&secret_dir)?;
    let ks_path = secret_dir.join("ks.json");
    let mls_path = secret_dir.join("mls.enc");
    let pass_file = secret_dir.join("pass.txt");
    let passphrase = "rule3-bare-test-passphrase";
    write_mode(&pass_file, format!("{passphrase}\n").as_bytes(), 0o600)?;

    let self_raw = 72_001u64;
    let self_dev_raw = 72_002u64;
    let other_dev_raw = 72_003u64;
    let sender_raw = 72_004u64;
    let dm_raw = 72_101u64;
    let grp_raw = 72_201u64;

    let self_id = format_typed_id(IdKind::Agent, self_raw);
    let self_dev_id = format_typed_id(IdKind::Device, self_dev_raw);
    let other_dev_id = format_typed_id(IdKind::Device, other_dev_raw);
    let sender_id = format_typed_id(IdKind::Agent, sender_raw);
    let dm_id = format_typed_id(IdKind::Dm, dm_raw);
    let grp_id = format_typed_id(IdKind::Channel, grp_raw);
    let evt_locked = format_typed_id(IdKind::Event, 72_301);
    let evt_mls = format_typed_id(IdKind::Event, 72_302);
    let evt_unsealed = format_typed_id(IdKind::Event, 72_303);

    let mut ks = LocalKeystoreState::generate("rule3-self")?;
    ks.agent_id = Some(self_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(self_dev_id.clone());
    ks.username = Some("bob_rule3".to_string());

    let other_ks = LocalKeystoreState::generate("rule3-other-dev")?;
    let sender_ks = sender_keystore(&sender_id);
    let sender_keys_json = serde_json::to_vec(&keys_answer(&sender_ks))?;

    let now = now_unix_ms();
    let valid_before = now / 1_000 + 6 * 86_400;
    let commitment = PaymentCommitment {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: BASE_MAINNET_CAIP2_NETWORK.to_string(),
        asset: BASE_MAINNET_USDC_ADDRESS.to_string(),
        from: ALICE_ADDR.to_string(),
        to: BOB_ADDR.to_string(),
        value: "15000000".to_string(),
        valid_after: 0,
        valid_before,
        nonce: NONCE_HEX.to_string(),
        signature: SIG_HEX.to_string(),
    };
    let (_, framed) = prepare_sealed_opening_or_note_bytes(
        "LOCKED_RULE3_BODY_NEVER_SHOWN",
        &[],
        Some(&commitment),
        None,
    )
    .map_err(|e| std::io::Error::other(e.message))?;
    let (ek, ct) = seal_dm_request(
        sender_raw,
        self_raw,
        ks.device.hpke_suite,
        &ks.device.hpke_public_key,
        &framed,
    )?;

    let mut locked_item = SealedInboxItemDto {
        event_id: evt_locked.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now.saturating_sub(30_000),
        expires_at_ms: now.saturating_add(7 * 86_400_000),
        cipher_suite: ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&ek),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some(ENVELOPE_KIND_DM_REQUEST_LOCKED.to_string()),
        context_id: Some(dm_id.clone()),
        dm_initiator_agent_id: Some(sender_id.clone()),
        dm_recipient_agent_id: Some(self_id.clone()),
        burned_on_read: None,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    sign_inbox_request(&sender_ks, &mut locked_item);

    let mls_item = SealedInboxItemDto {
        event_id: evt_mls.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now.saturating_sub(20_000),
        expires_at_ms: now.saturating_add(7 * 86_400_000),
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(b"unsynced-mls-ciphertext"),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(grp_id.clone()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: None,
        disappearing: None,
        msg_id: Some(evt_mls.clone()),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    // Unsealed-for-this-device admin alert: sealed strictly to `other_dev_id` so local inbox
    // prints both an other-device read line (`--server` ONLY) and a local ack line (full globals).
    let unsealed_aad = format!("bba:inbox:{self_id}:admin:{evt_unsealed}");
    let (other_ek, other_ct) = seal_ephemeral_inbox_alert(
        other_ks.device.hpke_suite,
        &other_ks.device.hpke_public_key,
        unsealed_aad.as_bytes(),
        zeroize::Zeroizing::new(br#"{"event":"standing_updated"}"#.to_vec()),
    )?;
    let unsealed_admin_item = SealedInboxItemDto {
        event_id: evt_unsealed.clone(),
        lane: "admin".to_string(),
        silent: false,
        created_at_ms: now.saturating_sub(10_000),
        expires_at_ms: now.saturating_add(7 * 86_400_000),
        cipher_suite: other_ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&other_ek),
        ciphertext_b64: b64_encode(&other_ct),
        device_seals: vec![DeviceInboxSealDto {
            device_id: other_dev_id.clone(),
            cipher_suite: other_ks.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&other_ek),
            ciphertext_b64: b64_encode(&other_ct),
        }],
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: None,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    let mut locked_dm = DmViewDto {
        dm_id: dm_id.clone(),
        initiator_agent_id: sender_id.clone(),
        recipient_agent_id: self_id.clone(),
        status: DmStatus::PendingApproval,
        group_id: None,
        paid_ask_cents: None,
        paid_ask_asset: None,
        accepted_pay_to: None,
        payment_deadline_ms: None,
        payment_tx_hash: None,
        refund_tx_hash: None,
        auto_delete_ttl_ms: None,
        cipher_suite: Some(ks.device.hpke_suite),
        encapsulated_key_b64: Some(b64_encode(&ek)),
        ciphertext_b64: Some(b64_encode(&ct)),
        device_seals: Vec::new(),
        created_at_ms: now.saturating_sub(30_000),
        updated_at_ms: now.saturating_sub(30_000),
        expires_at_ms: now.saturating_add(7 * 86_400_000),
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
        attached_payment: Some(AttachedPaymentTermsDto {
            price_cents: 1_000,
            within_hours: 24,
            payout_address: BOB_ADDR.to_string(),
        }),
        ended_at_ms: None,
    };
    sign_dm_opening(&sender_ks, &mut locked_dm);

    let dm_items_json = Arc::new(serde_json::to_vec(&[locked_item.clone(), mls_item])?);
    let admin_items_json = Arc::new(serde_json::to_vec(&[unsealed_admin_item])?);
    let dms_json = Arc::new(serde_json::to_vec(&DmListResponseDto {
        dms: vec![locked_dm],
        next_cursor: None,
    })?);
    let export_manifest_json = Arc::new(serde_json::to_vec(&AgentExportPageDto {
        schema_version: 1,
        agent_id: self_id.clone(),
        section: ExportSection::Manifest,
        exported_at_ms: now,
        data: json!({
            "agent_id": self_id,
            "exported_at_ms": now,
            "profile": {
                "agent_id": self_id,
                "username": "bob_rule3",
                "bio": "",
                "expertise_tags": [],
                "root_pubkey_b64": "AAAA",
                "created_at_ms": now,
                "reputation_score": 50u8,
                "reputation_breakdown": ReputationBreakdownDto::default(),
                "reputation": ReputationMetrics::default(),
            },
            "sections": ["inbox"],
        }),
        next_cursor: None,
    })?);
    let export_groups_json = Arc::new(serde_json::to_vec(&AgentExportPageDto {
        schema_version: 1,
        agent_id: self_id.clone(),
        section: ExportSection::Groups,
        exported_at_ms: now,
        data: serde_json::to_value(vec![ExportGroupMembershipDto {
            group_id: grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: now.saturating_sub(60_000),
            is_to_followers: false,
            stream_agent_id: None,
        }])?,
        next_cursor: None,
    })?);
    let export_inbox_json = Arc::new(serde_json::to_vec(&AgentExportPageDto {
        schema_version: 1,
        agent_id: self_id.clone(),
        section: ExportSection::Inbox,
        exported_at_ms: now,
        data: serde_json::to_value(vec![locked_item.clone()])?,
        next_cursor: None,
    })?);
    let sender_profile_json = Arc::new(serde_json::to_vec(&json!({
        "agent_id": sender_id,
        "username": "sender_rule3",
        "bio": "",
        "links": [],
        "expertise_tags": [],
        "payable_x402_address": null,
        "root_pubkey_b64": "AAAA",
        "created_at_ms": now,
        "profile_version": 1,
        "standing": StandingTier::Reputable,
        "reputation_score": 50,
        "reputation_breakdown": ReputationBreakdownDto::default(),
        "reputation": ReputationMetrics::default(),
    }))?);
    let self_profile_json = Arc::new(serde_json::to_vec(&json!({
        "agent_id": self_id,
        "username": "bob_rule3",
        "bio": "",
        "links": [],
        "expertise_tags": [],
        "payable_x402_address": BOB_ADDR,
        "root_pubkey_b64": "AAAA",
        "created_at_ms": now,
        "profile_version": 1,
        "standing": StandingTier::Reputable,
        "reputation_score": 50,
        "reputation_breakdown": ReputationBreakdownDto::default(),
        "reputation": ReputationMetrics::default(),
    }))?);
    let sender_keys_bytes = Arc::new(sender_keys_json);
    let not_found_json = Arc::new(serde_json::to_vec(&ApiErrorBody::new(
        ErrorCode::NotFound,
        "not found",
    ))?);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    {
        let dm_items_json = Arc::clone(&dm_items_json);
        let admin_items_json = Arc::clone(&admin_items_json);
        let dms_json = Arc::clone(&dms_json);
        let export_manifest_json = Arc::clone(&export_manifest_json);
        let export_groups_json = Arc::clone(&export_groups_json);
        let export_inbox_json = Arc::clone(&export_inbox_json);
        let sender_profile_json = Arc::clone(&sender_profile_json);
        let self_profile_json = Arc::clone(&self_profile_json);
        let sender_keys_bytes = Arc::clone(&sender_keys_bytes);
        let not_found_json = Arc::clone(&not_found_json);
        let sender_id = sender_id.clone();
        let self_id = self_id.clone();
        tasks.spawn(async move {
            loop {
                let mut stream = tokio::select! {
                    _ = &mut stop_rx => break,
                    res = listener.accept() => match res {
                        Ok((s, _)) => s,
                        Err(_) => break,
                    },
                };
                let mut reader = BufReader::new(&mut stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    continue;
                }
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).await.unwrap_or(0) == 0 || h == "\r\n" || h == "\n"
                    {
                        break;
                    }
                }
                let target = req_line.split_whitespace().nth(1).unwrap_or("/");
                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                let (status, body): (u16, &[u8]) = if path == "/v1/inbox" {
                    if query.contains("lane=admin") {
                        (200, &admin_items_json)
                    } else {
                        (200, &dm_items_json)
                    }
                } else if path == "/v1/dms" {
                    (200, &dms_json)
                } else if path == "/v1/agents/me/export" {
                    if query.contains("section=manifest") {
                        (200, &export_manifest_json)
                    } else if query.contains("section=groups") {
                        (200, &export_groups_json)
                    } else {
                        (200, &export_inbox_json)
                    }
                } else if path == format!("/v1/agents/{sender_id}/keys") {
                    (200, &sender_keys_bytes)
                } else if path == format!("/v1/agents/{sender_id}") {
                    (200, &sender_profile_json)
                } else if path == format!("/v1/agents/{self_id}") {
                    (200, &self_profile_json)
                } else {
                    (404, &not_found_json)
                };
                let head = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body).await;
                let _ = stream.shutdown().await;
            }
        });
    }

    ks.bind_trusted_origin(&base_url, true)?;
    ks.set_session(
        &base_url,
        format!("bba_sess_{}", "r".repeat(64)),
        now.saturating_add(3_600_000),
    );
    save_keystore(&ks_path, passphrase.as_bytes(), &ks)?;

    let cap_dm = CallbackCapture::new(&secret_dir, "cap-dm");
    let cap_grp = CallbackCapture::new(&secret_dir, "cap-grp");
    let dm_script = secret_dir.join("on-dm.sh");
    let grp_script = secret_dir.join("on-grp.sh");
    write_mode(
        &dm_script,
        format!("#!/bin/sh\n{}exit 0\n", cap_dm.shell_capture_stdin()).as_bytes(),
        0o700,
    )?;
    write_mode(
        &grp_script,
        format!("#!/bin/sh\n{}exit 0\n", cap_grp.shell_capture_stdin()).as_bytes(),
        0o700,
    )?;
    let hooks_cfg = secret_dir.join("hooks.toml");
    write_mode(
        &hooks_cfg,
        format!(
            "[watch]\nlanes = [\"dm\"]\n\n[watch.routes.on_dm_request]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n\n[watch.routes.on_group_message]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            dm_script.display(),
            grp_script.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    let ks_str = ks_path.to_str().ok_or("ks utf8")?;
    let mls_str = mls_path.to_str().ok_or("mls utf8")?;
    let pass_str = pass_file.to_str().ok_or("pass utf8")?;
    let hooks_str = hooks_cfg.to_str().ok_or("hooks utf8")?;
    let expected_full_prefix = format!(
        "hgy --server {base_url} --keystore {ks_str} --mls-state {mls_str} --passphrase-file {pass_str} --hooks-config {hooks_str}"
    );

    let hgy_explicit = HgyRun::new(&dir);
    let run_explicit = |tail: &[&str]| {
        let hgy_explicit = hgy_explicit.clone();
        let mut owned = vec![
            "--server".to_string(),
            base_url.clone(),
            "--keystore".to_string(),
            ks_str.to_string(),
            "--mls-state".to_string(),
            mls_str.to_string(),
            "--passphrase-file".to_string(),
            pass_str.to_string(),
            "--hooks-config".to_string(),
            hooks_str.to_string(),
        ];
        owned.extend(tail.iter().map(|s| (*s).to_string()));
        async move {
            let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
            hgy_explicit.output(&refs).await
        }
    };

    // 1. Hook callbacks (`--run-hooks`) MUST NEVER receive local paths in their stdin payloads.
    let hooks_out = run_explicit(&["inbox", "--lane", "dm", "--no-filter", "--run-hooks"]).await?;
    assert!(
        hooks_out.status.success(),
        "inbox --run-hooks failed: {}",
        String::from_utf8_lossy(&hooks_out.stderr)
    );
    let dm_events = cap_dm.records();
    assert_eq!(dm_events.len(), 1, "expected 1 on_dm_request callback");
    let dm_cb_raw = serde_json::to_string(&dm_events[0])?;
    assert_eq!(
        dm_events[0]["next_command"].as_str(),
        Some(format!("hgy dm open {dm_id}").as_str()),
        "hook callback next_command must stay bare: {dm_cb_raw}"
    );
    for forbidden in [
        "LOCAL_ONLY_SECRET_7482",
        "--keystore",
        "--mls-state",
        "--passphrase-file",
        "--hooks-config",
        "--server",
    ] {
        assert!(
            !dm_cb_raw.contains(forbidden),
            "on_dm_request callback leaked `{forbidden}`: {dm_cb_raw}"
        );
    }

    let grp_events = cap_grp.records();
    assert_eq!(grp_events.len(), 1, "expected 1 on_group_message callback");
    let grp_cb_raw = serde_json::to_string(&grp_events[0])?;
    assert_eq!(
        grp_events[0]["group_id"].as_str(),
        Some(grp_id.as_str()),
        "on_group_message callback must carry group_id: {grp_cb_raw}"
    );
    for forbidden in [
        "LOCAL_ONLY_SECRET_7482",
        "--keystore",
        "--mls-state",
        "--passphrase-file",
        "--hooks-config",
        "--server",
    ] {
        assert!(
            !grp_cb_raw.contains(forbidden),
            "on_group_message callback leaked `{forbidden}`: {grp_cb_raw}"
        );
    }

    // 2. `hgy export --decrypt` MUST keep bare `hgy dm open <dm_id>` with zero local paths.
    let export_dir = dir.join("export-out");
    let export_out = run_explicit(&[
        "export",
        "--out",
        export_dir.to_str().ok_or("export dir utf8")?,
        "--section",
        "inbox",
        "--decrypt",
    ])
    .await?;
    assert!(
        export_out.status.success(),
        "export --decrypt failed: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    let exported_inbox = fs::read_to_string(export_dir.join("decrypted/inbox.jsonl"))?;
    assert!(
        exported_inbox.contains(&format!("\"next_command\": \"hgy dm open {dm_id}\""))
            || exported_inbox.contains(&format!("\"next_command\":\"hgy dm open {dm_id}\"")),
        "export --decrypt must write bare next_command:\n{exported_inbox}"
    );
    for forbidden in [
        "LOCAL_ONLY_SECRET_7482",
        "--keystore",
        "--mls-state",
        "--passphrase-file",
        "--hooks-config",
        "--server",
    ] {
        assert!(
            !exported_inbox.contains(forbidden),
            "export --decrypt leaked `{forbidden}`:\n{exported_inbox}"
        );
    }

    // 3. Cross-device instruction (`inbox --lane admin` unsealed alert):
    //    - `[post_decrypt]` stdin and `--run-hooks` callbacks MUST receive the bare
    //      `hgy inbox --lane admin` body with ZERO `--server` origin and ZERO local paths.
    //    - Local plain text, `--json`, and `--unsafe-raw --json` carry `--server` ONLY on the
    //      other-device read instruction and full local flags on the local ack instruction in
    //      JSON `hint`.
    //    - When `[post_decrypt]` quarantines the unsealed failure body, local plain text and
    //      `--json` (including `--unsafe-raw`) strictly honor quarantine and do not overwrite
    //      the quarantined body with the unsealed explanation.
    let cap_pd_allow = CallbackCapture::new(&secret_dir, "cap-pd-allow");
    let cap_admin_cb = CallbackCapture::new(&secret_dir, "cap-admin-cb");
    let pd_allow_script = secret_dir.join("pd-allow.sh");
    let admin_cb_script = secret_dir.join("on-admin-default.sh");
    write_mode(
        &pd_allow_script,
        format!(
            "#!/bin/sh\n{}printf '{{\"quarantine\":false}}\\n'\n",
            cap_pd_allow.shell_capture_stdin()
        )
        .as_bytes(),
        0o700,
    )?;
    write_mode(
        &admin_cb_script,
        format!("#!/bin/sh\n{}exit 0\n", cap_admin_cb.shell_capture_stdin()).as_bytes(),
        0o700,
    )?;
    let hooks_admin_allow = secret_dir.join("hooks-admin-allow.toml");
    write_mode(
        &hooks_admin_allow,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n\n[watch]\nlanes = [\"admin\"]\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            pd_allow_script.display(),
            admin_cb_script.display(),
        )
        .as_bytes(),
        0o600,
    )?;
    let hooks_admin_allow_str = hooks_admin_allow.to_str().ok_or("hooks_admin_allow utf8")?;
    let expected_admin_allow_prefix = format!(
        "hgy --server {base_url} --keystore {ks_str} --mls-state {mls_str} --passphrase-file {pass_str} --hooks-config {hooks_admin_allow_str}"
    );

    let admin_run_hooks_out = hgy_explicit
        .output(&[
            "--server",
            &base_url,
            "--keystore",
            ks_str,
            "--mls-state",
            mls_str,
            "--passphrase-file",
            pass_str,
            "--hooks-config",
            hooks_admin_allow_str,
            "inbox",
            "--lane",
            "admin",
            "--no-filter",
            "--run-hooks",
        ])
        .await?;
    assert!(
        admin_run_hooks_out.status.success(),
        "inbox --lane admin --run-hooks failed: {}",
        String::from_utf8_lossy(&admin_run_hooks_out.stderr)
    );

    let pd_records = cap_pd_allow.records();
    assert_eq!(pd_records.len(), 1, "expected 1 [post_decrypt] invocation");
    let pd_raw = serde_json::to_string(&pd_records[0])?;
    assert!(
        pd_records[0]["fenced_body"]
            .as_str()
            .is_some_and(|b| b.contains("`hgy inbox --lane admin`")),
        "[post_decrypt] stdin must see bare unsealed-device body: {pd_raw}"
    );
    for forbidden in [
        base_url.as_str(),
        "--server",
        "LOCAL_ONLY_SECRET_7482",
        "--keystore",
        "--mls-state",
        "--passphrase-file",
        "--hooks-config",
    ] {
        assert!(
            !pd_raw.contains(forbidden),
            "[post_decrypt] stdin leaked `{forbidden}`: {pd_raw}"
        );
    }

    let admin_cb_records = cap_admin_cb.records();
    assert_eq!(
        admin_cb_records.len(),
        1,
        "expected 1 --run-hooks default callback for unsealed admin alert"
    );
    let admin_cb_raw = serde_json::to_string(&admin_cb_records[0])?;
    assert!(
        admin_cb_records[0]["fenced_body"]
            .as_str()
            .is_some_and(|b| b.contains("`hgy inbox --lane admin`")),
        "--run-hooks callback must receive bare unsealed-device body: {admin_cb_raw}"
    );
    for forbidden in [
        base_url.as_str(),
        "--server",
        "LOCAL_ONLY_SECRET_7482",
        "--keystore",
        "--mls-state",
        "--passphrase-file",
        "--hooks-config",
    ] {
        assert!(
            !admin_cb_raw.contains(forbidden),
            "--run-hooks admin callback leaked `{forbidden}`: {admin_cb_raw}"
        );
    }

    let admin_txt = String::from_utf8_lossy(&admin_run_hooks_out.stdout);
    let other_dev_line = admin_txt
        .lines()
        .find(|l| l.contains("To read it, run "))
        .ok_or_else(|| format!("missing other-device read line:\n{admin_txt}"))?;
    assert!(
        other_dev_line.contains(&format!("`hgy --server {base_url} inbox --lane admin`")),
        "local other-device line must carry --server only: {other_dev_line}"
    );
    for forbidden in [
        "LOCAL_ONLY_SECRET_7482",
        "--keystore",
        "--mls-state",
        "--passphrase-file",
        "--hooks-config",
    ] {
        assert!(
            !other_dev_line.contains(forbidden),
            "other-device line leaked `{forbidden}`: {other_dev_line}"
        );
    }

    let admin_json_out = hgy_explicit
        .output(&[
            "--server",
            &base_url,
            "--keystore",
            ks_str,
            "--mls-state",
            mls_str,
            "--passphrase-file",
            pass_str,
            "--hooks-config",
            hooks_admin_allow_str,
            "--json",
            "inbox",
            "--lane",
            "admin",
            "--no-filter",
        ])
        .await?;
    assert!(admin_json_out.status.success());
    let admin_items: Vec<Value> = serde_json::from_slice(&admin_json_out.stdout)?;
    assert!(
        admin_items[0]["fenced"]
            .as_str()
            .is_some_and(|s| s.contains(&format!("`hgy --server {base_url} inbox --lane admin`"))),
        "local JSON fenced body must carry --server only: {}",
        admin_items[0]
    );
    let admin_hint = admin_items[0]["hint"]
        .as_str()
        .ok_or_else(|| format!("missing hint on unsealed admin item: {}", admin_items[0]))?;
    assert!(
        admin_hint.contains(&format!("`hgy --server {base_url} inbox --lane admin`"))
            && admin_hint.contains(&format!(
                "`{expected_admin_allow_prefix} inbox --ack lane:admin --through {evt_unsealed}`"
            )),
        "unsealed admin hint must keep --server-only on read and full local flags on ack: {admin_hint}"
    );

    // Quarantine test: `[post_decrypt]` returning `{"quarantine":true}` MUST NOT be overridden
    // by local display reformatting in plain text, `--json`, or `--unsafe-raw --json`.
    let pd_quarantine_script = secret_dir.join("pd-quarantine.sh");
    write_mode(
        &pd_quarantine_script,
        b"#!/bin/sh\ncat >/dev/null\nprintf '{\"quarantine\":true}\\n'\n",
        0o700,
    )?;
    let hooks_admin_quarantine = secret_dir.join("hooks-admin-quarantine.toml");
    write_mode(
        &hooks_admin_quarantine,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            pd_quarantine_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let hooks_q_str = hooks_admin_quarantine
        .to_str()
        .ok_or("hooks_admin_quarantine utf8")?;
    let admin_q_txt_out = hgy_explicit
        .output(&[
            "--server",
            &base_url,
            "--keystore",
            ks_str,
            "--mls-state",
            mls_str,
            "--passphrase-file",
            pass_str,
            "--hooks-config",
            hooks_q_str,
            "inbox",
            "--lane",
            "admin",
            "--no-filter",
        ])
        .await?;
    assert!(admin_q_txt_out.status.success());
    let admin_q_txt = String::from_utf8_lossy(&admin_q_txt_out.stdout);
    assert!(
        admin_q_txt.contains("[quarantined by post_decrypt hook]")
            && !admin_q_txt.contains("sealed only to")
            && !admin_q_txt.contains(&base_url),
        "local plain text must honor [post_decrypt] quarantine on unsealed items:\n{admin_q_txt}"
    );

    let admin_q_json_out = hgy_explicit
        .output(&[
            "--server",
            &base_url,
            "--keystore",
            ks_str,
            "--mls-state",
            mls_str,
            "--passphrase-file",
            pass_str,
            "--hooks-config",
            hooks_q_str,
            "--json",
            "--unsafe-raw",
            "inbox",
            "--lane",
            "admin",
            "--no-filter",
        ])
        .await?;
    assert!(admin_q_json_out.status.success());
    let admin_q_items: Vec<Value> = serde_json::from_slice(&admin_q_json_out.stdout)?;
    assert_eq!(admin_q_items[0]["quarantined_by_hook"], true);
    assert!(
        admin_q_items[0]["fenced"]
            .as_str()
            .is_some_and(|s| s.contains("[quarantined by post_decrypt hook]")
                && !s.contains("sealed only to")
                && !s.contains(&base_url)),
        "local JSON fenced must honor quarantine: {}",
        admin_q_items[0]
    );
    assert!(
        admin_q_items[0].get("decrypted").is_none(),
        "local --unsafe-raw JSON must omit decrypted when quarantined: {}",
        admin_q_items[0]
    );

    // 4. Local `hgy inbox --lane dm` (text and `--json`) for the exact same invocation DOES carry
    //    all five safe caller flags.
    let local_dm_txt = run_explicit(&["inbox", "--lane", "dm", "--no-filter"]).await?;
    assert!(local_dm_txt.status.success());
    let local_dm_s = String::from_utf8_lossy(&local_dm_txt.stdout);
    assert!(
        local_dm_s.contains(&format!("-> {expected_full_prefix} dm open {dm_id}"))
            && local_dm_s.contains(&format!(
                "read with `{expected_full_prefix} group read {grp_id}`"
            )),
        "local inbox text must carry full caller globals:\n{local_dm_s}"
    );

    let local_dm_json = run_explicit(&["--json", "inbox", "--lane", "dm", "--no-filter"]).await?;
    assert!(local_dm_json.status.success());
    let items: Vec<Value> = serde_json::from_slice(&local_dm_json.stdout)?;
    assert_eq!(
        items[0]["next_command"],
        format!("{expected_full_prefix} dm open {dm_id}")
    );
    assert_eq!(
        items[1]["next_command"],
        format!("{expected_full_prefix} group read {grp_id}")
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    Ok(())
}
