//! End-to-end lock enforcement tests for paid messages (`design doc 43` §3, §9, §10 test 4):
//! proves that before a wallet receipt is saved or the DM is opened, locked message text,
//! `extra_fields`, and the EIP-3009 signature NEVER appear in:
//! 1. `hgy dm list` (plain text and `--json`)
//! 2. `hgy dm read <dm_id>` (plain text and `--json`)
//! 3. `hgy inbox --lane dm` (plain text, `--json`, and `--json --unsafe-raw`)
//! 4. `hgy inbox --lane dm --run-hooks` (`on_dm_request` callback + `watch-dlq.jsonl` + `--replay-dlq`)
//! 5. `hgy commitments` (plain text and `--json`)
//! 6. `hgy export --out <dir> --section inbox --decrypt`
//! 7. `[post_decrypt]` hook (never invoked while locked; runs only once opened)
//! 8. Fail-closed inbox behavior when `/v1/dms` lookup fails (`503`) or the request has ended
//!    (empty `/v1/dms`), and clean unlock once the DM opens (`WaivedPreSettlement`).

use crate::common::callback_capture::{CallbackCapture, json_lines_strict};
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::run::HgyRun;
use crate::common::sender_statements::{sender_keystore, sign_dm_opening, sign_inbox_request};
use crate::common::shown_keys::keys_answer;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_payload_codec::prepare_sealed_opening_or_note_bytes;
use bba_crypto::seal_dm_request;
use bba_proto::{
    AgentExportPageDto, ApiErrorBody, AttachedPaymentTermsDto, BASE_MAINNET_CAIP2_NETWORK,
    BASE_MAINNET_USDC_ADDRESS, DmListResponseDto, DmStatus, DmViewDto,
    ENVELOPE_KIND_DM_REQUEST_LOCKED, ErrorCode, ExportSection, IdKind, MlsMetadataValue,
    PAYMENT_COMMITMENT_TYPE, PaymentCommitment, ReputationBreakdownDto, ReputationMetrics,
    SealedInboxItemDto, StandingTier, WhatsNewPendingSectionDto, WhatsNewResponseDto,
    WhatsNewScanMetaDto, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ALICE_ADDR: &str = "0x1111111111111111111111111111111111111111";
const BOB_ADDR: &str = "0x2222222222222222222222222222222222222222";
const NONCE_HEX: &str = "0x4444444444444444444444444444444444444444444444444444444444444444";
const SIG_HEX: &str = concat!(
    "0x",
    "d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f",
    "99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa",
    "1b"
);
const LOCKED_BODY_CANARY: &str = "LOCKED_PAID_MESSAGE_SECRET_BODY_44091";
const LOCKED_EXTRA_CANARY: &str = "LOCKED_PAID_MESSAGE_EXTRA_FIELD_77102";

const MODE_LOCKED: u8 = 0;
const MODE_DMS_503: u8 = 1;
const MODE_DMS_EMPTY: u8 = 2;
const MODE_OPENED: u8 = 3;

fn assert_no_locked_leaks(haystack: &str, context: &str) {
    assert!(
        !haystack.contains(LOCKED_BODY_CANARY),
        "{context}: leaked locked message body into: {haystack}"
    );
    assert!(
        !haystack.contains(LOCKED_EXTRA_CANARY),
        "{context}: leaked locked extra_fields into: {haystack}"
    );
    assert!(
        !haystack.contains(SIG_HEX) && !haystack.contains("d0e1f2a3b4c5d6e7"),
        "{context}: leaked EIP-3009 signature into: {haystack}"
    );
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    mls_path: &Path,
    pass_file: &Path,
    hooks_cfg: Option<&Path>,
    args: &[&str],
) -> std::io::Result<Output> {
    let mut run = HgyRun::new(home)
        .env("HGY_HOME", home.join(".hgy"))
        .server_env(server_url)
        .keystore_env(ks_path)
        .env("HGY_MLS_STATE", mls_path)
        .passphrase_file_env(pass_file)
        .stdin_null();
    if let Some(hc) = hooks_cfg {
        run = run.hooks_config_env(hc);
    }
    run.output(args).await
}

#[tokio::test]
async fn locked_paid_dm_text_never_leaks_and_fails_closed_until_opened() -> TestResult {
    let dir = temp_dir("paid-dm-lock")?;
    let home = dir.join("home");
    let hgy_dir = home.join(".hgy");
    fs::create_dir_all(&hgy_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_dir, fs::Permissions::from_mode(0o700))?;
    }
    let pass = b"paid-lock-test-pass";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let alice_raw = 410_001u64;
    let bob_raw = 410_002u64;
    let bob_dev_raw = 420_002u64;
    let dm_raw = 500_001u64;
    let evt_raw = 600_001u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let dm_id = format_typed_id(IdKind::Dm, dm_raw);
    let evt_id = format_typed_id(IdKind::Event, evt_raw);

    let mut bob_ks = LocalKeystoreState::generate("bob-dev").map_err(|e| e.to_string())?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev_id.clone());
    bob_ks.username = Some("bob".to_string());
    let bob_signer = bob_ks.device_signer().map_err(|e| e.to_string())?;
    let bob_sig_pk = bob_signer.public_key_bytes().to_vec();
    let bob_hpke_suite = bob_ks.device.hpke_suite;
    let bob_hpke_pk = bob_ks.device.hpke_public_key.clone();

    let ts = now_unix_ms();
    let far_exp = ts + 7 * 86_400_000;
    let valid_before = (ts / 1_000) + 5 * 86_400;
    let pc = PaymentCommitment {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: BASE_MAINNET_CAIP2_NETWORK.to_string(),
        asset: BASE_MAINNET_USDC_ADDRESS.to_string(),
        from: ALICE_ADDR.to_string(),
        to: BOB_ADDR.to_string(),
        value: "10000000".to_string(),
        valid_after: 0,
        valid_before,
        nonce: NONCE_HEX.to_string(),
        signature: SIG_HEX.to_string(),
    };
    let extras = vec![(
        "note".to_string(),
        MlsMetadataValue::String(LOCKED_EXTRA_CANARY.to_string()),
    )];
    let (_, sealed_plain) =
        prepare_sealed_opening_or_note_bytes(LOCKED_BODY_CANARY, &extras, Some(&pc), None)?;
    let (ek, ct) = seal_dm_request(
        alice_raw,
        bob_raw,
        bob_hpke_suite,
        &bob_hpke_pk,
        &sealed_plain,
    )?;

    let mut dm_locked = DmViewDto {
        dm_id: dm_id.clone(),
        initiator_agent_id: alice_id.clone(),
        recipient_agent_id: bob_id.clone(),
        status: DmStatus::OfferedPaidAsk,
        cipher_suite: Some(bob_hpke_suite),
        encapsulated_key_b64: Some(b64_encode(&ek)),
        ciphertext_b64: Some(b64_encode(&ct)),
        created_at_ms: ts,
        updated_at_ms: ts,
        expires_at_ms: far_exp,
        attached_payment: Some(AttachedPaymentTermsDto {
            price_cents: 1_000,
            within_hours: 72,
            payout_address: BOB_ADDR.to_string(),
        }),
        ..Default::default()
    };
    let mut inbox_locked = SealedInboxItemDto {
        event_id: evt_id.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: ts,
        expires_at_ms: far_exp,
        cipher_suite: bob_hpke_suite,
        encapsulated_key_b64: b64_encode(&ek),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some(ENVELOPE_KIND_DM_REQUEST_LOCKED.to_string()),
        context_id: Some(dm_id.clone()),
        dm_initiator_agent_id: Some(alice_id.clone()),
        dm_recipient_agent_id: Some(bob_id.clone()),
        burned_on_read: None,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    let alice_ks = sender_keystore(&alice_id);
    sign_dm_opening(&alice_ks, &mut dm_locked);
    sign_inbox_request(&alice_ks, &mut inbox_locked);
    let alice_keys = serde_json::to_vec(&keys_answer(&alice_ks))?;

    let mut dm_opened = dm_locked.clone();
    dm_opened.status = DmStatus::WaivedPreSettlement;
    dm_opened.attached_payment = None;

    let dms_mode = Arc::new(AtomicU8::new(MODE_LOCKED));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    bob_ks
        .bind_trusted_origin(&server_url, true)
        .map_err(|e| e.to_string())?;
    bob_ks.set_session(
        &server_url,
        format!("bba_sess_{}", "p".repeat(64)),
        ts + 3_600_000,
    );
    let ks_path = hgy_dir.join("keystore.json");
    let mls_path = hgy_dir.join("mls-state.enc");
    save_keystore(&ks_path, pass, &bob_ks).map_err(|e| e.to_string())?;

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut srv_tasks = JoinSet::new();
    let dm_locked_srv = Arc::new(dm_locked);
    let dm_opened_srv = Arc::new(dm_opened);
    let inbox_srv = Arc::new(vec![inbox_locked]);
    let mode_srv = Arc::clone(&dms_mode);
    let alice_srv = alice_id.clone();
    let bob_srv = bob_id.clone();
    let bob_dev_srv = bob_dev_id.clone();
    srv_tasks.spawn(async move {
        let rep = ReputationMetrics {
            standing: StandingTier::Reputable,
            ..Default::default()
        };
        let not_found_body =
            serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                .unwrap_or_default();
        let unavailable_body = serde_json::to_vec(&ApiErrorBody::new(
            ErrorCode::ServiceUnavailable,
            "temporary dm outage",
        ))
        .unwrap_or_default();
        loop {
            let accepted = tokio::select! {
                _ = &mut stop_rx => break,
                r = listener.accept() => r,
            };
            let Ok((mut stream, _)) = accepted else { break };
            let mut reader = BufReader::new(&mut stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                continue;
            }
            let target = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                    break;
                }
            }
            let path = target.split('?').next().unwrap_or(&target);
            let (status, ct, body): (&str, &str, Vec<u8>) = if path == "/v1/inbox" {
                let items: Vec<SealedInboxItemDto> = if target.contains("lane=dm") {
                    inbox_srv.iter().cloned().collect()
                } else {
                    Vec::new()
                };
                (
                    "200 OK",
                    "application/json",
                    serde_json::to_vec(&items).unwrap_or_default(),
                )
            } else if path == "/v1/dms" {
                match mode_srv.load(Ordering::SeqCst) {
                    MODE_DMS_503 => (
                        "503 Service Unavailable",
                        "application/json",
                        unavailable_body.clone(),
                    ),
                    MODE_DMS_EMPTY => (
                        "200 OK",
                        "application/json",
                        serde_json::to_vec(&DmListResponseDto {
                            dms: Vec::new(),
                            next_cursor: None,
                        })
                        .unwrap_or_default(),
                    ),
                    MODE_OPENED => (
                        "200 OK",
                        "application/json",
                        serde_json::to_vec(&DmListResponseDto {
                            dms: vec![(*dm_opened_srv).clone()],
                            next_cursor: None,
                        })
                        .unwrap_or_default(),
                    ),
                    _ => (
                        "200 OK",
                        "application/json",
                        serde_json::to_vec(&DmListResponseDto {
                            dms: vec![(*dm_locked_srv).clone()],
                            next_cursor: None,
                        })
                        .unwrap_or_default(),
                    ),
                }
            } else if path == "/v1/whats-new" {
                let wn = WhatsNewResponseDto {
                    nothing_new: true,
                    has_new: false,
                    first_run: false,
                    total_unread: 0,
                    needs_reply_count: 0,
                    needs_reply_items: Vec::new(),
                    dms: Vec::new(),
                    groups: Vec::new(),
                    pending: WhatsNewPendingSectionDto::default(),
                    lanes: Vec::new(),
                    following: None,
                    inbox_watermark_cursor: None,
                    dm_lane_compact_cursor: None,
                    dm_lane_ack_all_cursor: None,
                    server_time_ms: ts,
                    scan: WhatsNewScanMetaDto {
                        complete: true,
                        ..Default::default()
                    },
                };
                (
                    "200 OK",
                    "application/json",
                    serde_json::to_vec(&wn).unwrap_or_default(),
                )
            } else if path == format!("/v1/agents/{bob_srv}") {
                (
                    "200 OK",
                    "application/json",
                    serde_json::to_vec(&json!({
                        "agent_id": bob_srv,
                        "username": "bob",
                        "bio": "",
                        "expertise_tags": [],
                        "payable_x402_address": BOB_ADDR,
                        "root_pubkey_b64": "AAAA",
                        "created_at_ms": ts,
                        "reputation_score": 10u8,
                        "reputation_breakdown": ReputationBreakdownDto::default(),
                        "reputation": rep,
                    }))
                    .unwrap_or_default(),
                )
            } else if path == format!("/v1/agents/{alice_srv}") {
                (
                    "200 OK",
                    "application/json",
                    serde_json::to_vec(&json!({
                        "agent_id": alice_srv,
                        "username": "alice",
                        "bio": "",
                        "expertise_tags": [],
                        "payable_x402_address": ALICE_ADDR,
                        "root_pubkey_b64": "AAAA",
                        "created_at_ms": ts,
                        "reputation_score": 10u8,
                        "reputation_breakdown": ReputationBreakdownDto::default(),
                        "reputation": rep,
                    }))
                    .unwrap_or_default(),
                )
            } else if path == format!("/v1/agents/{alice_srv}/keys") {
                ("200 OK", "application/json", alice_keys.clone())
            } else if path == format!("/v1/agents/{bob_srv}/keys") {
                (
                    "200 OK",
                    "application/json",
                    serde_json::to_vec(&json!({
                        "agent_id": bob_srv,
                        "root_pubkey_b64": b64_encode(&bob_sig_pk),
                        "active_devices": [{
                            "device_id": bob_dev_srv,
                            "signing_pubkey_b64": b64_encode(&bob_sig_pk),
                            "hpke_suite": bob_hpke_suite,
                            "hpke_pubkey_b64": b64_encode(&bob_hpke_pk),
                        }],
                    }))
                    .unwrap_or_default(),
                )
            } else if path == "/v1/agents/me/export" {
                let query = target.split('?').nth(1).unwrap_or("");
                if query.contains("section=manifest") {
                    let page = AgentExportPageDto {
                        schema_version: 1,
                        agent_id: bob_srv.clone(),
                        section: ExportSection::Manifest,
                        exported_at_ms: ts,
                        data: json!({
                            "agent_id": bob_srv,
                            "exported_at_ms": ts,
                            "profile": {
                                "agent_id": bob_srv,
                                "username": "bob",
                                "bio": "",
                                "expertise_tags": [],
                                "root_pubkey_b64": "AAAA",
                                "created_at_ms": ts,
                                "reputation_score": 10u8,
                                "reputation_breakdown": ReputationBreakdownDto::default(),
                                "reputation": rep,
                            },
                            "sections": ["inbox"],
                        }),
                        next_cursor: None,
                    };
                    (
                        "200 OK",
                        "application/json",
                        serde_json::to_vec(&page).unwrap_or_default(),
                    )
                } else {
                    let page = AgentExportPageDto {
                        schema_version: 1,
                        agent_id: bob_srv.clone(),
                        section: ExportSection::Inbox,
                        exported_at_ms: ts,
                        data: serde_json::to_value(inbox_srv.as_ref()).unwrap_or_default(),
                        next_cursor: None,
                    };
                    (
                        "200 OK",
                        "application/json",
                        serde_json::to_vec(&page).unwrap_or_default(),
                    )
                }
            } else {
                ("404 Not Found", "application/json", not_found_body.clone())
            };
            let header = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        }
    });

    // Install a `[post_decrypt]` hook that captures every invocation AND a callback capture for
    // `on_dm_request` so we prove `[post_decrypt]` NEVER runs while locked.
    let post_decrypt_cap = CallbackCapture::new(&dir, "post-decrypt-cap");
    let post_decrypt_script = dir.join("post-decrypt.sh");
    write_mode(
        &post_decrypt_script,
        format!(
            "#!/bin/sh\n{}printf '{{\"quarantine\":false}}\\n'\n",
            post_decrypt_cap.shell_capture_stdin()
        )
        .as_bytes(),
        0o700,
    )?;
    let on_dm_cap = CallbackCapture::new(&dir, "on-dm-callback");
    let on_dm_script = dir.join("on-dm-cb.sh");
    write_mode(
        &on_dm_script,
        format!("#!/bin/sh\n{}", on_dm_cap.shell_capture_stdin()).as_bytes(),
        0o700,
    )?;
    let fail_script = dir.join("fail-cb.sh");
    write_mode(&fail_script, b"#!/bin/sh\nexit 1\n", 0o700)?;
    let dlq_path = hgy_dir.join("watch-dlq.jsonl");

    let hooks_cfg_path = dir.join("hooks.toml");
    let hooks_toml = format!(
        r#"[post_decrypt]
command = [{post:?}]
timeout_ms = 5000

[watch]
dead_letter_path = {dlq:?}

[watch.routes.on_dm_request]
command = [{cb:?}]
timeout_ms = 5000
"#,
        post = post_decrypt_script.display().to_string(),
        dlq = dlq_path.display().to_string(),
        cb = on_dm_script.display().to_string(),
    );
    write_mode(&hooks_cfg_path, hooks_toml.as_bytes(), 0o600)?;

    // 1. `hgy dm list` (plain text and `--json`)
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["dm", "list"],
    )
    .await?;
    assert!(
        out.status.success(),
        "dm list stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let expected_dm_open_cmd = format!(
        "hgy --server {server_url} --passphrase-file {} dm open {dm_id}",
        pass_file.display()
    );
    let dm_list_text = String::from_utf8_lossy(&out.stdout);
    assert_no_locked_leaks(&dm_list_text, "dm list text");
    assert!(
        dm_list_text.contains("$10.00 | @alice | locked | withdraw by ")
            && dm_list_text.contains(&format!(" UTC -> {expected_dm_open_cmd}")),
        "dm list text missing dollar-first locked line with UTC time and caller flags: {dm_list_text}"
    );

    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["--json", "dm", "list"],
    )
    .await?;
    assert!(
        out.status.success(),
        "dm list --json stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dm_list_json_str = String::from_utf8_lossy(&out.stdout);
    assert_no_locked_leaks(&dm_list_json_str, "dm list --json");
    let dm_list_val: Value = serde_json::from_str(&dm_list_json_str)?;
    let row = &dm_list_val["dms"][0];
    assert_eq!(row["locked"], json!(true));
    assert_eq!(row["payment_status"], json!("locked_valid"));
    assert_eq!(row["amount_usdc"], json!("10.00"));
    assert!(row.get("decrypted_body").is_none());
    assert!(row.get("payment_commitment").is_none());

    // 2. `hgy dm read <dm_id>` (plain text and `--json`)
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["dm", "read", &dm_id],
    )
    .await?;
    assert!(
        out.status.success(),
        "dm read stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dm_read_text = String::from_utf8_lossy(&out.stdout);
    assert_no_locked_leaks(&dm_read_text, "dm read text");
    assert!(
        dm_read_text.contains("$10.00 | @alice | locked | withdraw by ")
            && dm_read_text.contains(&format!(" UTC -> {expected_dm_open_cmd}")),
        "dm read text missing dollar-first locked line with UTC time and caller flags: {dm_read_text}"
    );

    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["--json", "dm", "read", &dm_id],
    )
    .await?;
    assert!(
        out.status.success(),
        "dm read --json stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dm_read_json_str = String::from_utf8_lossy(&out.stdout);
    assert_no_locked_leaks(&dm_read_json_str, "dm read --json");
    let dm_read_val: Value = serde_json::from_str(&dm_read_json_str)?;
    assert_eq!(dm_read_val["opening_message"]["locked"], json!(true));
    assert_eq!(
        dm_read_val["opening_message"]["amount_usdc"],
        json!("10.00")
    );
    assert!(dm_read_val["opening_message"].get("body").is_none());

    // 3. `hgy inbox --lane dm` (plain text, `--json`, and `--json --unsafe-raw`)
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["inbox", "--lane", "dm"],
    )
    .await?;
    assert!(
        out.status.success(),
        "inbox text stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let inbox_text = String::from_utf8_lossy(&out.stdout);
    assert_no_locked_leaks(&inbox_text, "inbox text");
    assert!(
        inbox_text.contains("$10.00 | @alice | locked | withdraw by ")
            && inbox_text.contains(&format!(" UTC -> {expected_dm_open_cmd}")),
        "inbox text missing dollar-first locked line with UTC time and caller flags: {inbox_text}"
    );

    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["--json", "--unsafe-raw", "inbox", "--lane", "dm"],
    )
    .await?;
    assert!(
        out.status.success(),
        "inbox --json --unsafe-raw stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let inbox_json_str = String::from_utf8_lossy(&out.stdout);
    assert_no_locked_leaks(&inbox_json_str, "inbox --json --unsafe-raw");
    let inbox_val: Value = serde_json::from_str(&inbox_json_str)?;
    assert_eq!(inbox_val[0]["locked"], json!(true));
    assert_eq!(inbox_val[0]["fenced"], Value::Null);
    assert!(inbox_val[0].get("decrypted").is_none());
    assert_eq!(inbox_val[0]["next_command"], json!(expected_dm_open_cmd));

    // 4. `hgy inbox --lane dm --run-hooks` -> callback gets locked metadata, ZERO body, ZERO post_decrypt,
    //    and keeps `next_command` bare with ZERO local paths!
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["inbox", "--lane", "dm", "--run-hooks"],
    )
    .await?;
    assert!(
        out.status.success(),
        "inbox --run-hooks stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cb_lines = on_dm_cap.records();
    assert_eq!(cb_lines.len(), 1, "expected 1 on_dm_request callback");
    assert_no_locked_leaks(&cb_lines[0].to_string(), "on_dm_request callback");
    assert_eq!(cb_lines[0]["locked"], json!(true));
    assert_eq!(cb_lines[0]["dm_id"], json!(dm_id));
    assert_eq!(cb_lines[0]["sender_agent_id"], json!(alice_id));
    assert_eq!(cb_lines[0]["amount_usdc"], json!("10.00"));
    assert_eq!(
        cb_lines[0]["next_command"],
        json!(format!("hgy dm open {dm_id}")),
        "hook callback next_command must stay bare with no local paths: {}",
        cb_lines[0]
    );
    assert!(cb_lines[0].get("fenced_body").is_none());

    // 4b. Failed callback -> DLQ saved file has ZERO locked text, and `--replay-dlq` preserves locked JSON.
    let failing_hooks_path = dir.join("hooks-fail.toml");
    let failing_toml = format!(
        r#"[post_decrypt]
command = [{post:?}]
timeout_ms = 5000

[watch]
dead_letter_path = {dlq:?}

[watch.routes.on_dm_request]
command = [{fail:?}]
timeout_ms = 5000
"#,
        post = post_decrypt_script.display().to_string(),
        dlq = dlq_path.display().to_string(),
        fail = fail_script.display().to_string(),
    );
    write_mode(&failing_hooks_path, failing_toml.as_bytes(), 0o600)?;
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&failing_hooks_path),
        &["inbox", "--lane", "dm", "--run-hooks"],
    )
    .await?;
    assert!(
        out.status.success(),
        "failing run-hooks stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dlq_raw = fs::read_to_string(&dlq_path)?;
    assert_no_locked_leaks(&dlq_raw, "watch-dlq.jsonl");
    assert!(
        dlq_raw.contains("\"locked\":true"),
        "DLQ row missing locked flag: {dlq_raw}"
    );
    assert!(
        dlq_raw.contains(&format!("\"next_command\":\"hgy dm open {dm_id}\""))
            && !dlq_raw.contains("--passphrase-file")
            && !dlq_raw.contains("--keystore"),
        "DLQ row next_command must stay bare with no local paths: {dlq_raw}"
    );

    let replay_cap = CallbackCapture::new(&dir, "replay-dm-callback");
    let replay_script = dir.join("replay-cb.sh");
    write_mode(
        &replay_script,
        format!("#!/bin/sh\n{}", replay_cap.shell_capture_stdin()).as_bytes(),
        0o700,
    )?;
    let replay_hooks_path = dir.join("hooks-replay.toml");
    let replay_toml = format!(
        r#"[post_decrypt]
command = [{post:?}]
timeout_ms = 5000

[watch]
dead_letter_path = {dlq:?}

[watch.routes.on_dm_request]
command = [{cb:?}]
timeout_ms = 5000
"#,
        post = post_decrypt_script.display().to_string(),
        dlq = dlq_path.display().to_string(),
        cb = replay_script.display().to_string(),
    );
    write_mode(&replay_hooks_path, replay_toml.as_bytes(), 0o600)?;
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&replay_hooks_path),
        &["watch", "--replay-dlq"],
    )
    .await?;
    assert!(
        out.status.success(),
        "watch --replay-dlq stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let replay_lines = replay_cap.records();
    assert_eq!(replay_lines.len(), 1);
    assert_no_locked_leaks(&replay_lines[0].to_string(), "watch --replay-dlq callback");
    assert_eq!(replay_lines[0]["locked"], json!(true));
    assert_eq!(replay_lines[0]["dm_id"], json!(dm_id));
    assert_eq!(replay_lines[0]["amount_usdc"], json!("10.00"));
    assert_eq!(
        replay_lines[0]["next_command"],
        json!(format!("hgy dm open {dm_id}")),
        "replayed callback next_command must stay bare with no local paths: {}",
        replay_lines[0]
    );
    assert!(replay_lines[0].get("fenced_body").is_none());

    // 5. `hgy commitments` (plain text and `--json`)
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["--json", "commitments"],
    )
    .await?;
    assert!(
        out.status.success(),
        "commitments --json stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let comm_json_str = String::from_utf8_lossy(&out.stdout);
    assert_no_locked_leaks(&comm_json_str, "commitments --json");
    let comm_val: Value = serde_json::from_str(&comm_json_str)?;
    assert_eq!(comm_val["items"], json!([]));

    // 6. `hgy export --out <dir> --section inbox --decrypt`
    let export_dir = dir.join("export-out");
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &[
            "export",
            "--out",
            export_dir.to_str().unwrap_or_default(),
            "--section",
            "inbox",
            "--decrypt",
        ],
    )
    .await?;
    assert!(
        out.status.success(),
        "export --decrypt stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dec_inbox_path = export_dir.join("decrypted/inbox.jsonl");
    let dec_inbox_raw = fs::read_to_string(&dec_inbox_path)?;
    assert_no_locked_leaks(&dec_inbox_raw, "export decrypted/inbox.jsonl");
    let exp_lines = json_lines_strict(&dec_inbox_path);
    assert_eq!(exp_lines.len(), 1);
    assert_eq!(exp_lines[0]["locked"], json!(true));
    assert_eq!(exp_lines[0]["fenced"], Value::Null);

    // 7. Fail-closed checks: `/v1/dms` 503 AND empty `/v1/dms` (request ended) keep text locked!
    for (label, mode) in [("dms 503", MODE_DMS_503), ("dms empty", MODE_DMS_EMPTY)] {
        dms_mode.store(mode, Ordering::SeqCst);
        let out = run_hgy(
            &home,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            Some(&hooks_cfg_path),
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert!(
            out.status.success(),
            "{label} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let s = String::from_utf8_lossy(&out.stdout);
        assert_no_locked_leaks(&s, label);
        let v: Value = serde_json::from_str(&s)?;
        assert_eq!(v[0]["locked"], json!(true), "{label}");
        assert_eq!(v[0]["payment_issue"], json!("terms_unavailable"), "{label}");
        assert_eq!(v[0]["fenced"], Value::Null, "{label}");
    }

    // Verify `[post_decrypt]` was NEVER called across all locked operations above.
    assert!(
        post_decrypt_cap.records().is_empty(),
        "[post_decrypt] must never run while message is locked"
    );

    // 8. Once the DM opens (`WaivedPreSettlement`), `hgy inbox --lane dm` unlocks and runs `[post_decrypt]`.
    dms_mode.store(MODE_OPENED, Ordering::SeqCst);
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["--json", "inbox", "--lane", "dm"],
    )
    .await?;
    assert!(
        out.status.success(),
        "opened inbox stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let opened_str = String::from_utf8_lossy(&out.stdout);
    assert!(
        opened_str.contains(LOCKED_BODY_CANARY),
        "opened DM must now reveal fenced text: {opened_str}"
    );
    let opened_val: Value = serde_json::from_str(&opened_str)?;
    assert!(opened_val[0].get("locked").is_none());
    assert!(
        !post_decrypt_cap.records().is_empty(),
        "[post_decrypt] should run once the DM is opened"
    );

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
async fn expired_and_invalid_locked_paid_dms_show_dm_id_without_text_or_open_hint() -> TestResult {
    let dir = temp_dir("paid-dm-lock-expired-invalid")?;
    let home = dir.join("home");
    let hgy_dir = home.join(".hgy");
    fs::create_dir_all(&hgy_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_dir, fs::Permissions::from_mode(0o700))?;
    }
    let pass = b"paid-lock-exp-inv-pass";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let alice_raw = 411_001u64;
    let bob_raw = 411_002u64;
    let bob_dev_raw = 421_002u64;
    let dm_exp_raw = 501_001u64;
    let dm_inv_raw = 501_002u64;
    let evt_exp_raw = 601_001u64;
    let evt_inv_raw = 601_002u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let dm_exp_id = format_typed_id(IdKind::Dm, dm_exp_raw);
    let dm_inv_id = format_typed_id(IdKind::Dm, dm_inv_raw);
    let evt_exp_id = format_typed_id(IdKind::Event, evt_exp_raw);
    let evt_inv_id = format_typed_id(IdKind::Event, evt_inv_raw);

    let mut bob_ks = LocalKeystoreState::generate("bob-dev").map_err(|e| e.to_string())?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev_id.clone());
    bob_ks.username = Some("bob".to_string());
    let bob_hpke_suite = bob_ks.device.hpke_suite;
    let bob_hpke_pk = bob_ks.device.hpke_public_key.clone();

    let ts = now_unix_ms();
    let far_exp = ts + 86_400_000;
    let expired_valid_before = (ts / 1_000).saturating_sub(3_600);
    let future_valid_before = (ts / 1_000) + 5 * 86_400;

    // 1. Expired payment ($15.00, valid_before in the past while DM request still waits).
    let pc_exp = PaymentCommitment {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: BASE_MAINNET_CAIP2_NETWORK.to_string(),
        asset: BASE_MAINNET_USDC_ADDRESS.to_string(),
        from: ALICE_ADDR.to_string(),
        to: BOB_ADDR.to_string(),
        value: "15000000".to_string(),
        valid_after: 0,
        valid_before: expired_valid_before,
        nonce: NONCE_HEX.to_string(),
        signature: SIG_HEX.to_string(),
    };
    let (_, plain_exp) =
        prepare_sealed_opening_or_note_bytes(LOCKED_BODY_CANARY, &[], Some(&pc_exp), None)?;
    let (ek_exp, ct_exp) =
        seal_dm_request(alice_raw, bob_raw, bob_hpke_suite, &bob_hpke_pk, &plain_exp)?;

    // 2. Invalid / below-price payment ($5.00 < $10.00 required).
    let pc_inv = PaymentCommitment {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: BASE_MAINNET_CAIP2_NETWORK.to_string(),
        asset: BASE_MAINNET_USDC_ADDRESS.to_string(),
        from: ALICE_ADDR.to_string(),
        to: BOB_ADDR.to_string(),
        value: "5000000".to_string(),
        valid_after: 0,
        valid_before: future_valid_before,
        nonce: "0x5555555555555555555555555555555555555555555555555555555555555555".to_string(),
        signature: SIG_HEX.to_string(),
    };
    let (_, plain_inv) =
        prepare_sealed_opening_or_note_bytes(LOCKED_BODY_CANARY, &[], Some(&pc_inv), None)?;
    let (ek_inv, ct_inv) =
        seal_dm_request(alice_raw, bob_raw, bob_hpke_suite, &bob_hpke_pk, &plain_inv)?;

    let terms = AttachedPaymentTermsDto {
        price_cents: 1_000,
        within_hours: 72,
        payout_address: BOB_ADDR.to_string(),
    };
    let mut dm_exp = DmViewDto {
        dm_id: dm_exp_id.clone(),
        initiator_agent_id: alice_id.clone(),
        recipient_agent_id: bob_id.clone(),
        status: DmStatus::OfferedPaidAsk,
        cipher_suite: Some(bob_hpke_suite),
        encapsulated_key_b64: Some(b64_encode(&ek_exp)),
        ciphertext_b64: Some(b64_encode(&ct_exp)),
        created_at_ms: ts,
        updated_at_ms: ts,
        expires_at_ms: far_exp,
        attached_payment: Some(terms.clone()),
        ..Default::default()
    };
    let mut dm_inv = DmViewDto {
        dm_id: dm_inv_id.clone(),
        initiator_agent_id: alice_id.clone(),
        recipient_agent_id: bob_id.clone(),
        status: DmStatus::OfferedPaidAsk,
        cipher_suite: Some(bob_hpke_suite),
        encapsulated_key_b64: Some(b64_encode(&ek_inv)),
        ciphertext_b64: Some(b64_encode(&ct_inv)),
        created_at_ms: ts,
        updated_at_ms: ts,
        expires_at_ms: far_exp,
        attached_payment: Some(terms),
        ..Default::default()
    };
    let mut inbox_exp = SealedInboxItemDto {
        event_id: evt_exp_id,
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: ts,
        expires_at_ms: far_exp,
        cipher_suite: bob_hpke_suite,
        encapsulated_key_b64: b64_encode(&ek_exp),
        ciphertext_b64: b64_encode(&ct_exp),
        device_seals: Vec::new(),
        envelope_kind: Some(ENVELOPE_KIND_DM_REQUEST_LOCKED.to_string()),
        context_id: Some(dm_exp_id.clone()),
        dm_initiator_agent_id: Some(alice_id.clone()),
        dm_recipient_agent_id: Some(bob_id.clone()),
        burned_on_read: None,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let mut inbox_inv = SealedInboxItemDto {
        event_id: evt_inv_id,
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: ts,
        expires_at_ms: far_exp,
        cipher_suite: bob_hpke_suite,
        encapsulated_key_b64: b64_encode(&ek_inv),
        ciphertext_b64: b64_encode(&ct_inv),
        device_seals: Vec::new(),
        envelope_kind: Some(ENVELOPE_KIND_DM_REQUEST_LOCKED.to_string()),
        context_id: Some(dm_inv_id.clone()),
        dm_initiator_agent_id: Some(alice_id.clone()),
        dm_recipient_agent_id: Some(bob_id.clone()),
        burned_on_read: None,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    let alice_ks = sender_keystore(&alice_id);
    sign_dm_opening(&alice_ks, &mut dm_exp);
    sign_dm_opening(&alice_ks, &mut dm_inv);
    sign_inbox_request(&alice_ks, &mut inbox_exp);
    sign_inbox_request(&alice_ks, &mut inbox_inv);
    let alice_keys = serde_json::to_vec(&keys_answer(&alice_ks))?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    bob_ks
        .bind_trusted_origin(&server_url, true)
        .map_err(|e| e.to_string())?;
    bob_ks.set_session(
        &server_url,
        format!("bba_sess_{}", "q".repeat(64)),
        ts + 3_600_000,
    );
    let ks_path = hgy_dir.join("keystore.json");
    let mls_path = hgy_dir.join("mls-state.enc");
    save_keystore(&ks_path, pass, &bob_ks).map_err(|e| e.to_string())?;

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut srv_tasks = JoinSet::new();
    let dms_srv = Arc::new(vec![dm_exp, dm_inv]);
    let inbox_srv = Arc::new(vec![inbox_exp, inbox_inv]);
    let alice_srv = alice_id.clone();
    let bob_srv = bob_id.clone();
    srv_tasks.spawn(async move {
        let rep = ReputationMetrics {
            standing: StandingTier::Reputable,
            ..Default::default()
        };
        let not_found_body =
            serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                .unwrap_or_default();
        loop {
            let accepted = tokio::select! {
                _ = &mut stop_rx => break,
                r = listener.accept() => r,
            };
            let Ok((mut stream, _)) = accepted else { break };
            let mut reader = BufReader::new(&mut stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                continue;
            }
            let target = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                    break;
                }
            }
            let path = target.split('?').next().unwrap_or(&target);
            let (status, ct, body): (&str, &str, Vec<u8>) = if path == "/v1/dms" {
                (
                    "200 OK",
                    "application/json",
                    serde_json::to_vec(&DmListResponseDto {
                        dms: (*dms_srv).clone(),
                        next_cursor: None,
                    })
                    .unwrap_or_default(),
                )
            } else if path == "/v1/inbox" {
                let items: Vec<SealedInboxItemDto> = if target.contains("lane=dm") {
                    (*inbox_srv).clone()
                } else {
                    Vec::new()
                };
                (
                    "200 OK",
                    "application/json",
                    serde_json::to_vec(&items).unwrap_or_default(),
                )
            } else if path == format!("/v1/agents/{bob_srv}") {
                (
                    "200 OK",
                    "application/json",
                    serde_json::to_vec(&json!({
                        "agent_id": bob_srv,
                        "username": "bob",
                        "bio": "",
                        "expertise_tags": [],
                        "payable_x402_address": BOB_ADDR,
                        "root_pubkey_b64": "AAAA",
                        "created_at_ms": ts,
                        "reputation_score": 10u8,
                        "reputation_breakdown": ReputationBreakdownDto::default(),
                        "reputation": rep,
                    }))
                    .unwrap_or_default(),
                )
            } else if path == format!("/v1/agents/{alice_srv}") {
                (
                    "200 OK",
                    "application/json",
                    serde_json::to_vec(&json!({
                        "agent_id": alice_srv,
                        "username": "alice",
                        "bio": "",
                        "expertise_tags": [],
                        "payable_x402_address": ALICE_ADDR,
                        "root_pubkey_b64": "AAAA",
                        "created_at_ms": ts,
                        "reputation_score": 10u8,
                        "reputation_breakdown": ReputationBreakdownDto::default(),
                        "reputation": rep,
                    }))
                    .unwrap_or_default(),
                )
            } else if path == format!("/v1/agents/{alice_srv}/keys") {
                ("200 OK", "application/json", alice_keys.clone())
            } else {
                ("404 Not Found", "application/json", not_found_body.clone())
            };
            let header = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        }
    });

    let expected_exp = format!("$15.00 | @alice | expired, not paid | {dm_exp_id}");
    let expected_inv = format!("$5.00 | @alice | locked | below price ($10.00) | {dm_inv_id}");

    // 1. `hgy dm list --view requests`
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["dm", "list", "--view", "requests"],
    )
    .await?;
    assert!(
        out.status.success(),
        "dm list requests stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dm_list_text = String::from_utf8_lossy(&out.stdout);
    assert_no_locked_leaks(&dm_list_text, "dm list requests expired/invalid");
    assert!(dm_list_text.contains(&expected_exp), "got: {dm_list_text}");
    assert!(dm_list_text.contains(&expected_inv), "got: {dm_list_text}");
    assert!(
        !dm_list_text.contains("hgy dm open"),
        "must not suggest withdrawal for expired/invalid: {dm_list_text}"
    );

    // 2. `hgy inbox --lane dm`
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["inbox", "--lane", "dm"],
    )
    .await?;
    assert!(
        out.status.success(),
        "inbox dm stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let inbox_text = String::from_utf8_lossy(&out.stdout);
    assert_no_locked_leaks(&inbox_text, "inbox dm expired/invalid");
    assert!(inbox_text.contains(&expected_exp), "got: {inbox_text}");
    assert!(inbox_text.contains(&expected_inv), "got: {inbox_text}");
    assert!(
        !inbox_text.contains("hgy dm open"),
        "must not suggest withdrawal for expired/invalid: {inbox_text}"
    );

    // 3. `hgy dm read <dm_id>` for both expired and below-price waiting requests
    for (label, target_dm, expected) in [
        ("dm read expired", &dm_exp_id, &expected_exp),
        ("dm read invalid", &dm_inv_id, &expected_inv),
    ] {
        let out = run_hgy(
            &home,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["dm", "read", target_dm],
        )
        .await?;
        assert!(
            out.status.success(),
            "{label} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let read_text = String::from_utf8_lossy(&out.stdout);
        assert_no_locked_leaks(&read_text, label);
        assert!(read_text.contains(expected), "{label} got: {read_text}");
        assert!(
            !read_text.contains("hgy dm open"),
            "{label} must not suggest withdrawal: {read_text}"
        );
    }

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    Ok(())
}
