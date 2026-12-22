//! Contract and end-to-end CLI tests verifying `ScreenedMessage` fail-closed quarantine and
//! signature-free retry behavior:
//! - Single callbacks (`hgy inbox --run-hooks` & `hgy watch`) show ONLY the quarantine notice when
//!   `[post_decrypt]` quarantines (zero `extra_fields`, zero `payment_commitment*`, blanked
//!   excerpts/quotes, and zero raw signatures).
//! - Coalesced callbacks (`[watch].coalesce_ms > 0`) isolate quarantined items cleanly whether
//!   the quarantined event is the FIRST event (promoted to top-level) OR a LATER event in the
//!   burst, without bleeding metadata or commitments into quarantined objects or dropping allowed
//!   sibling items.
//! - Dead-letter persistence (`CallbackFailure` for `dm_request`, `LocalSealed` for hook-failed
//!   `mls_group`, and `SealedItem` re-decrypt on `--replay-dlq`) NEVER stores clear commitment
//!   signatures in `watch-dlq.jsonl`, and `--replay-dlq` with quarantine shows nothing and keeps
//!   zero signatures.
//! - Unrouted stdout fallback (`hgy watch --once --stdout` with no matching route) and
//!   `ScreenedMessage::KeptForRetry` never expose commitment signatures or quarantined fields.

use crate::common::callback_capture::CallbackCapture;
use bba_cli::hooks_state::{
    DlqMlsReplay, DlqRowBody, DlqScreenedExtras, MAX_WATCH_DLQ_LINES, WatchDlqEntry,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_payload_codec::prepare_sealed_opening_or_note_bytes;
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_cli::screened_message::{QUARANTINED_FIELD_MARKER, ScreenedBodyTarget, ScreenedMessage};
use bba_cli::watch_dlq_copy::DlqSealedItemAuth;
use bba_crypto::{
    ExpectedMlsDeviceIdentity, MlsAgentClient, RootIdentity, WelcomeJoinOutcome, seal_dm_request,
};
use bba_proto::{
    ApiErrorBody, BASE_MAINNET_CAIP2_NETWORK, BASE_MAINNET_USDC_ADDRESS, CipherSuiteId,
    DmListResponseDto, DmStatus, DmViewDto, ErrorCode, IdKind, MlsAppMessageV3, MlsAppPayloadV3,
    MlsMetadataValue, MlsQuoteRef, MlsQuoteSourceKind, MlsReplyRef, PAYMENT_COMMITMENT_TYPE,
    PaymentCommitment, ReputationBreakdownDto, ReputationMetrics, SealedInboxItemDto, StandingTier,
    b64_encode, encode_mls_app_payload_v3, format_typed_id,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ALICE_ADDR: &str = "0x1111111111111111111111111111111111111111";
const BOB_ADDR: &str = "0x2222222222222222222222222222222222222222";
const SIG_Q_FIRST: &str = concat!(
    "0x",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "1b"
);
const SIG_Q_LATER: &str = concat!(
    "0x",
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
    "1c"
);
const SIG_ALLOW: &str = concat!(
    "0x",
    "1212121212121212121212121212121212121212121212121212121212121212",
    "3434343434343434343434343434343434343434343434343434343434343434",
    "1b"
);
const SIG_DLQ_DM: &str = concat!(
    "0x",
    "5656565656565656565656565656565656565656565656565656565656565656",
    "7878787878787878787878787878787878787878787878787878787878787878",
    "1c"
);
const SIG_DLQ_MLS: &str = concat!(
    "0x",
    "9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a",
    "bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc",
    "1b"
);
const SIG_SEALED_REPLAY: &str = concat!(
    "0x",
    "dededededededededededededededededededededededededededededededede",
    "fefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefe",
    "1c"
);

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-screened-qr-{label}-{}-{nanos}",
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
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

fn read_str_ctx(path: &Path, label: &str) -> Result<String, Box<dyn std::error::Error>> {
    fs::read_to_string(path).map_err(|e| format!("{label} ({}): {e}", path.display()).into())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn format_imf_fixdate(unix_ms: u64) -> String {
    let secs = unix_ms / 1_000;
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    let dow_idx = usize::try_from((days + 4).rem_euclid(7)).unwrap_or(0);
    const DOW: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MON: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DOW[dow_idx],
        day,
        MON[usize::try_from(month - 1).unwrap_or(0)],
        year,
        hour,
        min,
        sec
    )
}

fn make_commitment(valid_before: u64, nonce_fill: u8, sig: &str) -> PaymentCommitment {
    let mut nonce = String::from("0x");
    for _ in 0..32 {
        use std::fmt::Write as _;
        let _ = write!(&mut nonce, "{nonce_fill:02x}");
    }
    PaymentCommitment {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: BASE_MAINNET_CAIP2_NETWORK.to_string(),
        asset: BASE_MAINNET_USDC_ADDRESS.to_string(),
        from: ALICE_ADDR.to_string(),
        to: BOB_ADDR.to_string(),
        value: "10000000".to_string(),
        valid_after: 0,
        valid_before,
        nonce,
        signature: sig.to_string(),
    }
}

struct Harness<'a> {
    home: &'a Path,
    server_url: &'a str,
    ks_path: &'a Path,
    mls_path: &'a Path,
    pass_file: &'a Path,
}

impl Harness<'_> {
    async fn run(&self, hooks_cfg: Option<&Path>, args: &[&str]) -> std::io::Result<Output> {
        let hgy_home = self.home.join(".hgy");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.env_clear()
            .env("HOME", self.home)
            .env("HGY_HOME", &hgy_home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_SERVER", self.server_url)
            .env("HGY_KEYSTORE", self.ks_path)
            .env("HGY_MLS_STATE", self.mls_path)
            .env("HGY_PASSPHRASE_FILE", self.pass_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(hc) = hooks_cfg {
            cmd.env("HGY_HOOKS_CONFIG", hc);
        }
        cmd.args(args).output().await
    }
}

fn assert_quarantined_callback_obj(obj: &Value, label: &str, secret_canaries: &[&str]) {
    assert_eq!(obj["quarantined"], true, "{label}: {obj}");
    assert!(
        obj["fenced_body"]
            .as_str()
            .is_some_and(|s| s.contains(QUARANTINED_FIELD_MARKER)),
        "{label}: expected quarantine notice in fenced_body: {obj}"
    );
    for forbidden in [
        "extra_fields",
        "payment_commitment",
        "payment_commitment_summary",
        "payment_commitment_error",
        "payment_commitment_omitted",
        "decrypted",
        "decrypted_body",
        "decrypted_note",
    ] {
        assert!(
            obj.get(forbidden).is_none(),
            "{label}: quarantined callback MUST NOT include `{forbidden}`: {obj}"
        );
    }
    if let Some(reply) = obj.get("reply_to").and_then(Value::as_object) {
        assert_eq!(
            reply.get("excerpt").and_then(Value::as_str),
            Some(QUARANTINED_FIELD_MARKER)
        );
        assert_eq!(reply.get("excerpt_verified"), Some(&Value::Null));
    }
    if let Some(quote) = obj.get("quote").and_then(Value::as_object) {
        assert_eq!(
            quote.get("quoted_text").and_then(Value::as_str),
            Some(QUARANTINED_FIELD_MARKER)
        );
    }
    let serialized = serde_json::to_string(obj).unwrap_or_default();
    for canary in secret_canaries {
        assert!(
            !serialized.contains(canary),
            "{label}: quarantined object leaked `{canary}`: {serialized}"
        );
    }
}

#[tokio::test]
async fn screened_message_quarantine_and_retry_across_callbacks_coalesce_dlq_and_fallback()
-> TestResult {
    let dir = temp_dir("all")?;
    let home = dir.join("home");
    let hgy_dir = home.join(".hgy");
    fs::create_dir_all(&hgy_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_dir, fs::Permissions::from_mode(0o700))?;
    }
    let pass = "screened-qr-test-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let alice_raw = 610_001u64;
    let alice_dev_raw = 620_001u64;
    let bob_raw = 610_002u64;
    let bob_dev_raw = 620_002u64;
    let chn_raw = 630_001u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);

    let mut bob_ks = LocalKeystoreState::generate("bob-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    bob_ks.device_id = Some(bob_dev_id.clone());
    bob_ks.username = Some("bob".to_string());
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

    let ts = now_ms();
    let far_exp = ts + 2 * 86_400_000;
    let valid_before = (ts / 1_000) + 3_600;
    let ref_evt = format_typed_id(IdKind::Event, 800_001);

    let seal_mls_msg = |alice_client: &mut MlsAgentClient,
                        grp: &mut bba_crypto::MlsGroup,
                        event_raw: u64,
                        ts_item: u64,
                        body: &str,
                        extra: Vec<(String, MlsMetadataValue)>,
                        pc: PaymentCommitment|
     -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
        let payload =
            encode_mls_app_payload_v3(&MlsAppPayloadV3::Message(Box::new(MlsAppMessageV3 {
                body: body.to_string(),
                reply_to: Some(MlsReplyRef {
                    msg_id: ref_evt.clone(),
                    excerpt: Some("SECRET_EXCERPT".to_string()),
                }),
                quote: Some(MlsQuoteRef {
                    source_kind: MlsQuoteSourceKind::ExternalExcerpt,
                    source_id: None,
                    source_context_id: None,
                    author_agent_id: None,
                    quoted_text: "SECRET_QUOTE".to_string(),
                    forwarded: false,
                }),
                extra_fields: extra,
                payment_commitment: Some(pc),
                payment_commitment_summary: None,
            })))?;
        let ct = alice_client.encrypt_application_bytes(grp, &payload)?;
        Ok(SealedInboxItemDto {
            event_id: format_typed_id(IdKind::Event, event_raw),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: ts_item,
            expires_at_ms: far_exp,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: b64_encode(&ct),
            device_seals: Vec::new(),
            envelope_kind: Some("mls_group".to_string()),
            context_id: Some(chn_id.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
        })
    };

    let bob_hpke_suite = bob_ks.device.hpke_suite;
    let bob_hpke_pk = bob_ks.device.hpke_public_key.clone();
    let seal_dm_req = |dm_raw: u64,
                       event_raw: u64,
                       ts_item: u64,
                       body: &str,
                       extra: Vec<(String, MlsMetadataValue)>,
                       pc: PaymentCommitment|
     -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
        let (_b, plain) = prepare_sealed_opening_or_note_bytes(body, &extra, Some(&pc), None)?;
        let (ek, ct) = seal_dm_request(alice_raw, bob_raw, bob_hpke_suite, &bob_hpke_pk, &plain)?;
        Ok(SealedInboxItemDto {
            event_id: format_typed_id(IdKind::Event, event_raw),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: ts_item,
            expires_at_ms: far_exp,
            cipher_suite: bob_hpke_suite,
            encapsulated_key_b64: b64_encode(&ek),
            ciphertext_b64: b64_encode(&ct),
            device_seals: Vec::new(),
            envelope_kind: Some("dm_request".to_string()),
            context_id: Some(format_typed_id(IdKind::Dm, dm_raw)),
            dm_initiator_agent_id: Some(alice_id.clone()),
            dm_recipient_agent_id: Some(bob_id.clone()),
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
        })
    };

    // Pre-build test items (distinct MLS ciphertexts encrypted sequentially in group):
    let item_q_first = seal_mls_msg(
        &mut alice_mls,
        &mut alice_grp,
        901_001,
        ts,
        "quarantine_trigger SECRET_Q_FIRST_BODY",
        vec![(
            "m".to_string(),
            MlsMetadataValue::String("SECRET_Q_FIRST_META".to_string()),
        )],
        make_commitment(valid_before, 0x01, SIG_Q_FIRST),
    )?;
    let item_allow_1 = seal_dm_req(
        500_001,
        901_002,
        ts + 1,
        "Allowed message one",
        vec![(
            "ok".to_string(),
            MlsMetadataValue::String("ALLOW_ONE_META".to_string()),
        )],
        make_commitment(valid_before, 0x02, SIG_ALLOW),
    )?;
    let item_q_later = seal_mls_msg(
        &mut alice_mls,
        &mut alice_grp,
        901_003,
        ts + 2,
        "quarantine_trigger SECRET_Q_LATER_BODY",
        vec![(
            "m".to_string(),
            MlsMetadataValue::String("SECRET_Q_LATER_META".to_string()),
        )],
        make_commitment(valid_before, 0x03, SIG_Q_LATER),
    )?;
    let item_dlq_dm = seal_dm_req(
        500_002,
        901_004,
        ts + 3,
        "Allowed DM opening for DLQ retry",
        vec![(
            "retry".to_string(),
            MlsMetadataValue::String("DLQ_DM_META".to_string()),
        )],
        make_commitment(valid_before, 0x04, SIG_DLQ_DM),
    )?;
    let item_dlq_local_mls = seal_mls_msg(
        &mut alice_mls,
        &mut alice_grp,
        901_005,
        ts + 4,
        "quarantine_trigger SECRET_LOCAL_SEALED_BODY",
        vec![(
            "m".to_string(),
            MlsMetadataValue::String("SECRET_LOCAL_SEALED_META".to_string()),
        )],
        make_commitment(valid_before, 0x05, SIG_DLQ_MLS),
    )?;
    let item_sealed_replay = seal_mls_msg(
        &mut alice_mls,
        &mut alice_grp,
        901_006,
        ts + 5,
        "Allowed local MLS for DLQ retry",
        vec![(
            "m".to_string(),
            MlsMetadataValue::String("ALLOWED_LOCAL_MLS_META".to_string()),
        )],
        make_commitment(valid_before, 0x06, SIG_SEALED_REPLAY),
    )?;

    let dm_active_id = format_typed_id(IdKind::Dm, 500_999);
    let dm_view_active = DmViewDto {
        dm_id: dm_active_id.clone(),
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
        expires_at_ms: far_exp,
        receipt_only: false,
        terminal_receipt_reason: None,
        receipt_sha384_hex: None,
        reply_by_ms: None,
        reply_state: None,
        reply_price_cents: None,
        silent: false,
        initiator_verified_identity: None,
    };

    let (inbox_tx, mut inbox_rx) = mpsc::unbounded_channel::<Vec<SealedInboxItemDto>>();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    bob_ks
        .bind_trusted_origin(&server_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &server_url,
        format!("bba_sess_{}", "s".repeat(64)),
        ts + 3_600_000,
    );
    let ks_path = hgy_dir.join("keystore.json");
    let mls_path = hgy_dir.join("mls-state.enc");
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
    let mut gmap = BTreeMap::new();
    gmap.insert(chn_id.clone(), joined_gid.clone());
    loaded
        .persist_groups_with_client_locked(&bob_mls, &gmap, pass.as_bytes(), ts, &lock)
        .map_err(std::io::Error::other)?;
    drop(lock);

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut srv_tasks = JoinSet::new();
    let bob_srv = bob_id.clone();
    let active_dm_srv = dm_view_active.clone();
    srv_tasks.spawn(async move {
        let not_found_body =
            serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                .unwrap_or_default();
        let mut current_inbox: Vec<SealedInboxItemDto> = Vec::new();
        loop {
            while let Ok(v) = inbox_rx.try_recv() {
                current_inbox = v;
            }
            let accepted = tokio::select! {
                _ = &mut stop_rx => break,
                Some(v) = inbox_rx.recv() => {
                    current_inbox = v;
                    continue;
                }
                r = listener.accept() => r,
            };
            while let Ok(v) = inbox_rx.try_recv() {
                current_inbox = v;
            }
            let Ok((mut stream, _)) = accepted else { break };
            let mut reader = BufReader::new(&mut stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                continue;
            }
            let mut parts_iter = req_line.split_whitespace();
            let method = parts_iter.next().unwrap_or("").to_string();
            let target = parts_iter.next().unwrap_or("").to_string();
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                    break;
                }
            }
            let path = target.split('?').next().unwrap_or(&target);
            let (status, ct, body): (&str, &str, Vec<u8>) = if method == "HEAD" && path == "/v1" {
                ("200 OK", "application/json", Vec::new())
            } else if path == "/v1/inbox" {
                let is_dm = target
                    .split_once('?')
                    .is_some_and(|(_, q)| q.split('&').any(|kv| kv == "lane=dm"));
                let items = if is_dm {
                    current_inbox.clone()
                } else {
                    Vec::new()
                };
                ("200 OK", "application/json", serde_json::to_vec(&items).unwrap_or_default())
            } else if path == "/v1/dms" {
                let dto = DmListResponseDto {
                    dms: vec![active_dm_srv.clone()],
                    next_cursor: None,
                };
                ("200 OK", "application/json", serde_json::to_vec(&dto).unwrap_or_default())
            } else if path.starts_with("/v1/mls/welcomes") {
                ("200 OK", "application/json", b"[]".to_vec())
            } else if path == "/v1/events/stream" {
                let mut sse = String::new();
                for item in &current_inbox {
                    if let Ok(j) = serde_json::to_string(item) {
                        sse.push_str(&format!("id: {}\ndata: {j}\n\n", item.event_id));
                    }
                }
                ("200 OK", "text/event-stream", sse.into_bytes())
            } else if path == format!("/v1/agents/{bob_srv}") {
                let rep = ReputationMetrics {
                    standing: StandingTier::Reputable,
                    ..Default::default()
                };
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
            } else {
                ("404 Not Found", "application/json", not_found_body.clone())
            };
            let date_hdr = format_imf_fixdate(now_ms());
            let resp_head = format!(
                "HTTP/1.1 {status}\r\nDate: {date_hdr}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp_head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.flush().await;
        }
    });

    // Shared scripts controlled via mode files.
    let pd_script = dir.join("post-decrypt.sh");
    let pd_mode_file = dir.join("pd-mode.txt");
    write_mode(
        &pd_script,
        format!(
            "#!/bin/sh\nmode=$(cat \"{}\")\npayload=$(cat)\nif [ \"$mode\" = \"hang\" ]; then\n  sleep 10\nelif [ \"$mode\" = \"allow\" ]; then\n  printf '{{\"quarantine\":false}}\\n'\nelif printf '%s' \"$payload\" | grep -q \"quarantine_trigger\"; then\n  printf '{{\"quarantine\":true,\"reason\":\"blocked\"}}\\n'\nelse\n  printf '{{\"quarantine\":false}}\\n'\nfi\n",
            pd_mode_file.display()
        )
        .as_bytes(),
        0o700,
    )?;

    let cb_cap = CallbackCapture::new(&dir, "cb-capture");
    let cb_fail_flag = dir.join("cb-fail.flag");
    let cb_script = dir.join("cb.sh");
    write_mode(
        &cb_script,
        format!(
            "#!/bin/sh\nif [ -f \"{flag}\" ]; then\n  exit 1\nfi\n{cap}",
            flag = cb_fail_flag.display(),
            cap = cb_cap.shell_capture_stdin()
        )
        .as_bytes(),
        0o700,
    )?;

    let dlq_path = hgy_dir.join("watch-dlq.jsonl");
    let cursor_path = hgy_dir.join("watch-cursor.json");
    let single_hooks = dir.join("hooks-single.toml");
    write_mode(
        &single_hooks,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 1200\n\n[watch]\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\ncoalesce_ms = 0\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            pd_script.display(),
            cursor_path.display(),
            dlq_path.display(),
            cb_script.display(),
        )
        .as_bytes(),
        0o600,
    )?;
    let coalesce_hooks = dir.join("hooks-coalesce.toml");
    write_mode(
        &coalesce_hooks,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 1200\n\n[watch]\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\ncoalesce_ms = 300\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            pd_script.display(),
            cursor_path.display(),
            dlq_path.display(),
            cb_script.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    let runner = Harness {
        home: &home,
        server_url: &server_url,
        ks_path: &ks_path,
        mls_path: &mls_path,
        pass_file: &pass_file,
    };

    // 1. Single callback quarantine: shows ONLY notice, blanks reply_to/quote, strips metadata & commitments.
    write_mode(&pd_mode_file, b"normal", 0o600)?;
    inbox_tx
        .send(vec![item_q_first.clone()])
        .map_err(|e| e.to_string())?;
    let out_single = runner
        .run(
            Some(&single_hooks),
            &["inbox", "--lane", "dm", "--no-filter", "--run-hooks"],
        )
        .await?;
    assert_eq!(
        out_single.status.code(),
        Some(0),
        "single callback failed: {}",
        String::from_utf8_lossy(&out_single.stderr)
    );
    let single_records = cb_cap.records();
    assert_eq!(
        single_records.len(),
        1,
        "expected 1_single_cb: {single_records:?}"
    );
    let single_cb = single_records.into_iter().next().expect("single_cb");
    assert_quarantined_callback_obj(
        &single_cb,
        "single_callback",
        &[
            SIG_Q_FIRST,
            "SECRET_Q_FIRST_BODY",
            "SECRET_Q_FIRST_META",
            "SECRET_EXCERPT",
            "SECRET_QUOTE",
        ],
    );

    // 2a. Coalesced callback with FIRST event quarantined and SECOND event allowed.
    cb_cap.clear();
    inbox_tx
        .send(vec![item_q_first.clone(), item_allow_1.clone()])
        .map_err(|e| e.to_string())?;
    let out_coal_first = runner
        .run(
            Some(&coalesce_hooks),
            &["inbox", "--lane", "dm", "--no-filter", "--run-hooks"],
        )
        .await?;
    assert_eq!(out_coal_first.status.code(), Some(0));
    let coal_first_records = cb_cap.records();
    assert_eq!(
        coal_first_records.len(),
        1,
        "expected 2a_coal_first: {coal_first_records:?}"
    );
    let coal_first = coal_first_records.into_iter().next().expect("coal_first");
    assert_eq!(coal_first["coalesced"], true);
    assert_eq!(coal_first["coalesced_count"], 2);
    // Top-level promoted from quarantined first event: must have zero extra_fields / commitment / secrets!
    assert_eq!(coal_first["quarantined"], true);
    for forbidden in [
        "extra_fields",
        "payment_commitment",
        "payment_commitment_summary",
        "payment_commitment_error",
        "payment_commitment_omitted",
        "decrypted",
    ] {
        assert!(
            coal_first.get(forbidden).is_none(),
            "coalesced top-level from quarantined first event leaked `{forbidden}`: {coal_first}"
        );
    }
    let coal_first_events = coal_first["coalesced_events"]
        .as_array()
        .expect("coalesced_events array");
    assert_eq!(coal_first_events.len(), 2);
    assert_quarantined_callback_obj(
        &coal_first_events[0],
        "coalesced_first_quarantined",
        &[
            SIG_Q_FIRST,
            "SECRET_Q_FIRST_BODY",
            "SECRET_Q_FIRST_META",
            "SECRET_EXCERPT",
            "SECRET_QUOTE",
        ],
    );
    assert!(coal_first_events[1].get("quarantined").is_none());
    assert!(
        coal_first_events[1]["extra_fields"]
            .as_str()
            .is_some_and(|s| s.contains("ALLOW_ONE_META"))
    );
    assert_eq!(
        coal_first_events[1]["payment_commitment"]["signature"],
        SIG_ALLOW
    );

    // 2b. Coalesced callback with FIRST event allowed and LATER event quarantined.
    cb_cap.clear();
    inbox_tx
        .send(vec![item_allow_1.clone(), item_q_later.clone()])
        .map_err(|e| e.to_string())?;
    let out_coal_later = runner
        .run(
            Some(&coalesce_hooks),
            &["inbox", "--lane", "dm", "--no-filter", "--run-hooks"],
        )
        .await?;
    assert_eq!(out_coal_later.status.code(), Some(0));
    let coal_later_records = cb_cap.records();
    assert_eq!(
        coal_later_records.len(),
        1,
        "expected 2b_coal_later: {coal_later_records:?}"
    );
    let coal_later = coal_later_records.into_iter().next().expect("coal_later");
    assert_eq!(coal_later["coalesced"], true);
    let coal_later_events = coal_later["coalesced_events"]
        .as_array()
        .expect("coalesced_events array");
    assert_eq!(coal_later_events.len(), 2);
    assert!(
        coal_later_events[0]["extra_fields"]
            .as_str()
            .is_some_and(|s| s.contains("ALLOW_ONE_META"))
    );
    assert_quarantined_callback_obj(
        &coal_later_events[1],
        "coalesced_later_quarantined",
        &[
            SIG_Q_LATER,
            "SECRET_Q_LATER_BODY",
            "SECRET_Q_LATER_META",
            "SECRET_EXCERPT",
            "SECRET_QUOTE",
        ],
    );

    // 3a. Failing callback on allowed `dm_request`: DLQ keeps NO signature (`payment_commitment_omitted: true`),
    //     and `--replay-dlq` dispatches terms without clear signature.
    cb_cap.clear();
    let _ = fs::remove_file(&dlq_path);
    write_mode(&cb_fail_flag, b"fail", 0o600)?;
    inbox_tx
        .send(vec![item_dlq_dm.clone()])
        .map_err(|e| e.to_string())?;
    let out_dlq_dm = runner
        .run(
            Some(&single_hooks),
            &["inbox", "--lane", "dm", "--no-filter", "--run-hooks"],
        )
        .await?;
    assert_eq!(out_dlq_dm.status.code(), Some(0));
    assert!(cb_cap.is_empty(), "failing callback must not write cb_cap");
    let dlq_raw_dm = read_str_ctx(&dlq_path, "3a_dlq_dm")?;
    assert!(
        !dlq_raw_dm.contains(SIG_DLQ_DM),
        "DLQ row MUST NEVER store clear commitment signature: {dlq_raw_dm}"
    );
    assert!(dlq_raw_dm.contains("payment_commitment_omitted"));

    let _ = fs::remove_file(&cb_fail_flag);
    let out_replay_dm = runner
        .run(Some(&single_hooks), &["watch", "--replay-dlq"])
        .await?;
    assert_eq!(
        out_replay_dm.status.code(),
        Some(0),
        "replay-dlq failed for DM opening: {}",
        String::from_utf8_lossy(&out_replay_dm.stderr)
    );
    let cb_3a_records = cb_cap.records();
    assert_eq!(
        cb_3a_records.len(),
        1,
        "expected 3a_replay_cb: {cb_3a_records:?}"
    );
    let replayed_dm_cb = &cb_3a_records[0];
    assert_eq!(replayed_dm_cb["payment_commitment_omitted"], true);
    assert!(
        replayed_dm_cb["payment_commitment"]
            .get("signature")
            .is_none()
    );
    assert!(!cb_cap.raw_records_text().contains(SIG_DLQ_DM));

    // 3b. Live `[post_decrypt]` hang/timeout on `hgy watch --once` saves `LocalSealed` with ZERO
    //     signature in clear on disk; subsequent `--replay-dlq` with quarantining `[post_decrypt]`
    //     sends ONLY quarantine notice and zero secrets/signature.
    cb_cap.clear();
    let _ = fs::remove_file(&dlq_path);
    let _ = fs::remove_file(&cursor_path);
    write_mode(&pd_mode_file, b"hang", 0o600)?;
    inbox_tx
        .send(vec![item_dlq_local_mls.clone()])
        .map_err(|e| e.to_string())?;
    let out_hang_watch = runner
        .run(Some(&single_hooks), &["watch", "--once", "--lane", "dm"])
        .await?;
    let _ = out_hang_watch.status.code();
    assert!(
        cb_cap.is_empty(),
        "callback MUST NOT fire when live [post_decrypt] hung"
    );
    let dlq_raw_hang = read_str_ctx(&dlq_path, "3b_dlq_hang")?;
    assert!(!dlq_raw_hang.contains(SIG_DLQ_MLS));

    write_mode(&pd_mode_file, b"normal", 0o600)?;
    let out_replay_local = runner
        .run(Some(&single_hooks), &["watch", "--replay-dlq"])
        .await?;
    assert_eq!(
        out_replay_local.status.code(),
        Some(0),
        "replay-dlq LocalSealed failed: {}",
        String::from_utf8_lossy(&out_replay_local.stderr)
    );
    let replayed_local_records = cb_cap.records();
    assert_eq!(
        replayed_local_records.len(),
        1,
        "expected 3b_replay_local_cb: {replayed_local_records:?}"
    );
    let replayed_local_cb = &replayed_local_records[0];
    assert_quarantined_callback_obj(
        replayed_local_cb,
        "replayed_local_sealed_quarantine",
        &[
            SIG_DLQ_MLS,
            "SECRET_LOCAL_SEALED_BODY",
            "SECRET_LOCAL_SEALED_META",
            "SECRET_EXCERPT",
            "SECRET_QUOTE",
        ],
    );

    // 3c. Callback failure on allowed `mls_group` item (`watch --once`) saves signature-free
    //     `LocalSealed` (`payment_commitment_omitted: true`), and `--replay-dlq` omits signature.
    cb_cap.clear();
    let _ = fs::remove_file(&dlq_path);
    let _ = fs::remove_file(&cursor_path);
    write_mode(&cb_fail_flag, b"fail", 0o600)?;
    inbox_tx
        .send(vec![item_sealed_replay.clone()])
        .map_err(|e| e.to_string())?;
    write_mode(&pd_mode_file, b"normal", 0o600)?;
    let out_dlq_allow = runner
        .run(Some(&single_hooks), &["watch", "--once", "--lane", "dm"])
        .await?;
    let _ = out_dlq_allow.status.code();
    assert!(cb_cap.is_empty(), "failing callback must not write cb_cap");
    let dlq_raw_allow = read_str_ctx(&dlq_path, "3c_dlq_allow")?;
    assert!(!dlq_raw_allow.contains(SIG_SEALED_REPLAY));

    let _ = fs::remove_file(&cb_fail_flag);
    let out_replay_3c = runner
        .run(Some(&single_hooks), &["watch", "--replay-dlq"])
        .await?;
    assert_eq!(out_replay_3c.status.code(), Some(0));
    let cb_3c_records = cb_cap.records();
    assert_eq!(
        cb_3c_records.len(),
        1,
        "expected 3c_replay_cb: {cb_3c_records:?}"
    );
    let replayed_3c_cb = &cb_3c_records[0];
    assert_eq!(replayed_3c_cb["payment_commitment_omitted"], true);
    assert!(
        replayed_3c_cb["payment_commitment"]
            .get("signature")
            .is_none()
    );
    assert!(!cb_cap.raw_records_text().contains(SIG_SEALED_REPLAY));

    // 3d. Authenticated `SealedItem` DLQ row (`DlqSealedItemAuth::seal_for`): `--replay-dlq`
    //     decrypts in memory and quarantines cleanly without leaking metadata, excerpt/quote, or sig.
    cb_cap.clear();
    let _ = fs::remove_file(&dlq_path);
    let item_sealed_unread = seal_mls_msg(
        &mut alice_mls,
        &mut alice_grp,
        901_008,
        ts + 8,
        "quarantine_trigger SECRET_SEALED_ITEM_BODY",
        vec![(
            "m".to_string(),
            MlsMetadataValue::String("SECRET_SEALED_ITEM_META".to_string()),
        )],
        make_commitment(valid_before, 0x09, SIG_Q_LATER),
    )?;
    let sealed_wire_json = serde_json::to_string(&item_sealed_unread)?;
    let sealed_fenced = bba_safety::NonceFence::generate()?.wrap(
        &format!("dm:{}", item_sealed_unread.event_id),
        &sealed_wire_json,
    );
    let mut sealed_dlq_row =
        WatchDlqEntry::callback_failure(bba_cli::hooks_state::CallbackFailureRow {
            server_url: server_url.clone(),
            agent_id: bob_id.clone(),
            device_id: bob_dev_id.clone(),
            event_id: item_sealed_unread.event_id.clone(),
            route: "on_dm_message".to_string(),
            lane: "dm".to_string(),
            prompt_injection_warnings: Vec::new(),
            off_platform: Vec::new(),
            body: DlqRowBody::SealedMls(sealed_fenced),
            retain_until_ms: None,
            server_retain_until_ms: None,
            error: "mls busy at capture".to_string(),
            failed_at_ms: ts,
        });
    let seal_blob = DlqSealedItemAuth::seal_for(&sealed_dlq_row, pass.as_bytes(), None)
        .map_err(|e| std::io::Error::other(e.body.message))?;
    sealed_dlq_row.mls_replay = Some(DlqMlsReplay::SealedItem {
        deadlines_seal: Some(seal_blob),
    });
    bba_cli::hooks_state::append_watch_dlq_entry(&dlq_path, &sealed_dlq_row)
        .map_err(std::io::Error::other)?;
    write_mode(&pd_mode_file, b"normal", 0o600)?;
    let out_replay_3d = runner
        .run(Some(&single_hooks), &["watch", "--replay-dlq"])
        .await?;
    assert_eq!(
        out_replay_3d.status.code(),
        Some(0),
        "replay-dlq SealedItem failed: {}",
        String::from_utf8_lossy(&out_replay_3d.stderr)
    );
    let replayed_3d_records = cb_cap.records();
    assert_eq!(
        replayed_3d_records.len(),
        1,
        "expected 3d_replay_cb; replay_stdout={}; replay_stderr={}; dlq={}; records={replayed_3d_records:?}",
        String::from_utf8_lossy(&out_replay_3d.stdout),
        String::from_utf8_lossy(&out_replay_3d.stderr),
        fs::read_to_string(&dlq_path).unwrap_or_default()
    );
    let replayed_3d_cb = &replayed_3d_records[0];
    assert_quarantined_callback_obj(
        replayed_3d_cb,
        "replayed_sealed_item_quarantine",
        &[
            SIG_Q_LATER,
            "SECRET_SEALED_ITEM_BODY",
            "SECRET_SEALED_ITEM_META",
            "SECRET_EXCERPT",
            "SECRET_QUOTE",
        ],
    );

    // 4. Unrouted stdout fallback (`hgy watch --once --stdout` with NO configured routes) on
    //    quarantined `dm_request` shows ONLY quarantine notice, zero metadata, zero signature.
    let no_routes_hooks = dir.join("hooks-no-routes.toml");
    write_mode(
        &no_routes_hooks,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 1200\n",
            pd_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let dm_quarantined_stdout = seal_dm_req(
        500_003,
        901_007,
        ts + 6,
        "quarantine_trigger SECRET_STDOUT_FALLBACK_BODY",
        vec![(
            "m".to_string(),
            MlsMetadataValue::String("SECRET_STDOUT_META".to_string()),
        )],
        make_commitment(valid_before, 0x07, SIG_Q_FIRST),
    )?;
    inbox_tx
        .send(vec![dm_quarantined_stdout])
        .map_err(|e| e.to_string())?;
    let _ = fs::remove_file(&cursor_path);
    let out_stdout_fb = runner
        .run(
            Some(&no_routes_hooks),
            &["watch", "--once", "--stdout", "--lane", "dm"],
        )
        .await?;
    assert_eq!(out_stdout_fb.status.code(), Some(0));
    let fb_val: Value =
        serde_json::from_str(String::from_utf8_lossy(&out_stdout_fb.stdout).trim())?;
    assert_quarantined_callback_obj(
        &fb_val,
        "stdout_fallback_quarantine",
        &[
            SIG_Q_FIRST,
            "SECRET_STDOUT_FALLBACK_BODY",
            "SECRET_STDOUT_META",
        ],
    );

    // 5. Direct `WatchDlqEntry::apply_screened_to_callback_payload` guardrails:
    //    - Quarantined clears every sensitive field even if passed in base payload.
    //    - Omitted terms keep terms WITHOUT signature.
    let mut dlq_q = WatchDlqEntry::callback_failure(bba_cli::hooks_state::CallbackFailureRow {
        server_url: server_url.clone(),
        agent_id: bob_id.clone(),
        device_id: bob_dev_id.clone(),
        event_id: format_typed_id(IdKind::Event, 999_111),
        route: "default".to_string(),
        lane: "dm".to_string(),
        prompt_injection_warnings: Vec::new(),
        off_platform: vec!["messaging_app".to_string()],
        body: DlqRowBody::Text(QUARANTINED_FIELD_MARKER.to_string()),
        retain_until_ms: None,
        server_retain_until_ms: None,
        error: "cb fail".to_string(),
        failed_at_ms: ts,
    });
    dlq_q.screened_extras = DlqScreenedExtras {
        quarantined: true,
        extra_fields: Some("should_strip".to_string()),
        payment_commitment: Some(json!({ "signature": SIG_ALLOW })),
        payment_commitment_omitted: true,
        payment_commitment_error: Some("bad_value".to_string()),
    };
    let mut raw_payload = json!({
        "fenced_body": QUARANTINED_FIELD_MARKER,
        "extra_fields": "stale",
        "payment_commitment": { "signature": SIG_ALLOW },
        "off_platform": ["messaging_app"],
        "reply_to": { "msg_id": ref_evt, "excerpt": "LEAK", "excerpt_verified": true },
        "quote": { "quoted_text": "LEAK" },
    });
    dlq_q.apply_screened_to_callback_payload(&mut raw_payload);
    assert_quarantined_callback_obj(
        &raw_payload,
        "dlq_entry_apply_quarantine",
        &[SIG_ALLOW, "LEAK", "stale"],
    );

    let kept_res = ScreenedMessage::Allowed(Box::new({
        let rendered = bba_cli::mls_payload_codec::render_inbound_sealed_opening_or_note(
            "dm_0000000000099",
            "dm_0000000000099:request",
            &prepare_sealed_opening_or_note_bytes(
                "Keep terms no sig",
                &[("k".to_string(), MlsMetadataValue::String("v".to_string()))],
                Some(&make_commitment(valid_before, 0x08, SIG_ALLOW)),
                None,
            )?
            .1,
            bba_cli::mls_payload_codec::InboundRenderOptions::default(),
        )?;
        match bba_cli::screened_message::screen_mls_message(
            None,
            "dm_0000000000099",
            "dm",
            "dm_0000000000099:request",
            rendered,
        )
        .await?
        .primary
        {
            ScreenedMessage::Allowed(a) => *a,
            _ => panic!("expected Allowed"),
        }
    }))
    .to_kept_for_retry(false)
    .expect("kept copy");
    let mut kept_json = serde_json::Map::new();
    kept_res.apply_to_json(&mut kept_json, ScreenedBodyTarget::FencedBody);
    assert_eq!(
        kept_json.get("payment_commitment_omitted"),
        Some(&json!(true))
    );
    assert!(
        !serde_json::to_string(&kept_json)?.contains(SIG_ALLOW),
        "ScreenedKeptForRetry MUST NEVER keep signature"
    );

    // 6. Non-burned ordinary active MLS DM with commitment + metadata under `hgy inbox --run-hooks`:
    //    - JSON (`--json inbox --run-hooks`) & plain text (`inbox --run-hooks`), single AND
    //      coalesced (`coalesce_ms > 0`), deliver real decrypted `fenced_body`, `dm_id`,
    //      `extra_fields`, and `payment_commitment` (with `SIG_ALLOW`), never a sealed ciphertext.
    //    - Hook timeout (`[post_decrypt]` hang) on `--json inbox --run-hooks` preserves
    //      `mls_replay.kind == "sealed_item"` (identical to existing hook-failure semantics).
    //    - Callback failure on allowed disappearing non-burned active MLS DM writes signature-free
    //      `mls_replay.kind == "local_sealed"` (`payment_commitment_omitted: true`), honors short
    //      disappearing `retain_until_ms <= expires_at_ms`, and respects `MAX_WATCH_DLQ_LINES`.
    let item_active_dm_pc = seal_mls_msg(
        &mut alice_mls,
        &mut alice_grp,
        901_009,
        ts + 9,
        "Allowed normal active DM with payment",
        vec![(
            "active_meta".to_string(),
            MlsMetadataValue::String("ACTIVE_DM_META_VAL".to_string()),
        )],
        make_commitment(valid_before, 0x0a, SIG_ALLOW),
    )?;
    let item_active_dm_timeout = seal_mls_msg(
        &mut alice_mls,
        &mut alice_grp,
        901_010,
        ts + 10,
        "Allowed active DM hitting hook timeout",
        vec![(
            "timeout_meta".to_string(),
            MlsMetadataValue::String("TIMEOUT_DM_META_VAL".to_string()),
        )],
        make_commitment(valid_before, 0x0b, SIG_DLQ_MLS),
    )?;
    let mut item_active_dm_disp_fail = seal_mls_msg(
        &mut alice_mls,
        &mut alice_grp,
        901_011,
        ts + 11,
        "Disappearing active DM whose callback fails",
        vec![(
            "disp_meta".to_string(),
            MlsMetadataValue::String("DISP_FAIL_META_VAL".to_string()),
        )],
        make_commitment(valid_before, 0x0c, SIG_SEALED_REPLAY),
    )?;
    let disp_exp_ms = now_ms() + 45_000;
    item_active_dm_disp_fail.disappearing = Some(true);
    item_active_dm_disp_fail.expires_at_ms = disp_exp_ms;

    // 6a. Single + coalesced JSON and plain-text `hgy inbox --run-hooks` on normal active DM.
    for (label, args, expected_single) in [
        (
            "6a_json_single",
            vec![
                "--json",
                "inbox",
                "--lane",
                "dm",
                "--no-filter",
                "--run-hooks",
            ],
            true,
        ),
        (
            "6a_text_single",
            vec!["inbox", "--lane", "dm", "--no-filter", "--run-hooks"],
            true,
        ),
        (
            "6a_json_coalesce",
            vec![
                "--json",
                "inbox",
                "--lane",
                "dm",
                "--no-filter",
                "--run-hooks",
            ],
            false,
        ),
        (
            "6a_text_coalesce",
            vec!["inbox", "--lane", "dm", "--no-filter", "--run-hooks"],
            false,
        ),
    ] {
        cb_cap.clear();
        let _ = fs::remove_file(&dlq_path);
        let _ = fs::remove_file(&cb_fail_flag);
        write_mode(&pd_mode_file, b"allow", 0o600)?;
        let cfg = if expected_single {
            &single_hooks
        } else {
            &coalesce_hooks
        };
        let batch = if expected_single {
            vec![item_active_dm_pc.clone()]
        } else {
            vec![item_allow_1.clone(), item_active_dm_pc.clone()]
        };
        inbox_tx.send(batch).map_err(|e| e.to_string())?;
        let out = runner.run(Some(cfg), &args).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{label} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let cb_records = cb_cap.records();
        assert_eq!(cb_records.len(), 1, "{label}: {cb_records:?}");
        let cb_val = &cb_records[0];
        let active_ev = if expected_single {
            cb_val
        } else {
            assert_eq!(cb_val["coalesced"], true, "{label}: {cb_val}");
            assert_eq!(cb_val["coalesced_count"], 2, "{label}: {cb_val}");
            cb_val["coalesced_events"]
                .as_array()
                .expect("coalesced_events")
                .iter()
                .find(|ev| ev["event_id"] == item_active_dm_pc.event_id)
                .unwrap_or_else(|| {
                    panic!("{label}: missing active DM in coalesced burst: {cb_val}")
                })
        };
        assert_eq!(
            active_ev["dm_id"].as_str(),
            Some(dm_active_id.as_str()),
            "{label}: missing dm_id in {active_ev}"
        );
        let fb = active_ev["fenced_body"]
            .as_str()
            .unwrap_or_else(|| panic!("{label}: missing fenced_body: {active_ev}"));
        assert!(
            fb.contains("Allowed normal active DM with payment") && !fb.contains("ciphertext_b64"),
            "{label}: expected decrypted body rather than sealed envelope: {fb}"
        );
        assert!(
            active_ev["extra_fields"]
                .as_str()
                .is_some_and(|s| s.contains("ACTIVE_DM_META_VAL")),
            "{label}: missing extra_fields: {active_ev}"
        );
        assert_eq!(
            active_ev["payment_commitment"]["signature"].as_str(),
            Some(SIG_ALLOW),
            "{label}: missing payment_commitment.signature: {active_ev}"
        );
        assert_eq!(
            active_ev["payment_commitment"]["to_is_my_address"].as_bool(),
            Some(true),
            "{label}: {active_ev}"
        );
    }

    // 6b. `[post_decrypt]` hook timeout on `hgy --json inbox --run-hooks` preserves `SealedItem`
    //     behavior on callback failure (never converts hook-failed delivery into `LocalSealed`).
    cb_cap.clear();
    let _ = fs::remove_file(&dlq_path);
    write_mode(&cb_fail_flag, b"fail", 0o600)?;
    write_mode(&pd_mode_file, b"hang", 0o600)?;
    inbox_tx
        .send(vec![item_active_dm_timeout.clone()])
        .map_err(|e| e.to_string())?;
    let out_hang_inbox = runner
        .run(
            Some(&single_hooks),
            &[
                "--json",
                "inbox",
                "--lane",
                "dm",
                "--no-filter",
                "--run-hooks",
            ],
        )
        .await?;
    assert_eq!(
        out_hang_inbox.status.code(),
        Some(0),
        "6b hang inbox failed: {}",
        String::from_utf8_lossy(&out_hang_inbox.stderr)
    );
    assert!(cb_cap.is_empty(), "6b callback must not run on hang");
    let hang_dlq_raw = read_str_ctx(&dlq_path, "6b_hang_dlq")?;
    assert!(
        !hang_dlq_raw.contains(SIG_DLQ_MLS)
            && !hang_dlq_raw.contains("Allowed active DM hitting hook timeout"),
        "6b hook-failed DLQ must never store clear plaintext or signature: {hang_dlq_raw}"
    );
    let hang_row: Value = serde_json::from_str(hang_dlq_raw.trim())?;
    assert_eq!(
        hang_row["mls_replay"]["kind"], "sealed_item",
        "6b hook timeout must keep sealed_item DLQ row: {hang_row}"
    );

    // 6c. Failing callback on allowed disappearing non-burned active MLS DM saves signature-free
    //     `LocalSealed` honoring short disappearing retention AND `MAX_WATCH_DLQ_LINES` cap.
    cb_cap.clear();
    let _ = fs::remove_file(&dlq_path);
    write_mode(&pd_mode_file, b"allow", 0o600)?;
    write_mode(&cb_fail_flag, b"fail", 0o600)?;
    let mut cap_seed = Vec::with_capacity(MAX_WATCH_DLQ_LINES * 220);
    let far_seed_ts = now_ms();
    for idx in 0..MAX_WATCH_DLQ_LINES {
        let row = WatchDlqEntry {
            entry_id: format!("dlq_seed_{idx}"),
            entry_kind: bba_cli::hooks_state::WatchDlqEntryKind::SuppressedRecoveryOnly,
            server_url: server_url.clone(),
            agent_id: bob_id.clone(),
            device_id: bob_dev_id.clone(),
            event_id: format_typed_id(IdKind::Event, 950_000 + idx as u64),
            route: "suppressed_recovery_only".to_string(),
            lane: "dm".to_string(),
            prompt_injection_warnings: Vec::new(),
            fenced_body: "<bba-untrusted-data nonce=\"00000000000000000000000000000000\">seed</bba-untrusted-data>".to_string(),
            filter_reason: Some("muted_keyword".to_string()),
            retain_until_ms: Some(far_seed_ts + 86_400_000),
            server_retain_until_ms: None,
            clock_step_withheld: false,
            off_platform: Vec::new(),
            mls_replay: None,
            screened_extras: DlqScreenedExtras::default(),
            error: "seed".to_string(),
            failed_at_ms: far_seed_ts,
        };
        let encoded = serde_json::to_vec(&row)?;
        cap_seed.extend_from_slice(&encoded);
        cap_seed.push(b'\n');
    }
    write_mode(&dlq_path, &cap_seed, 0o600)?;
    inbox_tx
        .send(vec![item_active_dm_disp_fail.clone()])
        .map_err(|e| e.to_string())?;
    let out_disp_fail = runner
        .run(
            Some(&single_hooks),
            &[
                "--json",
                "inbox",
                "--lane",
                "dm",
                "--no-filter",
                "--run-hooks",
            ],
        )
        .await?;
    assert_eq!(
        out_disp_fail.status.code(),
        Some(0),
        "6c disp_fail inbox failed: {}",
        String::from_utf8_lossy(&out_disp_fail.stderr)
    );
    let dlq_6c_raw = read_str_ctx(&dlq_path, "6c_dlq")?;
    assert!(
        !dlq_6c_raw.contains(SIG_SEALED_REPLAY),
        "6c LocalSealed DLQ row must never contain signature"
    );
    let dlq_6c_lines: Vec<&str> = dlq_6c_raw.lines().collect();
    assert_eq!(
        dlq_6c_lines.len(),
        MAX_WATCH_DLQ_LINES,
        "6c DLQ must enforce MAX_WATCH_DLQ_LINES by evicting oldest subordinate row"
    );
    let new_6c_row: Value = serde_json::from_str(
        dlq_6c_lines
            .iter()
            .copied()
            .find(|l| l.contains(&item_active_dm_disp_fail.event_id))
            .expect("6c row must be retained at end of bounded DLQ"),
    )?;
    assert_eq!(new_6c_row["mls_replay"]["kind"], "local_sealed");
    let ret_6c = new_6c_row["retain_until_ms"]
        .as_u64()
        .expect("retain_until_ms");
    assert!(
        ret_6c <= disp_exp_ms + 2_000,
        "6c disappearing retain_until_ms={ret_6c} must not slide past disp_exp_ms={disp_exp_ms}"
    );
    let _ = fs::remove_file(&cb_fail_flag);
    let out_6c_replay = runner
        .run(Some(&single_hooks), &["watch", "--replay-dlq"])
        .await?;
    assert_eq!(
        out_6c_replay.status.code(),
        Some(0),
        "6c replay failed: {}",
        String::from_utf8_lossy(&out_6c_replay.stderr)
    );
    let cb_6c_records = cb_cap.records();
    assert_eq!(
        cb_6c_records.len(),
        1,
        "expected 6c_replay_cb: {cb_6c_records:?}"
    );
    let cb_6c_val = &cb_6c_records[0];
    assert_eq!(cb_6c_val["dm_id"].as_str(), Some(dm_active_id.as_str()));
    assert_eq!(cb_6c_val["payment_commitment_omitted"], true);
    assert!(
        cb_6c_val["payment_commitment"].get("signature").is_none(),
        "6c replay must keep payment_commitment signature omitted: {cb_6c_val}"
    );
    assert!(!cb_cap.raw_records_text().contains(SIG_SEALED_REPLAY));
    assert!(
        cb_6c_val["fenced_body"]
            .as_str()
            .is_some_and(|s| s.contains("Disappearing active DM whose callback fails"))
    );
    assert!(
        cb_6c_val["extra_fields"]
            .as_str()
            .is_some_and(|s| s.contains("DISP_FAIL_META_VAL"))
    );

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
