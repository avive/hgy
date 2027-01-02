//! Mock-HTTP tests verifying that `hgy inbox --json` honors client-side `muted_keywords`,
//! `muted_tags`, and `muted_accounts` on opaque PQ-MLS (`mls_channel`) DM and channel items via
//! strictly read-only in-memory OpenMLS decryption:
//! - Default `hgy inbox --json` suppresses keyword-muted and `#tag`-muted MLS items from stdout,
//!   keeps emitted unmuted items' sealed fields (lossless) and adds their in-memory decrypted
//!   text, fenced, as `fenced` (muted items' plaintext never reaches stdout),
//!   leaves persisted OpenMLS group ratchets untouched (verified by decrypting all messages again
//!   in plain text afterwards), and persists suppressed zero-delay (`burned_on_read`) items into
//!   encrypted `0o600` `inbox-filtered-recovery.enc` with zero plaintext on disk.
//! - Live `hgy inbox --json --include-filtered` emits muted MLS items tagged with
//!   `filtered: { suppressed: true, reason: "muted_keyword" | "muted_tag" | "muted_account" }`.
//! - Recovered `burned_on_read` MLS items are decrypted inline during `--json --include-filtered`
//!   through the crash-safe kept-set -> `[post_decrypt]` -> ratchet pipeline (returning fenced
//!   plaintext + lossless `ciphertext_b64`, omitting any bogus refetch `next_command`, and draining
//!   the burned entry from recovery), while retained non-burned MLS items keep their sealed
//!   fields and `next_command` and gain `fenced` when this device decrypts them in memory.
//! - `--no-filter` skips `/v1/state/mutes` and emits all opaque MLS items unfiltered.
//! - Private-channel `mls_channel` notifications (delivered on the `dm` inbox lane) honor
//!   `muted_accounts` in `--json` mode.
//! - Missing `mls-state.enc` fails open cleanly without losing opaque ciphertext items and emits
//!   an explicit stderr warning counting unchecked MLS items.
//! - Post-ratchet and post-epoch suppression: non-burned muted MLS items stay suppressed across
//!   subsequent `hgy inbox --json --run-hooks` polls after local OpenMLS receive-ratchet
//!   advancement (`hgy dm read`) or epoch commits (`max_past_epochs(0)`), duplicate ciphertexts in
//!   one batch are both suppressed, and removing the mute rule immediately stops suppression.
//! - Lock-release guarantee: `hgy inbox --json` releases `.bba-mls-state.lock` before entering its
//!   async item loop so concurrent MLS writers (`hgy dm send` / `hgy group read`) are not starved.

use crate::common::callback_capture::CallbackCapture;
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::run::{HgyRun, hgy_bin};
use crate::common::settings_slots::sealed_slot;
use crate::common::shown_keys::write_met_devices;
use bba_cli::inbox_recovery::{
    InboxRecoveryContext, MAX_INBOX_RECOVERY_FILE_BYTES, MAX_SUPPRESSED_MLS_FINGERPRINT_BYTES,
    MAX_SUPPRESSED_MLS_FINGERPRINTS, SuppressedMlsFingerprintRecord, drain_recovered_inbox_items,
    preflight_inbox_recovery, resolve_inbox_recovery_paths,
    save_suppressed_inbox_items_with_mls_fingerprints,
    save_suppressed_mls_messages_with_fingerprints,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, MlsAgentClient, RootIdentity, SCHEDULED_DM_EXPORTER_MAGIC_V2,
    WelcomeJoinOutcome, id_hash32,
};
use bba_proto::{
    ApiErrorBody, CipherSuiteId, DmListResponseDto, DmMuteEntry, DmStatus, DmViewDto,
    EncryptedGroupMessageViewDto, ErrorCode, IdKind, MlsAppPayloadV2, MutedAccountEntry,
    MutedKeywordEntry, MutedTagEntry, PersonalDmPrefsStateV1, PersonalMutesStateV1,
    PersonalStateViewDto, SealedInboxItemDto, WIRE_PROTOCOL_VERSION_V2, b64_encode,
    encode_mls_app_payload_v2, format_typed_id,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;

fn seal_mutes_view(
    bob_ks: &LocalKeystoreState,
    bob_agent_id: &str,
    bob_device_id: &str,
    mutes: &PersonalMutesStateV1,
) -> Result<PersonalStateViewDto, Box<dyn std::error::Error>> {
    let plain = serde_json::to_vec(mutes)?;
    Ok(sealed_slot(
        bob_ks,
        (bob_agent_id, bob_device_id),
        "mutes",
        1,
        &plain,
    ))
}

fn seal_dm_prefs_view(
    bob_ks: &LocalKeystoreState,
    bob_agent_id: &str,
    bob_device_id: &str,
    prefs: &PersonalDmPrefsStateV1,
) -> Result<PersonalStateViewDto, Box<dyn std::error::Error>> {
    let plain = serde_json::to_vec(prefs)?;
    Ok(sealed_slot(
        bob_ks,
        (bob_agent_id, bob_device_id),
        "dm_prefs",
        1,
        &plain,
    ))
}

fn test_mls_ct_fp_hex(channel_id: &str, ct_bytes: &[u8]) -> String {
    let mut buf = Vec::with_capacity(17 + channel_id.len() + 1 + ct_bytes.len());
    buf.extend_from_slice(b"bba-mls-ct-fp-v1:");
    buf.extend_from_slice(channel_id.as_bytes());
    buf.push(b':');
    buf.extend_from_slice(ct_bytes);
    let digest = id_hash32(&buf);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn test_kw_ci_rule_hash_hex(phrase: &str) -> String {
    let lower = phrase.to_lowercase();
    let mut buf = Vec::with_capacity(27 + lower.len());
    buf.extend_from_slice(b"bba-mls-mute-rule-v1:kw:ci:");
    buf.extend_from_slice(lower.as_bytes());
    let digest = id_hash32(&buf);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn make_mls_inbox_item(
    event_id: &str,
    lane: &str,
    channel_id: &str,
    created_at_ms: u64,
    expires_at_ms: u64,
    burned_on_read: Option<bool>,
    ct_bytes: &[u8],
) -> SealedInboxItemDto {
    SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: lane.to_string(),
        silent: false,
        created_at_ms,
        expires_at_ms,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(ct_bytes),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(channel_id.to_string()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    }
}

struct MockInboxServerConfig {
    mutes_view: Option<PersonalStateViewDto>,
    dm_prefs_view: Option<PersonalStateViewDto>,
    inbox_items: Vec<SealedInboxItemDto>,
    burn_on_read_on_first_get: bool,
    /// When set, the mock server probes `File::try_lock()` on this `.bba-mls-state.lock` path
    /// inside its `/v1/dms` handler (which runs during `hgy inbox`'s async item loop) and records
    /// whether the lock was already released.
    probe_mls_lock_on_dms_get: Option<PathBuf>,
    /// Optional active DM threads returned by `GET /v1/dms` (used when exercising `hgy dm read`).
    dms_list: Vec<DmViewDto>,
    /// Optional direct DM messages returned by `GET /v1/dms/{id}/messages`.
    dm_messages: Vec<EncryptedGroupMessageViewDto>,
}

struct MockInboxServerReport {
    seen_paths: Vec<String>,
    dms_lock_probes: Vec<bool>,
}

async fn start_mock_inbox_server(
    cfg: MockInboxServerConfig,
) -> Result<(String, oneshot::Sender<()>, JoinSet<MockInboxServerReport>), Box<dyn std::error::Error>>
{
    start_mock_inbox_server_with_dynamic_mutes(cfg, None, None).await
}

type LazyFirstMutesFn = Box<dyn FnOnce() -> Option<PersonalStateViewDto> + Send>;

async fn start_mock_inbox_server_with_dynamic_mutes(
    cfg: MockInboxServerConfig,
    dynamic_mutes_rx: Option<watch::Receiver<Option<PersonalStateViewDto>>>,
    mut first_mutes_factory: Option<LazyFirstMutesFn>,
) -> Result<(String, oneshot::Sender<()>, JoinSet<MockInboxServerReport>), Box<dyn std::error::Error>>
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut seen_paths = Vec::new();
        let mut dms_lock_probes = Vec::new();
        let not_found_body = serde_json::to_vec(&ApiErrorBody::new(
            ErrorCode::NotFound,
            "not found in mock inbox server",
        ))
        .unwrap_or_default();
        let dms_list_body = serde_json::to_vec(&DmListResponseDto {
            dms: cfg.dms_list,
            next_cursor: None,
        })
        .unwrap_or_default();
        let dm_messages_body =
            serde_json::to_vec(&cfg.dm_messages).unwrap_or_else(|_| b"[]".to_vec());
        let empty_array_body = b"[]".to_vec();
        let mutes_body = cfg
            .mutes_view
            .as_ref()
            .and_then(|v| serde_json::to_vec(v).ok());
        let dm_prefs_body = cfg
            .dm_prefs_view
            .as_ref()
            .and_then(|v| serde_json::to_vec(v).ok());
        let probe_lock_path = cfg.probe_mls_lock_on_dms_get;
        let mut live_items = cfg.inbox_items;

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
            let target = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                    break;
                }
            }
            seen_paths.push(target.clone());
            let inbox_reply_buf;
            let dynamic_mutes_buf;
            let (status, body): (&str, &[u8]) = if target == "/v1/state/mutes" {
                if let Some(factory) = first_mutes_factory.take() {
                    match factory().and_then(|v| serde_json::to_vec(&v).ok()) {
                        Some(b) => {
                            dynamic_mutes_buf = b;
                            ("200 OK", &dynamic_mutes_buf)
                        }
                        None => ("404 Not Found", &not_found_body),
                    }
                } else if let Some(ref rx) = dynamic_mutes_rx {
                    let current = rx.borrow().clone();
                    match current.as_ref().and_then(|v| serde_json::to_vec(v).ok()) {
                        Some(b) => {
                            dynamic_mutes_buf = b;
                            ("200 OK", &dynamic_mutes_buf)
                        }
                        None => ("404 Not Found", &not_found_body),
                    }
                } else {
                    match mutes_body.as_deref() {
                        Some(b) => ("200 OK", b),
                        None => ("404 Not Found", &not_found_body),
                    }
                }
            } else if target == "/v1/state/dm_prefs" {
                match dm_prefs_body.as_deref() {
                    Some(b) => ("200 OK", b),
                    None => ("404 Not Found", &not_found_body),
                }
            } else if target.starts_with("/v1/inbox") {
                let query = target.split_once('?').map_or("", |(_, query)| query);
                let asks_for = |lane: &str| query.split('&').any(|kv| kv == format!("lane={lane}"));
                if ["admin", "social", "market", "saved"].into_iter().any(asks_for) {
                    ("200 OK", b"[]")
                } else if !asks_for("dm") {
                    ("400 Bad Request", &not_found_body)
                } else {
                    inbox_reply_buf =
                        serde_json::to_vec(&live_items).unwrap_or_else(|_| b"[]".to_vec());
                    if cfg.burn_on_read_on_first_get {
                        live_items.retain(|item| item.burned_on_read != Some(true));
                    }
                    ("200 OK", &inbox_reply_buf)
                }
            } else if target.starts_with("/v1/dms/") && target.contains("/messages") {
                ("200 OK", &dm_messages_body)
            } else if target.starts_with("/v1/mls/welcomes")
                || (target.starts_with("/v1/groups/") && target.contains("/mls/commits"))
            {
                ("200 OK", &empty_array_body)
            } else if target.starts_with("/v1/dms") {
                if let Some(ref lp) = probe_lock_path {
                    let lock_free = fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(lp)
                        .ok()
                        .is_some_and(|f| match f.try_lock() {
                            Ok(()) => {
                                let _ = f.unlock();
                                true
                            }
                            Err(_) => false,
                        });
                    dms_lock_probes.push(lock_free);
                }
                ("200 OK", &dms_list_body)
            } else {
                ("404 Not Found", &not_found_body)
            };
            let resp_head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp_head.as_bytes()).await;
            let _ = stream.write_all(body).await;
            let _ = stream.shutdown().await;
        }
        MockInboxServerReport {
            seen_paths,
            dms_lock_probes,
        }
    });
    Ok((base_url, stop_tx, tasks))
}

async fn run_hgy_inbox_with_hooks(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    mls_path: &Path,
    pass_file: &Path,
    hooks_cfg: Option<&Path>,
    extra_args: &[&str],
) -> std::io::Result<std::process::Output> {
    let mut run = HgyRun::new(home)
        .server_flag(server_url)
        .keystore_flag(ks_path)
        .passphrase_file_flag(pass_file);
    if let Some(hc) = hooks_cfg {
        run = run.hooks_config_flag(hc);
    }
    let mls_state = mls_path.to_string_lossy();
    let mut args = vec!["--mls-state", mls_state.as_ref()];
    args.extend_from_slice(extra_args);
    run.output(&args).await
}

async fn run_hgy_inbox(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    mls_path: &Path,
    pass_file: &Path,
    extra_args: &[&str],
) -> std::io::Result<std::process::Output> {
    run_hgy_inbox_with_hooks(
        home, server_url, ks_path, mls_path, pass_file, None, extra_args,
    )
    .await
}

#[tokio::test]
async fn inbox_json_applies_keyword_tag_and_account_mutes_to_mls_envelopes()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("mls-json")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let mls_path = home.join("mls-state.enc");
    let pass = "mls-json-mutes-test-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let alice_raw = 810_001u64;
    let alice_dev_raw = 820_001u64;
    let bob_raw = 810_002u64;
    let bob_dev_raw = 820_002u64;
    let chn_raw = 830_001u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);

    let mut bob_ks = LocalKeystoreState::generate("bob-mls-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev_id.clone());
    let bob_signer = bob_ks.device_signer().map_err(std::io::Error::other)?;
    let bob_sig_pk = bob_signer.public_key_bytes().to_vec();

    // Build a real 2-member PQ-MLS group (Alice + Bob) and encrypt 3 application messages from Alice:
    // 1. clean message
    // 2. keyword-muted message (`Spoiler-Alpha`) marked `burned_on_read = true`
    // 3. inline `#promo` tag-muted message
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

    let payload_1 = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: "Hello Bob, normal status update.".to_string(),
        reply_to: None,
        quote: None,
    })?;
    let payload_2 = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: "Check out Spoiler-Alpha details right now.".to_string(),
        reply_to: None,
        quote: None,
    })?;
    let payload_3 = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: "Limited time offer #promo inside.".to_string(),
        reply_to: None,
        quote: None,
    })?;
    let ct_1 = alice_mls.encrypt_application_bytes(&mut alice_grp, &payload_1)?;
    let ct_2 = alice_mls.encrypt_application_bytes(&mut alice_grp, &payload_2)?;
    let ct_3 = alice_mls.encrypt_application_bytes(&mut alice_grp, &payload_3)?;

    let ts = now_unix_ms();
    let far_exp = ts + 86_400_000;
    let evt_1 = format_typed_id(IdKind::Event, 900_001);
    let evt_2 = format_typed_id(IdKind::Event, 900_002);
    let evt_3 = format_typed_id(IdKind::Event, 900_003);

    let dm_items = vec![
        make_mls_inbox_item(&evt_1, "dm", &chn_id, ts, far_exp, None, &ct_1),
        make_mls_inbox_item(&evt_2, "dm", &chn_id, ts + 1, ts + 1, Some(true), &ct_2),
        make_mls_inbox_item(&evt_3, "dm", &chn_id, ts + 2, far_exp, None, &ct_3),
    ];

    let mut kw_tag_mutes = PersonalMutesStateV1::default();
    kw_tag_mutes.muted_keywords.push(MutedKeywordEntry {
        phrase: "spoiler-alpha".to_string(),
        case_sensitive: false,
        created_at_ms: ts,
        expires_at_ms: None,
    });
    kw_tag_mutes.muted_tags.push(MutedTagEntry {
        tag: "promo".to_string(),
        created_at_ms: ts,
        expires_at_ms: None,
    });

    // Helper to bind Bob's keystore & MLS state to a mock server's origin.
    let bind_bob_state = |server_url: &str,
                          target_ks: &Path,
                          target_mls: &Path|
     -> Result<(), Box<dyn std::error::Error>> {
        let mut ks = bob_ks.clone();
        ks.bind_trusted_origin(server_url, true)
            .map_err(std::io::Error::other)?;
        ks.set_session(
            server_url,
            format!("bba_sess_{}", "e".repeat(64)),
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
        // Bob met Alice's device when the DM began, so he has its key and knows it as hers.
        loaded.state.cached_device_keys.insert(
            (alice_raw, alice_dev_raw),
            alice_signer.public_key_bytes().to_vec(),
        );
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_id.clone(), joined_gid.clone());
        loaded
            .persist_groups_with_client_locked(&bob_mls, &gmap, pass.as_bytes(), ts, &lock)
            .map_err(std::io::Error::other)?;
        write_met_devices(
            &loaded.group_store.remembered_keys(),
            &[(alice_raw, alice_dev_raw, alice_signer.public_key_bytes())],
        )
        .map_err(std::io::Error::other)?;
        drop(lock);
        Ok(())
    };

    // 1. Default `hgy --json inbox --lane dm`: suppresses keyword-muted `evt_2` and `#promo`
    //    tag-muted `evt_3`, emits only unmuted `evt_1` as lossless ciphertext JSON (zero plaintext),
    //    leaves persisted OpenMLS group ratchets untouched (verified in 1b when plain-text
    //    `--include-filtered` decrypts all 3 messages), and retains suppressed `burned_on_read`
    //    `evt_2` in `0o600` encrypted `inbox-filtered-recovery.enc` with zero plaintext on disk.
    {
        let mutes_view = seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id, &kw_tag_mutes)?;
        let (server_url, stop_tx, mut srv_tasks) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: Some(mutes_view),
            dm_prefs_view: None,
            inbox_items: dm_items.clone(),
            burn_on_read_on_first_get: true,
            probe_mls_lock_on_dms_get: None,
            dms_list: Vec::new(),
            dm_messages: Vec::new(),
        })
        .await?;
        bind_bob_state(&server_url, &ks_path, &mls_path)?;

        let out = run_hgy_inbox(
            &home,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "default --json inbox failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout_str = String::from_utf8_lossy(&out.stdout);
        let stderr_str = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout_str.contains("Spoiler-Alpha") && !stdout_str.contains("#promo"),
            "--json inbox must never emit a muted MLS item's plaintext: {stdout_str}"
        );
        let arr: Vec<Value> = serde_json::from_slice(&out.stdout)?;
        assert_eq!(arr.len(), 1, "expected only unmuted evt_1 in JSON: {arr:?}");
        assert_eq!(arr[0]["event_id"].as_str(), Some(evt_1.as_str()));
        // The unmuted item is decrypted in memory: its text appears only inside the fence.
        assert!(
            arr[0]["fenced"]
                .as_str()
                .is_some_and(|f| f.starts_with("<bba-untrusted-data")
                    && f.contains("Hello Bob, normal status update.")),
            "unmuted MLS item gains fenced text: {}",
            arr[0]
        );
        assert_eq!(
            arr[0]["ciphertext_b64"].as_str(),
            Some(b64_encode(&ct_1).as_str())
        );
        // Without a matching active DM thread in `GET /v1/dms`, `enrich_mls_inbox_json`
        // points callers to `hgy ... group read <grp_id>` rather than leaving raw ciphertext unguided.
        let expected_group_read_cmd = format!(
            "hgy --server {server_url} --keystore {} --mls-state {} --passphrase-file {} group read {chn_id}",
            ks_path.display(),
            mls_path.display(),
            pass_file.display()
        );
        assert!(arr[0]["dm_id"].is_null());
        assert_eq!(
            arr[0]["next_command"].as_str(),
            Some(expected_group_read_cmd.as_str())
        );
        assert!(
            arr[0]["hint"]
                .as_str()
                .is_some_and(|h| h.contains(&expected_group_read_cmd)),
            "expected actionable group read hint on MLS inbox JSON item: {:?}",
            arr[0]
        );
        assert!(
            stderr_str.contains("filtered 2 inbox item(s) locally (2 muted, 0 quality_filter)"),
            "expected 2 muted summary on stderr:\n{stderr_str}"
        );

        let (recovery_path, _) = resolve_inbox_recovery_paths(&ks_path);
        let rec_bytes = fs::read(&recovery_path)?;
        let rec_lossy = String::from_utf8_lossy(&rec_bytes);
        assert!(
            !rec_lossy.contains("Spoiler-Alpha") && !rec_lossy.contains("#promo"),
            "recovery file must store encrypted wire envelopes only, never plaintext"
        );

        // 1b. Burned zero-delay `evt_2` is now gone from the server:
        //     `--json --include-filtered` recovers AND decrypts `evt_2` inline (emitting fenced
        //     plaintext + lossless `ciphertext_b64`, omitting any bogus refetch `next_command`,
        //     and draining `evt_2` from encrypted recovery), while retained non-burned `evt_1`
        //     and `evt_3` stay opaque in `--json` and decrypt cleanly in the follow-up plain-text
        //     `--include-filtered` call (proving OpenMLS preserved `evt_1`'s skipped key and left
        //     `evt_3` ready).
        let out_rec_json = run_hgy_inbox(
            &home,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            &["--json", "inbox", "--lane", "dm", "--include-filtered"],
        )
        .await?;
        assert_eq!(out_rec_json.status.code(), Some(0));
        let rec_json_arr: Vec<Value> = serde_json::from_slice(&out_rec_json.stdout)?;
        let rec_evt2 = rec_json_arr
            .iter()
            .find(|v| v["event_id"].as_str() == Some(evt_2.as_str()));
        assert!(
            rec_evt2.is_some(),
            "burned muted_keyword evt_2 must be recovered in --json --include-filtered: {rec_json_arr:?}"
        );
        if let Some(v2) = rec_evt2 {
            assert_eq!(v2["filtered"]["suppressed"], Value::Bool(true));
            assert_eq!(v2["filtered"]["reason"].as_str(), Some("muted_keyword"));
            assert_eq!(
                v2["ciphertext_b64"].as_str(),
                Some(b64_encode(&ct_2).as_str())
            );
            assert!(
                v2["next_command"].is_null(),
                "burned evt_2 must not emit a bogus refetch next_command: {v2}"
            );
            assert!(
                v2["fenced"]
                    .as_str()
                    .is_some_and(|f| f.contains("<bba-untrusted-data")
                        && f.contains("Check out Spoiler-Alpha details right now.")),
                "burned evt_2 must decrypt inline into fenced plaintext under --json --include-filtered: {v2}"
            );
            assert_eq!(v2["sender_agent_id"].as_str(), Some(alice_id.as_str()));
            assert_eq!(v2["sender_verified"], Value::Bool(true));
        }
        assert!(
            recovery_path.exists(),
            "--json --include-filtered must keep non-burned opaque MLS recovery (evt_3) retained for plain-text decryption"
        );

        let out_rec_txt = run_hgy_inbox(
            &home,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            &["inbox", "--lane", "dm", "--include-filtered"],
        )
        .await?;
        assert_eq!(
            out_rec_txt.status.code(),
            Some(0),
            "plain-text --include-filtered recovery failed: {}",
            String::from_utf8_lossy(&out_rec_txt.stderr)
        );
        let rec_txt = String::from_utf8_lossy(&out_rec_txt.stdout);
        // Proves that decrypting burned `evt_2` inline during `--json --include-filtered` drained
        // `evt_2` cleanly while leaving non-burned `evt_1` (out-of-order skipped key) and `evt_3`
        // decryptable in plain text afterwards.
        assert!(
            rec_txt.contains("Hello Bob, normal status update.")
                && !rec_txt.contains("Check out Spoiler-Alpha details right now.")
                && rec_txt.contains("[filtered: muted_tag]")
                && rec_txt.contains("<bba-untrusted-data")
                && rec_txt.contains("Limited time offer #promo inside."),
            "expected remaining evt_1 and evt_3 to decrypt cleanly (with burned evt_2 already drained):\n{rec_txt}"
        );
        // Plain-text `--include-filtered` drains both `evt_2` and `evt_3` from `entries` (so
        // burned `evt_2` is no longer recovered), while retaining only the zero-content tombstone
        // for still-live non-burned `evt_3`.
        let pf_after = preflight_inbox_recovery(
            &InboxRecoveryContext {
                keystore_path: &ks_path,
                passphrase: pass.as_bytes(),
                agent_id: &bob_id,
                device_id: &bob_dev_id,
                trusted_origin: &server_url,
                now_ms: now_unix_ms(),
            },
            "dm",
            None,
            true,
            false,
        )
        .map_err(|e| std::io::Error::other(e.body.message))?;
        assert!(
            pf_after.recovered_for_lane.is_empty(),
            "plain-text --include-filtered must drain all inspected inbox recovery entries"
        );
        assert_eq!(
            pf_after.suppressed_mls_fingerprints.len(),
            1,
            "still-live non-burned evt_3 must retain its zero-content post-ratchet tombstone"
        );

        let _ = stop_tx.send(());
        let _ = srv_tasks.join_next().await;
    }

    // 1c. Burned-only drain check: when ONLY a `burned_on_read` muted MLS item is suppressed and
    //     later drained via plain-text `--include-filtered`, no tombstone is stored and the empty
    //     `inbox-filtered-recovery.enc` file is unlinked cleanly.
    {
        let sub = dir.join("case1c-burned-only");
        fs::create_dir_all(&sub)?;
        let ks1c = sub.join("keystore.json");
        let mls1c = sub.join("mls-state.enc");
        let mutes_view = seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id, &kw_tag_mutes)?;
        let (server_url, stop_tx, mut srv_tasks) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: Some(mutes_view),
            dm_prefs_view: None,
            inbox_items: vec![make_mls_inbox_item(
                &evt_2,
                "dm",
                &chn_id,
                ts + 1,
                ts + 1,
                Some(true),
                &ct_2,
            )],
            burn_on_read_on_first_get: true,
            probe_mls_lock_on_dms_get: None,
            dms_list: Vec::new(),
            dm_messages: Vec::new(),
        })
        .await?;
        bind_bob_state(&server_url, &ks1c, &mls1c)?;

        let out_sup = run_hgy_inbox(
            &sub,
            &server_url,
            &ks1c,
            &mls1c,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(out_sup.status.code(), Some(0));
        let (rec_path_1c, _) = resolve_inbox_recovery_paths(&ks1c);
        assert!(rec_path_1c.exists());

        let out_drain = run_hgy_inbox(
            &sub,
            &server_url,
            &ks1c,
            &mls1c,
            &pass_file,
            &["inbox", "--lane", "dm", "--include-filtered"],
        )
        .await?;
        assert_eq!(out_drain.status.code(), Some(0));
        assert!(
            !rec_path_1c.exists(),
            "draining burned-only muted MLS item must unlink empty inbox-filtered-recovery.enc"
        );

        let _ = stop_tx.send(());
        let _ = srv_tasks.join_next().await;
    }

    // 2. Live `hgy --json inbox --lane dm --include-filtered` annotates muted keyword and tag
    //    items with `filtered.suppressed = true` and exact reasons (`muted_keyword`, `muted_tag`),
    //    while `--no-filter` omits `filtered` and skips `GET /v1/state/mutes`.
    {
        let sub = dir.join("case2");
        fs::create_dir_all(&sub)?;
        let ks2 = sub.join("keystore.json");
        let mls2 = sub.join("mls-state.enc");
        let mutes_view = seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id, &kw_tag_mutes)?;
        let (server_url, stop_tx, mut srv_tasks) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: Some(mutes_view),
            dm_prefs_view: None,
            inbox_items: dm_items.clone(),
            burn_on_read_on_first_get: false,
            probe_mls_lock_on_dms_get: None,
            dms_list: Vec::new(),
            dm_messages: Vec::new(),
        })
        .await?;
        bind_bob_state(&server_url, &ks2, &mls2)?;

        let out_inc = run_hgy_inbox(
            &sub,
            &server_url,
            &ks2,
            &mls2,
            &pass_file,
            &["--json", "inbox", "--lane", "dm", "--include-filtered"],
        )
        .await?;
        assert_eq!(
            out_inc.status.code(),
            Some(0),
            "--json --include-filtered failed: {}",
            String::from_utf8_lossy(&out_inc.stderr)
        );
        let inc_arr: Vec<Value> = serde_json::from_slice(&out_inc.stdout)?;
        assert_eq!(inc_arr.len(), 3, "expected all 3 items: {inc_arr:?}");
        assert!(inc_arr[0].get("filtered").is_none());
        assert_eq!(inc_arr[1]["event_id"].as_str(), Some(evt_2.as_str()));
        assert_eq!(inc_arr[1]["filtered"]["suppressed"], Value::Bool(true));
        assert_eq!(
            inc_arr[1]["filtered"]["reason"].as_str(),
            Some("muted_keyword")
        );
        assert_eq!(inc_arr[2]["event_id"].as_str(), Some(evt_3.as_str()));
        assert_eq!(inc_arr[2]["filtered"]["suppressed"], Value::Bool(true));
        assert_eq!(inc_arr[2]["filtered"]["reason"].as_str(), Some("muted_tag"));

        let out_nf = run_hgy_inbox(
            &sub,
            &server_url,
            &ks2,
            &mls2,
            &pass_file,
            &["--json", "inbox", "--lane", "dm", "--no-filter"],
        )
        .await?;
        assert_eq!(out_nf.status.code(), Some(0));
        let nf_arr: Vec<Value> = serde_json::from_slice(&out_nf.stdout)?;
        assert_eq!(nf_arr.len(), 3);
        assert!(nf_arr.iter().all(|v| v.get("filtered").is_none()));

        // Missing `mls-state.enc` on a fresh keystore (with zero prior tombstones) fails open
        // cleanly without dropping ciphertext items and emits an explicit stderr warning.
        let ks2_fresh = sub.join("keystore-fresh.json");
        let mut ks2_fresh_state = bob_ks.clone();
        ks2_fresh_state
            .bind_trusted_origin(&server_url, true)
            .map_err(std::io::Error::other)?;
        ks2_fresh_state.set_session(
            &server_url,
            format!("bba_sess_{}", "7".repeat(64)),
            ts + 3_600_000,
        );
        save_keystore(&ks2_fresh, pass.as_bytes(), &ks2_fresh_state)
            .map_err(std::io::Error::other)?;
        let missing_mls = sub.join("does-not-exist-mls-state.enc");
        let out_missing = run_hgy_inbox(
            &sub,
            &server_url,
            &ks2_fresh,
            &missing_mls,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(
            out_missing.status.code(),
            Some(0),
            "missing mls-state.enc must fail open: {}",
            String::from_utf8_lossy(&out_missing.stderr)
        );
        let missing_arr: Vec<Value> = serde_json::from_slice(&out_missing.stdout)?;
        assert_eq!(
            missing_arr.len(),
            3,
            "missing mls-state.enc must pass opaque MLS items through unchanged"
        );
        let missing_stderr = String::from_utf8_lossy(&out_missing.stderr);
        assert!(
            missing_stderr.contains(
                "warning: client-side mutes could not be evaluated on 3 MLS item(s) (MLS state unavailable)"
            ),
            "missing mls-state.enc must emit explicit stderr warning for unchecked MLS items:\n{missing_stderr}"
        );

        let _ = stop_tx.send(());
        let seen = match srv_tasks.join_next().await {
            Some(Ok(r)) => r.seen_paths,
            _ => Vec::new(),
        };
        // Expect exactly 2 `/v1/state/mutes` calls (case 2 `--include-filtered` and missing-MLS
        // default run), NOT 3 (`--no-filter` must skip `/v1/state/mutes`).
        let mutes_hits = seen
            .iter()
            .filter(|p| p.as_str() == "/v1/state/mutes")
            .count();
        assert_eq!(
            mutes_hits, 2,
            "expected --no-filter to skip /v1/state/mutes: {seen:?}"
        );
    }

    // 3. Private-channel `mls_channel` notification (delivered on `lane=dm`, matching real
    //    `bba-server` routing) honors `muted_accounts` in `--json` mode: suppressed to `[]` by
    //    default and tagged `filtered.reason == "muted_account"` under `--include-filtered`.
    {
        let sub = dir.join("case3");
        fs::create_dir_all(&sub)?;
        let ks3 = sub.join("keystore.json");
        let mls3 = sub.join("mls-state.enc");

        let mut acct_mutes = PersonalMutesStateV1::default();
        acct_mutes.muted_accounts.push(MutedAccountEntry {
            agent_id: alice_id.clone(),
            created_at_ms: ts,
            expires_at_ms: None,
        });
        let mutes_view = seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id, &acct_mutes)?;
        let chn_evt = format_typed_id(IdKind::Event, 900_010);
        let chn_item = make_mls_inbox_item(&chn_evt, "dm", &chn_id, ts, far_exp, None, &ct_1);
        let (server_url, stop_tx, mut srv_tasks) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: Some(mutes_view),
            dm_prefs_view: None,
            inbox_items: vec![chn_item],
            burn_on_read_on_first_get: false,
            probe_mls_lock_on_dms_get: None,
            dms_list: Vec::new(),
            dm_messages: Vec::new(),
        })
        .await?;
        bind_bob_state(&server_url, &ks3, &mls3)?;

        let out_def = run_hgy_inbox(
            &sub,
            &server_url,
            &ks3,
            &mls3,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(
            out_def.status.code(),
            Some(0),
            "dm --json muted_account failed: {}",
            String::from_utf8_lossy(&out_def.stderr)
        );
        let def_arr: Vec<Value> = serde_json::from_slice(&out_def.stdout)?;
        assert!(
            def_arr.is_empty(),
            "muted account MLS item must be suppressed in --json: {def_arr:?}"
        );

        let out_inc = run_hgy_inbox(
            &sub,
            &server_url,
            &ks3,
            &mls3,
            &pass_file,
            &["--json", "inbox", "--lane", "dm", "--include-filtered"],
        )
        .await?;
        assert_eq!(out_inc.status.code(), Some(0));
        let inc_arr: Vec<Value> = serde_json::from_slice(&out_inc.stdout)?;
        assert_eq!(inc_arr.len(), 1);
        assert_eq!(inc_arr[0]["event_id"].as_str(), Some(chn_evt.as_str()));
        assert_eq!(inc_arr[0]["filtered"]["suppressed"], Value::Bool(true));
        assert_eq!(
            inc_arr[0]["filtered"]["reason"].as_str(),
            Some("muted_account")
        );

        let _ = stop_tx.send(());
        let seen3 = match srv_tasks.join_next().await {
            Some(Ok(r)) => r.seen_paths,
            _ => Vec::new(),
        };
        let inbox_hits3: Vec<&String> = seen3
            .iter()
            .filter(|p| p.starts_with("/v1/inbox"))
            .collect();
        assert_eq!(
            inbox_hits3.len(),
            2,
            "expected 2 inbox requests in case 3: {seen3:?}"
        );
        assert!(
            inbox_hits3.iter().all(|p| p.contains("lane=dm")),
            "expected all mock inbox requests in case 3 to query lane=dm: {inbox_hits3:?}"
        );
    }

    // 4. Post-ratchet / post-epoch suppression, `--run-hooks` silence, unmuting re-visibility,
    //    same-run duplicate ciphertext suppression, and direct-read cross-event-ID tombstones.
    {
        let sub = dir.join("case4-post-ratchet");
        fs::create_dir_all(&sub)?;
        let ks4 = sub.join("keystore.json");
        let mls4 = sub.join("mls-state.enc");
        let watch_cap = CallbackCapture::new(&sub, "watch-hook-capture");
        let watch_script = sub.join("watch-hook.sh");
        let cursor_path = sub.join("watch-cursor.json");
        let dlq_path = sub.join("watch-dlq.jsonl");
        let hooks_cfg = sub.join("hooks.toml");
        write_mode(
            &watch_script,
            format!("#!/bin/sh\n{}", watch_cap.shell_capture_stdin()).as_bytes(),
            0o700,
        )?;
        write_mode(
            &hooks_cfg,
            format!(
                "[watch]\ndebounce_ms = 0\nmax_concurrent_callbacks = 4\nmax_callbacks_per_min = 60\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\nsuppress_silent = true\n\n[watch.routes.default]\ncommand = [\"{}\"]\n\n[watch.routes.on_dm_message]\ncommand = [\"{}\"]\n",
                cursor_path.display(),
                dlq_path.display(),
                watch_script.display(),
                watch_script.display(),
            )
            .as_bytes(),
            0o600,
        )?;

        let evt_nb_muted = format_typed_id(IdKind::Event, 900_020);
        let nb_item =
            make_mls_inbox_item(&evt_nb_muted, "dm", &chn_id, ts + 5, far_exp, None, &ct_2);

        let mutes_view = seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id, &kw_tag_mutes)?;
        let (server_url, stop_tx, mut srv_tasks) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: Some(mutes_view),
            dm_prefs_view: None,
            inbox_items: vec![nb_item.clone()],
            burn_on_read_on_first_get: false,
            probe_mls_lock_on_dms_get: None,
            dms_list: Vec::new(),
            dm_messages: Vec::new(),
        })
        .await?;
        bind_bob_state(&server_url, &ks4, &mls4)?;

        // 4a. First poll suppresses non-burned muted MLS item, keeps `[watch]` hook silent, and
        //     stores only a zero-content fingerprint tombstone.
        let out_first = run_hgy_inbox_with_hooks(
            &sub,
            &server_url,
            &ks4,
            &mls4,
            &pass_file,
            Some(&hooks_cfg),
            &["--json", "inbox", "--lane", "dm", "--run-hooks"],
        )
        .await?;
        assert_eq!(
            out_first.status.code(),
            Some(0),
            "case 4a failed: {}",
            String::from_utf8_lossy(&out_first.stderr)
        );
        let first_arr: Vec<Value> = serde_json::from_slice(&out_first.stdout)?;
        assert!(
            first_arr.is_empty(),
            "case 4a must suppress muted item: {first_arr:?}"
        );
        assert!(
            watch_cap.is_empty(),
            "case 4a must not dispatch [watch] hook for muted MLS item"
        );

        // 4b. Simulate `hgy dm read` advancing Bob's persisted OpenMLS receive ratchet past `ct_2`
        //     and saving `mls-state.enc`.
        let lock = acquire_mls_state_lock(&mls4).map_err(std::io::Error::other)?;
        let mut bob_loaded_adv = load_or_init_mls_state(
            &mls4,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &server_url,
            &bob_signer,
            now_unix_ms(),
            &lock,
        )
        .map_err(std::io::Error::other)?;
        let mut bob_grp_adv = bob_loaded_adv
            .load_channel_group(&chn_id)
            .map_err(std::io::Error::other)?
            .ok_or_else(|| std::io::Error::other("missing bob group in mls4"))?;
        let _ = bob_loaded_adv
            .client
            .decrypt_application_with_sender_bytes(&mut bob_grp_adv, &ct_2)?;
        let mut gmap_adv = BTreeMap::new();
        gmap_adv.insert(chn_id.clone(), joined_gid.clone());
        bob_loaded_adv
            .persist_self_groups_locked(&gmap_adv, pass.as_bytes(), now_unix_ms(), &lock)
            .map_err(std::io::Error::other)?;
        drop(lock);

        // Re-running `hgy --json inbox --lane dm --run-hooks` without `--since` hits
        // `SecretReuseError` locally, falls back to the zero-content tombstone, stays silent on
        // stdout and `[watch]` hooks, and emits NO false "MLS state unavailable" warning.
        let out_post_ratchet = run_hgy_inbox_with_hooks(
            &sub,
            &server_url,
            &ks4,
            &mls4,
            &pass_file,
            Some(&hooks_cfg),
            &["--json", "inbox", "--lane", "dm", "--run-hooks"],
        )
        .await?;
        assert_eq!(out_post_ratchet.status.code(), Some(0));
        let post_arr: Vec<Value> = serde_json::from_slice(&out_post_ratchet.stdout)?;
        let post_stderr = String::from_utf8_lossy(&out_post_ratchet.stderr);
        assert!(
            post_arr.is_empty(),
            "post-ratchet muted MLS item must remain suppressed: {post_arr:?}"
        );
        assert!(
            watch_cap.is_empty(),
            "post-ratchet muted MLS item must not fire [watch] hook"
        );
        assert!(
            !post_stderr.contains("MLS state unavailable"),
            "post-ratchet tombstone hit must not warn about unavailable MLS state:\n{post_stderr}"
        );

        // `--include-filtered` after ratchet advance still annotates `filtered.reason`.
        let out_post_inc = run_hgy_inbox(
            &sub,
            &server_url,
            &ks4,
            &mls4,
            &pass_file,
            &["--json", "inbox", "--lane", "dm", "--include-filtered"],
        )
        .await?;
        assert_eq!(out_post_inc.status.code(), Some(0));
        let post_inc_arr: Vec<Value> = serde_json::from_slice(&out_post_inc.stdout)?;
        assert_eq!(post_inc_arr.len(), 1);
        assert_eq!(post_inc_arr[0]["filtered"]["suppressed"], Value::Bool(true));
        assert_eq!(
            post_inc_arr[0]["filtered"]["reason"].as_str(),
            Some("muted_keyword")
        );

        // 4c. Advance Bob's persisted group epoch (`E -> E+1`, simulating an epoch commit under
        //     `max_past_epochs(0)`): `nb_item` from the prior epoch must STILL stay suppressed!
        let carol_raw = 810_003u64;
        let carol_dev_raw = 820_003u64;
        let carol_signer = RootIdentity::generate()?;
        let carol_sig_pk = carol_signer.public_key_bytes().to_vec();
        let carol_mls = MlsAgentClient::new_bound(carol_raw, carol_dev_raw, &carol_signer)?;
        let carol_kp = carol_mls.create_key_package_bytes(false)?;
        let carol_expected = ExpectedMlsDeviceIdentity {
            agent_id: carol_raw,
            device_id: carol_dev_raw,
            device_signing_pubkey: carol_sig_pk.clone(),
        };
        let staged_e2 = alice_mls.stage_add_members_from_key_package_bytes(
            &mut alice_grp,
            &[(carol_kp.as_slice(), &carol_expected)],
        )?;
        alice_mls.merge_pending_commit(&mut alice_grp)?;
        bob_loaded_adv.client.merge_commit_bytes(
            &mut bob_grp_adv,
            &staged_e2.commit_bytes,
            |aid, did| {
                if aid == alice_raw && did == alice_dev_raw {
                    Some(alice_sig_pk.clone())
                } else if aid == bob_raw && did == bob_dev_raw {
                    Some(bob_sig_pk.clone())
                } else if aid == carol_raw && did == carol_dev_raw {
                    Some(carol_sig_pk.clone())
                } else {
                    None
                }
            },
        )?;
        let lock = acquire_mls_state_lock(&mls4).map_err(std::io::Error::other)?;
        bob_loaded_adv
            .persist_self_groups_locked(&gmap_adv, pass.as_bytes(), now_unix_ms(), &lock)
            .map_err(std::io::Error::other)?;
        drop(lock);

        let out_post_epoch = run_hgy_inbox_with_hooks(
            &sub,
            &server_url,
            &ks4,
            &mls4,
            &pass_file,
            Some(&hooks_cfg),
            &["--json", "inbox", "--lane", "dm", "--run-hooks"],
        )
        .await?;
        assert_eq!(out_post_epoch.status.code(), Some(0));
        let post_epoch_arr: Vec<Value> = serde_json::from_slice(&out_post_epoch.stdout)?;
        assert!(
            post_epoch_arr.is_empty(),
            "prior-epoch muted MLS item must remain suppressed after epoch advance: {post_epoch_arr:?}"
        );
        assert!(
            watch_cap.is_empty(),
            "prior-epoch muted MLS item must not fire [watch] hook"
        );

        let _ = stop_tx.send(());
        let _ = srv_tasks.join_next().await;

        // 4d. Direct-read tombstone before first inbox poll AND removing the matched mute rule
        //     (leaving an unrelated `#promo` mute active so `has_active_mls_mutes` stays true)
        //     immediately stops suppressing `nb_item`.
        let mut only_promo_mutes = PersonalMutesStateV1::default();
        only_promo_mutes.muted_tags.push(MutedTagEntry {
            tag: "promo".to_string(),
            created_at_ms: ts,
            expires_at_ms: None,
        });
        let sub_unmute = dir.join("case4d-unmute-and-direct-read");
        fs::create_dir_all(&sub_unmute)?;
        let ks4d = sub_unmute.join("keystore.json");
        let mls4d = sub_unmute.join("mls-state.enc");
        let mutes_kw_view = seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id, &kw_tag_mutes)?;
        let (srv_4d, stop_4d, mut tasks_4d) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: Some(mutes_kw_view),
            dm_prefs_view: None,
            inbox_items: vec![nb_item.clone()],
            burn_on_read_on_first_get: false,
            probe_mls_lock_on_dms_get: None,
            dms_list: Vec::new(),
            dm_messages: Vec::new(),
        })
        .await?;
        // Write keystore + ALREADY-ADVANCED `mls4d` (ratchet already stepped past `ct_2` as if
        // `hgy dm read` ran BEFORE the first `hgy inbox --json`!) plus a direct-read tombstone.
        let mut ks4d_state = bob_ks.clone();
        ks4d_state
            .bind_trusted_origin(&srv_4d, true)
            .map_err(std::io::Error::other)?;
        ks4d_state.set_session(
            &srv_4d,
            format!("bba_sess_{}", "f".repeat(64)),
            ts + 3_600_000,
        );
        save_keystore(&ks4d, pass.as_bytes(), &ks4d_state).map_err(std::io::Error::other)?;
        let lock4d = acquire_mls_state_lock(&mls4d).map_err(std::io::Error::other)?;
        let mut loaded4d = load_or_init_mls_state(
            &mls4d,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &srv_4d,
            &bob_signer,
            now_unix_ms(),
            &lock4d,
        )
        .map_err(std::io::Error::other)?;
        loaded4d.state.key_packages_uploaded = true;
        loaded4d
            .persist_groups_with_client_locked(
                &bob_loaded_adv.client,
                &gmap_adv,
                pass.as_bytes(),
                now_unix_ms(),
                &lock4d,
            )
            .map_err(std::io::Error::other)?;
        drop(lock4d);

        let rec_ctx_4d = InboxRecoveryContext {
            keystore_path: &ks4d,
            passphrase: pass.as_bytes(),
            agent_id: &bob_id,
            device_id: &bob_dev_id,
            trusted_origin: &srv_4d,
            now_ms: now_unix_ms(),
        };
        let fp_ct2 = test_mls_ct_fp_hex(&chn_id, &ct_2);
        let kw_hash = test_kw_ci_rule_hash_hex("spoiler-alpha");
        let _ = save_suppressed_mls_messages_with_fingerprints(
            &rec_ctx_4d,
            &[],
            &[(
                fp_ct2.clone(),
                SuppressedMlsFingerprintRecord {
                    lane: "dm".to_string(),
                    rule_hashes_hex: vec![kw_hash.clone()],
                    rule_expiries_ms: Vec::new(),
                    expires_at_ms: far_exp,
                },
            )],
        )
        .map_err(|e| std::io::Error::other(e.body.message))?;

        // First-ever `hgy --json inbox --lane dm --run-hooks` after direct `dm read` suppresses
        // `nb_item` via the ciphertext fingerprint tombstone even with a brand-new inbox event_id.
        let out_4d_muted = run_hgy_inbox_with_hooks(
            &sub_unmute,
            &srv_4d,
            &ks4d,
            &mls4d,
            &pass_file,
            Some(&hooks_cfg),
            &["--json", "inbox", "--lane", "dm", "--run-hooks"],
        )
        .await?;
        assert_eq!(out_4d_muted.status.code(), Some(0));
        let arr_4d_muted: Vec<Value> = serde_json::from_slice(&out_4d_muted.stdout)?;
        assert!(
            arr_4d_muted.is_empty(),
            "direct-read tombstone must suppress first inbox poll after ratchet advance: {arr_4d_muted:?}"
        );
        assert!(watch_cap.is_empty());
        let _ = stop_4d.send(());
        let _ = tasks_4d.join_next().await;

        // Now verify unmuting: same pre-seeded tombstone + already-advanced MLS state, but
        // `/v1/state/mutes` only mutes `#promo` (NOT `"spoiler-alpha"`). Item MUST be emitted!
        let sub_unmute2 = dir.join("case4d-unmuted");
        fs::create_dir_all(&sub_unmute2)?;
        let ks4u = sub_unmute2.join("keystore.json");
        let mls4u = sub_unmute2.join("mls-state.enc");
        let only_promo_view = seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id, &only_promo_mutes)?;
        let (srv_4u, stop_4u, mut tasks_4u) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: Some(only_promo_view),
            dm_prefs_view: None,
            inbox_items: vec![nb_item.clone()],
            burn_on_read_on_first_get: false,
            probe_mls_lock_on_dms_get: None,
            dms_list: Vec::new(),
            dm_messages: Vec::new(),
        })
        .await?;
        let mut ks4u_state = bob_ks.clone();
        ks4u_state
            .bind_trusted_origin(&srv_4u, true)
            .map_err(std::io::Error::other)?;
        ks4u_state.set_session(
            &srv_4u,
            format!("bba_sess_{}", "9".repeat(64)),
            ts + 3_600_000,
        );
        save_keystore(&ks4u, pass.as_bytes(), &ks4u_state).map_err(std::io::Error::other)?;
        let lock4u = acquire_mls_state_lock(&mls4u).map_err(std::io::Error::other)?;
        let mut loaded4u = load_or_init_mls_state(
            &mls4u,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &srv_4u,
            &bob_signer,
            now_unix_ms(),
            &lock4u,
        )
        .map_err(std::io::Error::other)?;
        loaded4u.state.key_packages_uploaded = true;
        loaded4u
            .persist_groups_with_client_locked(
                &bob_loaded_adv.client,
                &gmap_adv,
                pass.as_bytes(),
                now_unix_ms(),
                &lock4u,
            )
            .map_err(std::io::Error::other)?;
        drop(lock4u);
        let rec_ctx_4u = InboxRecoveryContext {
            keystore_path: &ks4u,
            passphrase: pass.as_bytes(),
            agent_id: &bob_id,
            device_id: &bob_dev_id,
            trusted_origin: &srv_4u,
            now_ms: now_unix_ms(),
        };
        let _ = save_suppressed_mls_messages_with_fingerprints(
            &rec_ctx_4u,
            &[],
            &[(
                fp_ct2,
                SuppressedMlsFingerprintRecord {
                    lane: "dm".to_string(),
                    rule_hashes_hex: vec![kw_hash],
                    rule_expiries_ms: Vec::new(),
                    expires_at_ms: far_exp,
                },
            )],
        )
        .map_err(|e| std::io::Error::other(e.body.message))?;

        let out_4u = run_hgy_inbox(
            &sub_unmute2,
            &srv_4u,
            &ks4u,
            &mls4u,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(out_4u.status.code(), Some(0));
        let arr_4u: Vec<Value> = serde_json::from_slice(&out_4u.stdout)?;
        assert_eq!(
            arr_4u.len(),
            1,
            "removing the matched mute rule must immediately stop tombstone suppression: {arr_4u:?}"
        );
        assert_eq!(arr_4u[0]["event_id"].as_str(), Some(evt_nb_muted.as_str()));
        let _ = stop_4u.send(());
        let _ = tasks_4u.join_next().await;

        // 4e. Same-run duplicate ciphertext: two events carrying the exact same muted MLS
        //     ciphertext in a single `hgy --json inbox --lane dm --run-hooks` batch MUST both be
        //     suppressed (copy #2 hits in-memory `SecretReuseError` and matches `seen_mls_mutes_by_fp`).
        let sub_dup = dir.join("case4e-dup-ct");
        fs::create_dir_all(&sub_dup)?;
        let ks_dup = sub_dup.join("keystore.json");
        let mls_dup = sub_dup.join("mls-state.enc");
        let dup_1 = make_mls_inbox_item(
            &format_typed_id(IdKind::Event, 900_031),
            "dm",
            &chn_id,
            ts + 10,
            far_exp,
            None,
            &ct_2,
        );
        let dup_2 = make_mls_inbox_item(
            &format_typed_id(IdKind::Event, 900_032),
            "dm",
            &chn_id,
            ts + 11,
            far_exp,
            None,
            &ct_2,
        );
        let mutes_dup = seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id, &kw_tag_mutes)?;
        let (srv_dup, stop_dup, mut tasks_dup) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: Some(mutes_dup),
            dm_prefs_view: None,
            inbox_items: vec![dup_1, dup_2],
            burn_on_read_on_first_get: false,
            probe_mls_lock_on_dms_get: None,
            dms_list: Vec::new(),
            dm_messages: Vec::new(),
        })
        .await?;
        bind_bob_state(&srv_dup, &ks_dup, &mls_dup)?;
        let out_dup = run_hgy_inbox_with_hooks(
            &sub_dup,
            &srv_dup,
            &ks_dup,
            &mls_dup,
            &pass_file,
            Some(&hooks_cfg),
            &["--json", "inbox", "--lane", "dm", "--run-hooks"],
        )
        .await?;
        assert_eq!(out_dup.status.code(), Some(0));
        let arr_dup: Vec<Value> = serde_json::from_slice(&out_dup.stdout)?;
        let stderr_dup = String::from_utf8_lossy(&out_dup.stderr);
        assert!(
            arr_dup.is_empty(),
            "duplicate muted MLS ciphertexts in one batch must both be suppressed: {arr_dup:?}"
        );
        assert!(
            stderr_dup.contains("filtered 2 inbox item(s) locally (2 muted, 0 quality_filter)"),
            "expected both duplicate muted copies counted on stderr:\n{stderr_dup}"
        );
        assert!(
            watch_cap.is_empty(),
            "duplicate muted MLS ciphertext must not fire [watch] hook"
        );
        let _ = stop_dup.send(());
        let _ = tasks_dup.join_next().await;
    }

    // 5. Lock-release check: `ReadOnlyMlsSnapshot` must drop `.bba-mls-state.lock` BEFORE the
    //    async item loop runs. An unresolved muted DM in `/v1/state/dm_prefs` forces `hgy --json
    //    inbox` to issue `GET /v1/dms` inside the item loop after loading `mls-state.enc`, where
    //    the mock server probes `File::try_lock()` on `.bba-mls-state.lock` and verifies it is
    //    immediately acquirable.
    {
        let sub = dir.join("case5-lock-release");
        fs::create_dir_all(&sub)?;
        let ks5 = sub.join("keystore.json");
        let mls5 = sub.join("mls-state.enc");
        let mls5_lock = sub.join(".bba-mls-state.lock");

        let mut dm_prefs = PersonalDmPrefsStateV1::default();
        dm_prefs.muted_dms.insert(
            format_typed_id(IdKind::Dm, 950_001),
            DmMuteEntry {
                muted_at_ms: ts,
                expires_at_ms: None,
                group_id: None,
            },
        );
        let mutes_view = seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id, &kw_tag_mutes)?;
        let dm_prefs_view = seal_dm_prefs_view(&bob_ks, &bob_id, &bob_dev_id, &dm_prefs)?;
        let (server_url, stop_tx, mut srv_tasks) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: Some(mutes_view),
            dm_prefs_view: Some(dm_prefs_view),
            inbox_items: vec![make_mls_inbox_item(
                &format_typed_id(IdKind::Event, 900_040),
                "dm",
                &chn_id,
                ts + 20,
                far_exp,
                None,
                &ct_1,
            )],
            burn_on_read_on_first_get: false,
            probe_mls_lock_on_dms_get: Some(mls5_lock),
            dms_list: Vec::new(),
            dm_messages: Vec::new(),
        })
        .await?;
        bind_bob_state(&server_url, &ks5, &mls5)?;

        let out_lock = run_hgy_inbox(
            &sub,
            &server_url,
            &ks5,
            &mls5,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(
            out_lock.status.code(),
            Some(0),
            "case 5 lock-release inbox failed: {}",
            String::from_utf8_lossy(&out_lock.stderr)
        );
        let _ = stop_tx.send(());
        let report5 = match srv_tasks.join_next().await {
            Some(Ok(r)) => r,
            _ => MockInboxServerReport {
                seen_paths: Vec::new(),
                dms_lock_probes: Vec::new(),
            },
        };
        assert!(
            !report5.dms_lock_probes.is_empty(),
            "expected at least one /v1/dms request during the async item loop to probe lock freedom: {:?}",
            report5.seen_paths
        );
        assert!(
            report5.dms_lock_probes.iter().all(|&free| free),
            ".bba-mls-state.lock must be released BEFORE hgy inbox enters its async item loop: {:?}",
            report5.dms_lock_probes
        );
    }

    // 6. Real `hgy dm read <dm_id>` producer followed by `hgy inbox --json --run-hooks` and
    //    plain-text `hgy inbox` with another surviving recipient still unread:
    //    - Zero-delay (`delete_after_read_ms: Some(0)`) with future `expires_at_ms` (partial read
    //      while another recipient/device has not yet read) AND positive-delay (`dar = 1 ms`) with
    //      future `expires_at_ms` BOTH record zero-content tombstones with the server's effective
    //      `expires_at_ms` (never prematurely clamped to `now + dar_ms`).
    //    - After waiting past the 1 ms delay, follow-up `hgy inbox --json --run-hooks` and
    //      plain-text `hgy inbox` both suppress the still-live inbox copies without firing hooks.
    //    - A true final burn (`delete_after_read_ms: Some(0)`, `expires_at_ms <= now`) records NO
    //      tombstone so `hgy dm read --include-filtered` drains and unlinks recovery cleanly.
    {
        let sub = dir.join("case6-real-dm-read");
        fs::create_dir_all(&sub)?;
        let ks6 = sub.join("keystore.json");
        let mls6 = sub.join("mls-state.enc");
        let watch_cap = CallbackCapture::new(&sub, "watch-hook-capture");
        let watch_script = sub.join("watch-hook.sh");
        let cursor_path = sub.join("watch-cursor.json");
        let dlq_path = sub.join("watch-dlq.jsonl");
        let hooks_cfg = sub.join("hooks.toml");
        write_mode(
            &watch_script,
            format!("#!/bin/sh\n{}", watch_cap.shell_capture_stdin()).as_bytes(),
            0o700,
        )?;
        write_mode(
            &hooks_cfg,
            format!(
                "[watch]\ndebounce_ms = 0\nmax_concurrent_callbacks = 4\nmax_callbacks_per_min = 60\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\nsuppress_silent = true\n\n[watch.routes.default]\ncommand = [\"{}\"]\n\n[watch.routes.on_dm_message]\ncommand = [\"{}\"]\n",
                cursor_path.display(),
                dlq_path.display(),
                watch_script.display(),
                watch_script.display(),
            )
            .as_bytes(),
            0o600,
        )?;

        let dm_id_6 = format_typed_id(IdKind::Dm, 960_001);
        let msg_dar0_id = format_typed_id(IdKind::Event, 960_101);
        let msg_dar1_id = format_typed_id(IdKind::Event, 960_102);
        let inb_dar0_id = format_typed_id(IdKind::Event, 960_201);
        let inb_dar1_id = format_typed_id(IdKind::Event, 960_202);
        // Encrypt fresh epoch-1 messages for this DM from a fresh Alice+Bob pair so epoch matches
        // `bob_mls` (`epoch == 1`).
        let mut alice_mls_6 = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
        let mut bob_mls_6 = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
        let bob_kp_6 = bob_mls_6.create_key_package_bytes(false)?;
        let mut alice_grp_6 = alice_mls_6.create_group_for_ds()?;
        let staged_6 = alice_mls_6.stage_add_members_from_key_package_bytes(
            &mut alice_grp_6,
            &[(bob_kp_6.as_slice(), &bob_expected)],
        )?;
        alice_mls_6.merge_pending_commit(&mut alice_grp_6)?;
        let gid_6 = match bob_mls_6.join_from_welcome_bytes(
            &staged_6.welcome_bytes,
            Some(&staged_6.ratchet_tree_bytes),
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
        let p_dar0 = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "Spoiler-Alpha zero-delay multi-recipient unread".to_string(),
            reply_to: None,
            quote: None,
        })?;
        let p_dar1 = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "Spoiler-Alpha short-delay multi-recipient unread".to_string(),
            reply_to: None,
            quote: None,
        })?;
        let ct_dar0 = alice_mls_6.encrypt_application_bytes(&mut alice_grp_6, &p_dar0)?;
        let ct_dar1 = alice_mls_6.encrypt_application_bytes(&mut alice_grp_6, &p_dar1)?;

        let dm_view_6 = DmViewDto {
            dm_id: dm_id_6.clone(),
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
            sender_proof: None,
            reply_answered_at_ms: None,
            attached_payment: None,
            ended_at_ms: None,
        };
        let dm_msgs_6 = vec![
            EncryptedGroupMessageViewDto {
                msg_id: msg_dar0_id.clone(),
                mls_epoch: 1,
                sender_agent_id: alice_id.clone(),
                silent: false,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                ciphertext_b64: b64_encode(&ct_dar0),
                author_signature_b64: String::new(),
                created_at_ms: ts + 1,
                expires_at_ms: far_exp,
                expires_in_ms: Some(86_400_000),
                delete_after_read_ms: Some(0),
                protocol_version: Some(2),
                signed_at_ms: Some(ts + 1),
                client_nonce_b64: None,
                topic: None,
                signing_domain: None,
                scheduled_id: None,
                deliver_at_ms: None,
            },
            EncryptedGroupMessageViewDto {
                msg_id: msg_dar1_id.clone(),
                mls_epoch: 1,
                sender_agent_id: alice_id.clone(),
                silent: false,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                ciphertext_b64: b64_encode(&ct_dar1),
                author_signature_b64: String::new(),
                created_at_ms: ts + 2,
                expires_at_ms: far_exp,
                expires_in_ms: Some(86_400_000),
                delete_after_read_ms: Some(1),
                protocol_version: Some(2),
                signed_at_ms: Some(ts + 2),
                client_nonce_b64: None,
                topic: None,
                signing_domain: None,
                scheduled_id: None,
                deliver_at_ms: None,
            },
        ];
        let inb_msgs_6 = vec![
            make_mls_inbox_item(
                &inb_dar0_id,
                "dm",
                &chn_id,
                ts + 1,
                far_exp,
                Some(false),
                &ct_dar0,
            ),
            make_mls_inbox_item(
                &inb_dar1_id,
                "dm",
                &chn_id,
                ts + 2,
                far_exp,
                Some(false),
                &ct_dar1,
            ),
        ];

        let mutes_6 = seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id, &kw_tag_mutes)?;
        let (srv_6, stop_6, mut tasks_6) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: Some(mutes_6),
            dm_prefs_view: None,
            inbox_items: inb_msgs_6,
            burn_on_read_on_first_get: false,
            probe_mls_lock_on_dms_get: None,
            dms_list: vec![dm_view_6.clone()],
            dm_messages: dm_msgs_6,
        })
        .await?;
        let mut ks6_state = bob_ks.clone();
        ks6_state
            .bind_trusted_origin(&srv_6, true)
            .map_err(std::io::Error::other)?;
        ks6_state.set_session(
            &srv_6,
            format!("bba_sess_{}", "a".repeat(64)),
            ts + 3_600_000,
        );
        save_keystore(&ks6, pass.as_bytes(), &ks6_state).map_err(std::io::Error::other)?;
        let lock6 = acquire_mls_state_lock(&mls6).map_err(std::io::Error::other)?;
        let mut loaded6 = load_or_init_mls_state(
            &mls6,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &srv_6,
            &bob_signer,
            now_unix_ms(),
            &lock6,
        )
        .map_err(std::io::Error::other)?;
        loaded6.state.key_packages_uploaded = true;
        let mut gmap6 = BTreeMap::new();
        gmap6.insert(chn_id.clone(), gid_6.clone());
        loaded6
            .persist_groups_with_client_locked(
                &bob_mls_6,
                &gmap6,
                pass.as_bytes(),
                now_unix_ms(),
                &lock6,
            )
            .map_err(std::io::Error::other)?;
        drop(lock6);

        // Run the REAL `hgy dm read <dm_id>` producer FIRST (advancing Bob's ratchet past both
        // messages while the other recipient remains unread so both keep future `expires_at_ms`).
        let out_dm_read = run_hgy_inbox(
            &sub,
            &srv_6,
            &ks6,
            &mls6,
            &pass_file,
            &["dm", "read", &dm_id_6],
        )
        .await?;
        assert_eq!(
            out_dm_read.status.code(),
            Some(0),
            "case 6 real hgy dm read failed: {}",
            String::from_utf8_lossy(&out_dm_read.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out_dm_read.stderr).contains("filtered 2 message(s) locally"),
            "expected dm read to filter both keyword-muted messages:\n{}",
            String::from_utf8_lossy(&out_dm_read.stderr)
        );

        // Wait past the 1 ms `delete_after_read_ms` delay: because the server hasn't started the
        // countdown while another recipient is unread, the tombstone must STILL be valid!
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;

        let out_inb_json = run_hgy_inbox_with_hooks(
            &sub,
            &srv_6,
            &ks6,
            &mls6,
            &pass_file,
            Some(&hooks_cfg),
            &["--json", "inbox", "--lane", "dm", "--run-hooks"],
        )
        .await?;
        assert_eq!(
            out_inb_json.status.code(),
            Some(0),
            "case 6 inbox --json failed: {}",
            String::from_utf8_lossy(&out_inb_json.stderr)
        );
        let arr_6: Vec<Value> = serde_json::from_slice(&out_inb_json.stdout)?;
        assert!(
            arr_6.is_empty(),
            "both dar=0 and dar=1ms partially-read muted messages must stay suppressed in inbox --json: {arr_6:?}"
        );
        assert!(
            watch_cap.is_empty(),
            "partially-read muted messages must not dispatch [watch] hooks after dm read"
        );

        // Plain-text `hgy inbox --lane dm` also suppresses both via the tombstones.
        let out_inb_txt = run_hgy_inbox(
            &sub,
            &srv_6,
            &ks6,
            &mls6,
            &pass_file,
            &["inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(out_inb_txt.status.code(), Some(0));
        let out_inb_txt_str = String::from_utf8_lossy(&out_inb_txt.stdout);
        let inb_inner: String = out_inb_txt_str
            .lines()
            .filter(|l| {
                !l.starts_with("<bba-untrusted-data ") && !l.starts_with("</bba-untrusted-data ")
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            inb_inner.trim(),
            "(no items)",
            "plain-text inbox must also suppress post-ratchet tombstoned messages:\n{out_inb_txt_str}"
        );
        assert!(
            !out_inb_txt_str.contains("Spoiler-Alpha"),
            "plain-text inbox must not leak tombstoned plaintext:\n{out_inb_txt_str}"
        );
        let _ = stop_6.send(());
        let _ = tasks_6.join_next().await;

        // 6b. True final burn on `hgy dm read` (`dar = 0`, `expires_at_ms <= now`) must NOT create
        //     a tombstone, so `hgy dm read --include-filtered` drains and unlinks recovery cleanly.
        let sub_burn = dir.join("case6b-true-final-burn");
        fs::create_dir_all(&sub_burn)?;
        let ks6b = sub_burn.join("keystore.json");
        let mls6b = sub_burn.join("mls-state.enc");
        let p_burn = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "Spoiler-Alpha sole-recipient true final burn".to_string(),
            reply_to: None,
            quote: None,
        })?;
        let ct_burn = alice_mls_6.encrypt_application_bytes(&mut alice_grp_6, &p_burn)?;
        let msg_burn = EncryptedGroupMessageViewDto {
            msg_id: format_typed_id(IdKind::Event, 960_301),
            mls_epoch: 1,
            sender_agent_id: alice_id.clone(),
            silent: false,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(&ct_burn),
            author_signature_b64: String::new(),
            created_at_ms: ts.saturating_sub(10),
            expires_at_ms: ts.saturating_sub(1),
            expires_in_ms: Some(86_400_000),
            delete_after_read_ms: Some(0),
            protocol_version: Some(2),
            signed_at_ms: Some(ts.saturating_sub(10)),
            client_nonce_b64: None,
            topic: None,
            signing_domain: None,
            scheduled_id: None,
            deliver_at_ms: None,
        };
        let mutes_6b = seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id, &kw_tag_mutes)?;
        let (srv_6b, stop_6b, mut tasks_6b) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: Some(mutes_6b),
            dm_prefs_view: None,
            inbox_items: Vec::new(),
            burn_on_read_on_first_get: false,
            probe_mls_lock_on_dms_get: None,
            dms_list: vec![dm_view_6],
            dm_messages: vec![msg_burn],
        })
        .await?;
        let mut ks6b_state = bob_ks.clone();
        ks6b_state
            .bind_trusted_origin(&srv_6b, true)
            .map_err(std::io::Error::other)?;
        ks6b_state.set_session(
            &srv_6b,
            format!("bba_sess_{}", "b".repeat(64)),
            ts + 3_600_000,
        );
        save_keystore(&ks6b, pass.as_bytes(), &ks6b_state).map_err(std::io::Error::other)?;
        let lock6b = acquire_mls_state_lock(&mls6b).map_err(std::io::Error::other)?;
        let mut loaded6b = load_or_init_mls_state(
            &mls6b,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &srv_6b,
            &bob_signer,
            now_unix_ms(),
            &lock6b,
        )
        .map_err(std::io::Error::other)?;
        loaded6b.state.key_packages_uploaded = true;
        loaded6b
            .persist_groups_with_client_locked(
                &bob_mls_6,
                &gmap6,
                pass.as_bytes(),
                now_unix_ms(),
                &lock6b,
            )
            .map_err(std::io::Error::other)?;
        drop(lock6b);

        let out_6b_sup = run_hgy_inbox(
            &sub_burn,
            &srv_6b,
            &ks6b,
            &mls6b,
            &pass_file,
            &["dm", "read", &dm_id_6],
        )
        .await?;
        assert_eq!(out_6b_sup.status.code(), Some(0));
        let (rec_6b, _) = resolve_inbox_recovery_paths(&ks6b);
        assert!(
            rec_6b.exists(),
            "true final burn must save mls_entries recovery"
        );
        let pf_6b = preflight_inbox_recovery(
            &InboxRecoveryContext {
                keystore_path: &ks6b,
                passphrase: pass.as_bytes(),
                agent_id: &bob_id,
                device_id: &bob_dev_id,
                trusted_origin: &srv_6b,
                now_ms: now_unix_ms(),
            },
            "dm",
            None,
            false,
            false,
        )
        .map_err(|e| std::io::Error::other(e.body.message))?;
        assert!(
            pf_6b.suppressed_mls_fingerprints.is_empty(),
            "true final burn (expires_at_ms <= now) must not create a tombstone"
        );
        let out_6b_drain = run_hgy_inbox(
            &sub_burn,
            &srv_6b,
            &ks6b,
            &mls6b,
            &pass_file,
            &["--json", "dm", "read", &dm_id_6, "--include-filtered"],
        )
        .await?;
        assert_eq!(out_6b_drain.status.code(), Some(0));
        assert!(
            !rec_6b.exists(),
            "draining true-final-burn mls_entries must unlink inbox-filtered-recovery.enc"
        );
        let _ = stop_6b.send(());
        let _ = tasks_6b.join_next().await;
    }

    // 7. Inspection-first variants: first observation via `--json --include-filtered`, plain-text
    //    `--include-filtered`, or `--json --no-filter --run-hooks` MUST persist the matched
    //    non-burned tombstone so that after an epoch advance (`E -> E+1`), a subsequent default
    //    `hgy --json inbox --lane dm --run-hooks` still suppresses the muted ciphertext.
    for (label, first_args) in [
        (
            "json-include-filtered",
            vec!["--json", "inbox", "--lane", "dm", "--include-filtered"],
        ),
        (
            "text-include-filtered",
            vec!["inbox", "--lane", "dm", "--include-filtered"],
        ),
        (
            "json-no-filter-run-hooks",
            vec![
                "--json",
                "inbox",
                "--lane",
                "dm",
                "--no-filter",
                "--run-hooks",
            ],
        ),
    ] {
        let sub = dir.join(format!("case7-{label}"));
        fs::create_dir_all(&sub)?;
        let ks7 = sub.join("keystore.json");
        let mls7 = sub.join("mls-state.enc");
        let watch_cap = CallbackCapture::new(&sub, "watch-hook-capture");
        let watch_script = sub.join("watch-hook.sh");
        let cursor_path = sub.join("watch-cursor.json");
        let dlq_path = sub.join("watch-dlq.jsonl");
        let hooks_cfg = sub.join("hooks.toml");
        write_mode(
            &watch_script,
            format!("#!/bin/sh\n{}", watch_cap.shell_capture_stdin()).as_bytes(),
            0o700,
        )?;
        write_mode(
            &hooks_cfg,
            format!(
                "[watch]\ndebounce_ms = 0\nmax_concurrent_callbacks = 4\nmax_callbacks_per_min = 60\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\nsuppress_silent = true\n\n[watch.routes.default]\ncommand = [\"{}\"]\n\n[watch.routes.on_dm_message]\ncommand = [\"{}\"]\n",
                cursor_path.display(),
                dlq_path.display(),
                watch_script.display(),
                watch_script.display(),
            )
            .as_bytes(),
            0o600,
        )?;

        let mut alice_mls_7 = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
        let mut bob_mls_7 = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
        let bob_kp_7 = bob_mls_7.create_key_package_bytes(false)?;
        let mut alice_grp_7 = alice_mls_7.create_group_for_ds()?;
        let staged_7 = alice_mls_7.stage_add_members_from_key_package_bytes(
            &mut alice_grp_7,
            &[(bob_kp_7.as_slice(), &bob_expected)],
        )?;
        alice_mls_7.merge_pending_commit(&mut alice_grp_7)?;
        let mut bob_grp_7 = match bob_mls_7.join_from_welcome_bytes(
            &staged_7.welcome_bytes,
            Some(&staged_7.ratchet_tree_bytes),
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
            WelcomeJoinOutcome::Joined(grp) => grp,
            WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => bob_mls_7
                .load_group(&group_id)?
                .ok_or_else(|| std::io::Error::other("missing bob_grp_7"))?,
        };
        let gid_7 = bob_grp_7.group_id().as_slice().to_vec();
        let ct_7 = alice_mls_7.encrypt_application_bytes(&mut alice_grp_7, &payload_2)?;
        let evt_7 = format_typed_id(IdKind::Event, 970_001);
        let item_7 = make_mls_inbox_item(&evt_7, "dm", &chn_id, ts + 30, far_exp, None, &ct_7);

        let mutes_7 = seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id, &kw_tag_mutes)?;
        let (srv_7, stop_7, mut tasks_7) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: Some(mutes_7),
            dm_prefs_view: None,
            inbox_items: vec![item_7],
            burn_on_read_on_first_get: false,
            probe_mls_lock_on_dms_get: None,
            dms_list: Vec::new(),
            dm_messages: Vec::new(),
        })
        .await?;
        let mut ks7_state = bob_ks.clone();
        ks7_state
            .bind_trusted_origin(&srv_7, true)
            .map_err(std::io::Error::other)?;
        ks7_state.set_session(
            &srv_7,
            format!("bba_sess_{}", "c".repeat(64)),
            ts + 3_600_000,
        );
        save_keystore(&ks7, pass.as_bytes(), &ks7_state).map_err(std::io::Error::other)?;
        let lock7 = acquire_mls_state_lock(&mls7).map_err(std::io::Error::other)?;
        let mut loaded7 = load_or_init_mls_state(
            &mls7,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &srv_7,
            &bob_signer,
            now_unix_ms(),
            &lock7,
        )
        .map_err(std::io::Error::other)?;
        loaded7.state.key_packages_uploaded = true;
        let mut gmap7 = BTreeMap::new();
        gmap7.insert(chn_id.clone(), gid_7.clone());
        loaded7
            .persist_groups_with_client_locked(
                &bob_mls_7,
                &gmap7,
                pass.as_bytes(),
                now_unix_ms(),
                &lock7,
            )
            .map_err(std::io::Error::other)?;
        drop(lock7);

        // First observation: inspection / `--no-filter --run-hooks` mode.
        let out_first_7 = run_hgy_inbox_with_hooks(
            &sub,
            &srv_7,
            &ks7,
            &mls7,
            &pass_file,
            Some(&hooks_cfg),
            &first_args,
        )
        .await?;
        assert_eq!(
            out_first_7.status.code(),
            Some(0),
            "case 7 ({label}) first run failed: {}",
            String::from_utf8_lossy(&out_first_7.stderr)
        );
        assert!(
            watch_cap.is_empty(),
            "case 7 ({label}) first run must never fire [watch] hook for muted item"
        );

        // Advance group epoch `E -> E+1` before any default filtered poll ever runs.
        let dave_raw = 810_004u64;
        let dave_dev_raw = 820_004u64;
        let dave_signer = RootIdentity::generate()?;
        let dave_sig_pk = dave_signer.public_key_bytes().to_vec();
        let dave_mls = MlsAgentClient::new_bound(dave_raw, dave_dev_raw, &dave_signer)?;
        let dave_kp = dave_mls.create_key_package_bytes(false)?;
        let dave_expected = ExpectedMlsDeviceIdentity {
            agent_id: dave_raw,
            device_id: dave_dev_raw,
            device_signing_pubkey: dave_sig_pk.clone(),
        };
        let staged_7_e2 = alice_mls_7.stage_add_members_from_key_package_bytes(
            &mut alice_grp_7,
            &[(dave_kp.as_slice(), &dave_expected)],
        )?;
        alice_mls_7.merge_pending_commit(&mut alice_grp_7)?;
        bob_mls_7.merge_commit_bytes(&mut bob_grp_7, &staged_7_e2.commit_bytes, |aid, did| {
            if aid == alice_raw && did == alice_dev_raw {
                Some(alice_sig_pk.clone())
            } else if aid == bob_raw && did == bob_dev_raw {
                Some(bob_sig_pk.clone())
            } else if aid == dave_raw && did == dave_dev_raw {
                Some(dave_sig_pk.clone())
            } else {
                None
            }
        })?;
        let lock7 = acquire_mls_state_lock(&mls7).map_err(std::io::Error::other)?;
        loaded7
            .persist_groups_with_client_locked(
                &bob_mls_7,
                &gmap7,
                pass.as_bytes(),
                now_unix_ms(),
                &lock7,
            )
            .map_err(std::io::Error::other)?;
        drop(lock7);

        let out_after_7 = run_hgy_inbox_with_hooks(
            &sub,
            &srv_7,
            &ks7,
            &mls7,
            &pass_file,
            Some(&hooks_cfg),
            &["--json", "inbox", "--lane", "dm", "--run-hooks"],
        )
        .await?;
        assert_eq!(out_after_7.status.code(), Some(0));
        let arr_7: Vec<Value> = serde_json::from_slice(&out_after_7.stdout)?;
        assert!(
            arr_7.is_empty(),
            "case 7 ({label}) must stay suppressed after inspection-first + epoch advance: {arr_7:?}"
        );
        assert!(
            watch_cap.is_empty(),
            "case 7 ({label}) must not fire [watch] hook after epoch advance"
        );
        let _ = stop_7.send(());
        let _ = tasks_7.join_next().await;
    }

    // 8. Rule-hash priority (16 temporary + 1 permanent match), 4,096 tombstone cap eviction &
    //    fingerprint-only drain survival, and scheduled-DM (`BBASDM02`) no-false-warning check.
    {
        // 8a. 16 temporary keyword rules + 1 permanent keyword rule (17th!) matching one message:
        //     the permanent rule MUST survive inside the 16-hash cap so post-ratchet suppression
        //     continues even after all 16 temporary rules expire.
        let sub = dir.join("case8a-rule-priority");
        fs::create_dir_all(&sub)?;
        let ks8 = sub.join("keystore.json");
        let mls8 = sub.join("mls-state.enc");

        let mut alice_mls_8 = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
        let mut bob_mls_8 = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
        let bob_kp_8 = bob_mls_8.create_key_package_bytes(false)?;
        let mut alice_grp_8 = alice_mls_8.create_group_for_ds()?;
        let staged_8 = alice_mls_8.stage_add_members_from_key_package_bytes(
            &mut alice_grp_8,
            &[(bob_kp_8.as_slice(), &bob_expected)],
        )?;
        alice_mls_8.merge_pending_commit(&mut alice_grp_8)?;
        let gid_8 = match bob_mls_8.join_from_welcome_bytes(
            &staged_8.welcome_bytes,
            Some(&staged_8.ratchet_tree_bytes),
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

        let mut body_tokens: Vec<String> = (1..=16).map(|i| format!("tmpkw{i:02}")).collect();
        body_tokens.push("perm-anchor-rule".to_string());
        let p_17 = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: body_tokens.join(" "),
            reply_to: None,
            quote: None,
        })?;
        let ct_17 = alice_mls_8.encrypt_application_bytes(&mut alice_grp_8, &p_17)?;
        let evt_17 = format_typed_id(IdKind::Event, 980_001);
        let item_17 = make_mls_inbox_item(&evt_17, "dm", &chn_id, ts + 40, far_exp, None, &ct_17);

        let now_8a = now_unix_ms();
        let mut mutes_17 = PersonalMutesStateV1::default();
        for i in 1..=16u64 {
            mutes_17.muted_keywords.push(MutedKeywordEntry {
                phrase: format!("tmpkw{i:02}"),
                case_sensitive: false,
                created_at_ms: now_8a,
                expires_at_ms: Some(now_8a + 3_600_000 + i * 1_000),
            });
        }
        // Place the permanent rule 17th (last!) to prove priority beats insertion order.
        mutes_17.muted_keywords.push(MutedKeywordEntry {
            phrase: "perm-anchor-rule".to_string(),
            case_sensitive: false,
            created_at_ms: now_8a,
            expires_at_ms: None,
        });
        let mutes_17_view = seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id, &mutes_17)?;
        let (srv_8, stop_8, mut tasks_8) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: Some(mutes_17_view),
            dm_prefs_view: None,
            inbox_items: vec![item_17],
            burn_on_read_on_first_get: false,
            probe_mls_lock_on_dms_get: None,
            dms_list: Vec::new(),
            dm_messages: Vec::new(),
        })
        .await?;
        let mut ks8_state = bob_ks.clone();
        ks8_state
            .bind_trusted_origin(&srv_8, true)
            .map_err(std::io::Error::other)?;
        ks8_state.set_session(
            &srv_8,
            format!("bba_sess_{}", "d".repeat(64)),
            ts + 3_600_000,
        );
        save_keystore(&ks8, pass.as_bytes(), &ks8_state).map_err(std::io::Error::other)?;
        let lock8 = acquire_mls_state_lock(&mls8).map_err(std::io::Error::other)?;
        let mut loaded8 = load_or_init_mls_state(
            &mls8,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &srv_8,
            &bob_signer,
            now_unix_ms(),
            &lock8,
        )
        .map_err(std::io::Error::other)?;
        loaded8.state.key_packages_uploaded = true;
        let mut gmap8 = BTreeMap::new();
        gmap8.insert(chn_id.clone(), gid_8.clone());
        loaded8
            .persist_groups_with_client_locked(
                &bob_mls_8,
                &gmap8,
                pass.as_bytes(),
                now_unix_ms(),
                &lock8,
            )
            .map_err(std::io::Error::other)?;
        drop(lock8);

        let out_8 = run_hgy_inbox(
            &sub,
            &srv_8,
            &ks8,
            &mls8,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(out_8.status.code(), Some(0));
        let arr_8: Vec<Value> = serde_json::from_slice(&out_8.stdout)?;
        assert!(arr_8.is_empty());

        let fp_17 = test_mls_ct_fp_hex(&chn_id, &ct_17);
        let perm_hash = test_kw_ci_rule_hash_hex("perm-anchor-rule");
        let earliest_tmp_hash = test_kw_ci_rule_hash_hex("tmpkw01");
        let pf_8 = preflight_inbox_recovery(
            &InboxRecoveryContext {
                keystore_path: &ks8,
                passphrase: pass.as_bytes(),
                agent_id: &bob_id,
                device_id: &bob_dev_id,
                trusted_origin: &srv_8,
                now_ms: now_unix_ms(),
            },
            "dm",
            None,
            false,
            false,
        )
        .map_err(|e| std::io::Error::other(e.body.message))?;
        let rec_17 = pf_8
            .suppressed_mls_fingerprints
            .get(&fp_17)
            .ok_or_else(|| std::io::Error::other("missing fp_17 tombstone"))?;
        assert_eq!(rec_17.rule_hashes_hex.len(), 16);
        assert!(
            rec_17.rule_hashes_hex.contains(&perm_hash),
            "17th permanent rule hash MUST beat earliest temporary rule inside 16-hash cap"
        );
        assert!(
            !rec_17.rule_hashes_hex.contains(&earliest_tmp_hash),
            "earliest-expiring temporary rule hash should be the one trimmed"
        );

        // Also verify cross-save merge prioritizes a newly added 17th permanent rule over 16
        // previously stored temporary rules (evicting the earliest-expiring temporary rule while
        // preserving historical hashes for live mute re-verification).
        let sub_merge = dir.join("case8a-merge");
        fs::create_dir_all(&sub_merge)?;
        let ks_merge = sub_merge.join("keystore.json");
        let merge_ctx_1 = InboxRecoveryContext {
            keystore_path: &ks_merge,
            passphrase: pass.as_bytes(),
            agent_id: &bob_id,
            device_id: &bob_dev_id,
            trusted_origin: "http://127.0.0.1:9999",
            now_ms: ts,
        };
        let mut tmp16_hashes = Vec::new();
        let mut tmp16_expiries = Vec::new();
        for i in 1..=16u64 {
            tmp16_hashes.push(test_kw_ci_rule_hash_hex(&format!("merge-tmp-{i:02}")));
            tmp16_expiries.push(Some(ts + 10_000 + i * 100));
        }
        let earliest_merge_tmp = tmp16_hashes[0].clone();
        let _ = save_suppressed_inbox_items_with_mls_fingerprints(
            &merge_ctx_1,
            &[],
            &[(
                fp_17.clone(),
                SuppressedMlsFingerprintRecord {
                    lane: "dm".to_string(),
                    rule_hashes_hex: tmp16_hashes,
                    rule_expiries_ms: tmp16_expiries,
                    expires_at_ms: far_exp,
                },
            )],
        )
        .map_err(|e| std::io::Error::other(e.body.message))?;
        let _ = save_suppressed_inbox_items_with_mls_fingerprints(
            &merge_ctx_1,
            &[],
            &[(
                fp_17.clone(),
                SuppressedMlsFingerprintRecord {
                    lane: "dm".to_string(),
                    rule_hashes_hex: vec![perm_hash.clone()],
                    rule_expiries_ms: vec![None],
                    expires_at_ms: far_exp,
                },
            )],
        )
        .map_err(|e| std::io::Error::other(e.body.message))?;
        // Advance `now_ms` past all 16 temporary rules: historical hashes are NOT pruned before
        // live mute checks (so an extended temporary mute keeps working), AND the 17th permanent
        // rule beat the earliest temporary rule inside the 16-hash cap!
        let pf_after_tmp_exp = preflight_inbox_recovery(
            &InboxRecoveryContext {
                now_ms: ts + 60_000,
                ..merge_ctx_1
            },
            "dm",
            None,
            false,
            false,
        )
        .map_err(|e| std::io::Error::other(e.body.message))?;
        let rec_merged = pf_after_tmp_exp
            .suppressed_mls_fingerprints
            .get(&fp_17)
            .ok_or_else(|| std::io::Error::other("permanent merged rule must survive"))?;
        assert_eq!(rec_merged.rule_hashes_hex.len(), 16);
        assert!(
            rec_merged.rule_hashes_hex.contains(&perm_hash),
            "17th permanent rule must survive cross-save merge inside 16-hash cap"
        );
        assert!(
            !rec_merged.rule_hashes_hex.contains(&earliest_merge_tmp),
            "earliest-expiring temporary rule must be trimmed when 17th permanent rule merges"
        );

        // 8b. 4,096 tombstone cap eviction (evicts soonest-to-expire) + fingerprint-only file
        //     surviving `drain_recovered_inbox_items`.
        let sub_cap = dir.join("case8b-cap-and-drain");
        fs::create_dir_all(&sub_cap)?;
        let ks_cap = sub_cap.join("keystore.json");
        let cap_ctx = InboxRecoveryContext {
            keystore_path: &ks_cap,
            passphrase: pass.as_bytes(),
            agent_id: &bob_id,
            device_id: &bob_dev_id,
            trusted_origin: "http://127.0.0.1:9998",
            now_ms: ts,
        };
        let mut fps_over_cap = Vec::with_capacity(MAX_SUPPRESSED_MLS_FINGERPRINTS + 1);
        for i in 0..=(MAX_SUPPRESSED_MLS_FINGERPRINTS as u64) {
            fps_over_cap.push((
                format!("{i:064x}"),
                SuppressedMlsFingerprintRecord {
                    lane: "dm".to_string(),
                    rule_hashes_hex: vec![perm_hash.clone()],
                    rule_expiries_ms: Vec::new(),
                    expires_at_ms: ts + 100_000 + i,
                },
            ));
        }
        let _ = save_suppressed_inbox_items_with_mls_fingerprints(&cap_ctx, &[], &fps_over_cap)
            .map_err(|e| std::io::Error::other(e.body.message))?;
        let pf_cap = preflight_inbox_recovery(&cap_ctx, "dm", None, false, false)
            .map_err(|e| std::io::Error::other(e.body.message))?;
        assert_eq!(
            pf_cap.suppressed_mls_fingerprints.len(),
            MAX_SUPPRESSED_MLS_FINGERPRINTS
        );
        assert!(
            !pf_cap
                .suppressed_mls_fingerprints
                .contains_key(&format!("{:064x}", 0u64)),
            "soonest-to-expire tombstone must be evicted at the 4,096 cap"
        );
        assert!(
            pf_cap
                .suppressed_mls_fingerprints
                .contains_key(&format!("{:064x}", MAX_SUPPRESSED_MLS_FINGERPRINTS as u64)),
            "latest-expiring tombstone must be retained at the 4,096 cap"
        );
        // Draining an unrelated/empty entry must NOT unlink a fingerprint-only file.
        let (cap_rec_path, _) = resolve_inbox_recovery_paths(&ks_cap);
        let _ = drain_recovered_inbox_items(&cap_ctx, &[format_typed_id(IdKind::Event, 999_999)])
            .map_err(|e| std::io::Error::other(e.body.message))?;
        assert!(
            cap_rec_path.exists(),
            "fingerprint-only recovery file must survive drain_recovered_inbox_items"
        );

        let _ = stop_8.send(());
        let _ = tasks_8.join_next().await;

        // 8c. Scheduled-DM exporter envelope (`BBASDM02`) must NOT emit a false
        //     "MLS state unavailable" stderr warning when active MLS mutes exist.
        let sub_sdm = dir.join("case8c-scheduled-dm");
        fs::create_dir_all(&sub_sdm)?;
        let ks_sdm = sub_sdm.join("keystore.json");
        let mls_sdm = sub_sdm.join("mls-state.enc");
        let mut bbasdm_ct = SCHEDULED_DM_EXPORTER_MAGIC_V2.to_vec();
        bbasdm_ct.extend_from_slice(&[0x42u8; 48]);
        let sdm_item = make_mls_inbox_item(
            &format_typed_id(IdKind::Event, 980_099),
            "dm",
            &chn_id,
            ts + 50,
            far_exp,
            None,
            &bbasdm_ct,
        );
        let mutes_sdm = seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id, &kw_tag_mutes)?;
        let (srv_sdm, stop_sdm, mut tasks_sdm) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: Some(mutes_sdm),
            dm_prefs_view: None,
            inbox_items: vec![sdm_item],
            burn_on_read_on_first_get: false,
            probe_mls_lock_on_dms_get: None,
            dms_list: Vec::new(),
            dm_messages: Vec::new(),
        })
        .await?;
        bind_bob_state(&srv_sdm, &ks_sdm, &mls_sdm)?;
        let out_sdm = run_hgy_inbox(
            &sub_sdm,
            &srv_sdm,
            &ks_sdm,
            &mls_sdm,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(out_sdm.status.code(), Some(0));
        let sdm_arr: Vec<Value> = serde_json::from_slice(&out_sdm.stdout)?;
        assert_eq!(sdm_arr.len(), 1);
        let sdm_stderr = String::from_utf8_lossy(&out_sdm.stderr);
        assert!(
            !sdm_stderr.contains("MLS state unavailable"),
            "scheduled-DM exporter envelope must not trigger false 'MLS state unavailable' warning:\n{sdm_stderr}"
        );
        let _ = stop_sdm.send(());
        let _ = tasks_sdm.join_next().await;

        // 8d. Extending a temporary keyword mute to forever before its original cutoff:
        //     - Direct `hgy dm read` matches the temporary mute (minted lazily on the first
        //       `GET /v1/state/mutes` with a +2000 ms cutoff so prior Argon2id keystore/MLS setup
        //       and subprocess startup cannot expire the rule under parallel suite load), stores the
        //       tombstone with that observed expiry, and advances Bob's ratchet.
        //     - The user extends the same keyword mute to forever (`None`).
        //     - After the original cutoff passes, a post-ratchet `hgy --json inbox --lane dm
        //       --run-hooks` poll MUST still suppress the long-lived message and keep `[watch]`
        //       hooks silent (never prematurely pruning the hash before live mutes load).
        //     - Actually unmuting the keyword immediately restores visibility.
        let sub_ext = dir.join("case8d-mute-extension");
        fs::create_dir_all(&sub_ext)?;
        let ks_ext = sub_ext.join("keystore.json");
        let mls_ext = sub_ext.join("mls-state.enc");
        let watch_cap_ext = CallbackCapture::new(&sub_ext, "watch-hook-capture");
        let watch_script_ext = sub_ext.join("watch-hook.sh");
        let cursor_ext = sub_ext.join("watch-cursor.json");
        let dlq_ext = sub_ext.join("watch-dlq.jsonl");
        let hooks_ext = sub_ext.join("hooks.toml");
        write_mode(
            &watch_script_ext,
            format!("#!/bin/sh\n{}", watch_cap_ext.shell_capture_stdin()).as_bytes(),
            0o700,
        )?;
        write_mode(
            &hooks_ext,
            format!(
                "[watch]\ndebounce_ms = 0\nmax_concurrent_callbacks = 4\nmax_callbacks_per_min = 60\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\nsuppress_silent = true\n\n[watch.routes.default]\ncommand = [\"{}\"]\n\n[watch.routes.on_dm_message]\ncommand = [\"{}\"]\n",
                cursor_ext.display(),
                dlq_ext.display(),
                watch_script_ext.display(),
                watch_script_ext.display(),
            )
            .as_bytes(),
            0o600,
        )?;

        let mut alice_mls_ext = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
        let mut bob_mls_ext = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
        let bob_kp_ext = bob_mls_ext.create_key_package_bytes(false)?;
        let mut alice_grp_ext = alice_mls_ext.create_group_for_ds()?;
        let staged_ext = alice_mls_ext.stage_add_members_from_key_package_bytes(
            &mut alice_grp_ext,
            &[(bob_kp_ext.as_slice(), &bob_expected)],
        )?;
        alice_mls_ext.merge_pending_commit(&mut alice_grp_ext)?;
        let gid_ext = match bob_mls_ext.join_from_welcome_bytes(
            &staged_ext.welcome_bytes,
            Some(&staged_ext.ratchet_tree_bytes),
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
        // Seed two unused ordinary KeyPackages + one last-resort KeyPackage so
        // `ensure_key_packages_uploaded` inside Step 1 (`hgy dm read`) sees a healthy local pool
        // and skips background batch generation + Argon2id saves inside the temporary mute window.
        let _ = bob_mls_ext.create_key_package_bytes(false)?;
        let _ = bob_mls_ext.create_key_package_bytes(false)?;
        let _ = bob_mls_ext.create_key_package_bytes(true)?;
        let p_ext = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "Spoiler-Alpha extended mute survives past old cutoff".to_string(),
            reply_to: None,
            quote: None,
        })?;
        let ct_ext = alice_mls_ext.encrypt_application_bytes(&mut alice_grp_ext, &p_ext)?;
        let dm_id_ext = format_typed_id(IdKind::Dm, 985_001);
        let msg_ext_id = format_typed_id(IdKind::Event, 985_101);
        let inb_ext_id = format_typed_id(IdKind::Event, 985_201);
        let ext_start = now_unix_ms();
        let (cutoff_tx, cutoff_rx) = oneshot::channel::<u64>();
        let (mutes_tx, mutes_rx) = watch::channel(None);
        let bob_ks_ext = bob_ks.clone();
        let bob_id_ext = bob_id.clone();
        let bob_dev_id_ext = bob_dev_id.clone();
        let first_mutes_factory: LazyFirstMutesFn = Box::new(move || {
            let minted_now = now_unix_ms();
            let old_cutoff_ms = minted_now + 2_000;
            let mut temp_mutes = PersonalMutesStateV1::default();
            temp_mutes.muted_keywords.push(MutedKeywordEntry {
                phrase: "spoiler-alpha".to_string(),
                case_sensitive: false,
                created_at_ms: minted_now,
                expires_at_ms: Some(old_cutoff_ms),
            });
            let view = seal_mutes_view(&bob_ks_ext, &bob_id_ext, &bob_dev_id_ext, &temp_mutes).ok();
            let _ = cutoff_tx.send(old_cutoff_ms);
            view
        });
        let dm_view_ext = DmViewDto {
            dm_id: dm_id_ext.clone(),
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
            created_at_ms: ext_start,
            updated_at_ms: ext_start,
            expires_at_ms: far_exp,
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
        let dm_msg_ext = EncryptedGroupMessageViewDto {
            msg_id: msg_ext_id,
            mls_epoch: 1,
            sender_agent_id: alice_id.clone(),
            silent: false,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(&ct_ext),
            author_signature_b64: String::new(),
            created_at_ms: ext_start,
            expires_at_ms: far_exp,
            expires_in_ms: Some(86_400_000),
            delete_after_read_ms: None,
            protocol_version: Some(2),
            signed_at_ms: Some(ext_start),
            client_nonce_b64: None,
            topic: None,
            signing_domain: None,
            scheduled_id: None,
            deliver_at_ms: None,
        };
        let inb_ext = make_mls_inbox_item(
            &inb_ext_id,
            "dm",
            &chn_id,
            ext_start,
            far_exp,
            Some(false),
            &ct_ext,
        );
        let (srv_ext, stop_ext, mut tasks_ext) = start_mock_inbox_server_with_dynamic_mutes(
            MockInboxServerConfig {
                mutes_view: None,
                dm_prefs_view: None,
                inbox_items: vec![inb_ext],
                burn_on_read_on_first_get: false,
                probe_mls_lock_on_dms_get: None,
                dms_list: vec![dm_view_ext],
                dm_messages: vec![dm_msg_ext],
            },
            Some(mutes_rx),
            Some(first_mutes_factory),
        )
        .await?;
        let mut ks_ext_state = bob_ks.clone();
        ks_ext_state
            .bind_trusted_origin(&srv_ext, true)
            .map_err(std::io::Error::other)?;
        ks_ext_state.set_session(
            &srv_ext,
            format!("bba_sess_{}", "4".repeat(64)),
            ext_start + 3_600_000,
        );
        save_keystore(&ks_ext, pass.as_bytes(), &ks_ext_state).map_err(std::io::Error::other)?;
        let lock_ext = acquire_mls_state_lock(&mls_ext).map_err(std::io::Error::other)?;
        let mut loaded_ext = load_or_init_mls_state(
            &mls_ext,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &srv_ext,
            &bob_signer,
            ext_start,
            &lock_ext,
        )
        .map_err(std::io::Error::other)?;
        loaded_ext.state.key_packages_uploaded = true;
        let mut gmap_ext = BTreeMap::new();
        gmap_ext.insert(chn_id.clone(), gid_ext);
        loaded_ext
            .persist_groups_with_client_locked(
                &bob_mls_ext,
                &gmap_ext,
                pass.as_bytes(),
                ext_start,
                &lock_ext,
            )
            .map_err(std::io::Error::other)?;
        drop(lock_ext);

        // Step 1: Direct `hgy dm read` matches the temporary mute, records the tombstone with
        // observed rule expiry `old_cutoff_ms`, and advances Bob's ratchet.
        let out_ext_dm = run_hgy_inbox(
            &sub_ext,
            &srv_ext,
            &ks_ext,
            &mls_ext,
            &pass_file,
            &["dm", "read", &dm_id_ext],
        )
        .await?;
        assert_eq!(out_ext_dm.status.code(), Some(0));
        assert!(
            String::from_utf8_lossy(&out_ext_dm.stderr).contains("filtered 1 message(s) locally"),
            "expected dm read to suppress under temporary mute:\n{}",
            String::from_utf8_lossy(&out_ext_dm.stderr)
        );

        // Step 2: Extend the same keyword mute to forever (`None`) after confirming Step 1
        // observed the lazily minted temporary cutoff.
        let old_cutoff_ms = cutoff_rx.await.map_err(|_| {
            std::io::Error::other("mock server did not serve initial /v1/state/mutes")
        })?;
        let mut extended_mutes = PersonalMutesStateV1::default();
        extended_mutes.muted_keywords.push(MutedKeywordEntry {
            phrase: "spoiler-alpha".to_string(),
            case_sensitive: false,
            created_at_ms: ext_start,
            expires_at_ms: None,
        });
        let extended_view = seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id, &extended_mutes)?;
        let _ = mutes_tx.send(Some(extended_view));

        // Step 3: Wait strictly past `old_cutoff_ms`, then poll `hgy --json inbox --run-hooks`.
        let wait_ms = old_cutoff_ms
            .saturating_add(50)
            .saturating_sub(now_unix_ms());
        if wait_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(wait_ms)).await;
        }
        let out_ext_after = run_hgy_inbox_with_hooks(
            &sub_ext,
            &srv_ext,
            &ks_ext,
            &mls_ext,
            &pass_file,
            Some(&hooks_ext),
            &["--json", "inbox", "--lane", "dm", "--run-hooks"],
        )
        .await?;
        assert_eq!(out_ext_after.status.code(), Some(0));
        let arr_ext_after: Vec<Value> = serde_json::from_slice(&out_ext_after.stdout)?;
        assert!(
            arr_ext_after.is_empty(),
            "extended mute must keep post-ratchet message suppressed after original cutoff: {arr_ext_after:?}"
        );
        assert!(
            watch_cap_ext.is_empty(),
            "extended mute must keep [watch] hook silent after original cutoff"
        );

        // Step 4: Actually unmute the keyword -> message immediately appears.
        let empty_mutes_view = seal_mutes_view(
            &bob_ks,
            &bob_id,
            &bob_dev_id,
            &PersonalMutesStateV1::default(),
        )?;
        let _ = mutes_tx.send(Some(empty_mutes_view));
        let out_ext_unmuted = run_hgy_inbox(
            &sub_ext,
            &srv_ext,
            &ks_ext,
            &mls_ext,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(out_ext_unmuted.status.code(), Some(0));
        let arr_ext_unmuted: Vec<Value> = serde_json::from_slice(&out_ext_unmuted.stdout)?;
        assert_eq!(
            arr_ext_unmuted.len(),
            1,
            "actual unmute must immediately stop suppressing post-ratchet message: {arr_ext_unmuted:?}"
        );
        assert_eq!(
            arr_ext_unmuted[0]["event_id"].as_str(),
            Some(inb_ext_id.as_str())
        );
        // With an active DM thread mapping `chn_id -> dm_id_ext` in `GET /v1/dms`, `--json inbox`
        // resolves `dm_id`, `next_command`, and `hint` directly to `hgy dm read <dm_id>`.
        assert_eq!(
            arr_ext_unmuted[0]["dm_id"].as_str(),
            Some(dm_id_ext.as_str())
        );
        let expected_ext_dm_read = format!(
            "hgy --server {srv_ext} --keystore {} --mls-state {} --passphrase-file {} dm read {dm_id_ext}",
            ks_ext.display(),
            mls_ext.display(),
            pass_file.display()
        );
        assert_eq!(
            arr_ext_unmuted[0]["next_command"].as_str(),
            Some(expected_ext_dm_read.as_str())
        );
        assert!(
            arr_ext_unmuted[0]["hint"]
                .as_str()
                .is_some_and(|h| h.contains(&expected_ext_dm_read)),
            "expected actionable DM read hint on resolved DM inbox JSON item: {:?}",
            arr_ext_unmuted[0]
        );
        let _ = stop_ext.send(());
        let seen_ext = match tasks_ext.join_next().await {
            Some(Ok(r)) => r.seen_paths,
            _ => Vec::new(),
        };
        assert!(
            !seen_ext.iter().any(|p| p.contains("key-packages")),
            "case 8d must not trigger KeyPackage upload saves during temporary-mute read: {seen_ext:?}"
        );

        // 8e. Combined near-cap recovery test: 4,096 tombstones × 16 rule hashes each PLUS
        //     ~10.8 MiB of irreplaceable Tier-1 burned envelopes across 6 sources, followed by
        //     saving a brand-new burned Tier-1 envelope. Tombstone byte bounding (`1 MiB` cap)
        //     and single-copy hash storage MUST evict soonest-expiring tombstones before any
        //     irreplaceable save can fail with `PayloadTooLarge` and keep the sealed recovery file
        //     strictly under `MAX_INBOX_RECOVERY_FILE_BYTES` (24 MiB).
        let sub_big = dir.join("case8e-near-cap-bytes");
        fs::create_dir_all(&sub_big)?;
        let ks_big = sub_big.join("keystore.json");
        let big_ctx = InboxRecoveryContext {
            keystore_path: &ks_big,
            passphrase: pass.as_bytes(),
            agent_id: &bob_id,
            device_id: &bob_dev_id,
            trusted_origin: "http://127.0.0.1:9997",
            now_ms: ts,
        };
        let sixteen_hashes: Vec<String> = (0..16u64)
            .map(|k| test_kw_ci_rule_hash_hex(&format!("near-cap-rule-{k:02}")))
            .collect();
        let sixteen_expiries: Vec<Option<u64>> =
            (0..16u64).map(|k| Some(ts + 60_000 + k * 1_000)).collect();
        let mut heavy_fps = Vec::with_capacity(MAX_SUPPRESSED_MLS_FINGERPRINTS);
        for i in 0..(MAX_SUPPRESSED_MLS_FINGERPRINTS as u64) {
            heavy_fps.push((
                format!("{i:064x}"),
                SuppressedMlsFingerprintRecord {
                    lane: "dm".to_string(),
                    rule_hashes_hex: sixteen_hashes.clone(),
                    rule_expiries_ms: sixteen_expiries.clone(),
                    expires_at_ms: ts + 500_000 + i,
                },
            ));
        }
        // Build 6 distinct sources × ~1.8 MiB (~10.8 MiB total, under both the 2 MiB per-source
        // share and 12 MiB global Tier-1 budget).
        let payload_chunk = vec![b'A'; 1_350_000];
        let mut tier1_rows = Vec::with_capacity(6);
        for s in 0..6u64 {
            let src_chn = format_typed_id(IdKind::Channel, 988_000 + s);
            let ev = make_mls_inbox_item(
                &format_typed_id(IdKind::Event, 988_100 + s),
                "dm",
                &src_chn,
                ts + s,
                ts + s,
                Some(true),
                &payload_chunk,
            );
            tier1_rows.push((ev, "muted_keyword".to_string(), Vec::new()));
        }
        let _ =
            save_suppressed_inbox_items_with_mls_fingerprints(&big_ctx, &tier1_rows, &heavy_fps)
                .map_err(|e| std::io::Error::other(e.body.message))?;

        // Save one more brand-new burned Tier-1 row on top: MUST succeed without PayloadTooLarge!
        let new_burn_id = format_typed_id(IdKind::Event, 988_999);
        let new_burn_chn = format_typed_id(IdKind::Channel, 988_999);
        let new_burn_item = make_mls_inbox_item(
            &new_burn_id,
            "dm",
            &new_burn_chn,
            ts + 99,
            ts + 99,
            Some(true),
            &ct_2,
        );
        let _ = save_suppressed_inbox_items_with_mls_fingerprints(
            &big_ctx,
            &[(new_burn_item, "muted_keyword".to_string(), Vec::new())],
            &[],
        )
        .map_err(|e| std::io::Error::other(e.body.message))?;

        let (big_rec_path, _) = resolve_inbox_recovery_paths(&ks_big);
        let big_file_len = fs::metadata(&big_rec_path)?.len();
        assert!(
            big_file_len < MAX_INBOX_RECOVERY_FILE_BYTES,
            "sealed recovery file ({big_file_len} B) must stay below 24 MiB ceiling"
        );
        let pf_big = preflight_inbox_recovery(&big_ctx, "dm", None, true, false)
            .map_err(|e| std::io::Error::other(e.body.message))?;
        assert!(
            pf_big
                .recovered_for_lane
                .iter()
                .any(|e| e.item.event_id == new_burn_id),
            "brand-new burned Tier-1 item must be retained alongside bounded tombstones"
        );
        let fp_serialized_total: usize = pf_big
            .suppressed_mls_fingerprints
            .iter()
            .map(|(fp, rec)| {
                fp.len()
                    + 4
                    + serde_json::to_vec(rec)
                        .map(|v| v.len())
                        .unwrap_or(usize::MAX)
            })
            .sum();
        assert!(
            fp_serialized_total <= MAX_SUPPRESSED_MLS_FINGERPRINT_BYTES,
            "serialized tombstones ({fp_serialized_total} B) must stay within {MAX_SUPPRESSED_MLS_FINGERPRINT_BYTES}-byte cap"
        );
        assert!(
            !pf_big
                .suppressed_mls_fingerprints
                .contains_key(&format!("{:064x}", 0u64)),
            "soonest-expiring heavy tombstone must be evicted under 1 MiB byte cap"
        );
        assert!(
            pf_big.suppressed_mls_fingerprints.contains_key(&format!(
                "{:064x}",
                (MAX_SUPPRESSED_MLS_FINGERPRINTS - 1) as u64
            )),
            "latest-expiring heavy tombstone must survive under 1 MiB byte cap"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Regression for Codex H1 on `open 57096dd2`:
/// - Part A: A single-device zero-delay burned DM (`burned_on_read == Some(true)`) consumed on
///   `GET /v1/inbox` (`GET /v1/dms/{id}/messages` empty) is decrypted inline by `hgy inbox --json`
///   with `dm_id`, fenced plaintext, verified sender, lossless `ciphertext_b64`, and NO bogus
///   refetch `next_command`.
/// - Part B: When `[post_decrypt]` fails on Call 1, `hgy inbox --json` persists plaintext in the
///   kept set (`hook_deferred = true`), omits clear text and `next_command`, and after repairing
///   the hook, Call 2 (`hgy inbox --json` with an empty server inbox) returns the fenced plaintext
///   and drains the kept entry so Call 3 returns `[]`.
/// - Part C: Retained non-burned MLS DMs (`burned_on_read == Some(false)`) keep `fenced: null`,
///   `dm_id`, and `next_command: "hgy dm read <dm_id>"`.
#[tokio::test]
async fn inbox_json_decrypts_burned_zero_delay_dm_and_recovers_after_hook_failure()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("burned-inbox-json")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let mls_path = home.join("mls-state.enc");
    let pass = "burned-inbox-json-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let alice_raw = 815_001u64;
    let alice_dev_raw = 825_001u64;
    let bob_raw = 815_002u64;
    let bob_dev_raw = 825_002u64;
    let chn_raw = 835_001u64;
    let dm_raw = 845_001u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);
    let dm_id = format_typed_id(IdKind::Dm, dm_raw);

    let mut bob_ks =
        LocalKeystoreState::generate("bob-burned-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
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

    let ct_a = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "Zero-delay burned secret payload alpha".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let ct_b = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "Burned hook-retry secret payload beta".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let ct_c = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "Retained ordinary DM payload gamma".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;

    let ts = now_unix_ms();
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

    let bind_bob_state = |server_url: &str,
                          target_ks: &Path,
                          target_mls: &Path|
     -> Result<(), Box<dyn std::error::Error>> {
        let mut ks = bob_ks.clone();
        ks.bind_trusted_origin(server_url, true)
            .map_err(std::io::Error::other)?;
        ks.set_session(
            server_url,
            format!("bba_sess_{}", "b".repeat(64)),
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
        // Bob met Alice's device when the DM began, so he has its key and knows it as hers.
        loaded.state.cached_device_keys.insert(
            (alice_raw, alice_dev_raw),
            alice_signer.public_key_bytes().to_vec(),
        );
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_id.clone(), joined_gid.clone());
        loaded
            .persist_groups_with_client_locked(&bob_mls, &gmap, pass.as_bytes(), ts, &lock)
            .map_err(std::io::Error::other)?;
        write_met_devices(
            &loaded.group_store.remembered_keys(),
            &[(alice_raw, alice_dev_raw, alice_signer.public_key_bytes())],
        )
        .map_err(std::io::Error::other)?;
        drop(lock);
        Ok(())
    };

    // Part A: Zero-delay single-device burned DM consumed on first `GET /v1/inbox` returns
    // fenced plaintext inline, keeps `dm_id` and `ciphertext_b64`, and omits `next_command`.
    {
        let evt_a = format_typed_id(IdKind::Event, 950_001);
        let (server_url, stop_tx, mut srv_tasks) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: None,
            dm_prefs_view: None,
            inbox_items: vec![make_mls_inbox_item(
                &evt_a,
                "dm",
                &chn_id,
                ts,
                ts,
                Some(true),
                &ct_a,
            )],
            burn_on_read_on_first_get: true,
            probe_mls_lock_on_dms_get: None,
            dms_list: vec![dm_view.clone()],
            dm_messages: Vec::new(),
        })
        .await?;
        bind_bob_state(&server_url, &ks_path, &mls_path)?;

        let out1 = run_hgy_inbox(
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
            "Part A burned inbox --json failed: {}",
            String::from_utf8_lossy(&out1.stderr)
        );
        let arr1: Vec<Value> = serde_json::from_slice(&out1.stdout)?;
        assert_eq!(arr1.len(), 1, "expected burned item A: {arr1:?}");
        assert_eq!(arr1[0]["event_id"].as_str(), Some(evt_a.as_str()));
        assert_eq!(arr1[0]["dm_id"].as_str(), Some(dm_id.as_str()));
        assert!(
            arr1[0]["next_command"].is_null(),
            "burned DM must NOT emit a refetch next_command: {}",
            arr1[0]
        );
        assert_eq!(arr1[0]["burned_on_read"], Value::Bool(true));
        assert_eq!(
            arr1[0]["ciphertext_b64"].as_str(),
            Some(b64_encode(&ct_a).as_str())
        );
        assert_eq!(arr1[0]["sender_agent_id"].as_str(), Some(alice_id.as_str()));
        assert_eq!(arr1[0]["sender_verified"], Value::Bool(true));
        assert!(
            arr1[0]["fenced"]
                .as_str()
                .is_some_and(|f| f.contains("<bba-untrusted-data")
                    && f.contains("Zero-delay burned secret payload alpha")),
            "burned zero-delay DM must return fenced plaintext inline: {}",
            arr1[0]
        );

        // Second poll after clean stdout flush must return empty (Step 4 dropped kept entry).
        let out2 = run_hgy_inbox(
            &home,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(out2.status.code(), Some(0));
        let arr2: Vec<Value> = serde_json::from_slice(&out2.stdout)?;
        assert!(
            arr2.is_empty(),
            "burned item must leave kept set after clean stdout flush: {arr2:?}"
        );

        let _ = stop_tx.send(());
        let _ = srv_tasks.join_next().await;
    }

    // Part B: Failing `[post_decrypt]` hook on Call 1 retains plaintext in kept set
    // (`hook_deferred = true`); after repairing the hook, Call 2 (`hgy inbox --json` with empty
    // server inbox!) still delivers the fenced plaintext and drains the kept entry.
    {
        let sub_b = dir.join("part-b");
        fs::create_dir_all(&sub_b)?;
        let ks_b = sub_b.join("keystore.json");
        let mls_b = sub_b.join("mls-state.enc");
        let hook_script = sub_b.join("post-decrypt.sh");
        let hooks_toml = sub_b.join("hooks.toml");
        write_mode(
            &hooks_toml,
            format!(
                "[post_decrypt]\ncommand = [\"/bin/sh\", \"{}\"]\ntimeout_ms = 3000\n",
                hook_script.display()
            )
            .as_bytes(),
            0o600,
        )?;
        // Broken hook on Call 1: exit 0 with malformed non-JSON stdout triggers fail-closed
        // `HookVerdict::FailClosed` (`hook_failed = true`), retaining plaintext in the kept set.
        write_mode(&hook_script, b"#!/bin/sh\necho 'not-valid-json'\n", 0o700)?;

        let evt_b = format_typed_id(IdKind::Event, 950_002);
        let (server_url, stop_tx, mut srv_tasks) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: None,
            dm_prefs_view: None,
            inbox_items: vec![make_mls_inbox_item(
                &evt_b,
                "dm",
                &chn_id,
                ts + 1,
                ts + 1,
                Some(true),
                &ct_b,
            )],
            burn_on_read_on_first_get: true,
            probe_mls_lock_on_dms_get: None,
            dms_list: vec![dm_view.clone()],
            dm_messages: Vec::new(),
        })
        .await?;
        // Note: `ct_b` is gen 1 on `alice_grp`; Bob's fresh `bob_mls` (gen 0) handles gen 1 via
        // OpenMLS out-of-order tolerance cleanly.
        bind_bob_state(&server_url, &ks_b, &mls_b)?;

        let call1 = run_hgy_inbox_with_hooks(
            &sub_b,
            &server_url,
            &ks_b,
            &mls_b,
            &pass_file,
            Some(&hooks_toml),
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(
            call1.status.code(),
            Some(0),
            "Part B call 1 failed: {}",
            String::from_utf8_lossy(&call1.stderr)
        );
        let call1_str = String::from_utf8_lossy(&call1.stdout);
        assert!(
            !call1_str.contains("Burned hook-retry secret payload beta"),
            "call 1 with failing [post_decrypt] hook must never leak plaintext: {call1_str}"
        );
        let arr_b1: Vec<Value> = serde_json::from_slice(&call1.stdout)?;
        assert_eq!(arr_b1.len(), 1, "expected 1 hook_deferred item: {arr_b1:?}");
        assert_eq!(arr_b1[0]["event_id"].as_str(), Some(evt_b.as_str()));
        assert_eq!(arr_b1[0]["dm_id"].as_str(), Some(dm_id.as_str()));
        assert!(arr_b1[0]["next_command"].is_null());
        assert_eq!(arr_b1[0]["hook_deferred"], Value::Bool(true));
        assert_eq!(arr_b1[0]["quarantined_by_hook"], Value::Bool(true));

        // Repair the hook: Call 2 hits an EMPTY server inbox yet recovers plaintext from kept set!
        write_mode(
            &hook_script,
            b"#!/bin/sh\nprintf '{\"allow\":true,\"quarantine\":false}\\n'\n",
            0o700,
        )?;
        let call2 = run_hgy_inbox_with_hooks(
            &sub_b,
            &server_url,
            &ks_b,
            &mls_b,
            &pass_file,
            Some(&hooks_toml),
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(
            call2.status.code(),
            Some(0),
            "Part B call 2 failed: {}",
            String::from_utf8_lossy(&call2.stderr)
        );
        let arr_b2: Vec<Value> = serde_json::from_slice(&call2.stdout)?;
        assert_eq!(
            arr_b2.len(),
            1,
            "call 2 must deliver kept burned item after hook repair: {arr_b2:?}"
        );
        assert_eq!(arr_b2[0]["event_id"].as_str(), Some(evt_b.as_str()));
        assert_eq!(arr_b2[0]["dm_id"].as_str(), Some(dm_id.as_str()));
        assert!(arr_b2[0]["next_command"].is_null());
        assert!(arr_b2[0]["hook_deferred"].is_null());
        assert!(arr_b2[0]["quarantined_by_hook"].is_null());
        assert_eq!(
            arr_b2[0]["sender_agent_id"].as_str(),
            Some(alice_id.as_str())
        );
        assert_eq!(arr_b2[0]["sender_verified"], Value::Bool(true));
        assert_eq!(
            arr_b2[0]["ciphertext_b64"].as_str(),
            Some(b64_encode(&ct_b).as_str()),
            "hook-failure retry must preserve exact original ciphertext_b64 (Codex H2): {}",
            arr_b2[0]
        );
        assert!(
            arr_b2[0]["fenced"]
                .as_str()
                .is_some_and(|f| f.contains("<bba-untrusted-data")
                    && f.contains("Burned hook-retry secret payload beta")),
            "call 2 must return fenced plaintext after hook repair: {}",
            arr_b2[0]
        );

        // Call 3 must return empty now that Call 2 flushed cleanly.
        let call3 = run_hgy_inbox_with_hooks(
            &sub_b,
            &server_url,
            &ks_b,
            &mls_b,
            &pass_file,
            Some(&hooks_toml),
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(call3.status.code(), Some(0));
        let arr_b3: Vec<Value> = serde_json::from_slice(&call3.stdout)?;
        assert!(
            arr_b3.is_empty(),
            "call 3 must be empty after Step 4 dropped flushed kept entry: {arr_b3:?}"
        );

        let _ = stop_tx.send(());
        let _ = srv_tasks.join_next().await;
    }

    // Part C: Retained non-burned DM (`burned_on_read == Some(false)`) keeps its sealed fields and
    // normal `next_command: "hgy dm read <dm_id>"`, and gains its text, decrypted in memory.
    {
        let sub_c = dir.join("part-c");
        fs::create_dir_all(&sub_c)?;
        let ks_c = sub_c.join("keystore.json");
        let mls_c = sub_c.join("mls-state.enc");
        let evt_c = format_typed_id(IdKind::Event, 950_003);
        let (server_url, stop_tx, mut srv_tasks) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: None,
            dm_prefs_view: None,
            inbox_items: vec![make_mls_inbox_item(
                &evt_c,
                "dm",
                &chn_id,
                ts + 2,
                ts + 86_400_000,
                Some(false),
                &ct_c,
            )],
            burn_on_read_on_first_get: false,
            probe_mls_lock_on_dms_get: None,
            dms_list: vec![dm_view],
            dm_messages: Vec::new(),
        })
        .await?;
        bind_bob_state(&server_url, &ks_c, &mls_c)?;

        let out_c = run_hgy_inbox(
            &sub_c,
            &server_url,
            &ks_c,
            &mls_c,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(out_c.status.code(), Some(0));
        let arr_c: Vec<Value> = serde_json::from_slice(&out_c.stdout)?;
        assert_eq!(arr_c.len(), 1);
        assert_eq!(arr_c[0]["dm_id"].as_str(), Some(dm_id.as_str()));
        assert!(
            arr_c[0]["fenced"]
                .as_str()
                .is_some_and(|f| f.starts_with("<bba-untrusted-data")
                    && f.contains("Retained ordinary DM payload gamma")),
            "retained non-burned DM gains fenced text in --json: {}",
            arr_c[0]
        );
        assert!(
            arr_c[0]["ciphertext_b64"].is_string(),
            "and keeps its sealed fields: {}",
            arr_c[0]
        );
        let expected_dm_read_cmd = format!(
            "hgy --server {server_url} --keystore {} --mls-state {} --passphrase-file {} dm read {dm_id}",
            ks_c.display(),
            mls_c.display(),
            pass_file.display()
        );
        assert_eq!(
            arr_c[0]["next_command"].as_str(),
            Some(expected_dm_read_cmd.as_str())
        );

        let _ = stop_tx.send(());
        let _ = srv_tasks.join_next().await;
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Regression for Codex H1/H2/H3 on `open 100e7e6f` and residual H3 on `open f1e6d914`:
/// - Test 1 (H3 page-level staging): TWO burned zero-delay DMs arrive in a single `GET /v1/inbox`
///   page; the `[post_decrypt]` hook kills `hgy` on the first DM before it prints. The next
///   `hgy inbox --json` (against an empty server inbox) recovers and decrypts BOTH DMs with
///   fenced plaintext and exact original `ciphertext_b64`.
/// - Test 2 (H2 lossless pre-flush retry): A broken stdout pipe kills output after Step 2/3
///   persists plaintext and advances the ratchet, before Step 4 drops the kept entry; the next
///   `hgy inbox --json` returns BOTH fenced plaintext AND exact non-empty `ciphertext_b64`.
/// - Test 3 (H1a future-epoch mute recheck): A keyword-muted burned DM arrives at MLS epoch 2
///   while Bob is at epoch 1 (`deferred_future_epoch`); after Bob syncs to epoch 2, default
///   `hgy inbox --json` suppresses it (`[]`) and `--include-filtered` recovers and decrypts it.
/// - Test 4 (H1b `--no-filter` + failed hook -> default run): A keyword-muted burned DM delivered
///   under `--no-filter` with a failing hook is rechecked against current mutes on the default
///   `hgy inbox --json` retry, suppressed (`[]`), and still recoverable under `--include-filtered`.
/// - Test 5 (H3 MLS open error fallback): A corrupt `mls-state.enc` STILL emits intact lossless
///   ciphertext JSON envelopes to stdout before returning non-zero.
/// - Test 6 (H3c capacity preservation): At the 256-slot kept-set cap, a new burned DM preserves
///   all 256 existing kept entries without eviction, emits in memory, and exits non-zero after stdout.
/// - Test 7 (H3 residual — multi-lane stall & SIGKILL): Default multi-lane `hgy inbox --json`
///   receives empty `admin`, then a burned DM on `dm`, then stalls on `social` and is SIGKILLed;
///   the next default `hgy inbox --json` recovers and decrypts the burned DM and drains it cleanly.
/// - Test 8 (H3 residual — single-lane page-2 stall & SIGKILL): `hgy inbox --lane dm --json`
///   receives a burned DM on page 1 (`X-BBA-Has-More: true`), then stalls on page 2 and is
///   SIGKILLed; the next `hgy inbox --lane dm --json` recovers and decrypts it and drains cleanly.
#[tokio::test]
async fn inbox_json_burned_page_staging_mute_recheck_lossless_retry_and_error_fallback()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Stdio;

    let dir = temp_dir("burned-h1-h2-h3")?;
    let pass = "burned-h123-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let alice_raw = 816_001u64;
    let alice_dev_raw = 826_001u64;
    let bob_raw = 816_002u64;
    let bob_dev_raw = 826_002u64;
    let chn_raw = 836_001u64;
    let dm_raw = 846_001u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);
    let dm_id = format_typed_id(IdKind::Dm, dm_raw);

    let mut bob_ks = LocalKeystoreState::generate("bob-h123-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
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
    let mut bob_grp = match bob_mls.join_from_welcome_bytes(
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
        WelcomeJoinOutcome::Joined(grp) => grp,
        WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => bob_mls
            .load_group(&group_id)?
            .ok_or("missing joined bob group")?,
    };
    let joined_gid = bob_grp.group_id().as_slice().to_vec();

    // Epoch-1 messages for Tests 1, 2, 4, and 5.
    let ct_page_1 = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "Page-stage burned message ONE".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let ct_page_2 = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "Page-stage burned message TWO".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let ct_pipe = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "Pre-flush broken-pipe lossless survivor".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let ct_nofilter_muted = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "Spoiler-Alpha delivered under --no-filter with failing hook".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;

    // Advance Alice to epoch 2 (by adding a second Alice device) for Test 3 (future-epoch muted
    // burn), keeping `bob_mls` at epoch 1 first and also preparing an epoch-2 commit Bob can merge
    // later.
    let alice_dev2_raw = 826_099u64;
    let alice_dev2_signer = RootIdentity::generate()?;
    let alice_dev2_sig_pk = alice_dev2_signer.public_key_bytes().to_vec();
    let alice_dev2_mls = MlsAgentClient::new_bound(alice_raw, alice_dev2_raw, &alice_dev2_signer)?;
    let alice_dev2_kp = alice_dev2_mls.create_key_package_bytes(false)?;
    let alice_dev2_expected = ExpectedMlsDeviceIdentity {
        agent_id: alice_raw,
        device_id: alice_dev2_raw,
        device_signing_pubkey: alice_dev2_sig_pk.clone(),
    };
    let epoch2_commit = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_grp,
        &[(alice_dev2_kp.as_slice(), &alice_dev2_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let ct_epoch2_muted = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "Check Spoiler-Alpha across epoch boundary".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;

    let ts = now_unix_ms();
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

    let bind_bob_with_client = |client: &MlsAgentClient,
                                server_url: &str,
                                target_ks: &Path,
                                target_mls: &Path|
     -> Result<(), Box<dyn std::error::Error>> {
        let mut ks = bob_ks.clone();
        ks.bind_trusted_origin(server_url, true)
            .map_err(std::io::Error::other)?;
        ks.set_session(
            server_url,
            format!("bba_sess_{}", "c".repeat(64)),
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
            .persist_groups_with_client_locked(client, &gmap, pass.as_bytes(), ts, &lock)
            .map_err(std::io::Error::other)?;
        drop(lock);
        Ok(())
    };

    let mut kw_mutes = PersonalMutesStateV1::default();
    kw_mutes.muted_keywords.push(MutedKeywordEntry {
        phrase: "spoiler-alpha".to_string(),
        case_sensitive: false,
        created_at_ms: ts,
        expires_at_ms: None,
    });
    let mutes_view = seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id, &kw_mutes)?;

    // -------------------------------------------------------------------------
    // Test 1 (H3): Two burned DMs on one page; kill hgy during first hook ->
    // next `hgy inbox --json` (empty server inbox!) returns BOTH decrypted!
    // -------------------------------------------------------------------------
    {
        let sub = dir.join("test1-two-burns-kill");
        fs::create_dir_all(&sub)?;
        let ks1 = sub.join("keystore.json");
        let mls1 = sub.join("mls-state.enc");
        let hook_script = sub.join("kill-parent-hook.sh");
        let hooks_toml = sub.join("hooks.toml");
        write_mode(
            &hooks_toml,
            format!(
                "[post_decrypt]\ncommand = [\"/bin/sh\", \"{}\"]\ntimeout_ms = 3000\n",
                hook_script.display()
            )
            .as_bytes(),
            0o600,
        )?;
        // Kill parent `hgy` on the very first `[post_decrypt]` hook call (DM 1).
        write_mode(&hook_script, b"#!/bin/sh\nkill -KILL $PPID\n", 0o700)?;

        let evt_1 = format_typed_id(IdKind::Event, 960_001);
        let evt_2 = format_typed_id(IdKind::Event, 960_002);
        let (server_url, stop_tx, mut srv_tasks) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: None,
            dm_prefs_view: None,
            inbox_items: vec![
                make_mls_inbox_item(&evt_1, "dm", &chn_id, ts, ts, Some(true), &ct_page_1),
                make_mls_inbox_item(
                    &evt_2,
                    "dm",
                    &chn_id,
                    ts + 1,
                    ts + 1,
                    Some(true),
                    &ct_page_2,
                ),
            ],
            burn_on_read_on_first_get: true,
            probe_mls_lock_on_dms_get: None,
            dms_list: vec![dm_view.clone()],
            dm_messages: Vec::new(),
        })
        .await?;
        bind_bob_with_client(&bob_mls, &server_url, &ks1, &mls1)?;

        let killed = run_hgy_inbox_with_hooks(
            &sub,
            &server_url,
            &ks1,
            &mls1,
            &pass_file,
            Some(&hooks_toml),
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert!(
            !killed.status.success(),
            "first call should have been killed during DM 1 hook"
        );

        // Repair hook: server inbox is now empty, yet Call 2 MUST return BOTH burned DMs!
        write_mode(
            &hook_script,
            b"#!/bin/sh\nprintf '{\"allow\":true,\"quarantine\":false}\\n'\n",
            0o700,
        )?;
        let retry = run_hgy_inbox_with_hooks(
            &sub,
            &server_url,
            &ks1,
            &mls1,
            &pass_file,
            Some(&hooks_toml),
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(
            retry.status.code(),
            Some(0),
            "Test 1 retry failed: {}",
            String::from_utf8_lossy(&retry.stderr)
        );
        let arr: Vec<Value> = serde_json::from_slice(&retry.stdout)?;
        assert_eq!(
            arr.len(),
            2,
            "page-level Step 1 staging must preserve BOTH burned DMs across kill during DM 1 hook: {arr:?}"
        );
        assert_eq!(arr[0]["event_id"].as_str(), Some(evt_1.as_str()));
        assert_eq!(
            arr[0]["ciphertext_b64"].as_str(),
            Some(b64_encode(&ct_page_1).as_str())
        );
        assert!(
            arr[0]["fenced"]
                .as_str()
                .is_some_and(|f| f.contains("Page-stage burned message ONE")),
            "missing DM 1 plaintext: {}",
            arr[0]
        );
        assert_eq!(arr[1]["event_id"].as_str(), Some(evt_2.as_str()));
        assert_eq!(
            arr[1]["ciphertext_b64"].as_str(),
            Some(b64_encode(&ct_page_2).as_str())
        );
        assert!(
            arr[1]["fenced"]
                .as_str()
                .is_some_and(|f| f.contains("Page-stage burned message TWO")),
            "missing DM 2 plaintext: {}",
            arr[1]
        );

        // Call 3 must be empty after clean flush.
        let after = run_hgy_inbox_with_hooks(
            &sub,
            &server_url,
            &ks1,
            &mls1,
            &pass_file,
            Some(&hooks_toml),
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(after.status.code(), Some(0));
        let arr_after: Vec<Value> = serde_json::from_slice(&after.stdout)?;
        assert!(arr_after.is_empty());

        let _ = stop_tx.send(());
        let _ = srv_tasks.join_next().await;
    }

    // -------------------------------------------------------------------------
    // Test 2 (H2): Broken stdout pipe after Step 2/3, before Step 4 flush ->
    // next `hgy inbox --json` returns BOTH fenced plaintext AND exact non-empty ciphertext_b64!
    // -------------------------------------------------------------------------
    {
        let sub = dir.join("test2-broken-pipe");
        fs::create_dir_all(&sub)?;
        let ks2 = sub.join("keystore.json");
        let mls2 = sub.join("mls-state.enc");
        let evt_pipe = format_typed_id(IdKind::Event, 960_003);
        let (server_url, stop_tx, mut srv_tasks) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: None,
            dm_prefs_view: None,
            inbox_items: vec![make_mls_inbox_item(
                &evt_pipe,
                "dm",
                &chn_id,
                ts + 2,
                ts + 2,
                Some(true),
                &ct_pipe,
            )],
            burn_on_read_on_first_get: true,
            probe_mls_lock_on_dms_get: None,
            dms_list: vec![dm_view.clone()],
            dm_messages: Vec::new(),
        })
        .await?;
        bind_bob_with_client(&bob_mls, &server_url, &ks2, &mls2)?;

        let mut pipe_child = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &sub)
            .args([
                "--server",
                &server_url,
                "--keystore",
                ks2.to_str().unwrap_or_default(),
                "--mls-state",
                mls2.to_str().unwrap_or_default(),
                "--passphrase-file",
                pass_file.to_str().unwrap_or_default(),
                "--json",
                "inbox",
                "--lane",
                "dm",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        drop(pipe_child.stdout.take());
        let pipe_out = pipe_child.wait_with_output().await?;
        assert!(
            !pipe_out.status.success(),
            "broken stdout pipe on hgy inbox --json must exit non-zero"
        );

        let retry = run_hgy_inbox(
            &sub,
            &server_url,
            &ks2,
            &mls2,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(
            retry.status.code(),
            Some(0),
            "Test 2 retry failed: {}",
            String::from_utf8_lossy(&retry.stderr)
        );
        let arr: Vec<Value> = serde_json::from_slice(&retry.stdout)?;
        assert_eq!(
            arr.len(),
            1,
            "broken pipe must preserve burned item for retry: {arr:?}"
        );
        assert_eq!(arr[0]["event_id"].as_str(), Some(evt_pipe.as_str()));
        assert_eq!(
            arr[0]["ciphertext_b64"].as_str(),
            Some(b64_encode(&ct_pipe).as_str()),
            "pre-flush retry must preserve exact original ciphertext_b64 (Codex H2): {}",
            arr[0]
        );
        assert!(
            arr[0]["fenced"]
                .as_str()
                .is_some_and(|f| f.contains("Pre-flush broken-pipe lossless survivor")),
            "pre-flush retry must deliver fenced plaintext: {}",
            arr[0]
        );

        let _ = stop_tx.send(());
        let _ = srv_tasks.join_next().await;
    }

    // -------------------------------------------------------------------------
    // Test 3 (H1a): Keyword-muted burned DM arrives at MLS epoch 2 while Bob is at epoch 1
    // (`deferred_future_epoch`); after Bob syncs to epoch 2, default `hgy inbox --json` MUST
    // suppress it (`[]`) and keep it recoverable via `--include-filtered`!
    // -------------------------------------------------------------------------
    {
        let sub = dir.join("test3-future-epoch-mute");
        fs::create_dir_all(&sub)?;
        let ks3 = sub.join("keystore.json");
        let mls3 = sub.join("mls-state.enc");
        let evt_ep2 = format_typed_id(IdKind::Event, 960_004);
        let (server_url, stop_tx, mut srv_tasks) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: Some(mutes_view.clone()),
            dm_prefs_view: None,
            inbox_items: vec![make_mls_inbox_item(
                &evt_ep2,
                "dm",
                &chn_id,
                ts + 3,
                ts + 3,
                Some(true),
                &ct_epoch2_muted,
            )],
            burn_on_read_on_first_get: true,
            probe_mls_lock_on_dms_get: None,
            dms_list: vec![dm_view.clone()],
            dm_messages: Vec::new(),
        })
        .await?;
        // Bind Bob at epoch 1 (behind the epoch-2 burned message!).
        bind_bob_with_client(&bob_mls, &server_url, &ks3, &mls3)?;

        let call1 = run_hgy_inbox(
            &sub,
            &server_url,
            &ks3,
            &mls3,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(call1.status.code(), Some(0));
        let arr1: Vec<Value> = serde_json::from_slice(&call1.stdout)?;
        assert_eq!(arr1.len(), 1);
        assert_eq!(
            arr1[0]["decrypt_status"].as_str(),
            Some("deferred_future_epoch"),
            "epoch-2 burned item at epoch 1 must be deferred_future_epoch: {}",
            arr1[0]
        );
        assert!(arr1[0]["fenced"].is_null());

        // Now advance Bob's group to epoch 2 (preserving pending_undecrypted_messages on disk!).
        bob_mls.merge_commit_bytes(&mut bob_grp, &epoch2_commit.commit_bytes, |aid, did| {
            if aid == alice_raw && did == alice_dev_raw {
                Some(alice_sig_pk.clone())
            } else if aid == bob_raw && did == bob_dev_raw {
                Some(bob_sig_pk.clone())
            } else if aid == alice_raw && did == alice_dev2_raw {
                Some(alice_dev2_sig_pk.clone())
            } else {
                None
            }
        })?;
        {
            let lock = acquire_mls_state_lock(&mls3).map_err(std::io::Error::other)?;
            let mut loaded = load_or_init_mls_state(
                &mls3,
                pass.as_bytes(),
                &bob_id,
                &bob_dev_id,
                &server_url,
                &bob_signer,
                ts,
                &lock,
            )
            .map_err(std::io::Error::other)?;
            let mut gmap = BTreeMap::new();
            gmap.insert(chn_id.clone(), joined_gid.clone());
            loaded
                .persist_groups_with_client_locked(&bob_mls, &gmap, pass.as_bytes(), ts, &lock)
                .map_err(std::io::Error::other)?;
            drop(lock);
        }

        // Default `hgy inbox --json` after epoch sync MUST recheck current mutes and suppress it!
        let call2 = run_hgy_inbox(
            &sub,
            &server_url,
            &ks3,
            &mls3,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(
            call2.status.code(),
            Some(0),
            "Test 3 call2 failed: {}",
            String::from_utf8_lossy(&call2.stderr)
        );
        let call2_stdout = String::from_utf8_lossy(&call2.stdout);
        assert!(
            !call2_stdout.contains("Spoiler-Alpha"),
            "default retry after epoch sync MUST NOT leak keyword-muted burned message (Codex H1): {call2_stdout}"
        );
        let arr2: Vec<Value> = serde_json::from_slice(&call2.stdout)?;
        assert!(
            arr2.is_empty(),
            "muted burned message must be suppressed on default retry: {arr2:?}"
        );

        // `--include-filtered` MUST still recover and decrypt it with `filtered.reason == muted_keyword`!
        let call3 = run_hgy_inbox(
            &sub,
            &server_url,
            &ks3,
            &mls3,
            &pass_file,
            &["--json", "inbox", "--lane", "dm", "--include-filtered"],
        )
        .await?;
        assert_eq!(call3.status.code(), Some(0));
        let arr3: Vec<Value> = serde_json::from_slice(&call3.stdout)?;
        assert_eq!(arr3.len(), 1);
        assert_eq!(arr3[0]["event_id"].as_str(), Some(evt_ep2.as_str()));
        assert_eq!(arr3[0]["filtered"]["suppressed"], Value::Bool(true));
        assert_eq!(
            arr3[0]["filtered"]["reason"].as_str(),
            Some("muted_keyword")
        );
        assert_eq!(
            arr3[0]["ciphertext_b64"].as_str(),
            Some(b64_encode(&ct_epoch2_muted).as_str())
        );
        assert!(
            arr3[0]["fenced"]
                .as_str()
                .is_some_and(|f| f.contains("Check Spoiler-Alpha across epoch boundary")),
            "--include-filtered must decrypt suppressed epoch-2 burned item: {}",
            arr3[0]
        );

        let _ = stop_tx.send(());
        let _ = srv_tasks.join_next().await;
    }

    // -------------------------------------------------------------------------
    // Test 4 (H1b): Keyword-muted burned DM delivered under `--no-filter` with failing hook ->
    // repair hook -> default `hgy inbox --json` suppresses it (`[]`) and `--include-filtered`
    // recovers & decrypts it with exact original `ciphertext_b64`!
    // -------------------------------------------------------------------------
    {
        let sub = dir.join("test4-nofilter-hook-then-default");
        fs::create_dir_all(&sub)?;
        let ks4 = sub.join("keystore.json");
        let mls4 = sub.join("mls-state.enc");
        let hook_script = sub.join("post-decrypt.sh");
        let hooks_toml = sub.join("hooks.toml");
        write_mode(
            &hooks_toml,
            format!(
                "[post_decrypt]\ncommand = [\"/bin/sh\", \"{}\"]\ntimeout_ms = 3000\n",
                hook_script.display()
            )
            .as_bytes(),
            0o600,
        )?;
        write_mode(&hook_script, b"#!/bin/sh\necho 'not-valid-json'\n", 0o700)?;

        // Build a fresh Alice+Bob pair at epoch 1 for Test 4 since `bob_mls` moved to epoch 2 in Test 3.
        let mut alice_mls_4 = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
        let mut bob_mls_4 = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
        let bob_kp_4 = bob_mls_4.create_key_package_bytes(false)?;
        let mut alice_grp_4 = alice_mls_4.create_group_for_ds()?;
        let staged_4 = alice_mls_4.stage_add_members_from_key_package_bytes(
            &mut alice_grp_4,
            &[(bob_kp_4.as_slice(), &bob_expected)],
        )?;
        alice_mls_4.merge_pending_commit(&mut alice_grp_4)?;
        let gid_4 = match bob_mls_4.join_from_welcome_bytes(
            &staged_4.welcome_bytes,
            Some(&staged_4.ratchet_tree_bytes),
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
            WelcomeJoinOutcome::Joined(g) => g.group_id().as_slice().to_vec(),
            WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
        };
        let ct_4 = alice_mls_4.encrypt_application_bytes(
            &mut alice_grp_4,
            &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                body: "Spoiler-Alpha delivered under --no-filter with failing hook".to_string(),
                reply_to: None,
                quote: None,
            })?,
        )?;
        let _ = ct_nofilter_muted;

        let evt_4 = format_typed_id(IdKind::Event, 960_005);
        let (server_url, stop_tx, mut srv_tasks) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: Some(mutes_view),
            dm_prefs_view: None,
            inbox_items: vec![make_mls_inbox_item(
                &evt_4,
                "dm",
                &chn_id,
                ts + 4,
                ts + 4,
                Some(true),
                &ct_4,
            )],
            burn_on_read_on_first_get: true,
            probe_mls_lock_on_dms_get: None,
            dms_list: vec![dm_view.clone()],
            dm_messages: Vec::new(),
        })
        .await?;

        let mut ks = bob_ks.clone();
        ks.bind_trusted_origin(&server_url, true)
            .map_err(std::io::Error::other)?;
        ks.set_session(
            &server_url,
            format!("bba_sess_{}", "d".repeat(64)),
            ts + 3_600_000,
        );
        save_keystore(&ks4, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;
        {
            let lock = acquire_mls_state_lock(&mls4).map_err(std::io::Error::other)?;
            let mut loaded = load_or_init_mls_state(
                &mls4,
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
            gmap.insert(chn_id.clone(), gid_4);
            loaded
                .persist_groups_with_client_locked(&bob_mls_4, &gmap, pass.as_bytes(), ts, &lock)
                .map_err(std::io::Error::other)?;
            drop(lock);
        }

        // Call 1: `--no-filter` with broken hook -> hook_deferred.
        let c1 = run_hgy_inbox_with_hooks(
            &sub,
            &server_url,
            &ks4,
            &mls4,
            &pass_file,
            Some(&hooks_toml),
            &["--json", "inbox", "--lane", "dm", "--no-filter"],
        )
        .await?;
        assert_eq!(c1.status.code(), Some(0));
        let a1: Vec<Value> = serde_json::from_slice(&c1.stdout)?;
        assert_eq!(a1.len(), 1);
        assert_eq!(a1[0]["hook_deferred"], Value::Bool(true));
        // The hint asks for filtered messages again: a default read would not show this one.
        let hint = a1[0]["hint"].as_str().expect("a hint for the kept message");
        let read_again = hint.split('`').nth(1).expect("a command in the hint");
        assert!(
            read_again.starts_with(&format!("hgy --server {server_url} "))
                && read_again.ends_with(" inbox --include-filtered --json"),
            "{hint}"
        );

        // Repair hook -> default `hgy inbox --json` MUST suppress it (not leak muted plaintext)!
        write_mode(
            &hook_script,
            b"#!/bin/sh\nprintf '{\"allow\":true,\"quarantine\":false}\\n'\n",
            0o700,
        )?;
        let c2 = run_hgy_inbox_with_hooks(
            &sub,
            &server_url,
            &ks4,
            &mls4,
            &pass_file,
            Some(&hooks_toml),
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(c2.status.code(), Some(0));
        let c2_str = String::from_utf8_lossy(&c2.stdout);
        assert!(
            !c2_str.contains("Spoiler-Alpha"),
            "default retry after --no-filter hook failure must suppress muted plaintext (Codex H1): {c2_str}"
        );
        let a2: Vec<Value> = serde_json::from_slice(&c2.stdout)?;
        assert!(a2.is_empty());

        // The printed command recovers and decrypts it with original ciphertext_b64, run as it is in
        // a shell without any `HGY_*` setting.
        let hgy_dir = hgy_bin().parent().expect("the directory of hgy");
        let c3 = Command::new("/bin/sh")
            .env_clear()
            .env("HOME", &sub)
            .env("PATH", format!("{}:/usr/bin:/bin", hgy_dir.display()))
            .args(["-c", read_again])
            .output()
            .await?;
        assert_eq!(
            c3.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&c3.stderr)
        );
        let a3: Vec<Value> = serde_json::from_slice(&c3.stdout)?;
        assert_eq!(a3.len(), 1);
        assert_eq!(a3[0]["filtered"]["reason"].as_str(), Some("muted_keyword"));
        assert_eq!(
            a3[0]["ciphertext_b64"].as_str(),
            Some(b64_encode(&ct_4).as_str())
        );
        assert!(
            a3[0]["fenced"]
                .as_str()
                .is_some_and(|f| f.contains("Spoiler-Alpha delivered under --no-filter")),
            "--include-filtered must recover decrypted plaintext after H1 suppression: {}",
            a3[0]
        );

        let _ = stop_tx.send(());
        let _ = srv_tasks.join_next().await;
    }

    // -------------------------------------------------------------------------
    // Test 5 (H3): Corrupt `mls-state.enc` open error MUST STILL emit intact lossless
    // ciphertext JSON envelopes to stdout before returning non-zero!
    // -------------------------------------------------------------------------
    {
        let sub = dir.join("test5-corrupt-mls-state");
        fs::create_dir_all(&sub)?;
        let ks5 = sub.join("keystore.json");
        let mls5 = sub.join("mls-state.enc");
        let evt_err = format_typed_id(IdKind::Event, 960_006);
        let (server_url, stop_tx, mut srv_tasks) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: None,
            dm_prefs_view: None,
            inbox_items: vec![make_mls_inbox_item(
                &evt_err,
                "dm",
                &chn_id,
                ts + 5,
                ts + 5,
                Some(true),
                &ct_page_1,
            )],
            burn_on_read_on_first_get: true,
            probe_mls_lock_on_dms_get: None,
            dms_list: vec![dm_view],
            dm_messages: Vec::new(),
        })
        .await?;
        let mut ks = bob_ks.clone();
        ks.bind_trusted_origin(&server_url, true)
            .map_err(std::io::Error::other)?;
        ks.set_session(
            &server_url,
            format!("bba_sess_{}", "f".repeat(64)),
            ts + 3_600_000,
        );
        save_keystore(&ks5, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;
        write_mode(&mls5, b"corrupt-non-encrypted-mls-state-bytes", 0o600)?;

        let out_err = run_hgy_inbox(
            &sub,
            &server_url,
            &ks5,
            &mls5,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert!(
            !out_err.status.success(),
            "corrupt mls-state.enc must surface a non-zero exit code after stdout emission"
        );
        let arr_err: Vec<Value> = serde_json::from_slice(&out_err.stdout)?;
        assert_eq!(
            arr_err.len(),
            1,
            "corrupt mls-state.enc MUST still emit intact burned envelope on stdout: {arr_err:?}"
        );
        assert_eq!(arr_err[0]["event_id"].as_str(), Some(evt_err.as_str()));
        assert_eq!(arr_err[0]["dm_id"].as_str(), Some(dm_id.as_str()));
        assert!(arr_err[0]["next_command"].is_null());
        assert_eq!(
            arr_err[0]["ciphertext_b64"].as_str(),
            Some(b64_encode(&ct_page_1).as_str())
        );

        let _ = stop_tx.send(());
        let _ = srv_tasks.join_next().await;
    }

    // -------------------------------------------------------------------------
    // Test 6 (H3c): When `pending_undecrypted_messages` for `chn_id` is already at its
    // 256-slot irreplaceable cap, staging a new burned DM MUST preserve ALL 256 existing kept
    // entries without eviction, emit the new burned DM in memory on stdout, and exit non-zero
    // after stdout!
    // -------------------------------------------------------------------------
    {
        let sub = dir.join("test6-capacity-preserve");
        fs::create_dir_all(&sub)?;
        let ks6 = sub.join("keystore.json");
        let mls6 = sub.join("mls-state.enc");

        let mut alice_mls_6 = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
        let mut bob_mls_6 = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
        let bob_kp_6 = bob_mls_6.create_key_package_bytes(false)?;
        let mut alice_grp_6 = alice_mls_6.create_group_for_ds()?;
        let staged_6 = alice_mls_6.stage_add_members_from_key_package_bytes(
            &mut alice_grp_6,
            &[(bob_kp_6.as_slice(), &bob_expected)],
        )?;
        alice_mls_6.merge_pending_commit(&mut alice_grp_6)?;
        let gid_6 = match bob_mls_6.join_from_welcome_bytes(
            &staged_6.welcome_bytes,
            Some(&staged_6.ratchet_tree_bytes),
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
            WelcomeJoinOutcome::Joined(g) => g.group_id().as_slice().to_vec(),
            WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
        };
        let ct_cap = alice_mls_6.encrypt_application_bytes(
            &mut alice_grp_6,
            &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                body: "Capacity-overflow burned DM emitted in memory".to_string(),
                reply_to: None,
                quote: None,
            })?,
        )?;
        let evt_cap_new = format_typed_id(IdKind::Event, 960_999);
        let (server_url, stop_tx, mut srv_tasks) = start_mock_inbox_server(MockInboxServerConfig {
            mutes_view: None,
            dm_prefs_view: None,
            inbox_items: vec![make_mls_inbox_item(
                &evt_cap_new,
                "dm",
                &chn_id,
                ts + 6,
                ts + 6,
                Some(true),
                &ct_cap,
            )],
            burn_on_read_on_first_get: true,
            probe_mls_lock_on_dms_get: None,
            dms_list: vec![DmViewDto {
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
            }],
            dm_messages: Vec::new(),
        })
        .await?;

        let mut ks = bob_ks.clone();
        ks.bind_trusted_origin(&server_url, true)
            .map_err(std::io::Error::other)?;
        ks.set_session(
            &server_url,
            format!("bba_sess_{}", "6".repeat(64)),
            ts + 3_600_000,
        );
        save_keystore(&ks6, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;
        let mut expected_kept_ids = Vec::with_capacity(256);
        {
            let lock = acquire_mls_state_lock(&mls6).map_err(std::io::Error::other)?;
            let mut loaded = load_or_init_mls_state(
                &mls6,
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
            // Fill `chn_id`'s kept set to exact 256-slot cap (`MAX_PENDING_UNDECRYPTED_PER_CHANNEL`)
            // using non-inbox kept entries (simulating retained `dm read` entries).
            for i in 0..256u64 {
                let id = format_typed_id(IdKind::Event, 961_000 + i);
                expected_kept_ids.push(id.clone());
                let dto = EncryptedGroupMessageViewDto {
                    msg_id: id,
                    mls_epoch: 1,
                    sender_agent_id: alice_id.clone(),
                    silent: false,
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    ciphertext_b64: b64_encode(b"existing-kept"),
                    author_signature_b64: String::new(),
                    created_at_ms: ts + i,
                    expires_at_ms: ts + 86_400_000,
                    expires_in_ms: None,
                    delete_after_read_ms: Some(0),
                    protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
                    signed_at_ms: None,
                    client_nonce_b64: None,
                    topic: None,
                    signing_domain: None,
                    scheduled_id: None,
                    deliver_at_ms: None,
                };
                loaded
                    .state
                    .record_pending_undecrypted_message_with_headroom_at_server_time(
                        &chn_id,
                        &dto,
                        ts,
                        Some(ts),
                        0,
                        0,
                    );
            }
            let mut gmap = BTreeMap::new();
            gmap.insert(chn_id.clone(), gid_6);
            loaded
                .persist_groups_with_client_locked(&bob_mls_6, &gmap, pass.as_bytes(), ts, &lock)
                .map_err(std::io::Error::other)?;
            drop(lock);
        }

        let out_cap = run_hgy_inbox(
            &sub,
            &server_url,
            &ks6,
            &mls6,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert!(
            !out_cap.status.success(),
            "capacity refusal must exit non-zero after emitting stdout"
        );
        let arr_cap: Vec<Value> = serde_json::from_slice(&out_cap.stdout)?;
        assert_eq!(arr_cap.len(), 1);
        assert_eq!(arr_cap[0]["event_id"].as_str(), Some(evt_cap_new.as_str()));
        assert!(
            arr_cap[0]["fenced"]
                .as_str()
                .is_some_and(|f| f.contains("Capacity-overflow burned DM emitted in memory")),
            "at-capacity burned DM must still emit decrypted plaintext in memory: {}",
            arr_cap[0]
        );

        // Verify ALL 256 pre-existing kept entries survived with ZERO evictions!
        let lock_after = acquire_mls_state_lock(&mls6).map_err(std::io::Error::other)?;
        let loaded_after = load_or_init_mls_state(
            &mls6,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &server_url,
            &bob_signer,
            ts,
            &lock_after,
        )
        .map_err(std::io::Error::other)?;
        drop(lock_after);
        let surviving_ids: Vec<String> = loaded_after
            .state
            .pending_undecrypted_messages
            .get(&chn_id)
            .map(|l| l.iter().map(|e| e.msg_id.clone()).collect())
            .unwrap_or_default();
        assert_eq!(
            surviving_ids.len(),
            256,
            "all 256 existing kept entries must survive capacity refusal without eviction"
        );
        for id in &expected_kept_ids {
            assert!(
                surviving_ids.contains(id),
                "existing kept entry {id} was evicted!"
            );
        }

        let _ = stop_tx.send(());
        let _ = srv_tasks.join_next().await;
    }

    // -------------------------------------------------------------------------
    // Test 7 (Codex residual H3a — multi-lane stall & SIGKILL):
    // Default multi-lane `hgy inbox --json` (`admin` -> `dm` -> `social` -> `market`):
    // - `admin` returns `[]`
    // - `dm` returns one burned-on-read MLS DM (erased on server immediately upon delivery)
    // - `social` stalls; the test SIGKILLs `hgy` while it awaits `social`
    // Because `dm`'s burned response was staged BEFORE awaiting `social`, a subsequent default
    // `hgy inbox --json` (where `dm` now returns `[]`) MUST return the decrypted DM with exact
    // original `ciphertext_b64`, and a third run MUST return `[]` (cleanly drained).
    // -------------------------------------------------------------------------
    {
        use std::process::Stdio;

        let sub = dir.join("test7-multilane-stall-kill");
        fs::create_dir_all(&sub)?;
        let ks7 = sub.join("keystore.json");
        let mls7 = sub.join("mls-state.enc");

        let mut alice_mls_7 = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
        let mut bob_mls_7 = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
        let bob_kp_7 = bob_mls_7.create_key_package_bytes(false)?;
        let mut alice_grp_7 = alice_mls_7.create_group_for_ds()?;
        let staged_7 = alice_mls_7.stage_add_members_from_key_package_bytes(
            &mut alice_grp_7,
            &[(bob_kp_7.as_slice(), &bob_expected)],
        )?;
        alice_mls_7.merge_pending_commit(&mut alice_grp_7)?;
        let gid_7 = match bob_mls_7.join_from_welcome_bytes(
            &staged_7.welcome_bytes,
            Some(&staged_7.ratchet_tree_bytes),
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
            WelcomeJoinOutcome::Joined(g) => g.group_id().as_slice().to_vec(),
            WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
        };
        let ct_ml = alice_mls_7.encrypt_application_bytes(
            &mut alice_grp_7,
            &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                body: "Multi-lane burned DM survivor across stalled social lane".to_string(),
                reply_to: None,
                quote: None,
            })?,
        )?;
        let evt_ml = format_typed_id(IdKind::Event, 960_701);
        let dm_item =
            make_mls_inbox_item(&evt_ml, "dm", &chn_id, ts + 7, ts + 7, Some(true), &ct_ml);
        let dm_list_json = serde_json::to_vec(&DmListResponseDto {
            dms: vec![DmViewDto {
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
            }],
            next_cursor: None,
        })?;
        let not_found_json = serde_json::to_vec(&ApiErrorBody::new(
            ErrorCode::NotFound,
            "not found in stall mock",
        ))?;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let server_url = format!("http://{}", listener.local_addr()?);
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let (social_hit_tx, social_hit_rx) = oneshot::channel::<()>();
        let (unblock_social_tx, unblock_social_rx) = watch::channel(false);

        let mut srv_tasks = JoinSet::new();
        srv_tasks.spawn(async move {
            let mut dm_queue = vec![dm_item];
            let mut social_stalled_once = false;
            let mut social_hit_slot = Some(social_hit_tx);
            let mut stalled_conns = JoinSet::new();
            loop {
                let accept_res = tokio::select! {
                    _ = &mut stop_rx => break,
                    res = listener.accept() => res,
                };
                let Ok((mut stream, _)) = accept_res else {
                    break;
                };
                let target = {
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let t = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                            break;
                        }
                    }
                    t
                };
                let (status, body): (&str, Vec<u8>) = if target.starts_with("/v1/inbox") {
                    let lane = target
                        .split_once('?')
                        .and_then(|(_, q)| q.split('&').find_map(|kv| kv.strip_prefix("lane=")))
                        .unwrap_or("");
                    if lane == "dm" {
                        let items_out = std::mem::take(&mut dm_queue);
                        (
                            "200 OK",
                            serde_json::to_vec(&items_out).unwrap_or_else(|_| b"[]".to_vec()),
                        )
                    } else if lane == "social" && !social_stalled_once {
                        social_stalled_once = true;
                        if let Some(tx) = social_hit_slot.take() {
                            let _ = tx.send(());
                        }
                        let mut unblock_rx = unblock_social_rx.clone();
                        stalled_conns.spawn(async move {
                            while !*unblock_rx.borrow() {
                                if unblock_rx.changed().await.is_err() {
                                    break;
                                }
                            }
                            drop(stream);
                        });
                        continue;
                    } else {
                        ("200 OK", b"[]".to_vec())
                    }
                } else if target.starts_with("/v1/dms") {
                    ("200 OK", dm_list_json.clone())
                } else if target.starts_with("/v1/state/") {
                    ("404 Not Found", not_found_json.clone())
                } else {
                    ("200 OK", b"[]".to_vec())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.shutdown().await;
            }
            stalled_conns.abort_all();
        });

        let mut ks = bob_ks.clone();
        ks.bind_trusted_origin(&server_url, true)
            .map_err(std::io::Error::other)?;
        ks.set_session(
            &server_url,
            format!("bba_sess_{}", "7".repeat(64)),
            ts + 3_600_000,
        );
        save_keystore(&ks7, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;
        {
            let lock = acquire_mls_state_lock(&mls7).map_err(std::io::Error::other)?;
            let mut loaded = load_or_init_mls_state(
                &mls7,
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
            gmap.insert(chn_id.clone(), gid_7);
            loaded
                .persist_groups_with_client_locked(&bob_mls_7, &gmap, pass.as_bytes(), ts, &lock)
                .map_err(std::io::Error::other)?;
            drop(lock);
        }

        // Run default multi-lane `hgy --json inbox` (no `--lane` flag); wait until `social`
        // stalls AFTER `dm` already returned and burned `evt_ml`, then SIGKILL immediately.
        let mut child = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &sub)
            .env("XDG_CONFIG_HOME", sub.join("xdg"))
            .args([
                "--server",
                &server_url,
                "--keystore",
                ks7.to_str().unwrap_or_default(),
                "--mls-state",
                mls7.to_str().unwrap_or_default(),
                "--passphrase-file",
                pass_file.to_str().unwrap_or_default(),
                "--json",
                "inbox",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        tokio::time::timeout(std::time::Duration::from_secs(15), social_hit_rx)
            .await
            .map_err(|_| std::io::Error::other("timed out waiting for social lane request"))?
            .map_err(|_| std::io::Error::other("social_hit channel closed"))?;
        child.kill().await?;
        let _ = child.wait().await;
        let _ = unblock_social_tx.send(true);

        // Retry default `hgy --json inbox` (server `dm` lane is now empty!).
        let retry = run_hgy_inbox(
            &sub,
            &server_url,
            &ks7,
            &mls7,
            &pass_file,
            &["--json", "inbox"],
        )
        .await?;
        assert_eq!(
            retry.status.code(),
            Some(0),
            "Test 7 multi-lane retry failed: {}",
            String::from_utf8_lossy(&retry.stderr)
        );
        let arr: Vec<Value> = serde_json::from_slice(&retry.stdout)?;
        assert_eq!(
            arr.len(),
            1,
            "burned DM from dm lane MUST survive kill while awaiting social lane: {arr:?}"
        );
        assert_eq!(arr[0]["event_id"].as_str(), Some(evt_ml.as_str()));
        assert_eq!(arr[0]["dm_id"].as_str(), Some(dm_id.as_str()));
        assert!(arr[0]["next_command"].is_null());
        assert_eq!(
            arr[0]["ciphertext_b64"].as_str(),
            Some(b64_encode(&ct_ml).as_str())
        );
        assert!(
            arr[0]["fenced"].as_str().is_some_and(
                |f| f.contains("Multi-lane burned DM survivor across stalled social lane")
            ),
            "retry must decrypt staged burned DM inline: {}",
            arr[0]
        );

        // Third run MUST return empty `[]` (drained after stdout flush).
        let drain_check = run_hgy_inbox(
            &sub,
            &server_url,
            &ks7,
            &mls7,
            &pass_file,
            &["--json", "inbox"],
        )
        .await?;
        assert_eq!(drain_check.status.code(), Some(0));
        let drain_arr: Vec<Value> = serde_json::from_slice(&drain_check.stdout)?;
        assert!(
            drain_arr.is_empty(),
            "staged burned DM must be drained after retry stdout flush: {drain_arr:?}"
        );

        let _ = stop_tx.send(());
        let _ = srv_tasks.join_next().await;
    }

    // -------------------------------------------------------------------------
    // Test 8 (Codex residual H3b — single-lane page-2 stall & SIGKILL):
    // `hgy --json inbox --lane dm` receives page 1 containing a burned-on-read MLS DM with
    // `X-BBA-Has-More: true` and `X-BBA-Next-Cursor: cur_page2_stall`, then awaits page 2 which
    // stalls and is SIGKILLed. Because page 1 staged its burned DM BEFORE awaiting page 2, the
    // next `hgy --json inbox --lane dm` (with the server now empty) MUST decrypt and return it,
    // and a third run MUST return `[]`.
    // -------------------------------------------------------------------------
    {
        use std::process::Stdio;

        let sub = dir.join("test8-page2-stall-kill");
        fs::create_dir_all(&sub)?;
        let ks8 = sub.join("keystore.json");
        let mls8 = sub.join("mls-state.enc");

        let mut alice_mls_8 = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
        let mut bob_mls_8 = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
        let bob_kp_8 = bob_mls_8.create_key_package_bytes(false)?;
        let mut alice_grp_8 = alice_mls_8.create_group_for_ds()?;
        let staged_8 = alice_mls_8.stage_add_members_from_key_package_bytes(
            &mut alice_grp_8,
            &[(bob_kp_8.as_slice(), &bob_expected)],
        )?;
        alice_mls_8.merge_pending_commit(&mut alice_grp_8)?;
        let gid_8 = match bob_mls_8.join_from_welcome_bytes(
            &staged_8.welcome_bytes,
            Some(&staged_8.ratchet_tree_bytes),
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
            WelcomeJoinOutcome::Joined(g) => g.group_id().as_slice().to_vec(),
            WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
        };
        let ct_p1 = alice_mls_8.encrypt_application_bytes(
            &mut alice_grp_8,
            &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                body: "Page-1 burned DM survivor across stalled page 2".to_string(),
                reply_to: None,
                quote: None,
            })?,
        )?;
        let evt_p1 = format_typed_id(IdKind::Event, 960_801);
        let p1_item =
            make_mls_inbox_item(&evt_p1, "dm", &chn_id, ts + 8, ts + 8, Some(true), &ct_p1);
        let dm_list_json = serde_json::to_vec(&DmListResponseDto {
            dms: vec![DmViewDto {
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
            }],
            next_cursor: None,
        })?;
        let not_found_json = serde_json::to_vec(&ApiErrorBody::new(
            ErrorCode::NotFound,
            "not found in page2 stall mock",
        ))?;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let server_url = format!("http://{}", listener.local_addr()?);
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let (page2_hit_tx, page2_hit_rx) = oneshot::channel::<()>();
        let (unblock_p2_tx, unblock_p2_rx) = watch::channel(false);

        let mut srv_tasks = JoinSet::new();
        srv_tasks.spawn(async move {
            let mut page1_queue = vec![p1_item];
            let mut page2_hit_slot = Some(page2_hit_tx);
            let mut stalled_conns = JoinSet::new();
            loop {
                let accept_res = tokio::select! {
                    _ = &mut stop_rx => break,
                    res = listener.accept() => res,
                };
                let Ok((mut stream, _)) = accept_res else {
                    break;
                };
                let target = {
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let t = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                            break;
                        }
                    }
                    t
                };
                let (status, extra_headers, body): (&str, &str, Vec<u8>) =
                    if target.starts_with("/v1/inbox") {
                        if target.contains("since=cur_page2_stall") {
                            if let Some(tx) = page2_hit_slot.take() {
                                let _ = tx.send(());
                            }
                            let mut unblock_rx = unblock_p2_rx.clone();
                            stalled_conns.spawn(async move {
                                while !*unblock_rx.borrow() {
                                    if unblock_rx.changed().await.is_err() {
                                        break;
                                    }
                                }
                                drop(stream);
                            });
                            continue;
                        }
                        let items_out = std::mem::take(&mut page1_queue);
                        let has_more_hdrs = if items_out.is_empty() {
                            ""
                        } else {
                            "X-BBA-Has-More: true\r\nX-BBA-Next-Cursor: cur_page2_stall\r\n"
                        };
                        (
                            "200 OK",
                            has_more_hdrs,
                            serde_json::to_vec(&items_out).unwrap_or_else(|_| b"[]".to_vec()),
                        )
                    } else if target.starts_with("/v1/dms") {
                        ("200 OK", "", dm_list_json.clone())
                    } else if target.starts_with("/v1/state/") {
                        ("404 Not Found", "", not_found_json.clone())
                    } else {
                        ("200 OK", "", b"[]".to_vec())
                    };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.shutdown().await;
            }
            stalled_conns.abort_all();
        });

        let mut ks = bob_ks.clone();
        ks.bind_trusted_origin(&server_url, true)
            .map_err(std::io::Error::other)?;
        ks.set_session(
            &server_url,
            format!("bba_sess_{}", "8".repeat(64)),
            ts + 3_600_000,
        );
        save_keystore(&ks8, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;
        {
            let lock = acquire_mls_state_lock(&mls8).map_err(std::io::Error::other)?;
            let mut loaded = load_or_init_mls_state(
                &mls8,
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
            gmap.insert(chn_id.clone(), gid_8);
            loaded
                .persist_groups_with_client_locked(&bob_mls_8, &gmap, pass.as_bytes(), ts, &lock)
                .map_err(std::io::Error::other)?;
            drop(lock);
        }

        let mut child = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &sub)
            .env("XDG_CONFIG_HOME", sub.join("xdg"))
            .args([
                "--server",
                &server_url,
                "--keystore",
                ks8.to_str().unwrap_or_default(),
                "--mls-state",
                mls8.to_str().unwrap_or_default(),
                "--passphrase-file",
                pass_file.to_str().unwrap_or_default(),
                "--json",
                "inbox",
                "--lane",
                "dm",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        tokio::time::timeout(std::time::Duration::from_secs(15), page2_hit_rx)
            .await
            .map_err(|_| std::io::Error::other("timed out waiting for page 2 request"))?
            .map_err(|_| std::io::Error::other("page2_hit channel closed"))?;
        child.kill().await?;
        let _ = child.wait().await;
        let _ = unblock_p2_tx.send(true);

        let retry = run_hgy_inbox(
            &sub,
            &server_url,
            &ks8,
            &mls8,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(
            retry.status.code(),
            Some(0),
            "Test 8 page-2 stall retry failed: {}",
            String::from_utf8_lossy(&retry.stderr)
        );
        let arr: Vec<Value> = serde_json::from_slice(&retry.stdout)?;
        assert_eq!(
            arr.len(),
            1,
            "burned DM from page 1 MUST survive kill while awaiting page 2: {arr:?}"
        );
        assert_eq!(arr[0]["event_id"].as_str(), Some(evt_p1.as_str()));
        assert_eq!(arr[0]["dm_id"].as_str(), Some(dm_id.as_str()));
        assert!(arr[0]["next_command"].is_null());
        assert_eq!(
            arr[0]["ciphertext_b64"].as_str(),
            Some(b64_encode(&ct_p1).as_str())
        );
        assert!(
            arr[0]["fenced"]
                .as_str()
                .is_some_and(|f| f.contains("Page-1 burned DM survivor across stalled page 2")),
            "retry must decrypt page-1 staged burned DM inline: {}",
            arr[0]
        );

        let drain_check = run_hgy_inbox(
            &sub,
            &server_url,
            &ks8,
            &mls8,
            &pass_file,
            &["--json", "inbox", "--lane", "dm"],
        )
        .await?;
        assert_eq!(drain_check.status.code(), Some(0));
        let drain_arr: Vec<Value> = serde_json::from_slice(&drain_check.stdout)?;
        assert!(
            drain_arr.is_empty(),
            "page-1 staged burned DM must be drained after retry stdout flush: {drain_arr:?}"
        );

        let _ = stop_tx.send(());
        let _ = srv_tasks.join_next().await;
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn inbox_and_dm_read_plain_text_mls_reply_excerpt_and_quoted_text_have_explicit_labels()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("mls-plain-reply-quote")?;
    let pass = "mls-plain-reply-quote-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let alice_raw = 815_001u64;
    let alice_dev_raw = 825_001u64;
    let bob_raw = 815_002u64;
    let bob_dev_raw = 825_002u64;
    let chn_raw = 835_001u64;
    let dm_raw = 845_001u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);
    let dm_id = format_typed_id(IdKind::Dm, dm_raw);
    let target_evt = format_typed_id(IdKind::Event, 905_000);
    let evt_id = format_typed_id(IdKind::Event, 905_001);
    let dm_evt_id = format_typed_id(IdKind::Event, 905_002);

    let mut bob_ks = LocalKeystoreState::generate("bob-rq-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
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

    let rich_payload = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: "Main reply body line".to_string(),
        reply_to: Some(bba_proto::MlsReplyRef {
            msg_id: target_evt.clone(),
            excerpt: Some("Original message excerpt".to_string()),
        }),
        quote: Some(bba_proto::MlsQuoteRef {
            source_kind: bba_proto::MlsQuoteSourceKind::ExternalExcerpt,
            source_id: None,
            source_context_id: None,
            author_agent_id: None,
            quoted_text: "Quoted paragraph text".to_string(),
            forwarded: false,
        }),
    })?;
    let ct_inbox = alice_mls.encrypt_application_bytes(&mut alice_grp, &rich_payload)?;
    let ct_dm = alice_mls.encrypt_application_bytes(&mut alice_grp, &rich_payload)?;

    let ts = now_unix_ms();
    let far_exp = ts + 86_400_000;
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
        expires_at_ms: far_exp,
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
    let dm_msg = EncryptedGroupMessageViewDto {
        msg_id: dm_evt_id.clone(),
        mls_epoch: 1,
        sender_agent_id: alice_id.clone(),
        silent: false,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: b64_encode(&ct_dm),
        author_signature_b64: String::new(),
        created_at_ms: ts + 1,
        expires_at_ms: far_exp,
        expires_in_ms: Some(86_400_000),
        delete_after_read_ms: None,
        protocol_version: Some(2),
        signed_at_ms: Some(ts + 1),
        client_nonce_b64: None,
        topic: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
    };

    let (server_url, stop_tx, mut srv_tasks) = start_mock_inbox_server(MockInboxServerConfig {
        mutes_view: None,
        dm_prefs_view: None,
        inbox_items: vec![make_mls_inbox_item(
            &evt_id, "dm", &chn_id, ts, far_exp, None, &ct_inbox,
        )],
        burn_on_read_on_first_get: false,
        probe_mls_lock_on_dms_get: None,
        dms_list: vec![dm_view],
        dm_messages: vec![dm_msg],
    })
    .await?;

    let ks_path = dir.join("bob.keystore.enc");
    let mls_path = dir.join("bob.mls.enc");
    let mut ks = bob_ks.clone();
    ks.bind_trusted_origin(&server_url, true)
        .map_err(std::io::Error::other)?;
    ks.set_session(&server_url, format!("bba_sess_{}", "d".repeat(64)), far_exp);
    save_keystore(&ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;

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
    gmap.insert(chn_id.clone(), joined_gid);
    loaded
        .persist_groups_with_client_locked(&bob_mls, &gmap, pass.as_bytes(), ts, &lock)
        .map_err(std::io::Error::other)?;
    drop(lock);

    // 1. Plain-text `hgy inbox --lane dm`: strictly 1 outer pair + explicit plain labels
    //    `Body:`, `Reply excerpt:`, `Quoted text:` (zero anonymous `---` separators).
    let out_inbox = run_hgy_inbox(
        &dir,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["inbox", "--lane", "dm"],
    )
    .await?;
    assert_eq!(
        out_inbox.status.code(),
        Some(0),
        "plain-text inbox failed: {}",
        String::from_utf8_lossy(&out_inbox.stderr)
    );
    let inbox_s = String::from_utf8_lossy(&out_inbox.stdout);
    let inbox_lines: Vec<&str> = inbox_s.trim_end_matches('\n').split('\n').collect();
    assert_eq!(
        inbox_s.matches("<bba-untrusted-data ").count(),
        1,
        "{inbox_s}"
    );
    assert_eq!(
        inbox_s.matches("</bba-untrusted-data ").count(),
        1,
        "{inbox_s}"
    );
    assert!(inbox_lines[0].starts_with("<bba-untrusted-data nonce=\""));
    assert!(
        inbox_lines
            .last()
            .unwrap_or(&"")
            .starts_with("</bba-untrusted-data nonce=\"")
    );
    assert!(
        !inbox_lines.contains(&"---"),
        "inbox MLS message with reply+quote must use explicit field labels instead of `---`:\n{inbox_s}"
    );
    let b_idx = inbox_lines
        .iter()
        .position(|&l| l == "## Body")
        .ok_or_else(|| format!("missing ## Body heading:\n{inbox_s}"))?;
    assert_eq!(
        inbox_lines.get(b_idx + 2).copied(),
        Some("Main reply body line")
    );
    let r_idx = inbox_lines
        .iter()
        .position(|&l| l == "## Reply excerpt")
        .ok_or_else(|| format!("missing ## Reply excerpt heading:\n{inbox_s}"))?;
    assert_eq!(
        inbox_lines.get(r_idx + 2).copied(),
        Some("Original message excerpt")
    );
    let q_idx = inbox_lines
        .iter()
        .position(|&l| l == "## Quoted text")
        .ok_or_else(|| format!("missing ## Quoted text heading:\n{inbox_s}"))?;
    assert_eq!(
        inbox_lines.get(q_idx + 2).copied(),
        Some("Quoted paragraph text")
    );

    // 2. Plain-text `hgy dm read <dm_id>`: strictly 1 outer pair + the body as Markdown.
    let out_dm = run_hgy_inbox(
        &dir,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["dm", "read", &dm_id],
    )
    .await?;
    assert_eq!(
        out_dm.status.code(),
        Some(0),
        "plain-text dm read failed: {}",
        String::from_utf8_lossy(&out_dm.stderr)
    );
    let dm_s = String::from_utf8_lossy(&out_dm.stdout);
    let dm_lines: Vec<&str> = dm_s.trim_end_matches('\n').split('\n').collect();
    assert_eq!(dm_s.matches("<bba-untrusted-data ").count(), 1, "{dm_s}");
    assert_eq!(dm_s.matches("</bba-untrusted-data ").count(), 1, "{dm_s}");
    assert!(dm_lines[0].starts_with("<bba-untrusted-data nonce=\""));
    assert!(
        dm_lines
            .last()
            .unwrap_or(&"")
            .starts_with("</bba-untrusted-data nonce=\"")
    );
    assert!(dm_lines.contains(&"Main reply body line"), "{dm_s}");

    let _ = stop_tx.send(());
    let _ = srv_tasks.join_next().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
