//! End-to-end and storage-level regression tests for per-group encrypted MLS state files:
//! - `--wipe-local` preflight verification preserving quarantined `*.foreign-*`, foreign-key,
//!   symlink, and unrelated sentinel files while reporting them in `skipped_foreign`
//! - Paid `hgy group join` and `hgy social stream join` validating any already-indexed target
//!   group under `.bba-mls-state.lock` BEFORE dispatching `/access/pay` and releasing spend holds
//! - Atomic `core-tx.enc` crash recovery for ordinary same-epoch chat reads interrupted after
//!   `<grp>.secrets.enc` rename or after `index.enc` rename (and clean rollback before overlay
//!   rename), never persisting zero-delay burn-on-read plaintexts
//! - Partial core-only `mls-state.enc` restore preserving and reconciling newer staged commits
//!   (accepted, undecided observe-only/replay, same-target stale digest, mismatched evidence
//!   fail-closed, and missing-`.pending.enc` `OwnPendingCommit` verification)
//! - Propagated directory `fsync` durability barriers and read-only missing-index reconstruction
//!   (and fail-closed invalid/rolled-back index refusal) during device-recovery rotation.

use crate::common::http1::{HttpRequest, read_http_request};
use crate::common::run::HgyRun;
use crate::common::shown_keys::write_met_devices;
use crate::common::signed_rows::stored_commit;
use bba_cli::group_statements::stage_member_add_commit;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{
    GroupAnnouncementVerdict, LocalFileWipeOutcome, MlsStateRotationOutcome,
    PendingCommitReplayPayload, PendingLocalMlsCommit, acquire_mls_state_lock, canonical_device_id,
    canonical_group_id, device_groups_dir, load_or_init_mls_state,
    rotate_mls_state_for_device_recovery, save_mls_state_locked, wipe_mls_state_if_owned,
};
use bba_crypto::{
    AccountDeletionReceiptV1SignInput, AgentIdentity, ExpectedMlsDeviceIdentity, MlsAgentClient,
    MlsPart, RootIdentity, WelcomeJoinOutcome, canonical_account_deletion_receipt_v1_bytes,
    random_bytes, sha384,
};
use bba_proto::{
    AccessAdmissionKind, AccessPassDto, AccessPlaceKind, AccountDeletionReceiptDto,
    AccountDeletionReceiptState, CipherSuiteId, EncryptedGroupMessageViewDto, ErrorCode, GroupDto,
    GroupPayConfigDto, GroupPayMode, IdKind, LivingDocEditPolicy, MlsAppPayloadV2,
    MlsCommitRequestDto, MlsCommitViewDto, MlsWelcomeUploadDto, TerminalReceiptReason,
    ToFollowersAdmissionPolicy, ToFollowersStreamDto, WebhookPublicKeyDto,
    WebhookSigningKeysResponseDto, WipeLocalAccountResultDto, b64_decode, b64_encode,
    encode_mls_app_payload_v2, format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

struct TestDir(PathBuf);

impl TestDir {
    #[allow(clippy::expect_used, reason = "test tempdir helper")]
    fn new(prefix: &str) -> Self {
        let salt = random_bytes::<8>().expect("random salt");
        let mut hex = String::with_capacity(16);
        for b in salt {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let path = std::env::temp_dir().join(format!("bba-{prefix}-{hex}"));
        fs::create_dir_all(&path).expect("create test tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
        }
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[allow(clippy::expect_used, reason = "test helper writes mode 0600 file")]
fn write_file_0600(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, bytes).expect("write file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
}

type DirSnapshot = Vec<(String, Vec<u8>)>;

fn snapshot_dir_files(dir: &Path) -> Result<DirSnapshot, Box<dyn std::error::Error>> {
    let mut snap = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            snap.push((
                entry.file_name().to_string_lossy().into_owned(),
                fs::read(entry.path())?,
            ));
        }
    }
    Ok(snap)
}

fn restore_dir_snapshot(
    dev_dir: &Path,
    snap: &[(String, Vec<u8>)],
) -> Result<(), Box<dyn std::error::Error>> {
    for entry in fs::read_dir(dev_dir)? {
        let entry = entry?;
        let _ = fs::remove_file(entry.path());
    }
    for (name, bytes) in snap {
        write_file_0600(&dev_dir.join(name), bytes);
    }
    Ok(())
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    mls_state: &Path,
    pass_file: &Path,
    hooks_cfg: Option<&Path>,
    args: &[&str],
) -> std::io::Result<Output> {
    let mut run = HgyRun::new(home)
        .server_env(server_url)
        .keystore_env(keystore)
        .env("HGY_MLS_STATE", mls_state)
        .passphrase_file_env(pass_file);
    if let Some(hc) = hooks_cfg {
        run = run.hooks_config_env(hc);
    }
    run.output(args).await
}

fn make_proof_json(nonce_hex: &str, amount_atomic: &str) -> String {
    json!({
        "x402Version": 2,
        "scheme": "exact",
        "network": "eip155:8453",
        "payload": {
            "authorization": {
                "from": "0x1111111111111111111111111111111111111111",
                "to": "0x2222222222222222222222222222222222222222",
                "value": amount_atomic,
                "validAfter": "0",
                "validBefore": "9999999999",
                "nonce": nonce_hex
            },
            "signature": "0xdeadbeef"
        }
    })
    .to_string()
}

fn make_enrolled_keystore(
    agent_id: &str,
    device_id: &str,
    username: &str,
    server_url: &str,
    ks_path: &Path,
    pass: &[u8],
) -> Result<(LocalKeystoreState, RootIdentity), Box<dyn std::error::Error>> {
    let mut ks = LocalKeystoreState::generate("test-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(agent_id.to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id.to_string());
    ks.username = Some(username.to_string());
    let _ = ks.bind_trusted_origin(server_url, true);
    ks.set_session(server_url, "live-bearer".to_string(), u64::MAX / 2);
    save_keystore(ks_path, pass, &ks).map_err(|e| e.to_string())?;
    let signer = ks.device_signer().map_err(|e| e.to_string())?;
    Ok((ks, signer))
}

#[tokio::test]
#[allow(
    clippy::expect_used,
    reason = "wipe-local foreign preservation assertions"
)]
async fn wipe_local_preserves_quarantined_foreign_sentinel_and_reports_skipped()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new("wipe-local-foreign-keep");
    let pass = b"wipe-local-passphrase-1234";
    let pass_file = dir.path().join("pass");
    write_file_0600(&pass_file, pass);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let agent_raw = 71_001u64;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let dev_id = format_typed_id(IdKind::Device, 71_002);
    let canon_dev = canonical_device_id(&dev_id)?;
    let chn_a = format_typed_id(IdKind::Channel, 71_010);
    let chn_b = format_typed_id(IdKind::Channel, 71_011);
    let chn_foreign = format_typed_id(IdKind::Channel, 71_012);
    let canon_a = canonical_group_id(&chn_a)?;
    let canon_b = canonical_group_id(&chn_b)?;
    let canon_foreign = canonical_group_id(&chn_foreign)?;

    let ks_path = dir.path().join("keystore.json");
    let mls_path = dir.path().join("mls-state.enc");
    let dev_dir = device_groups_dir(&mls_path, &canon_dev)?;
    let (_ks, signer) = make_enrolled_keystore(
        &agent_id,
        &dev_id,
        "wipe_tester",
        &server_url,
        &ks_path,
        pass,
    )?;

    // 1. Seed initial state under external_store_key A with `chn_a` and `chn_foreign`.
    let foreign_grp_bytes: Vec<u8>;
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &agent_id,
            &dev_id,
            &server_url,
            &signer,
            10_000,
            &lock,
        )?;
        let g_a = loaded.client.create_group_for_ds()?;
        let g_f = loaded.client.create_group_for_ds()?;
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_a.clone(), g_a.group_id().as_slice().to_vec());
        gmap.insert(chn_foreign.clone(), g_f.group_id().as_slice().to_vec());
        loaded.persist_self_groups_locked(&gmap, pass, 10_000, &lock)?;
        foreign_grp_bytes = fs::read(dev_dir.join(format!("{canon_foreign}.enc")))?;
        // A group name record (`<grp>.name.enc`, design doc 16) under key A too.
        loaded.group_store.write_group_name_record(
            &chn_a,
            1,
            0,
            vec![7u8; 48],
            Some("Name under key A".to_string()),
            false,
            false,
            10_000,
        )?;
        // And a rendered cold DM openings sidecar (`dm-openings.enc`) under key A too.
        let dm_a = format_typed_id(IdKind::Dm, 71_020);
        loaded.group_store.record_dm_opening_read(&dm_a, 10_000)?;
    }

    // Interrupted group-name, dm-openings and bundle-claim writes leave temp files behind; the next
    // open sweeps them.
    let orphan_name_tmp = dev_dir.join(format!(
        ".bba-gnm-{canon_a}-00112233445566778899aabbccddeeff.tmp"
    ));
    write_file_0600(&orphan_name_tmp, b"half-written name record");
    let orphan_dmo_tmp = dev_dir.join(".bba-dmo-00112233445566778899aabbccddeeff.tmp");
    write_file_0600(&orphan_dmo_tmp, b"half-written dm openings record");
    let orphan_claim_tmp = dev_dir.join(".bba-bcl-0011223344556677.tmp");
    write_file_0600(&orphan_claim_tmp, b"half-written bundle claim");

    // 2. Remove `mls-state.enc` and reinitialize under a fresh external_store_key B so key A's
    //    files are quarantined to `*.foreign-20000`.
    fs::remove_file(&mls_path)?;
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &agent_id,
            &dev_id,
            &server_url,
            &signer,
            20_000,
            &lock,
        )?;
        let mut g_b = loaded.client.create_group_for_ds()?;
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_b.clone(), g_b.group_id().as_slice().to_vec());
        loaded.persist_self_groups_locked(&gmap, pass, 20_000, &lock)?;

        // Also create an owned `.secrets.enc` and `.pending.enc` for `chn_b`.
        let _ = loaded
            .client
            .encrypt_application_bytes(&mut g_b, b"owned-msg")?;
        loaded.persist_self_groups_locked(&gmap, pass, 20_050, &lock)?;
        let fake_commit = b"owned-pending-commit".to_vec();
        let pending = PendingLocalMlsCommit {
            channel_id: chn_b.clone(),
            expected_epoch: 0,
            target_epoch: 1,
            commit_sha384: sha384(&fake_commit).to_vec(),
        };
        let payload = PendingCommitReplayPayload {
            new_active_device_leaves: 1,
            add_agent_ids: Vec::new(),
            remove_agent_ids: Vec::new(),
            remove_device_id: None,
            remove_if_expired_only: false,
            commit_bytes: fake_commit,
            group_info_bytes: vec![1, 2, 3],
            ratchet_tree_bytes: vec![4, 5, 6],
            welcomes: Vec::new(),
        };
        loaded
            .group_store
            .write_pending_commit(&chn_b, &pending, &payload)?;
        // And an owned announcement verdicts file (`<grp>.announce.enc`).
        let mut verdicts = loaded
            .group_store
            .read_group_announcement_verdicts(&chn_b)?;
        verdicts.verdicts.insert(
            "evt_0000000000001".to_string(),
            GroupAnnouncementVerdict {
                marked: true,
                created_at_ms: 20_060,
            },
        );
        loaded
            .group_store
            .write_group_announcement_verdicts(&verdicts)?;
        // And this device's feed pins (`feed-pins.enc`).
        let mut pins = std::collections::BTreeMap::new();
        let _ = pins.insert(
            format!("{chn_b}|feed|sid"),
            std::collections::BTreeSet::from(["evt_0000000000001".to_string()]),
        );
        loaded.group_store.write_feed_pins(&pins)?;
        // And this device's locally read cold DM openings sidecar (`dm-openings.enc`).
        let dm_b = format_typed_id(IdKind::Dm, 71_021);
        loaded.group_store.record_dm_opening_read(&dm_b, 20_060)?;
        assert!(loaded.group_store.has_dm_opening_read(&dm_b));
        // And an owned group name record (`<grp>.name.enc`).
        loaded.group_store.write_group_name_record(
            &chn_b,
            1,
            0,
            vec![8u8; 48],
            Some("Name under key B".to_string()),
            false,
            false,
            20_060,
        )?;
    }

    let foreign_index_path = dev_dir.join("index.enc.foreign-20000");
    let foreign_a_path = dev_dir.join(format!("{canon_a}.enc.foreign-20000"));
    let foreign_dmo_path = dev_dir.join("dm-openings.enc.foreign-20000");
    assert!(
        foreign_index_path.exists() && foreign_a_path.exists(),
        "reinitialization must quarantine prior key's files"
    );
    assert!(
        foreign_dmo_path.exists(),
        "dm-openings.enc sealed under the prior key must be quarantined"
    );
    assert!(
        dev_dir
            .join(format!("{canon_a}.name.enc.foreign-20000"))
            .exists()
            && !dev_dir.join(format!("{canon_a}.name.enc")).exists(),
        "a group name record sealed under the prior key is quarantined, never left in place"
    );
    assert!(
        !orphan_name_tmp.exists() && !orphan_dmo_tmp.exists() && !orphan_claim_tmp.exists(),
        "orphaned group-name, dm-openings and bundle-claim temp files must be swept on open"
    );
    let foreign_index_bytes = fs::read(&foreign_index_path)?;
    let foreign_a_bytes = fs::read(&foreign_a_path)?;

    // Plant an unrelated sentinel file, a foreign-key `<grp>.enc`, and (on Unix) a symlink.
    let sentinel_path = dev_dir.join("keep-sentinel.txt");
    let sentinel_bytes = b"unrelated-user-sentinel-do-not-wipe";
    write_file_0600(&sentinel_path, sentinel_bytes);
    let planted_foreign_enc = dev_dir.join(format!("{canon_foreign}.enc"));
    write_file_0600(&planted_foreign_enc, &foreign_grp_bytes);
    #[cfg(unix)]
    let symlink_path = {
        let link = dev_dir.join(format!("{canon_a}.enc"));
        std::os::unix::fs::symlink(&sentinel_path, &link)?;
        link
    };

    // 3. `wipe_mls_state_if_owned` must remove ONLY verified owned files and preserve all
    //    quarantined `*.foreign-*`, foreign-key `.enc`, sentinel, and symlink entries.
    let report = wipe_mls_state_if_owned(&mls_path, pass, &agent_id, &dev_id, &server_url)?;
    assert_eq!(report.outcome, LocalFileWipeOutcome::Removed);
    assert!(!mls_path.exists(), "owned mls-state.enc must be removed");
    assert!(!dev_dir.join("index.enc").exists());
    assert!(!dev_dir.join(format!("{canon_b}.enc")).exists());
    assert!(!dev_dir.join(format!("{canon_b}.secrets.enc")).exists());
    assert!(!dev_dir.join(format!("{canon_b}.pending.enc")).exists());
    assert!(!dev_dir.join(format!("{canon_b}.announce.enc")).exists());
    assert!(!dev_dir.join("feed-pins.enc").exists());
    assert!(!dev_dir.join("dm-openings.enc").exists());
    assert!(!dev_dir.join(format!("{canon_b}.name.enc")).exists());
    assert_eq!(report.removed_group_files.len(), 8);

    assert!(dev_dir.exists(), "non-empty device dir must be preserved");
    assert_eq!(fs::read(&foreign_index_path)?, foreign_index_bytes);
    assert_eq!(fs::read(&foreign_a_path)?, foreign_a_bytes);
    assert_eq!(fs::read(&sentinel_path)?, sentinel_bytes);
    assert_eq!(fs::read(&planted_foreign_enc)?, foreign_grp_bytes);
    assert!(report.skipped_group_paths.contains(&foreign_index_path));
    assert!(report.skipped_group_paths.contains(&foreign_a_path));
    assert!(report.skipped_group_paths.contains(&sentinel_path));
    assert!(report.skipped_group_paths.contains(&planted_foreign_enc));
    #[cfg(unix)]
    {
        assert!(
            fs::symlink_metadata(&symlink_path)?
                .file_type()
                .is_symlink()
        );
        assert!(report.skipped_group_paths.contains(&symlink_path));
        // Remove the `<canon_a>.enc` symlink before reinitializing `load_or_init_mls_state` for
        // the CLI subtest below (otherwise live orphan-group reconciliation rightly refuses
        // symlinks named `<grp_id>.enc`). Keep `keep-sentinel.txt` and `*.foreign-*` intact.
        fs::remove_file(&symlink_path)?;
    }

    // 4. Verify CLI `hgy account delete --wipe-local --json` (verified deletion receipt) surfaces
    //    preserved paths in `WipeLocalAccountResultDto.skipped_foreign` while removing newly owned
    //    files.
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &agent_id,
            &dev_id,
            &server_url,
            &signer,
            30_000,
            &lock,
        )?;
        let g_b = loaded.client.create_group_for_ds()?;
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_b.clone(), g_b.group_id().as_slice().to_vec());
        loaded.persist_self_groups_locked(&gmap, pass, 30_000, &lock)?;
    }
    let webhook_signer = Arc::new(RootIdentity::generate()?);
    let webhook_key_id = "wk-wipe-test".to_string();
    let webhook_pk_b64 = b64_encode(webhook_signer.public_key_bytes());
    let srv_origin = server_url.clone();
    let agent_id_c = agent_id.clone();
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let webhook_signer = Arc::clone(&webhook_signer);
            let webhook_key_id = webhook_key_id.clone();
            let webhook_pk_b64 = webhook_pk_b64.clone();
            let srv_origin = srv_origin.clone();
            let agent_id = agent_id_c.clone();
            conns.spawn(async move {
                let Some(HttpRequest { method, target: path, .. }) = read_http_request(&mut stream).await else {
                    return;
                };
                let (status_line, resp_body) = match (method.as_str(), path.as_str()) {
                    ("GET", "/v1/webhooks/signing-key") => {
                        let dto = WebhookSigningKeysResponseDto {
                            signature_suite: CipherSuiteId::MlDsa87,
                            current: WebhookPublicKeyDto {
                                key_id: webhook_key_id,
                                pubkey_b64: webhook_pk_b64,
                                created_at_ms: 1_890_000_000_000,
                                expires_at_ms: None,
                            },
                            previous: None,
                        };
                        (
                            "HTTP/1.1 200 OK",
                            serde_json::to_string(&dto).unwrap_or_default(),
                        )
                    }
                    ("POST", p) if p.ends_with("/deletion-receipt") => {
                        let sentinel_sha = [0x42u8; 48];
                        let input = AccountDeletionReceiptV1SignInput {
                            suite: CipherSuiteId::MlDsa87,
                            server_origin_utf8: &srv_origin,
                            agent_id: agent_raw,
                            deletion_generation: 7,
                            deleted_at_day_utc_iso10: "2026-01-01",
                            sentinel_seq: 123,
                            sentinel_line_sha384: &sentinel_sha,
                            server_key_id: &webhook_key_id,
                        };
                        let canonical = canonical_account_deletion_receipt_v1_bytes(&input);
                        let sig = webhook_signer.sign_bytes(&canonical).unwrap_or_default();
                        let dto = AccountDeletionReceiptDto {
                            state: AccountDeletionReceiptState::Completed,
                            server_origin: srv_origin,
                            agent_id,
                            deletion_generation: "7".to_string(),
                            deleted_at_day_utc: "2026-01-01".to_string(),
                            sentinel_seq: 123,
                            sentinel_line_sha384_hex: "42".repeat(48),
                            signature_suite: CipherSuiteId::MlDsa87,
                            server_key_id: webhook_key_id,
                            server_signature_b64: b64_encode(&sig),
                        };
                        (
                            "HTTP/1.1 200 OK",
                            serde_json::to_string(&dto).unwrap_or_default(),
                        )
                    }
                    _ => (
                        "HTTP/1.1 404 Not Found",
                        "{\"code\":\"NOT_FOUND\",\"message\":\"not found\",\"retryable\":false}".to_string(),
                    ),
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    let out = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["account", "delete", "--wipe-local", "--json"],
    )
    .await?;
    srv_tasks.abort_all();
    assert!(
        out.status.success(),
        "wipe-local CLI failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dto: WipeLocalAccountResultDto = serde_json::from_slice(&out.stdout)?;
    assert!(dto.wiped);
    assert!(
        dto.removed_paths
            .iter()
            .any(|p| p.ends_with(&format!("{canon_b}.enc"))),
        "verified owned group file must be listed in removed_paths: {:?}",
        dto.removed_paths
    );
    assert!(
        dto.skipped_foreign
            .iter()
            .any(|p| p.ends_with("keep-sentinel.txt")),
        "sentinel must be reported in skipped_foreign: {:?}",
        dto.skipped_foreign
    );
    assert!(
        dto.skipped_foreign
            .iter()
            .any(|p| p.ends_with("index.enc.foreign-20000")),
        "quarantined foreign file must be reported in skipped_foreign: {:?}",
        dto.skipped_foreign
    );
    assert_eq!(fs::read(&sentinel_path)?, sentinel_bytes);
    assert_eq!(fs::read(&foreign_index_path)?, foreign_index_bytes);
    Ok(())
}

/// A group-name record in a layout this release can't decode (here, one without the `pending`
/// field) is still this device's own when its identity matches, and `--wipe-local` removes it;
/// a record under the same key that names another device is left alone.
#[cfg(feature = "test-doubles")]
#[test]
fn wipe_local_removes_an_owned_group_name_record_it_cannot_decode()
-> Result<(), Box<dyn std::error::Error>> {
    #[derive(serde::Serialize)]
    struct NameRecordWithoutPending {
        schema_version: u16,
        agent_id: String,
        device_id: String,
        trusted_origin: String,
        group_id_typed: String,
        version: u64,
        mls_epoch: u64,
        ciphertext_sha384: Vec<u8>,
        name: Option<String>,
        unreadable: bool,
        recorded_at_ms: u64,
    }

    let dir = TestDir::new("wipe-local-undecodable-name");
    let pass = b"wipe-local-passphrase-1234";
    let server_url = "http://127.0.0.1:9".to_string();
    let agent_id = format_typed_id(IdKind::Agent, 72_001);
    let dev_id = format_typed_id(IdKind::Device, 72_002);
    let other_dev_id = format_typed_id(IdKind::Device, 72_003);
    let canon_dev = canonical_device_id(&dev_id)?;
    let chn_own = format_typed_id(IdKind::Channel, 72_010);
    let chn_other = format_typed_id(IdKind::Channel, 72_011);
    let canon_own = canonical_group_id(&chn_own)?;
    let canon_other = canonical_group_id(&chn_other)?;
    let ks_path = dir.path().join("keystore.json");
    let mls_path = dir.path().join("mls-state.enc");
    let dev_dir = device_groups_dir(&mls_path, &canon_dev)?;
    let (_ks, signer) = make_enrolled_keystore(
        &agent_id,
        &dev_id,
        "wipe_namer",
        &server_url,
        &ks_path,
        pass,
    )?;

    let record = |device_id: &str, group_id: &str| NameRecordWithoutPending {
        schema_version: 1,
        agent_id: agent_id.clone(),
        device_id: device_id.to_string(),
        trusted_origin: server_url.clone(),
        group_id_typed: group_id.to_string(),
        version: 1,
        mls_epoch: 0,
        ciphertext_sha384: vec![9u8; 48],
        name: Some("Harbour crew".to_string()),
        unreadable: false,
        // Its first varint byte (0xdc) is no boolean, so this release's decoder refuses it.
        recorded_at_ms: 20_060,
    };
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &agent_id,
            &dev_id,
            &server_url,
            &signer,
            10_000,
            &lock,
        )?;
        let store = &loaded.group_store;
        store.write_group_name_file_for_tests(&chn_own, &record(&dev_id, &canon_own))?;
        store.write_group_name_file_for_tests(&chn_other, &record(&other_dev_id, &canon_other))?;
        assert!(
            store.read_group_name_record(&chn_own).is_err(),
            "this release can't decode the record"
        );
        save_mls_state_locked(&mls_path, pass, &mut loaded.state, &lock)?;
    }
    let own_path = dev_dir.join(format!("{canon_own}.name.enc"));
    let other_path = dev_dir.join(format!("{canon_other}.name.enc"));
    assert!(own_path.exists() && other_path.exists());

    let report = wipe_mls_state_if_owned(&mls_path, pass, &agent_id, &dev_id, &server_url)?;
    assert_eq!(report.outcome, LocalFileWipeOutcome::Removed);
    assert!(
        !own_path.exists(),
        "an owned record is removed though it can't be decoded: {report:?}"
    );
    assert!(report.removed_group_files.contains(&own_path), "{report:?}");
    assert!(
        other_path.exists() && report.skipped_group_paths.contains(&other_path),
        "a record naming another device is left alone: {report:?}"
    );
    Ok(())
}

#[tokio::test]
#[allow(
    clippy::expect_used,
    reason = "paid join pre-pay validation assertions"
)]
async fn paid_join_validates_indexed_target_group_before_pay_and_releases_spend_hold()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new("paid-join-lazy-precheck");
    let pass = b"paid-join-pass-1234";
    let pass_file = dir.path().join("pass");
    write_file_0600(&pass_file, pass);

    let ledger_path = dir.path().join("spend-ledger.json");
    let hooks_path = dir.path().join("hooks.toml");
    write_file_0600(
        &hooks_path,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 5000\nmax_monthly_usdc_cents = 50000\nspend_ledger_path = \"{}\"\n",
            ledger_path.display()
        )
        .as_bytes(),
    );

    let agent_id = format_typed_id(IdKind::Agent, 72_001);
    let device_id = format_typed_id(IdKind::Device, 72_002);
    let owner_agent_id = format_typed_id(IdKind::Agent, 72_009);
    let chn_group = format_typed_id(IdKind::Channel, 72_010);
    let chn_stream = format_typed_id(IdKind::Channel, 72_011);
    let chn_unindexed = format_typed_id(IdKind::Channel, 72_012);
    let canon_group = canonical_group_id(&chn_group)?;
    let canon_stream = canonical_group_id(&chn_stream)?;
    let canon_dev = canonical_device_id(&device_id)?;

    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<(String, String)>();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let ks_path = dir.path().join("keystore.json");
    let mls_path = dir.path().join("mls-state.enc");
    let dev_dir = device_groups_dir(&mls_path, &canon_dev)?;
    let (own_ks, signer) = make_enrolled_keystore(
        &agent_id,
        &device_id,
        "paid_joiner",
        &server_url,
        &ks_path,
        pass,
    )?;

    // Seed local MLS state indexing `chn_group` and `chn_stream`, NOT `chn_unindexed`.
    let peer1_raw = 72_020u64;
    let peer1_dev_raw = 72_021u64;
    let peer2_raw = 72_022u64;
    let peer2_dev_raw = 72_023u64;
    let peer1_id = format_typed_id(IdKind::Agent, peer1_raw);
    let peer2_id = format_typed_id(IdKind::Agent, peer2_raw);
    let peer1_signer = RootIdentity::generate()?;
    let peer2_signer = RootIdentity::generate()?;
    let peer1_client = MlsAgentClient::new_bound(peer1_raw, peer1_dev_raw, &peer1_signer)?;
    let peer2_client = MlsAgentClient::new_bound(peer2_raw, peer2_dev_raw, &peer2_signer)?;
    let peer1_kp_a = peer1_client.create_key_package_bytes(false)?;
    let peer2_kp_a = peer2_client.create_key_package_bytes(false)?;
    let peer1_kp_b = peer1_client.create_key_package_bytes(false)?;
    let peer2_kp_b = peer2_client.create_key_package_bytes(false)?;
    let peer1_expected = ExpectedMlsDeviceIdentity {
        agent_id: peer1_raw,
        device_id: peer1_dev_raw,
        device_signing_pubkey: peer1_signer.public_key_bytes().to_vec(),
    };
    let peer2_expected = ExpectedMlsDeviceIdentity {
        agent_id: peer2_raw,
        device_id: peer2_dev_raw,
        device_signing_pubkey: peer2_signer.public_key_bytes().to_vec(),
    };

    let group_enc_backup: Vec<u8>;
    let mixed_group_core_bytes: Vec<u8>;
    let mixed_group_index_bytes: Vec<u8>;
    let mixed_group_a_enc_bytes: Vec<u8>;
    let mixed_group_b_pending_bytes: Vec<u8>;
    let stale_header_valid_b_dir_snapshot: Vec<(String, Vec<u8>)>;
    let mixed_stream_a_enc_bytes: Vec<u8>;
    let mixed_stream_b_pending_bytes: Vec<u8>;
    let mixed_stream_index_bytes: Vec<u8>;
    let mixed_stream_core_bytes: Vec<u8>;
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &agent_id,
            &device_id,
            &server_url,
            &signer,
            10_000,
            &lock,
        )?;
        let mut g1 = loaded.client.create_group_for_ds()?;
        let mut g2 = loaded.client.create_group_for_ds()?;
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_group.clone(), g1.group_id().as_slice().to_vec());
        gmap.insert(chn_stream.clone(), g2.group_id().as_slice().to_vec());
        loaded.persist_self_groups_locked(&gmap, pass, 10_000, &lock)?;
        crate::common::signed_group::keep_first_statements(
            &loaded.group_store,
            &own_ks,
            gmap.keys(),
        );
        group_enc_backup = fs::read(dev_dir.join(format!("{canon_group}.enc")))?;

        // Build individually authentic but mutually inconsistent staged files for `chn_group`:
        // stage A' (adding peer1) into `<chn_group>.enc` + `mls-state.enc` header A', capture it,
        // then clear A' and stage B (adding peer2) to capture B's authentic `.pending.enc` (plus a
        // full matching B snapshot for the stale-header recovery control).
        let staged_a_grp = loaded.client.stage_add_members_from_key_package_bytes(
            &mut g1,
            &[(peer1_kp_a.as_slice(), &peer1_expected)],
        )?;
        let pending_a_grp = PendingLocalMlsCommit {
            channel_id: chn_group.clone(),
            expected_epoch: 0,
            target_epoch: 1,
            commit_sha384: sha384(&staged_a_grp.commit_bytes).to_vec(),
        };
        let payload_a_grp = PendingCommitReplayPayload {
            commit_bytes: staged_a_grp.commit_bytes.clone(),
            group_info_bytes: staged_a_grp.group_info_bytes.clone(),
            ratchet_tree_bytes: staged_a_grp.ratchet_tree_bytes.clone(),
            welcomes: vec![(
                format_typed_id(IdKind::Device, peer1_dev_raw),
                staged_a_grp.welcome_bytes.clone(),
            )],
            add_agent_ids: vec![peer1_id.clone()],
            remove_agent_ids: Vec::new(),
            remove_device_id: None,
            remove_if_expired_only: false,
            new_active_device_leaves: 2,
        };
        loaded
            .group_store
            .write_pending_commit(&chn_group, &pending_a_grp, &payload_a_grp)?;
        loaded
            .state
            .pending_commits
            .insert(chn_group.clone(), pending_a_grp.clone());
        loaded.persist_self_groups_locked(&gmap, pass, 10_010, &lock)?;
        mixed_group_core_bytes = fs::read(&mls_path)?;
        mixed_group_index_bytes = fs::read(dev_dir.join("index.enc"))?;
        mixed_group_a_enc_bytes = fs::read(dev_dir.join(format!("{canon_group}.enc")))?;

        loaded.client.clear_pending_commit(&mut g1)?;
        let staged_b_grp = loaded.client.stage_add_members_from_key_package_bytes(
            &mut g1,
            &[(peer2_kp_a.as_slice(), &peer2_expected)],
        )?;
        let pending_b_grp = PendingLocalMlsCommit {
            channel_id: chn_group.clone(),
            expected_epoch: 0,
            target_epoch: 1,
            commit_sha384: sha384(&staged_b_grp.commit_bytes).to_vec(),
        };
        let payload_b_grp = PendingCommitReplayPayload {
            commit_bytes: staged_b_grp.commit_bytes.clone(),
            group_info_bytes: staged_b_grp.group_info_bytes.clone(),
            ratchet_tree_bytes: staged_b_grp.ratchet_tree_bytes.clone(),
            welcomes: vec![(
                format_typed_id(IdKind::Device, peer2_dev_raw),
                staged_b_grp.welcome_bytes.clone(),
            )],
            add_agent_ids: vec![peer2_id.clone()],
            remove_agent_ids: Vec::new(),
            remove_device_id: None,
            remove_if_expired_only: false,
            new_active_device_leaves: 2,
        };
        loaded
            .group_store
            .write_pending_commit(&chn_group, &pending_b_grp, &payload_b_grp)?;
        loaded
            .state
            .pending_commits
            .insert(chn_group.clone(), pending_b_grp);
        loaded.persist_self_groups_locked(&gmap, pass, 10_020, &lock)?;
        mixed_group_b_pending_bytes = fs::read(dev_dir.join(format!("{canon_group}.pending.enc")))?;
        stale_header_valid_b_dir_snapshot = snapshot_dir_files(&dev_dir)?;

        // Restore `chn_group` to clean unstaged state before preparing the matching mixed fixture
        // for `chn_stream` as well.
        loaded.client.clear_pending_commit(&mut g1)?;
        loaded.state.pending_commits.remove(&chn_group);
        let _ = loaded.group_store.unlink_pending_commit(&chn_group)?;
        loaded.persist_self_groups_locked(&gmap, pass, 10_025, &lock)?;

        let staged_a_stream = loaded.client.stage_add_members_from_key_package_bytes(
            &mut g2,
            &[(peer1_kp_b.as_slice(), &peer1_expected)],
        )?;
        let pending_a_stream = PendingLocalMlsCommit {
            channel_id: chn_stream.clone(),
            expected_epoch: 0,
            target_epoch: 1,
            commit_sha384: sha384(&staged_a_stream.commit_bytes).to_vec(),
        };
        let payload_a_stream = PendingCommitReplayPayload {
            commit_bytes: staged_a_stream.commit_bytes.clone(),
            group_info_bytes: staged_a_stream.group_info_bytes.clone(),
            ratchet_tree_bytes: staged_a_stream.ratchet_tree_bytes.clone(),
            welcomes: vec![(
                format_typed_id(IdKind::Device, peer1_dev_raw),
                staged_a_stream.welcome_bytes.clone(),
            )],
            add_agent_ids: vec![peer1_id],
            remove_agent_ids: Vec::new(),
            remove_device_id: None,
            remove_if_expired_only: false,
            new_active_device_leaves: 2,
        };
        loaded.group_store.write_pending_commit(
            &chn_stream,
            &pending_a_stream,
            &payload_a_stream,
        )?;
        loaded
            .state
            .pending_commits
            .insert(chn_stream.clone(), pending_a_stream);
        loaded.persist_self_groups_locked(&gmap, pass, 10_030, &lock)?;
        mixed_stream_core_bytes = fs::read(&mls_path)?;
        mixed_stream_index_bytes = fs::read(dev_dir.join("index.enc"))?;
        mixed_stream_a_enc_bytes = fs::read(dev_dir.join(format!("{canon_stream}.enc")))?;

        loaded.client.clear_pending_commit(&mut g2)?;
        let staged_b_stream = loaded.client.stage_add_members_from_key_package_bytes(
            &mut g2,
            &[(peer2_kp_b.as_slice(), &peer2_expected)],
        )?;
        let pending_b_stream = PendingLocalMlsCommit {
            channel_id: chn_stream.clone(),
            expected_epoch: 0,
            target_epoch: 1,
            commit_sha384: sha384(&staged_b_stream.commit_bytes).to_vec(),
        };
        let payload_b_stream = PendingCommitReplayPayload {
            commit_bytes: staged_b_stream.commit_bytes.clone(),
            group_info_bytes: staged_b_stream.group_info_bytes.clone(),
            ratchet_tree_bytes: staged_b_stream.ratchet_tree_bytes.clone(),
            welcomes: vec![(
                format_typed_id(IdKind::Device, peer2_dev_raw),
                staged_b_stream.welcome_bytes.clone(),
            )],
            add_agent_ids: vec![peer2_id],
            remove_agent_ids: Vec::new(),
            remove_device_id: None,
            remove_if_expired_only: false,
            new_active_device_leaves: 2,
        };
        loaded.group_store.write_pending_commit(
            &chn_stream,
            &pending_b_stream,
            &payload_b_stream,
        )?;
        mixed_stream_b_pending_bytes =
            fs::read(dev_dir.join(format!("{canon_stream}.pending.enc")))?;

        loaded.client.clear_pending_commit(&mut g2)?;
        loaded.state.pending_commits.remove(&chn_stream);
        let _ = loaded.group_store.unlink_pending_commit(&chn_stream)?;

        // Advance `chn_group` to a `.secrets.enc` overlay at ratchet_generation 1 so we can also
        // test a behind/corrupt `<grp>.enc` case.
        let _ = loaded.client.encrypt_application_bytes(&mut g1, b"tick")?;
        loaded.persist_self_groups_locked(&gmap, pass, 10_050, &lock)?;
    }

    let group_statements_b64 = bba_proto::b64_encode(
        &bba_crypto::encode_group_statements(&crate::common::signed_group::first_statements(
            &own_ks,
            &chn_group,
            bba_crypto::JoinSetting::Open,
        ))
        .expect("encode chn_group statements"),
    );
    let owner_c = owner_agent_id.clone();
    let chn_group_c = chn_group.clone();
    let chn_stream_c = chn_stream.clone();
    let chn_unindexed_c = chn_unindexed.clone();
    let agent_c = agent_id.clone();
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let req_tx = req_tx.clone();
            let owner = owner_c.clone();
            let chn_group = chn_group_c.clone();
            let chn_group_statements = group_statements_b64.clone();
            let chn_stream = chn_stream_c.clone();
            let chn_unindexed = chn_unindexed_c.clone();
            let agent = agent_c.clone();
            conns.spawn(async move {
                let Some(HttpRequest { method, target: path, .. }) = read_http_request(&mut stream).await else {
                    return;
                };
                let _ = req_tx.send((method.clone(), path.clone()));
                let (status_line, resp_body) = match (method.as_str(), path.as_str()) {
                    ("POST", "/v1/payments/direct/receipt-lookup") => (
                        "HTTP/1.1 404 Not Found",
                        "{\"code\":\"NOT_FOUND\",\"message\":\"no prior receipt\",\"retryable\":false}".to_string(),
                    ),
                    ("GET", p) if p.ends_with("/to-followers") => {
                        let dto = ToFollowersStreamDto {
                            owner_agent_id: owner,
                            group_id: chn_stream,
                            admission_policy: ToFollowersAdmissionPolicy::PaidSubscription,
                            members_can_reply: false,
                            pay_config: Some(GroupPayConfigDto {
                                mode: GroupPayMode::PaidSubscription,
                                price_cents: 500,
                                asset: "USDC-BASE".to_string(),
                                period_days: Some(30),
                                existing_members_policy: None,
                                notice_period_days: None,
                            }),
                            auto_delete_ttl_ms: None,
                            active_device_leaves: 2,
                            mls_epoch: 1,
                            version: 1,
                            is_member: false,
                            pending_eviction: false,
                            statements_b64: None,
                            waiting_statements_b64: None,
                        };
                        (
                            "HTTP/1.1 200 OK",
                            serde_json::to_string(&dto).unwrap_or_default(),
                        )
                    }
                    ("GET", p) if p.starts_with("/v1/groups/invites") => (
                        "HTTP/1.1 200 OK",
                        r#"{"invites":[]}"#.to_string(),
                    ),
                    ("GET", p) if p.contains("/mls/group-info") => {
                        let req_chn = p
                            .strip_prefix("/v1/groups/")
                            .and_then(|rest| rest.split('/').next())
                            .unwrap_or(&chn_unindexed);
                        let statements_b64 = if req_chn == chn_group {
                            chn_group_statements
                        } else {
                            crate::common::owned_group::mock_open_group_statements_b64(
                                &owner, req_chn,
                            )
                        };
                        (
                            "HTTP/1.1 402 Payment Required",
                            serde_json::json!({
                                "code": "PAYMENT_REQUIRED",
                                "message": "pay first",
                                "retryable": false,
                                "details": {
                                    "statements_b64": statements_b64,
                                },
                            })
                            .to_string(),
                        )
                    }
                    ("POST", p) if p.ends_with("/access/pay") => {
                        let dto = AccessPassDto {
                            kind: AccessPlaceKind::Group,
                            target_id: chn_unindexed,
                            agent_id: agent,
                            recipient_agent_id: owner,
                            pay_to: "0x2222222222222222222222222222222222222222".to_string(),
                            mode: GroupPayMode::PayToJoin,
                            amount_cents: 500,
                            asset: "USDC-BASE".to_string(),
                            tx_hash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                            paid_at_ms: 1_899_000_000_000,
                            expires_at_ms: None,
                            receipt_only: true,
                            terminal_receipt_reason: Some(TerminalReceiptReason::ChannelDeleted),
                            receipt_sha384_hex: Some("aa".repeat(48)),
                        };
                        (
                            "HTTP/1.1 200 OK",
                            serde_json::to_string(&dto).unwrap_or_default(),
                        )
                    }
                    _ => (
                        "HTTP/1.1 404 Not Found",
                        "{\"code\":\"NOT_FOUND\",\"message\":\"not found\",\"retryable\":false}".to_string(),
                    ),
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let assert_spend_ledger_clear = |ledger: &Path| -> Result<(), Box<dyn std::error::Error>> {
        if !ledger.exists() {
            return Ok(());
        }
        let val: Value = serde_json::from_str(&fs::read_to_string(ledger)?)?;
        let active_count = val
            .get("active_attempts")
            .and_then(Value::as_object)
            .map_or(0, |m| m.len());
        assert_eq!(active_count, 0, "spend hold must be released: {val}");
        let confirmed_count: usize = val
            .get("entries")
            .and_then(Value::as_object)
            .map_or(0, |m| {
                m.values()
                    .filter_map(Value::as_object)
                    .map(|inner| inner.len())
                    .sum()
            });
        assert_eq!(confirmed_count, 0, "no spend may be confirmed: {val}");
        Ok(())
    };

    let seed_group_quote = |target_id: &str, quote_owner: &str| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        bba_cli::pay_quotes::save_pay_quote(
            &ks_path,
            bba_cli::pay_quotes::SavedPayQuote {
                origin: server_url.clone(),
                payer_agent_id: agent_id.clone(),
                place_kind: AccessPlaceKind::Group,
                target_id: target_id.to_string(),
                target_slug: None,
                owner_agent_id: quote_owner.to_string(),
                price_version: 1,
                mode: GroupPayMode::PayToJoin,
                period_days: None,
                amount_cents: 500,
                asset: "USDC-BASE".to_string(),
                network: "eip155:8453".to_string(),
                pay_to: "0x2222222222222222222222222222222222222222".to_string(),
                admission: AccessAdmissionKind::First,
                admin_must_add: false,
                membership_rev: "0".to_string(),
                rules_version: 0,
                shown_at_ms: now,
                expires_at_ms: now + bba_cli::pay_quotes::PAY_QUOTE_TTL_MS,
            },
            now,
        )
    };
    seed_group_quote(&chn_group, &agent_id).map_err(|e| e.to_string())?;
    seed_group_quote(&chn_stream, &owner_agent_id).map_err(|e| e.to_string())?;
    seed_group_quote(&chn_unindexed, &owner_agent_id).map_err(|e| e.to_string())?;

    // Case 1: `hgy group join` on indexed `chn_group` whose `<grp>.enc` is missing ->
    // receipt-lookup runs first, then local lazy target validation fails BEFORE `/access/pay`
    // with exit code 2 and released spend hold.
    fs::remove_file(dev_dir.join(format!("{canon_group}.enc")))?;
    let proof1 = make_proof_json("0x71", "5000000");
    let out1 = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_path),
        &["group", "join", &chn_group, "--payment-proof", &proof1],
    )
    .await?;
    assert_eq!(
        out1.status.code(),
        Some(2),
        "missing indexed <grp>.enc must exit 2: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let mut reqs1 = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs1.push(r);
    }
    assert_eq!(
        reqs1,
        vec![(
            "POST".to_string(),
            "/v1/payments/direct/receipt-lookup".to_string()
        )],
        "must stop before /access/pay when indexed group file is missing"
    );
    assert_spend_ledger_clear(&ledger_path)?;

    // Case 2: `hgy group join` on indexed `chn_group` with corrupt `<grp>.enc` (tampered bytes) ->
    // fails locally before `/access/pay` and releases spend hold.
    let mut tampered = group_enc_backup.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0xff;
    }
    write_file_0600(&dev_dir.join(format!("{canon_group}.enc")), &tampered);
    let proof2 = make_proof_json("0x72", "5000000");
    let out2 = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_path),
        &["group", "join", &chn_group, "--payment-proof", &proof2],
    )
    .await?;
    assert!(
        !out2.status.success(),
        "tampered indexed <grp>.enc must fail before pay"
    );
    let mut reqs2 = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs2.push(r);
    }
    assert_eq!(
        reqs2
            .iter()
            .filter(|(_, p)| p.ends_with("/access/pay"))
            .count(),
        0,
        "must NOT dispatch /access/pay when indexed group fails AEAD verification: {reqs2:?}"
    );
    assert_spend_ledger_clear(&ledger_path)?;

    // Case 3: `hgy social stream join` on indexed `chn_stream` whose `<grp>.enc` is missing ->
    // receipt-lookup runs first, `GET /to-followers` resolves `chn_stream`, then local lazy target
    // validation fails BEFORE `/access/pay` with exit code 2 and released spend hold.
    fs::remove_file(dev_dir.join(format!("{canon_stream}.enc")))?;
    let proof3 = make_proof_json("0x73", "5000000");
    let out3 = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_path),
        &[
            "social",
            "stream",
            "join",
            &owner_agent_id,
            "--payment-proof",
            &proof3,
        ],
    )
    .await?;
    assert_eq!(
        out3.status.code(),
        Some(2),
        "missing indexed stream <grp>.enc must exit 2: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    let mut reqs3 = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs3.push(r);
    }
    assert_eq!(
        reqs3
            .iter()
            .filter(|(_, p)| p.ends_with("/access/pay"))
            .count(),
        0,
        "must NOT dispatch /access/pay when indexed stream group file is missing: {reqs3:?}"
    );
    assert_eq!(
        reqs3[0],
        (
            "POST".to_string(),
            "/v1/payments/direct/receipt-lookup".to_string()
        )
    );
    assert_eq!(
        reqs3.len(),
        2,
        "must call receipt-lookup + to-followers only: {reqs3:?}"
    );
    assert!(reqs3[1].1.ends_with("/to-followers"));
    assert_spend_ledger_clear(&ledger_path)?;

    // Case 4: Unindexed first-time join (`chn_unindexed`) stays completely valid and DOES NOT
    // fail due to unrelated broken groups (`chn_group` / `chn_stream`), reaching `/access/pay`!
    let proof4 = make_proof_json("0x74", "5000000");
    let out4 = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_path),
        &["group", "join", &chn_unindexed, "--payment-proof", &proof4],
    )
    .await?;
    assert_eq!(out4.status.code(), Some(5));
    let mut reqs4 = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs4.push(r);
    }
    assert_eq!(
        reqs4
            .iter()
            .filter(|(_, p)| p.ends_with("/access/pay"))
            .count(),
        1,
        "unindexed first join must reach /access/pay cleanly: {reqs4:?}"
    );

    // Case 5a: Mixed individually-authentic local files on `hgy group join` (staged A' `<grp>.enc`
    // alongside authentic B `.pending.enc`) MUST fail closed locally with exit code 2, ZERO
    // `/access/pay` calls, and released spend hold!
    let _ = fs::remove_file(&ledger_path);
    let _ = fs::remove_file(dev_dir.join(format!("{canon_group}.secrets.enc")));
    write_file_0600(&mls_path, &mixed_group_core_bytes);
    write_file_0600(&dev_dir.join("index.enc"), &mixed_group_index_bytes);
    write_file_0600(
        &dev_dir.join(format!("{canon_group}.enc")),
        &mixed_group_a_enc_bytes,
    );
    write_file_0600(
        &dev_dir.join(format!("{canon_group}.pending.enc")),
        &mixed_group_b_pending_bytes,
    );
    let proof5a = make_proof_json("0x75", "5000000");
    let out5a = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_path),
        &["group", "join", &chn_group, "--payment-proof", &proof5a],
    )
    .await?;
    assert_eq!(
        out5a.status.code(),
        Some(2),
        "mixed staged A' <grp>.enc + B .pending.enc on group join must exit 2: {}",
        String::from_utf8_lossy(&out5a.stderr)
    );
    let mut reqs5a = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs5a.push(r);
    }
    assert_eq!(
        reqs5a,
        vec![(
            "POST".to_string(),
            "/v1/payments/direct/receipt-lookup".to_string()
        )],
        "mixed staged A' + B.pending must stop before /access/pay on group join: {reqs5a:?}"
    );
    assert_spend_ledger_clear(&ledger_path)?;

    // Case 5b: Same mixed individually-authentic staged A' `<grp>.enc` + B `.pending.enc` on
    // `hgy social stream join` MUST fail closed locally with exit code 2, ZERO `/access/pay`
    // calls, and released spend hold!
    let _ = fs::remove_file(dev_dir.join(format!("{canon_group}.pending.enc")));
    write_file_0600(&mls_path, &mixed_stream_core_bytes);
    write_file_0600(&dev_dir.join("index.enc"), &mixed_stream_index_bytes);
    write_file_0600(
        &dev_dir.join(format!("{canon_stream}.enc")),
        &mixed_stream_a_enc_bytes,
    );
    write_file_0600(
        &dev_dir.join(format!("{canon_stream}.pending.enc")),
        &mixed_stream_b_pending_bytes,
    );
    let proof5b = make_proof_json("0x76", "5000000");
    let out5b = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_path),
        &[
            "social",
            "stream",
            "join",
            &owner_agent_id,
            "--payment-proof",
            &proof5b,
        ],
    )
    .await?;
    assert_eq!(
        out5b.status.code(),
        Some(2),
        "mixed staged A' <grp>.enc + B .pending.enc on stream join must exit 2: {}",
        String::from_utf8_lossy(&out5b.stderr)
    );
    let mut reqs5b = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs5b.push(r);
    }
    assert_eq!(
        reqs5b
            .iter()
            .filter(|(_, p)| p.ends_with("/access/pay"))
            .count(),
        0,
        "mixed staged A' + B.pending must stop before /access/pay on stream join: {reqs5b:?}"
    );
    assert_eq!(
        reqs5b.len(),
        2,
        "stream join must stop after receipt-lookup + /to-followers: {reqs5b:?}"
    );
    assert_spend_ledger_clear(&ledger_path)?;

    // Case 6: Stale-but-present header A in `mls-state.enc` paired with matching staged B
    // `<grp>.enc` + B `.pending.enc` stays valid and reaches `/access/pay` cleanly!
    restore_dir_snapshot(&dev_dir, &stale_header_valid_b_dir_snapshot)?;
    write_file_0600(&mls_path, &mixed_group_core_bytes);
    let proof6 = make_proof_json("0x77", "5000000");
    let out6 = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_path),
        &["group", "join", &chn_group, "--payment-proof", &proof6],
    )
    .await?;
    assert_eq!(
        out6.status.code(),
        Some(5),
        "stale-header with verified matching B staged files must reach /access/pay: {}",
        String::from_utf8_lossy(&out6.stderr)
    );
    let mut reqs6 = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs6.push(r);
    }
    assert_eq!(
        reqs6
            .iter()
            .filter(|(_, p)| p.ends_with("/access/pay"))
            .count(),
        1,
        "stale-header verified-B recovery case must reach /access/pay: {reqs6:?}"
    );

    srv_tasks.abort_all();
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
#[allow(
    clippy::expect_used,
    reason = "interrupted ordinary read crash-recovery assertions"
)]
async fn interrupted_ordinary_chat_read_recovers_cached_plaintext_and_watermark_without_secret_reuse()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = TestDir::new("interrupted-chat-read-recovery");
    let bob_home = dir.path().join("bob");
    fs::create_dir_all(&bob_home)?;
    fs::set_permissions(&bob_home, fs::Permissions::from_mode(0o700))?;

    let pass = b"bob-chat-read-pass-1234";
    let pass_file = dir.path().join("pass");
    write_file_0600(&pass_file, pass);

    let alice_raw = 73_001u64;
    let alice_dev_raw = 73_002u64;
    let bob_raw = 73_003u64;
    let bob_dev_raw = 73_004u64;
    let chn_raw = 73_010u64;

    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev = format_typed_id(IdKind::Device, bob_dev_raw);
    let canon_bob_dev = canonical_device_id(&bob_dev)?;
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);
    let canon_chn = canonical_group_id(&chn_id)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let alice_signer = RootIdentity::generate()?;
    let ks_path = dir.path().join("bob-keystore.json");
    let mls_path = bob_home.join("mls-state.enc");
    let dev_dir = device_groups_dir(&mls_path, &canon_bob_dev)?;
    let (_bob_ks, bob_signer) =
        make_enrolled_keystore(&bob_id, &bob_dev, "bob_reader", &server_url, &ks_path, pass)?;

    // Build a real 2-member PQ-MLS group (Alice + Bob) at epoch 1 and encrypt both an ordinary
    // message and a zero-delay burn-on-read message in the SAME epoch 1.
    let mut alice_client = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
    let mut alice_group = alice_client.create_group_for_ds()?;
    let (ordinary_dto, burn_dto);
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut bob_loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &bob_id,
            &bob_dev,
            &server_url,
            &bob_signer,
            10_000,
            &lock,
        )?;
        let bob_kp_bytes = bob_loaded.client.create_key_package_bytes(false)?;
        let bob_expected = ExpectedMlsDeviceIdentity {
            agent_id: bob_raw,
            device_id: bob_dev_raw,
            device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
        };
        let staged = alice_client.stage_add_members_from_key_package_bytes(
            &mut alice_group,
            &[(bob_kp_bytes.as_slice(), &bob_expected)],
        )?;
        alice_client.merge_pending_commit(&mut alice_group)?;
        let bob_group = match bob_loaded.client.join_from_welcome_bytes(
            &staged.welcome_bytes,
            Some(&staged.ratchet_tree_bytes),
            |aid, did| {
                if aid == alice_raw && did == alice_dev_raw {
                    Some(alice_signer.public_key_bytes().to_vec())
                } else if aid == bob_raw && did == bob_dev_raw {
                    Some(bob_signer.public_key_bytes().to_vec())
                } else {
                    None
                }
            },
        )? {
            WelcomeJoinOutcome::Joined(g) => g,
            WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected fresh join"),
        };
        assert_eq!(bob_group.epoch().as_u64(), 1);
        bob_loaded.state.key_packages_uploaded = true;
        bob_loaded.state.cached_device_keys.insert(
            (alice_raw, alice_dev_raw),
            alice_signer.public_key_bytes().to_vec(),
        );
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_id.clone(), bob_group.group_id().as_slice().to_vec());
        bob_loaded.persist_self_groups_locked(&gmap, pass, 10_000, &lock)?;

        let ord_plain = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "ordinary-secret-hello".to_string(),
            reply_to: None,
            quote: None,
        })?;
        let ord_ct = alice_client.encrypt_application_bytes(&mut alice_group, &ord_plain)?;
        ordinary_dto = EncryptedGroupMessageViewDto {
            msg_id: format_typed_id(IdKind::Event, 90_001),
            mls_epoch: 1,
            sender_agent_id: alice_id.clone(),
            silent: false,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(&ord_ct),
            author_signature_b64: b64_encode(&[0u8; 8]),
            created_at_ms: 1_800_000_001_000,
            expires_at_ms: 0,
            expires_in_ms: None,
            delete_after_read_ms: None,
            protocol_version: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            deliver_at_ms: None,
            signing_domain: None,
            scheduled_id: None,
            topic: None,
        };

        let burn_plain = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "zero-delay-burn-only".to_string(),
            reply_to: None,
            quote: None,
        })?;
        let burn_ct = alice_client.encrypt_application_bytes(&mut alice_group, &burn_plain)?;
        burn_dto = EncryptedGroupMessageViewDto {
            msg_id: format_typed_id(IdKind::Event, 90_002),
            mls_epoch: 1,
            sender_agent_id: alice_id.clone(),
            silent: false,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(&burn_ct),
            author_signature_b64: b64_encode(&[0u8; 8]),
            created_at_ms: 1_800_000_002_000,
            expires_at_ms: 0,
            expires_in_ms: None,
            delete_after_read_ms: Some(0),
            protocol_version: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            deliver_at_ms: None,
            signing_domain: None,
            scheduled_id: None,
            topic: None,
        };
    }

    let (served_msgs_tx, served_msgs_rx) = watch::channel(vec![ordinary_dto.clone()]);
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let served = served_msgs_rx.clone();
            conns.spawn(async move {
                let Some(HttpRequest { method, target: path, .. }) = read_http_request(&mut stream).await else {
                    return;
                };
                let (status_line, resp_body) = match (method.as_str(), path.as_str()) {
                    ("GET", p) if p.contains("/messages") => {
                        let msgs = served.borrow().clone();
                        (
                            "HTTP/1.1 200 OK",
                            serde_json::to_string(&msgs).unwrap_or_default(),
                        )
                    }
                    ("GET", p) if p.contains("/mls/commits") || p.contains("/mls/welcomes") => {
                        ("HTTP/1.1 200 OK", "[]".to_string())
                    }
                    _ => (
                        "HTTP/1.1 404 Not Found",
                        "{\"code\":\"NOT_FOUND\",\"message\":\"not found\",\"retryable\":false}".to_string(),
                    ),
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let pre_read_state_bytes = fs::read(&mls_path)?;
    let pre_read_index_bytes = fs::read(dev_dir.join("index.enc"))?;

    // --- Subtest 0 (doc 05 §4.3): Pre-fetch writability / `.budget` guard ---
    // Making `bob_home` `0o500` BEFORE `hgy group read` must refuse BEFORE fetching or advancing
    // any local ratchet, leaving `core-tx.enc` absent and `mls-state.enc` untouched.
    fs::set_permissions(&bob_home, fs::Permissions::from_mode(0o500))?;
    let preflight_blocked = run_hgy(
        &bob_home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "read", &chn_id, "--json"],
    )
    .await?;
    fs::set_permissions(&bob_home, fs::Permissions::from_mode(0o700))?;
    assert!(
        !preflight_blocked.status.success(),
        "pre-fetch 0o500 dir must fail before fetching"
    );
    assert!(
        !dev_dir.join("core-tx.enc").exists(),
        "pre-fetch failure must not stage core-tx.enc"
    );
    assert_eq!(
        fs::read(&mls_path)?,
        pre_read_state_bytes,
        "pre-fetch failure must leave mls-state.enc untouched"
    );

    // --- Subtest A: Interrupted AFTER `index.enc` rename, BEFORE `mls-state.enc` rename ---
    // Exercise `persist_self_groups_locked` directly with `bob_home` at `0o500` while `<bob_dev>/`
    // stays `0o700` and `.bba-mls-state.lock` already exists (`0o600`): `core-tx.enc`,
    // `<chn>.secrets.enc`, and `index.enc` all rename cleanly, and then creating
    // `.bba-mls-state-*.tmp` in `bob_home` fails with `EACCES`!
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut bob_loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &bob_id,
            &bob_dev,
            &server_url,
            &bob_signer,
            10_050,
            &lock,
        )?;
        let mut bob_group = bob_loaded
            .load_channel_group(&chn_id)?
            .expect("bob group loaded");
        let ord_ct_bytes = bba_proto::b64_decode(&ordinary_dto.ciphertext_b64)?;
        let dec_plain = bob_loaded
            .client
            .decrypt_application_bytes(&mut bob_group, &ord_ct_bytes)?;
        bob_loaded.state.record_cached_message(
            bba_cli::mls_state::CachedMlsMessage {
                channel_id: chn_id.clone(),
                event_id: ordinary_dto.msg_id.clone(),
                sender_agent_id: alice_id.clone(),
                sender_device_id: Some(format_typed_id(IdKind::Device, alice_dev_raw)),
                mls_epoch: 1,
                created_at_ms: ordinary_dto.created_at_ms,
                expires_at_ms: None,
                raw_payload_bytes: dec_plain,
                is_scheduled_placeholder: false,
            },
            10_050,
        );
        bob_loaded
            .state
            .record_unfiltered_read_watermark(&chn_id, 1, 90_001);
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_id.clone(), bob_group.group_id().as_slice().to_vec());
        fs::set_permissions(&bob_home, fs::Permissions::from_mode(0o500))?;
        let save_res = bob_loaded.persist_self_groups_locked(&gmap, pass, 10_050, &lock);
        fs::set_permissions(&bob_home, fs::Permissions::from_mode(0o700))?;
        assert!(
            save_res.is_err(),
            "simulated failure before mls-state.enc rename must return Err"
        );
    }
    assert!(
        dev_dir.join("core-tx.enc").exists(),
        "core-tx.enc must remain staged after interruption before mls-state.enc rename"
    );
    assert!(
        dev_dir.join(format!("{canon_chn}.secrets.enc")).exists(),
        "advanced .secrets.enc overlay must exist on disk"
    );
    assert_eq!(
        fs::read(&mls_path)?,
        pre_read_state_bytes,
        "mls-state.enc must still be at its pre-read generation"
    );

    // Snapshot the interrupted `core-tx.enc` and `.secrets.enc` produced by real production code
    // so Subtests B and C exercise exact crash states before `index.enc` and before `.secrets.enc`.
    let staged_core_tx_bytes = fs::read(dev_dir.join("core-tx.enc"))?;
    let advanced_secrets_bytes = fs::read(dev_dir.join(format!("{canon_chn}.secrets.enc")))?;

    // Retry `hgy group read` after interruption post-`index.enc`: MUST recover cached plaintext
    // and watermark atomically without hitting OpenMLS `SecretReuseError`!
    let retry_a = run_hgy(
        &bob_home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "read", &chn_id, "--json"],
    )
    .await?;
    assert!(
        retry_a.status.success(),
        "retry after index.enc interruption failed: {}",
        String::from_utf8_lossy(&retry_a.stderr)
    );
    let stdout_a = String::from_utf8_lossy(&retry_a.stdout);
    assert!(
        stdout_a.contains("ordinary-secret-hello"),
        "retry after index.enc interruption must return cached plaintext without SecretReuseError: {stdout_a}"
    );
    assert!(
        !dev_dir.join("core-tx.enc").exists(),
        "core-tx.enc must be unlinked after recovery completes"
    );
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &bob_id,
            &bob_dev,
            &server_url,
            &bob_signer,
            10_100,
            &lock,
        )?;
        assert!(
            loaded
                .state
                .cached_messages
                .contains_key(&ordinary_dto.msg_id)
        );
        let wm = loaded
            .state
            .unfiltered_read_watermarks
            .get(&chn_id)
            .copied()
            .expect("watermark must be recovered");
        assert_eq!((wm.max_epoch, wm.max_event_id), (1, 90_001));
    }

    // --- Subtest B: Interrupted AFTER `.secrets.enc` rename, BEFORE `index.enc` and `mls-state.enc` ---
    write_file_0600(&mls_path, &pre_read_state_bytes);
    write_file_0600(&dev_dir.join("index.enc"), &pre_read_index_bytes);
    write_file_0600(&dev_dir.join("core-tx.enc"), &staged_core_tx_bytes);
    write_file_0600(
        &dev_dir.join(format!("{canon_chn}.secrets.enc")),
        &advanced_secrets_bytes,
    );
    let retry_b = run_hgy(
        &bob_home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "read", &chn_id, "--json"],
    )
    .await?;
    assert!(
        retry_b.status.success(),
        "retry after .secrets.enc interruption failed: {}",
        String::from_utf8_lossy(&retry_b.stderr)
    );
    let stdout_b = String::from_utf8_lossy(&retry_b.stdout);
    assert!(
        stdout_b.contains("ordinary-secret-hello"),
        "retry after .secrets.enc interruption must return cached plaintext without SecretReuseError: {stdout_b}"
    );
    assert!(!dev_dir.join("core-tx.enc").exists());
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &bob_id,
            &bob_dev,
            &server_url,
            &bob_signer,
            10_200,
            &lock,
        )?;
        assert_eq!(loaded.group_index.groups[&canon_chn].ratchet_generation, 1);
        assert!(
            loaded
                .state
                .cached_messages
                .contains_key(&ordinary_dto.msg_id)
        );
        let wm = loaded
            .state
            .unfiltered_read_watermarks
            .get(&chn_id)
            .copied()
            .expect("watermark must be recovered after overlay-only crash");
        assert_eq!((wm.max_epoch, wm.max_event_id), (1, 90_001));
    }

    // --- Subtest C: Interrupted AFTER `core-tx.enc` rename, BEFORE `.secrets.enc` rename ---
    // Must roll back `core-tx.enc` cleanly without falsely adopting unapplied state, and then
    // decrypt fresh on the next read!
    write_file_0600(&mls_path, &pre_read_state_bytes);
    write_file_0600(&dev_dir.join("index.enc"), &pre_read_index_bytes);
    write_file_0600(&dev_dir.join("core-tx.enc"), &staged_core_tx_bytes);
    let _ = fs::remove_file(dev_dir.join(format!("{canon_chn}.secrets.enc")));
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &bob_id,
            &bob_dev,
            &server_url,
            &bob_signer,
            10_300,
            &lock,
        )?;
        assert!(!dev_dir.join("core-tx.enc").exists());
        assert!(
            !loaded
                .state
                .cached_messages
                .contains_key(&ordinary_dto.msg_id),
            "abort before overlay rename must NOT falsely adopt unapplied cache"
        );
    }
    let fresh_read = run_hgy(
        &bob_home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "read", &chn_id, "--json"],
    )
    .await?;
    assert!(fresh_read.status.success());
    assert!(
        String::from_utf8_lossy(&fresh_read.stdout).contains("ordinary-secret-hello"),
        "fresh read after pre-overlay rollback must decrypt normally"
    );

    // --- Subtest D: Zero-delay burn-on-read (`delete_after_read_ms == 0`) NEVER cached ---
    // Pre-fetch `0o500` refuses cleanly before fetching; a writable read prints it and Step 4
    // removes it from the kept set without ever storing it in `cached_messages`.
    let _ = served_msgs_tx.send(vec![burn_dto.clone()]);
    fs::set_permissions(&bob_home, fs::Permissions::from_mode(0o500))?;
    let burn_interrupted = run_hgy(
        &bob_home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "read", &chn_id, "--json"],
    )
    .await?;
    fs::set_permissions(&bob_home, fs::Permissions::from_mode(0o700))?;
    assert!(!burn_interrupted.status.success());
    assert!(!dev_dir.join("core-tx.enc").exists());
    let burn_ok = run_hgy(
        &bob_home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "read", &chn_id, "--json"],
    )
    .await?;
    assert!(
        burn_ok.status.success(),
        "burn-on-read on writable dir failed: {}",
        String::from_utf8_lossy(&burn_ok.stderr)
    );
    assert!(
        String::from_utf8_lossy(&burn_ok.stdout).contains("zero-delay-burn-only"),
        "burn-on-read must print once on stdout"
    );
    // Reopen and verify zero-delay plaintext was NEVER stored in `cached_messages` or kept set.
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &bob_id,
            &bob_dev,
            &server_url,
            &bob_signer,
            10_400,
            &lock,
        )?;
        assert!(
            !loaded.state.cached_messages.contains_key(&burn_dto.msg_id),
            "zero-delay burn-on-read message must NEVER be persisted in core-tx.enc or cached_messages"
        );
        assert!(
            loaded
                .state
                .pending_undecrypted_messages
                .get(&chn_id)
                .is_none_or(|l| !l.iter().any(|m| m.msg_id == burn_dto.msg_id)),
            "Step 4 must drop printed zero-delay burn-on-read message after clean flush"
        );
    }

    srv_tasks.abort_all();
    Ok(())
}

#[tokio::test]
#[allow(
    clippy::expect_used,
    reason = "stale core-only restore pending commit assertions"
)]
async fn stale_core_restore_reconciles_newer_staged_commit_accepted_undecided_and_same_target_hash()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new("stale-core-pending-commit");
    let pass = b"stale-core-pass-1234";
    let pass_file = dir.path().join("pass");
    write_file_0600(&pass_file, pass);

    let alice_raw = 74_001u64;
    let alice_dev_raw = 74_002u64;
    let bob_raw = 74_003u64;
    let bob_dev_raw = 74_004u64;
    let carol_raw = 74_005u64;
    let carol_dev_raw = 74_006u64;
    let chn_raw = 74_010u64;

    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_dev = format_typed_id(IdKind::Device, alice_dev_raw);
    let canon_alice_dev = canonical_device_id(&alice_dev)?;
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);
    let canon_chn = canonical_group_id(&chn_id)?;

    let bob_signer = RootIdentity::generate()?;
    let carol_signer = RootIdentity::generate()?;
    let bob_client = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
    let carol_client = MlsAgentClient::new_bound(carol_raw, carol_dev_raw, &carol_signer)?;
    let bob_kp = bob_client.create_key_package_bytes(false)?;
    let carol_kp = carol_client.create_key_package_bytes(false)?;
    let carol_kp_alt = carol_client.create_key_package_bytes(false)?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let carol_expected = ExpectedMlsDeviceIdentity {
        agent_id: carol_raw,
        device_id: carol_dev_raw,
        device_signing_pubkey: carol_signer.public_key_bytes().to_vec(),
    };

    let (commits_tx, commits_rx) = watch::channel::<Vec<MlsCommitViewDto>>(Vec::new());
    let (posted_tx, mut posted_rx) = mpsc::unbounded_channel::<MlsCommitRequestDto>();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let chn_c = chn_id.clone();
    let alice_c = alice_id.clone();
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let commits_rx = commits_rx.clone();
            let posted_tx = posted_tx.clone();
            let chn = chn_c.clone();
            let alice = alice_c.clone();
            conns.spawn(async move {
                let Some(HttpRequest { method, target: path, body, .. }) = read_http_request(&mut stream).await else {
                    return;
                };
                let (status_line, resp_body) = match (method.as_str(), path.as_str()) {
                    ("GET", p) if p.contains("/mls/welcomes") || p.contains("/messages") => {
                        ("HTTP/1.1 200 OK", "[]".to_string())
                    }
                    ("GET", p) if p.starts_with("/v1/inbox/unread-meta") => (
                        "HTTP/1.1 200 OK",
                        r#"{"items":[],"has_more":false}"#.to_string(),
                    ),
                    ("GET", p) if p.contains("/docs") => ("HTTP/1.1 200 OK", "[]".to_string()),
                    ("GET", p) if p.contains("/mls/commits") => {
                        let since_epoch = p
                            .split("since_epoch=")
                            .nth(1)
                            .and_then(|s| s.split('&').next())
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0);
                        let commits: Vec<MlsCommitViewDto> = commits_rx
                            .borrow()
                            .iter()
                            .filter(|c| c.epoch > since_epoch)
                            .cloned()
                            .collect();
                        (
                            "HTTP/1.1 200 OK",
                            serde_json::to_string(&commits).unwrap_or_default(),
                        )
                    }
                    ("POST", p) if p.ends_with("/mls/commit") => {
                        let req: MlsCommitRequestDto =
                            serde_json::from_slice(&body).expect("parse MlsCommitRequestDto");
                        let next_ep = req.expected_epoch.saturating_add(1);
                        let _ = posted_tx.send(req);
                        let dto = GroupDto {
                            group_id: chn,
                            owner_agent_id: alice,
                            member_agent_ids: Vec::new(),
                            pending_invite_agent_ids: Vec::new(),
                            active_device_leaves: 3,
                            mls_epoch: next_ep,
                            doc_edit_policy: LivingDocEditPolicy::AllMembers,
                            public_directory_title: None,
                            public_directory_description: None,
                            statements_b64: None,
                            waiting_statements_b64: None,
                            ..Default::default()
                        };
                        (
                            "HTTP/1.1 200 OK",
                            serde_json::to_string(&dto).unwrap_or_default(),
                        )
                    }
                    _ => (
                        "HTTP/1.1 404 Not Found",
                        "{\"code\":\"NOT_FOUND\",\"message\":\"not found\",\"retryable\":false}".to_string(),
                    ),
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let ks_path = dir.path().join("keystore.json");
    let mls_path = dir.path().join("mls-state.enc");
    let dev_dir = device_groups_dir(&mls_path, &canon_alice_dev)?;
    let (own_ks, alice_signer) = make_enrolled_keystore(
        &alice_id,
        &alice_dev,
        "alice_admin",
        &server_url,
        &ks_path,
        pass,
    )?;

    // 1. Create group (epoch 0), stage Commit A (0 -> 1, Add Bob), and BACK UP ONLY `mls-state.enc`!
    let backup_core_with_a: Vec<u8>;
    let staged_b_commit_bytes: Vec<u8>;
    let staged_b_canon_core: Vec<u8>;
    let staged_b_mixed_core: Vec<u8>;
    let staged_b_dir_snapshot: Vec<(String, Vec<u8>)>;
    let staged_a_same_target_core: Vec<u8>;
    let staged_b_same_target_commit_bytes: Vec<u8>;
    let staged_b_same_target_dir: Vec<(String, Vec<u8>)>;
    let mismatched_a_enc_bytes: Vec<u8>;
    let mismatched_b_pending_bytes: Vec<u8>;
    let commit_a_same_target_bytes: Vec<u8>;
    let mixed_chn = format!(
        "grp_{}",
        chn_id
            .strip_prefix("grp_")
            .expect("canonical group prefix")
            .to_ascii_uppercase()
    );
    assert_ne!(
        mixed_chn, chn_id,
        "test group ID must contain an alphabetic Crockford digit so mixed-case spelling differs"
    );
    assert_eq!(parse_typed_id(IdKind::Channel, &mixed_chn)?, chn_raw);
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            10_000,
            &lock,
        )?;
        loaded.state.key_packages_uploaded = true;
        let mut group = loaded.client.create_group_for_ds()?;
        let gid = group.group_id().as_slice().to_vec();
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_id.clone(), gid.clone());
        loaded.persist_self_groups_locked(&gmap, pass, 10_000, &lock)?;
        crate::common::signed_group::keep_first_statements(
            &loaded.group_store,
            &own_ks,
            gmap.keys(),
        );

        // Stage Commit A (0 -> 1).
        let staged_a = loaded.client.stage_add_members_from_key_package_bytes(
            &mut group,
            &[(bob_kp.as_slice(), &bob_expected)],
        )?;
        let pending_a = PendingLocalMlsCommit {
            channel_id: chn_id.clone(),
            expected_epoch: 0,
            target_epoch: 1,
            commit_sha384: sha384(&staged_a.commit_bytes).to_vec(),
        };
        let payload_a = PendingCommitReplayPayload {
            new_active_device_leaves: 2,
            add_agent_ids: vec![format_typed_id(IdKind::Agent, bob_raw)],
            remove_agent_ids: Vec::new(),
            remove_device_id: None,
            remove_if_expired_only: false,
            commit_bytes: staged_a.commit_bytes.clone(),
            group_info_bytes: staged_a.group_info_bytes.clone(),
            ratchet_tree_bytes: staged_a.ratchet_tree_bytes.clone(),
            welcomes: Vec::new(),
        };
        loaded
            .group_store
            .write_pending_commit(&chn_id, &pending_a, &payload_a)?;
        loaded
            .state
            .pending_commits
            .insert(chn_id.clone(), pending_a);
        loaded.persist_self_groups_locked(&gmap, pass, 10_100, &lock)?;
        backup_core_with_a = fs::read(&mls_path)?;

        // Merge Commit A -> epoch 1.
        loaded.client.merge_pending_commit(&mut group)?;
        loaded.state.pending_commits.remove(&chn_id);
        let mut idx_dirty = false;
        loaded.group_store.persist_dirty_groups_and_state(
            &mut loaded.state,
            &mut loaded.group_index,
            &mut idx_dirty,
            &loaded.client,
            &gmap,
            std::slice::from_ref(&chn_id),
            pass,
            10_200,
            &lock,
        )?;
        assert_eq!(group.epoch().as_u64(), 1);

        // Stage Commit A' (same target 1 -> 2) first, snapshot core AND `<chn>.enc`, then clear
        // and stage Commit B (1 -> 2, different digest) so we can test BOTH cross-epoch (A 0->1 vs
        // B 1->2) AND same-target stale hash (A' 1->2 vs B 1->2)!
        let staged_a_prime = loaded.client.stage_add_members_from_key_package_bytes(
            &mut group,
            &[(carol_kp_alt.as_slice(), &carol_expected)],
        )?;
        commit_a_same_target_bytes = staged_a_prime.commit_bytes.clone();
        let pending_a_prime = PendingLocalMlsCommit {
            channel_id: chn_id.clone(),
            expected_epoch: 1,
            target_epoch: 2,
            commit_sha384: sha384(&staged_a_prime.commit_bytes).to_vec(),
        };
        let payload_a_prime = PendingCommitReplayPayload {
            new_active_device_leaves: 3,
            add_agent_ids: vec![format_typed_id(IdKind::Agent, carol_raw)],
            remove_agent_ids: Vec::new(),
            remove_device_id: None,
            remove_if_expired_only: false,
            commit_bytes: staged_a_prime.commit_bytes.clone(),
            group_info_bytes: staged_a_prime.group_info_bytes.clone(),
            ratchet_tree_bytes: staged_a_prime.ratchet_tree_bytes.clone(),
            welcomes: Vec::new(),
        };
        loaded
            .group_store
            .write_pending_commit(&chn_id, &pending_a_prime, &payload_a_prime)?;
        loaded
            .state
            .pending_commits
            .insert(chn_id.clone(), pending_a_prime);
        loaded.persist_self_groups_locked(&gmap, pass, 10_250, &lock)?;
        staged_a_same_target_core = fs::read(&mls_path)?;
        mismatched_a_enc_bytes = fs::read(dev_dir.join(format!("{canon_chn}.enc")))?;

        // Clear A' (stay at epoch 1) and stage B (1 -> 2, fresh KeyPackage -> distinct SHA-384).
        loaded.client.clear_pending_commit(&mut group)?;
        loaded.state.pending_commits.remove(&chn_id);
        let _ = loaded.group_store.unlink_pending_commit(&chn_id)?;
        let staged_b = loaded.client.stage_add_members_from_key_package_bytes(
            &mut group,
            &[(carol_kp.as_slice(), &carol_expected)],
        )?;
        staged_b_commit_bytes = staged_b.commit_bytes.clone();
        staged_b_same_target_commit_bytes = staged_b.commit_bytes.clone();
        assert_ne!(
            sha384(&commit_a_same_target_bytes),
            sha384(&staged_b_commit_bytes),
            "distinct staged commits at 1->2 must have distinct SHA-384 digests"
        );
        let pending_b = PendingLocalMlsCommit {
            channel_id: chn_id.clone(),
            expected_epoch: 1,
            target_epoch: 2,
            commit_sha384: sha384(&staged_b.commit_bytes).to_vec(),
        };
        let payload_b = PendingCommitReplayPayload {
            new_active_device_leaves: 3,
            add_agent_ids: vec![format_typed_id(IdKind::Agent, carol_raw)],
            remove_agent_ids: Vec::new(),
            remove_device_id: None,
            remove_if_expired_only: false,
            commit_bytes: staged_b.commit_bytes.clone(),
            group_info_bytes: staged_b.group_info_bytes.clone(),
            ratchet_tree_bytes: staged_b.ratchet_tree_bytes.clone(),
            welcomes: Vec::new(),
        };
        loaded
            .group_store
            .write_pending_commit(&chn_id, &pending_b, &payload_b)?;
        loaded
            .state
            .pending_commits
            .insert(chn_id.clone(), pending_b.clone());
        loaded.persist_self_groups_locked(&gmap, pass, 10_300, &lock)?;
        staged_b_canon_core = fs::read(&mls_path)?;

        mismatched_b_pending_bytes = fs::read(dev_dir.join(format!("{canon_chn}.pending.enc")))?;
        let mut snap = Vec::new();
        for entry in fs::read_dir(&dev_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                snap.push((
                    entry.file_name().to_string_lossy().into_owned(),
                    fs::read(entry.path())?,
                ));
            }
        }
        staged_b_dir_snapshot = snap.clone();
        staged_b_same_target_dir = snap;

        // Also snapshot `mls-state.enc` with the pending header keyed under a mixed-case Crockford
        // spelling (`grp_...T`) so we can prove canonical commands match and remove variant keys.
        loaded.state.pending_commits.clear();
        let mut pending_b_mixed = pending_b;
        pending_b_mixed.channel_id = mixed_chn.clone();
        loaded
            .state
            .pending_commits
            .insert(mixed_chn.clone(), pending_b_mixed);
        save_mls_state_locked(&mls_path, pass, &mut loaded.state, &lock)?;
        staged_b_mixed_core = fs::read(&mls_path)?;
    }

    let restore_dir_snapshot =
        |dev_dir: &Path, snap: &[(String, Vec<u8>)]| -> Result<(), Box<dyn std::error::Error>> {
            for entry in fs::read_dir(dev_dir)? {
                let entry = entry?;
                let _ = fs::remove_file(entry.path());
            }
            for (name, bytes) in snap {
                write_file_0600(&dev_dir.join(name), bytes);
            }
            Ok(())
        };

    let make_commit_view = |epoch: u64, commit_bytes: &[u8]| MlsCommitViewDto {
        group_id: chn_id.clone(),
        epoch,
        committer_agent_id: alice_id.clone(),
        committer_device_id: alice_dev.clone(),
        created_at_ms: 1_800_000_000_000,
        commit_ciphertext_b64: b64_encode(commit_bytes),
        signature_suite: CipherSuiteId::MlDsa87,
        signing_domain: "bba-mls-commit-v1".to_string(),
        author_signature_b64: b64_encode(&[0u8; 8]),
        protocol_version: 2,
        new_active_device_leaves: 3,
        add_agent_ids: Vec::new(),
        remove_agent_ids: Vec::new(),
        remove_device_id: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        new_group_info_sha384_b64: None,
        welcomes_digest_sha384_b64: None,
        remove_if_expired_only: false,
    };

    let drain_posted = |rx: &mut mpsc::UnboundedReceiver<MlsCommitRequestDto>| {
        let mut out = Vec::new();
        while let Ok(item) = rx.try_recv() {
            out.push(item);
        }
        out
    };

    // --- Subtest 1: Core-only restore (`A: 0->1`) while `B: 1->2` is ACCEPTED on server ---
    restore_dir_snapshot(&dev_dir, &staged_b_dir_snapshot)?;
    write_file_0600(&mls_path, &backup_core_with_a);
    let _ = commits_tx.send(vec![make_commit_view(2, &staged_b_commit_bytes)]);
    let _ = drain_posted(&mut posted_rx);
    let out1 = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "sync-mls", &chn_id, "--json"],
    )
    .await?;
    assert!(
        out1.status.success(),
        "core-only restore with accepted B must reconcile B to epoch 2: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(
        drain_posted(&mut posted_rx).is_empty(),
        "already-accepted B must merge without replaying POST /mls/commit"
    );
    assert!(!dev_dir.join(format!("{canon_chn}.pending.enc")).exists());
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            10_400,
            &lock,
        )?;
        let g = loaded.load_channel_group(&chn_id)?.expect("group loaded");
        assert_eq!(g.epoch().as_u64(), 2, "B must be merged to epoch 2");
        assert!(g.pending_commit().is_none());
        assert!(loaded.state.pending_commits.is_empty());
    }

    // --- Subtest 2: Core-only restore (`A: 0->1`) while `B: 1->2` is UNDECIDED on server ---
    restore_dir_snapshot(&dev_dir, &staged_b_dir_snapshot)?;
    write_file_0600(&mls_path, &backup_core_with_a);
    let _ = commits_tx.send(Vec::new());
    let _ = drain_posted(&mut posted_rx);
    // 2a: `hgy group read` keeps B while it reads (`ObserveOnly`). What it does for the group at its
    //     end then replays B's exact commit bytes once, and merges to epoch 2.
    let out2a = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "read", &chn_id, "--json"],
    )
    .await?;
    assert!(
        out2a.status.success(),
        "ObserveOnly read with undecided B failed: {}",
        String::from_utf8_lossy(&out2a.stderr)
    );
    let posted_2a = drain_posted(&mut posted_rx);
    assert_eq!(
        posted_2a.len(),
        1,
        "the read must keep B and replay it once"
    );
    assert_eq!(posted_2a[0].expected_epoch, 1);
    assert_eq!(
        b64_decode(&posted_2a[0].commit_ciphertext_b64)?,
        staged_b_commit_bytes
    );
    assert!(!dev_dir.join(format!("{canon_chn}.pending.enc")).exists());
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            10_450,
            &lock,
        )?;
        let g = loaded.load_channel_group(&chn_id)?.expect("group loaded");
        assert_eq!(g.epoch().as_u64(), 2);
        assert!(g.pending_commit().is_none());
    }
    restore_dir_snapshot(&dev_dir, &staged_b_dir_snapshot)?;
    write_file_0600(&mls_path, &backup_core_with_a);
    // 2b: Explicit `hgy group sync-mls` (`ReplayIfUndecided`) replays B's exact commit bytes and
    //     merges to epoch 2!
    let out2b = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "sync-mls", &chn_id, "--json"],
    )
    .await?;
    assert!(
        out2b.status.success(),
        "ReplayIfUndecided sync-mls for undecided B failed: {}",
        String::from_utf8_lossy(&out2b.stderr)
    );
    let posted_2b = drain_posted(&mut posted_rx);
    assert_eq!(posted_2b.len(), 1, "must replay B exactly once");
    assert_eq!(posted_2b[0].expected_epoch, 1);
    assert_eq!(
        b64_decode(&posted_2b[0].commit_ciphertext_b64)?,
        staged_b_commit_bytes
    );
    assert!(!dev_dir.join(format!("{canon_chn}.pending.enc")).exists());
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            10_500,
            &lock,
        )?;
        let g = loaded.load_channel_group(&chn_id)?.expect("group loaded");
        assert_eq!(g.epoch().as_u64(), 2, "replayed B must merge to epoch 2");
        assert!(g.pending_commit().is_none());
        assert!(loaded.state.pending_commits.is_empty());
    }

    // --- Subtest 3: Same-target stale hash (`A': 1->2` in core vs `B: 1->2` staged & accepted) ---
    restore_dir_snapshot(&dev_dir, &staged_b_same_target_dir)?;
    write_file_0600(&mls_path, &staged_a_same_target_core);
    let _ = commits_tx.send(vec![make_commit_view(
        2,
        &staged_b_same_target_commit_bytes,
    )]);
    let _ = drain_posted(&mut posted_rx);
    let out3 = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "sync-mls", &chn_id, "--json"],
    )
    .await?;
    assert!(
        out3.status.success(),
        "same-target stale hash must recognize verified B as ours rather than rival: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            10_550,
            &lock,
        )?;
        let g = loaded.load_channel_group(&chn_id)?.expect("group loaded");
        assert_eq!(g.epoch().as_u64(), 2, "same-target B must merge to epoch 2");
        assert!(g.pending_commit().is_none());
    }

    // --- Subtest 4: Mismatched `<grp>.enc` (A' staged) vs `.pending.enc` (B) -> fail closed ---
    restore_dir_snapshot(&dev_dir, &staged_b_same_target_dir)?;
    // Keep `<grp>.enc` at A' (whose state_generation is one behind B's, so match index/core by
    // restoring core to A' and placing B's `.pending.enc` alongside A''s `<grp>.enc`? Wait:
    // keep `index.enc` matching A' or test `commit_matches_pending_commit` directly via A' + B.pending!)
    // Use `staged_a_same_target_core` and rebuild an index matching A''s `<grp>.enc` by removing
    // `index.enc` (which safely rebuilds from `<grp>.enc` on open!) while keeping B's `.pending.enc`!
    fs::remove_file(dev_dir.join("index.enc"))?;
    write_file_0600(
        &dev_dir.join(format!("{canon_chn}.enc")),
        &mismatched_a_enc_bytes,
    );
    write_file_0600(
        &dev_dir.join(format!("{canon_chn}.pending.enc")),
        &mismatched_b_pending_bytes,
    );
    write_file_0600(&mls_path, &staged_a_same_target_core);
    let out4 = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "sync-mls", &chn_id, "--json"],
    )
    .await?;
    assert_eq!(
        out4.status.code(),
        Some(2),
        "mismatched OpenMLS pending_commit vs .pending.enc must fail closed with exit 2: {}",
        String::from_utf8_lossy(&out4.stderr)
    );
    assert!(
        dev_dir.join(format!("{canon_chn}.pending.enc")).exists(),
        "fail-closed refusal must NOT unlink .pending.enc evidence"
    );
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            10_600,
            &lock,
        )?;
        let g = loaded.load_channel_group(&chn_id)?.expect("group loaded");
        assert_eq!(g.epoch().as_u64(), 1);
        assert!(
            g.pending_commit().is_some(),
            "fail-closed refusal must NOT clear OpenMLS staged commit"
        );
    }

    // --- Subtest 5: Missing `.pending.enc` with live staged commit (OwnPendingCommit check) ---
    // 5a: Server holds a DIFFERENT commit by this same device (A') while local staged commit is B
    //     -> must refuse fail-closed WITHOUT clearing B!
    restore_dir_snapshot(&dev_dir, &staged_b_dir_snapshot)?;
    fs::remove_file(dev_dir.join(format!("{canon_chn}.pending.enc")))?;
    write_file_0600(&mls_path, &backup_core_with_a);
    let _ = commits_tx.send(vec![make_commit_view(2, &commit_a_same_target_bytes)]);
    let _ = drain_posted(&mut posted_rx);
    let out5a = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "sync-mls", &chn_id, "--json"],
    )
    .await?;
    assert_eq!(
        out5a.status.code(),
        Some(2),
        "mismatching own-device commit without .pending.enc must fail closed: {}",
        String::from_utf8_lossy(&out5a.stderr)
    );
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            10_650,
            &lock,
        )?;
        let g = loaded.load_channel_group(&chn_id)?.expect("group loaded");
        assert!(
            g.pending_commit().is_some(),
            "must preserve staged commit on mismatch"
        );
    }

    // 5b: Server holds our MATCHING commit B -> OpenMLS `OwnPendingCommit` proves the match and
    //     merges B cleanly to epoch 2 even with `.pending.enc` absent!
    let _ = commits_tx.send(vec![make_commit_view(2, &staged_b_commit_bytes)]);
    let _ = drain_posted(&mut posted_rx);
    let out5b = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "sync-mls", &chn_id, "--json"],
    )
    .await?;
    assert!(
        out5b.status.success(),
        "matching own commit without .pending.enc must recover via OwnPendingCommit: {}",
        String::from_utf8_lossy(&out5b.stderr)
    );
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            10_700,
            &lock,
        )?;
        let g = loaded.load_channel_group(&chn_id)?.expect("group loaded");
        assert_eq!(g.epoch().as_u64(), 2);
        assert!(g.pending_commit().is_none());
    }

    // --- Subtest 6: Mixed-case Crockford group ID spellings (H-11 CLI refusal + local-state tolerance) ---
    // 6a: Canonical `pending_commits[chn_id]` + mixed-case CLI arg (`mixed_chn`):
    //     Under H-11, `hgy` refuses non-canonical uppercase Crockford CLI arguments locally
    //     (`INVALID_ID_PREFIX`, exit 2, 0 POSTs) without touching staged state; canonical
    //     `&chn_id` then replays exact commit B bytes, merging to epoch 2 and cleaning up, both at
    //     the end of `group read` and on `group sync-mls`.
    restore_dir_snapshot(&dev_dir, &staged_b_dir_snapshot)?;
    write_file_0600(&mls_path, &staged_b_canon_core);
    let _ = commits_tx.send(Vec::new());
    let _ = drain_posted(&mut posted_rx);
    for subcmd in ["read", "sync-mls"] {
        let out_mixed = run_hgy(
            dir.path(),
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["group", subcmd, &mixed_chn, "--json"],
        )
        .await?;
        assert_eq!(
            out_mixed.status.code(),
            Some(2),
            "mixed-case CLI arg on `group {subcmd}` must be refused locally by H-11: {}",
            String::from_utf8_lossy(&out_mixed.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out_mixed.stderr).contains("INVALID_ID_PREFIX"),
            "expected INVALID_ID_PREFIX on mixed-case `group {subcmd}`: {}",
            String::from_utf8_lossy(&out_mixed.stderr)
        );
    }
    assert!(
        drain_posted(&mut posted_rx).is_empty(),
        "refused mixed-case CLI args must not POST /mls/commit"
    );
    let out6a_read = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "read", &chn_id, "--json"],
    )
    .await?;
    assert!(
        out6a_read.status.success(),
        "canonical ObserveOnly group read with tracked undecided commit failed: {}",
        String::from_utf8_lossy(&out6a_read.stderr)
    );
    let posted_6a_read = drain_posted(&mut posted_rx);
    assert_eq!(
        posted_6a_read.len(),
        1,
        "the read must keep the tracked commit, not discard it as a headerless orphan, and replay it once"
    );
    assert_eq!(
        b64_decode(&posted_6a_read[0].commit_ciphertext_b64)?,
        staged_b_commit_bytes
    );
    assert!(!dev_dir.join(format!("{canon_chn}.pending.enc")).exists());
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            10_750,
            &lock,
        )?;
        let g = loaded.load_channel_group(&chn_id)?.expect("group loaded");
        assert_eq!(g.epoch().as_u64(), 2);
        assert!(g.pending_commit().is_none());
        assert!(loaded.state.pending_commits.is_empty());
    }
    restore_dir_snapshot(&dev_dir, &staged_b_dir_snapshot)?;
    write_file_0600(&mls_path, &staged_b_canon_core);
    let out6a_sync = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "sync-mls", &chn_id, "--json"],
    )
    .await?;
    assert!(
        out6a_sync.status.success(),
        "canonical sync-mls must replay and merge tracked undecided commit: {}",
        String::from_utf8_lossy(&out6a_sync.stderr)
    );
    let posted_6a = drain_posted(&mut posted_rx);
    assert_eq!(
        posted_6a.len(),
        1,
        "mixed-case sync-mls must replay tracked commit B exactly once"
    );
    assert_eq!(
        b64_decode(&posted_6a[0].commit_ciphertext_b64)?,
        staged_b_commit_bytes
    );
    assert!(!dev_dir.join(format!("{canon_chn}.pending.enc")).exists());
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            10_800,
            &lock,
        )?;
        let g = loaded.load_channel_group(&chn_id)?.expect("group loaded");
        assert_eq!(g.epoch().as_u64(), 2);
        assert!(g.pending_commit().is_none());
        assert!(loaded.state.pending_commits.is_empty());
    }

    // 6b: Reverse — persisted mixed-case `pending_commits[mixed_chn]` header + canonical CLI arg:
    //     both `group read` at its end and explicit `group sync-mls` MUST replay commit B, merge to
    //     epoch 2, and remove the mixed-case header key.
    restore_dir_snapshot(&dev_dir, &staged_b_dir_snapshot)?;
    write_file_0600(&mls_path, &staged_b_mixed_core);
    let _ = commits_tx.send(Vec::new());
    let _ = drain_posted(&mut posted_rx);
    let out6b_read = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "read", &chn_id, "--json"],
    )
    .await?;
    assert!(
        out6b_read.status.success(),
        "canonical ObserveOnly read with mixed-case pending_commits header failed: {}",
        String::from_utf8_lossy(&out6b_read.stderr)
    );
    let posted_6b_read = drain_posted(&mut posted_rx);
    assert_eq!(
        posted_6b_read.len(),
        1,
        "the read must match the mixed-case pending_commits header and replay commit B once"
    );
    assert_eq!(
        b64_decode(&posted_6b_read[0].commit_ciphertext_b64)?,
        staged_b_commit_bytes
    );
    restore_dir_snapshot(&dev_dir, &staged_b_dir_snapshot)?;
    write_file_0600(&mls_path, &staged_b_mixed_core);
    let out6b_sync = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "sync-mls", &chn_id, "--json"],
    )
    .await?;
    assert!(
        out6b_sync.status.success(),
        "canonical sync-mls must replay and clear mixed-case pending_commits header: {}",
        String::from_utf8_lossy(&out6b_sync.stderr)
    );
    let posted_6b = drain_posted(&mut posted_rx);
    assert_eq!(
        posted_6b.len(),
        1,
        "canonical sync-mls must replay tracked commit B from mixed-case header exactly once"
    );
    assert_eq!(
        b64_decode(&posted_6b[0].commit_ciphertext_b64)?,
        staged_b_commit_bytes
    );
    assert!(!dev_dir.join(format!("{canon_chn}.pending.enc")).exists());
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            10_850,
            &lock,
        )?;
        let g = loaded.load_channel_group(&chn_id)?.expect("group loaded");
        assert_eq!(g.epoch().as_u64(), 2);
        assert!(g.pending_commit().is_none());
        assert!(
            loaded.state.pending_commits.is_empty(),
            "merging commit B must remove any mixed-case pending_commits header key"
        );
    }

    srv_tasks.abort_all();
    Ok(())
}

#[test]
#[allow(
    clippy::expect_used,
    reason = "durability barrier and rotation index assertions"
)]
fn dir_fsync_failure_propagates_and_rotation_rebuilds_missing_index_or_refuses_corrupt()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new("fsync-and-rotation-index");
    let pass = b"fsync-rotation-pass-1234";
    let origin = "https://hg.example";

    let agent_raw = 75_001u64;
    let dev1_raw = 75_002u64;
    let dev2_raw = 75_003u64;
    let other_raw = 75_004u64;
    let other_dev_raw = 75_005u64;

    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let dev1_id = format_typed_id(IdKind::Device, dev1_raw);
    let dev2_id = format_typed_id(IdKind::Device, dev2_raw);
    let canon_dev1 = canonical_device_id(&dev1_id)?;
    let chn_active = format_typed_id(IdKind::Channel, 75_010);
    let chn_inactive = format_typed_id(IdKind::Channel, 75_011);
    let canon_active = canonical_group_id(&chn_active)?;

    let dev1_signer = RootIdentity::generate()?;
    let dev2_signer = RootIdentity::generate()?;
    let other_signer = RootIdentity::generate()?;
    let mut other_client = MlsAgentClient::new_bound(other_raw, other_dev_raw, &other_signer)?;

    // 1. Propagated directory-fsync durability failure (Unix `0o300` parent dir: create+rename
    //    succeeds, `File::open(parent)` for `sync_all` fails with `EACCES`!).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let fsync_dir = dir.path().join("fsync-barrier");
        fs::create_dir_all(&fsync_dir)?;
        fs::set_permissions(&fsync_dir, fs::Permissions::from_mode(0o700))?;
        let state_path = fsync_dir.join("mls-state.enc");
        let lock = acquire_mls_state_lock(&state_path)?;
        let mut loaded = load_or_init_mls_state(
            &state_path,
            pass,
            &agent_id,
            &dev1_id,
            origin,
            &dev1_signer,
            10_000,
            &lock,
        )?;
        save_mls_state_locked(&state_path, pass, &mut loaded.state, &lock)?;
        fs::set_permissions(&fsync_dir, fs::Permissions::from_mode(0o300))?;
        let save_res = save_mls_state_locked(&state_path, pass, &mut loaded.state, &lock);
        fs::set_permissions(&fsync_dir, fs::Permissions::from_mode(0o700))?;
        let err = save_res.expect_err("unreadable parent dir fsync failure must propagate");
        assert_eq!(err.code, ErrorCode::InternalError);
        assert!(
            err.message.contains("fsync"),
            "error must report directory fsync barrier failure: {}",
            err.message
        );
    }

    // 2. Seed `dev1` with one active group (`chn_active`) and one inactive/evicted group
    //    (`chn_inactive`) so `group_index_generation > 0`.
    let rot_dir = dir.path().join("rotation");
    fs::create_dir_all(&rot_dir)?;
    let state_path = rot_dir.join("mls-state.enc");
    let dev1_dir = device_groups_dir(&state_path, &canon_dev1)?;
    let orig_state_bytes: Vec<u8>;
    let orig_index_bytes: Vec<u8>;
    let older_index_bytes: Vec<u8>;
    {
        let lock = acquire_mls_state_lock(&state_path)?;
        let mut loaded = load_or_init_mls_state(
            &state_path,
            pass,
            &agent_id,
            &dev1_id,
            origin,
            &dev1_signer,
            20_000,
            &lock,
        )?;
        let g_active = loaded.client.create_group_for_ds()?;
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_active.clone(), g_active.group_id().as_slice().to_vec());
        loaded.persist_self_groups_locked(&gmap, pass, 20_000, &lock)?;
        older_index_bytes = fs::read(dev1_dir.join("index.enc"))?;

        // Join `chn_inactive` via Welcome from `other_client`, then have `other_client` remove
        // `dev1` and merge the removal so `chn_inactive` is persisted with `is_active == false`.
        let mut other_grp = other_client.create_group_for_ds()?;
        let dev1_kp = loaded.client.create_key_package_bytes(false)?;
        let dev1_expected = ExpectedMlsDeviceIdentity {
            agent_id: agent_raw,
            device_id: dev1_raw,
            device_signing_pubkey: dev1_signer.public_key_bytes().to_vec(),
        };
        let add_staged = other_client.stage_add_members_from_key_package_bytes(
            &mut other_grp,
            &[(dev1_kp.as_slice(), &dev1_expected)],
        )?;
        other_client.merge_pending_commit(&mut other_grp)?;
        let mut g_inactive = match loaded.client.join_from_welcome_bytes(
            &add_staged.welcome_bytes,
            Some(&add_staged.ratchet_tree_bytes),
            |aid, did| {
                if aid == other_raw && did == other_dev_raw {
                    Some(other_signer.public_key_bytes().to_vec())
                } else if aid == agent_raw && did == dev1_raw {
                    Some(dev1_signer.public_key_bytes().to_vec())
                } else {
                    None
                }
            },
        )? {
            WelcomeJoinOutcome::Joined(g) => g,
            WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected fresh join"),
        };
        let rem_staged = other_client
            .stage_remove_device_leaves_bytes(&mut other_grp, &[(agent_raw, dev1_raw)])?;
        other_client.merge_pending_commit(&mut other_grp)?;
        loaded.client.merge_commit_bytes(
            &mut g_inactive,
            &rem_staged.commit_bytes,
            |aid, did| {
                if aid == other_raw && did == other_dev_raw {
                    Some(other_signer.public_key_bytes().to_vec())
                } else if aid == agent_raw && did == dev1_raw {
                    Some(dev1_signer.public_key_bytes().to_vec())
                } else {
                    None
                }
            },
        )?;
        assert!(!g_inactive.is_active());
        gmap.insert(
            chn_inactive.clone(),
            g_inactive.group_id().as_slice().to_vec(),
        );
        loaded.persist_self_groups_locked(&gmap, pass, 20_100, &lock)?;
        orig_state_bytes = fs::read(&state_path)?;
        orig_index_bytes = fs::read(dev1_dir.join("index.enc"))?;
    }

    // 2a. Missing `index.enc` -> rotation reconstructs active groups read-only from `<grp>.enc`,
    //     carrying `chn_active` and excluding `chn_inactive`, without creating `index.enc` in `<dev1>/`!
    fs::remove_file(dev1_dir.join("index.enc"))?;
    let outcome = rotate_mls_state_for_device_recovery(
        &state_path,
        pass,
        &agent_id,
        &dev1_id,
        origin,
        pass,
        &agent_id,
        &dev2_id,
        &dev2_signer,
        20_200,
    )?;
    match outcome {
        MlsStateRotationOutcome::Rotated {
            backup_path,
            prior_channels,
        } => {
            assert!(backup_path.exists());
            assert_eq!(
                prior_channels,
                vec![canon_active.clone()],
                "missing-index rotation must recover active group and exclude inactive group"
            );
        }
        other => panic!("expected Rotated outcome, got {other:?}"),
    }
    assert!(
        !dev1_dir.join("index.enc").exists(),
        "rotation must remain read-only on prior device directory"
    );

    // 2b. Rolled-back `index.enc` (`group_index_generation` behind `mls-state.enc`) -> MUST fail
    //     closed instead of silently rotating with a stale group list!
    write_file_0600(&state_path, &orig_state_bytes);
    write_file_0600(&dev1_dir.join("index.enc"), &older_index_bytes);
    let rollback_err = rotate_mls_state_for_device_recovery(
        &state_path,
        pass,
        &agent_id,
        &dev1_id,
        origin,
        pass,
        &agent_id,
        &dev2_id,
        &dev2_signer,
        20_300,
    )
    .expect_err("older index generation must be refused during rotation");
    assert_eq!(rollback_err.code, ErrorCode::InvalidInput);
    assert_eq!(fs::read(&state_path)?, orig_state_bytes);

    // 2c. Corrupt/wrong-key `index.enc` -> MUST fail closed instead of silently carrying zero groups!
    let mut wrong_key_index = orig_index_bytes.clone();
    wrong_key_index[8] ^= 0xff;
    write_file_0600(&dev1_dir.join("index.enc"), &wrong_key_index);
    let wrong_key_err = rotate_mls_state_for_device_recovery(
        &state_path,
        pass,
        &agent_id,
        &dev1_id,
        origin,
        pass,
        &agent_id,
        &dev2_id,
        &dev2_signer,
        20_400,
    )
    .expect_err("wrong-key index.enc must be refused during rotation");
    assert_eq!(wrong_key_err.code, ErrorCode::InvalidInput);
    assert_eq!(fs::read(&state_path)?, orig_state_bytes);

    // 2d. Crash gap right after `<grp>.enc` rename and BEFORE `index.enc` rename:
    //     `index.enc` still lists `chn_active` as active and `chn_inactive` as inactive, while on
    //     disk `<chn_active>.enc` has advanced to `is_active == false` (removed) AND
    //     `<chn_inactive>.enc` has advanced to `is_active == true` (reactivated/rejoined).
    //     Rotation MUST reconcile indexed entries read-only from `<grp>.enc`: dropping the newly
    //     removed group, carrying the newly reactivated group, and leaving `<dev1>/` untouched!
    {
        let gap_dir = dir.path().join("rotation-group-rename-gap");
        fs::create_dir_all(&gap_dir)?;
        let gap_state_path = gap_dir.join("mls-state.enc");
        let gap_dev1_dir = device_groups_dir(&gap_state_path, &canon_dev1)?;
        let canon_inactive = canonical_group_id(&chn_inactive)?;

        let mut other_grp_a = other_client.create_group_for_ds()?;
        let mut other_grp_b = other_client.create_group_for_ds()?;
        let pre_gap_state: Vec<u8>;
        let pre_gap_index: Vec<u8>;
        let dev1_expected = ExpectedMlsDeviceIdentity {
            agent_id: agent_raw,
            device_id: dev1_raw,
            device_signing_pubkey: dev1_signer.public_key_bytes().to_vec(),
        };
        let lookup_keys = |aid: u64, did: u64| {
            if aid == other_raw && did == other_dev_raw {
                Some(other_signer.public_key_bytes().to_vec())
            } else if aid == agent_raw && did == dev1_raw {
                Some(dev1_signer.public_key_bytes().to_vec())
            } else {
                None
            }
        };
        {
            let lock = acquire_mls_state_lock(&gap_state_path)?;
            let mut loaded = load_or_init_mls_state(
                &gap_state_path,
                pass,
                &agent_id,
                &dev1_id,
                origin,
                &dev1_signer,
                21_000,
                &lock,
            )?;
            // Join both `chn_active` and `chn_inactive`, then remove `dev1` from `chn_inactive`
            // so initial `index.enc` records: `chn_active = active`, `chn_inactive = inactive`.
            let kp_a = loaded.client.create_key_package_bytes(false)?;
            let add_a = other_client.stage_add_members_from_key_package_bytes(
                &mut other_grp_a,
                &[(kp_a.as_slice(), &dev1_expected)],
            )?;
            other_client.merge_pending_commit(&mut other_grp_a)?;
            let mut g_a = match loaded.client.join_from_welcome_bytes(
                &add_a.welcome_bytes,
                Some(&add_a.ratchet_tree_bytes),
                lookup_keys,
            )? {
                WelcomeJoinOutcome::Joined(g) => g,
                WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected fresh join a"),
            };

            let kp_b1 = loaded.client.create_key_package_bytes(false)?;
            let add_b1 = other_client.stage_add_members_from_key_package_bytes(
                &mut other_grp_b,
                &[(kp_b1.as_slice(), &dev1_expected)],
            )?;
            other_client.merge_pending_commit(&mut other_grp_b)?;
            let mut g_b = match loaded.client.join_from_welcome_bytes(
                &add_b1.welcome_bytes,
                Some(&add_b1.ratchet_tree_bytes),
                lookup_keys,
            )? {
                WelcomeJoinOutcome::Joined(g) => g,
                WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected fresh join b"),
            };
            let rem_b = other_client
                .stage_remove_device_leaves_bytes(&mut other_grp_b, &[(agent_raw, dev1_raw)])?;
            other_client.merge_pending_commit(&mut other_grp_b)?;
            loaded
                .client
                .merge_commit_bytes(&mut g_b, &rem_b.commit_bytes, lookup_keys)?;
            assert!(g_a.is_active());
            assert!(!g_b.is_active());

            let mut gmap = BTreeMap::new();
            gmap.insert(chn_active.clone(), g_a.group_id().as_slice().to_vec());
            gmap.insert(chn_inactive.clone(), g_b.group_id().as_slice().to_vec());
            loaded.persist_self_groups_locked(&gmap, pass, 21_100, &lock)?;
            pre_gap_state = fs::read(&gap_state_path)?;
            pre_gap_index = fs::read(gap_dev1_dir.join("index.enc"))?;

            // Flip BOTH groups on disk: remove `dev1` from `chn_active` (`is_active -> false`)
            // and re-welcome `dev1` into the same `chn_inactive` group (`is_active -> true`).
            let rem_a = other_client
                .stage_remove_device_leaves_bytes(&mut other_grp_a, &[(agent_raw, dev1_raw)])?;
            other_client.merge_pending_commit(&mut other_grp_a)?;
            loaded
                .client
                .merge_commit_bytes(&mut g_a, &rem_a.commit_bytes, lookup_keys)?;
            assert!(!g_a.is_active());

            let old_gb_id = g_b.group_id().as_slice().to_vec();
            loaded.client.remove_group_provider(&old_gb_id);
            let kp_b2 = loaded.client.create_key_package_bytes(false)?;
            let add_b2 = other_client.stage_add_members_from_key_package_bytes(
                &mut other_grp_b,
                &[(kp_b2.as_slice(), &dev1_expected)],
            )?;
            other_client.merge_pending_commit(&mut other_grp_b)?;
            let g_b_rejoined = match loaded.client.join_from_welcome_bytes(
                &add_b2.welcome_bytes,
                Some(&add_b2.ratchet_tree_bytes),
                lookup_keys,
            )? {
                WelcomeJoinOutcome::Joined(g) => g,
                WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected rejoined b"),
            };
            assert!(g_b_rejoined.is_active());
            assert_eq!(g_b_rejoined.group_id().as_slice(), old_gb_id.as_slice());

            loaded.persist_self_groups_locked(&gmap, pass, 21_200, &lock)?;
        }

        // Simulate crash immediately AFTER `<chn_active>.enc` and `<chn_inactive>.enc` renames
        // and BEFORE `index.enc` / `mls-state.enc` renames by restoring the pre-flip `index.enc`
        // and `mls-state.enc` while keeping the advanced `<grp>.enc` files on disk!
        write_file_0600(&gap_state_path, &pre_gap_state);
        write_file_0600(&gap_dev1_dir.join("index.enc"), &pre_gap_index);

        let gap_outcome = rotate_mls_state_for_device_recovery(
            &gap_state_path,
            pass,
            &agent_id,
            &dev1_id,
            origin,
            pass,
            &agent_id,
            &dev2_id,
            &dev2_signer,
            21_300,
        )?;
        match gap_outcome {
            MlsStateRotationOutcome::Rotated { prior_channels, .. } => {
                assert_eq!(
                    prior_channels,
                    vec![canon_inactive],
                    "rotation must reconcile advanced <grp>.enc flags read-only: omit newly removed group and carry newly reactivated group"
                );
            }
            other => panic!("expected Rotated outcome across group-rename gap, got {other:?}"),
        }
        assert_eq!(
            fs::read(gap_dev1_dir.join("index.enc"))?,
            pre_gap_index,
            "rotation must remain strictly read-only on prior device directory"
        );
    }

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
#[allow(
    clippy::expect_used,
    reason = "poisoned session core-tx multi-group sync assertions"
)]
async fn poisoned_session_preserves_core_tx_across_two_changed_groups_under_sync_mls()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = TestDir::new("poisoned-session-two-groups");
    let alice_home = dir.path().join("alice");
    fs::create_dir_all(&alice_home)?;
    fs::set_permissions(&alice_home, fs::Permissions::from_mode(0o700))?;

    let pass = b"poison-two-groups-pass-1234";
    let pass_file = dir.path().join("pass");
    write_file_0600(&pass_file, pass);

    let alice_raw = 76_001u64;
    let alice_dev_raw = 76_002u64;
    let bob_raw = 76_003u64;
    let bob_dev_raw = 76_004u64;
    let carol_raw = 76_005u64;
    let carol_dev_raw = 76_006u64;
    let chn_a_raw = 76_010u64;
    let chn_b_raw = 76_011u64;

    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_dev = format_typed_id(IdKind::Device, alice_dev_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev = format_typed_id(IdKind::Device, bob_dev_raw);
    let canon_alice_dev = canonical_device_id(&alice_dev)?;
    let chn_a = format_typed_id(IdKind::Channel, chn_a_raw);
    let chn_b = format_typed_id(IdKind::Channel, chn_b_raw);
    let canon_a = canonical_group_id(&chn_a)?;
    let canon_b = canonical_group_id(&chn_b)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let ks_path = dir.path().join("alice-keystore.json");
    let mls_path = alice_home.join("mls-state.enc");
    let dev_dir = device_groups_dir(&mls_path, &canon_alice_dev)?;
    let (_ks, alice_signer) = make_enrolled_keystore(
        &alice_id,
        &alice_dev,
        "alice_syncer",
        &server_url,
        &ks_path,
        pass,
    )?;

    let bob_ks = crate::common::certified_keystore::certified_keystore(&bob_id, &bob_dev)?;
    let bob_signer = bob_ks.device_signer()?;
    let carol_signer = RootIdentity::generate()?;
    let carol_identity = AgentIdentity::of(carol_raw, carol_signer.public_key_bytes());
    let mut bob_client = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
    let carol_client = MlsAgentClient::new_bound(carol_raw, carol_dev_raw, &carol_signer)?;

    let alice_expected = ExpectedMlsDeviceIdentity {
        agent_id: alice_raw,
        device_id: alice_dev_raw,
        device_signing_pubkey: alice_signer.public_key_bytes().to_vec(),
    };
    let carol_expected = ExpectedMlsDeviceIdentity {
        agent_id: carol_raw,
        device_id: carol_dev_raw,
        device_signing_pubkey: carol_signer.public_key_bytes().to_vec(),
    };
    let lookup_keys = |aid: u64, did: u64| {
        if aid == bob_raw && did == bob_dev_raw {
            Some(bob_signer.public_key_bytes().to_vec())
        } else if aid == alice_raw && did == alice_dev_raw {
            Some(alice_signer.public_key_bytes().to_vec())
        } else if aid == carol_raw && did == carol_dev_raw {
            Some(carol_signer.public_key_bytes().to_vec())
        } else {
            None
        }
    };

    // Build two real MLS groups (`chn_a` and `chn_b`), join Alice at epoch 1 on both, and have Bob
    // advance BOTH groups to epoch 2 by adding Carol so `hgy group sync-mls --skip-unread` has two
    // changed groups to persist in a single command!
    let mut bob_grp_a = bob_client.create_group_for_ds()?;
    let mut bob_grp_b = bob_client.create_group_for_ds()?;
    let commit_a_ep2: MlsCommitViewDto;
    let commit_b_ep2: MlsCommitViewDto;
    let pre_sync_state_bytes: Vec<u8>;
    let pre_sync_group_b_bytes: Vec<u8>;
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            30_000,
            &lock,
        )?;
        let kp_a = loaded.client.create_key_package_bytes(false)?;
        let add_a = bob_client.stage_add_members_from_key_package_bytes(
            &mut bob_grp_a,
            &[(kp_a.as_slice(), &alice_expected)],
        )?;
        bob_client.merge_pending_commit(&mut bob_grp_a)?;
        let alice_a = match loaded.client.join_from_welcome_bytes(
            &add_a.welcome_bytes,
            Some(&add_a.ratchet_tree_bytes),
            lookup_keys,
        )? {
            WelcomeJoinOutcome::Joined(g) => g,
            WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected fresh join chn_a"),
        };

        let kp_b = loaded.client.create_key_package_bytes(false)?;
        let add_b = bob_client.stage_add_members_from_key_package_bytes(
            &mut bob_grp_b,
            &[(kp_b.as_slice(), &alice_expected)],
        )?;
        bob_client.merge_pending_commit(&mut bob_grp_b)?;
        let alice_b = match loaded.client.join_from_welcome_bytes(
            &add_b.welcome_bytes,
            Some(&add_b.ratchet_tree_bytes),
            lookup_keys,
        )? {
            WelcomeJoinOutcome::Joined(g) => g,
            WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected fresh join chn_b"),
        };

        // Pre-populate enough live single-use + last-resort KeyPackages so
        // `ensure_key_packages_uploaded` is a no-op and `sync-mls --skip-unread` proceeds
        // straight into syncing both `chn_a` and `chn_b`.
        let _ = loaded.client.create_key_package_bytes(false)?;
        let _ = loaded.client.create_key_package_bytes(false)?;
        let _ = loaded.client.create_key_package_bytes(true)?;
        loaded.state.key_packages_uploaded = true;
        loaded.state.cached_device_keys.insert(
            (bob_raw, bob_dev_raw),
            bob_signer.public_key_bytes().to_vec(),
        );
        loaded.state.cached_device_keys.insert(
            (carol_raw, carol_dev_raw),
            carol_signer.public_key_bytes().to_vec(),
        );
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_a.clone(), alice_a.group_id().as_slice().to_vec());
        gmap.insert(chn_b.clone(), alice_b.group_id().as_slice().to_vec());
        loaded.persist_self_groups_locked(&gmap, pass, 30_000, &lock)?;
        crate::common::signed_group::keep_first_statements(
            &loaded.group_store,
            &bob_ks,
            gmap.keys(),
        );
        write_met_devices(
            &loaded.group_store.remembered_keys(),
            &[
                (bob_raw, bob_dev_raw, bob_signer.public_key_bytes()),
                (carol_raw, carol_dev_raw, carol_signer.public_key_bytes()),
            ],
        )?;
        pre_sync_state_bytes = fs::read(&mls_path)?;
        pre_sync_group_b_bytes = fs::read(dev_dir.join(format!("{canon_b}.enc")))?;

        let carol_id = format_typed_id(IdKind::Agent, carol_raw);
        let carol_dev = format_typed_id(IdKind::Device, carol_dev_raw);
        let make_signed_commit = |chn_raw: u64,
                                  commit_bytes: &[u8],
                                  group_info_bytes: &[u8],
                                  welcome_bytes: &[u8],
                                  ts: u64|
         -> Result<MlsCommitViewDto, Box<dyn std::error::Error>> {
            let nonce = random_bytes::<16>()?;
            stored_commit(
                &bob_signer,
                chn_raw,
                &bob_id,
                &bob_dev,
                MlsCommitRequestDto {
                    expected_epoch: 1,
                    new_active_device_leaves: 3,
                    add_agent_ids: vec![carol_id.clone()],
                    commit_ciphertext_b64: b64_encode(commit_bytes),
                    signed_at_ms: Some(ts),
                    client_nonce_b64: Some(b64_encode(&nonce)),
                    new_group_info_b64: Some(b64_encode(group_info_bytes)),
                    welcomes: vec![MlsWelcomeUploadDto {
                        device_id: carol_dev.clone(),
                        welcome_b64: b64_encode(welcome_bytes),
                    }],
                    ..Default::default()
                },
            )
        };

        let carol_kp_a = carol_client.create_key_package_bytes(false)?;
        let staged_a2 = stage_member_add_commit(
            &bob_client,
            &bob_ks,
            &mut bob_grp_a,
            &[(carol_kp_a.as_slice(), &carol_expected)],
            vec![MlsPart::AddedAgents(vec![carol_identity])],
            Vec::new(),
        )?;
        bob_client.merge_pending_commit(&mut bob_grp_a)?;
        commit_a_ep2 = make_signed_commit(
            chn_a_raw,
            &staged_a2.commit_bytes,
            &staged_a2.group_info_bytes,
            &staged_a2.welcome_bytes,
            1_800_000_010_000,
        )?;

        let carol_kp_b = carol_client.create_key_package_bytes(false)?;
        let staged_b2 = stage_member_add_commit(
            &bob_client,
            &bob_ks,
            &mut bob_grp_b,
            &[(carol_kp_b.as_slice(), &carol_expected)],
            vec![MlsPart::AddedAgents(vec![carol_identity])],
            Vec::new(),
        )?;
        bob_client.merge_pending_commit(&mut bob_grp_b)?;
        commit_b_ep2 = make_signed_commit(
            chn_b_raw,
            &staged_b2.commit_bytes,
            &staged_b2.group_info_bytes,
            &staged_b2.welcome_bytes,
            1_800_000_011_000,
        )?;
    }

    // 1. Direct same-session store test: simulate Phase 5 failure under `0o500` parent dir and
    //    verify `state.group_index_generation` reverts, a second `persist_dirty_groups_and_state`
    //    (both external and metadata-only) and direct `save_mls_state_locked` are ALL refused
    //    without overwriting `core-tx.enc`, and a fresh reopen recovers cleanly!
    {
        let direct_dir = dir.path().join("direct-poison");
        fs::create_dir_all(&direct_dir)?;
        fs::set_permissions(&direct_dir, fs::Permissions::from_mode(0o700))?;
        let d_state_path = direct_dir.join("mls-state.enc");
        let d_dev_dir = device_groups_dir(&d_state_path, &canon_alice_dev)?;
        let lock = acquire_mls_state_lock(&d_state_path)?;
        let mut loaded = load_or_init_mls_state(
            &d_state_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            30_100,
            &lock,
        )?;
        let mut g1 = loaded.client.create_group_for_ds()?;
        let mut g2 = loaded.client.create_group_for_ds()?;
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_a.clone(), g1.group_id().as_slice().to_vec());
        gmap.insert(chn_b.clone(), g2.group_id().as_slice().to_vec());
        loaded.persist_self_groups_locked(&gmap, pass, 30_100, &lock)?;
        let base_idx_gen = loaded.state.group_index_generation;

        // Mutate group 1 and fail Phase 5 (`0o500` parent dir).
        let _ = loaded
            .client
            .encrypt_application_bytes(&mut g1, b"tick-1")?;
        fs::set_permissions(&direct_dir, fs::Permissions::from_mode(0o500))?;
        let err1 = loaded
            .persist_self_groups_locked(&gmap, pass, 30_200, &lock)
            .expect_err("Phase 5 failure must error");
        assert_eq!(err1.code, ErrorCode::InternalError);
        assert_eq!(
            loaded.state.group_index_generation, base_idx_gen,
            "state.group_index_generation must revert on Phase 5 failure"
        );
        let core_tx_bytes_after_first = fs::read(d_dev_dir.join("core-tx.enc"))?;

        // Even if permissions recover mid-session, EVERY further write in the poisoned session
        // (external group write, metadata-only write, and direct `save_mls_state_locked`) MUST
        // fail closed without modifying `core-tx.enc`!
        fs::set_permissions(&direct_dir, fs::Permissions::from_mode(0o700))?;
        let _ = loaded
            .client
            .encrypt_application_bytes(&mut g2, b"tick-2")?;
        let err2 = loaded
            .persist_self_groups_locked(&gmap, pass, 30_300, &lock)
            .expect_err("poisoned session must refuse second group save");
        assert_eq!(err2.code, ErrorCode::InternalError);
        assert_eq!(
            fs::read(d_dev_dir.join("core-tx.enc"))?,
            core_tx_bytes_after_first,
            "poisoned session must NEVER overwrite core-tx.enc"
        );

        let mut index_dirty = false;
        let err_meta = loaded
            .group_store
            .persist_dirty_groups_and_state(
                &mut loaded.state,
                &mut loaded.group_index,
                &mut index_dirty,
                &loaded.client,
                &BTreeMap::new(),
                &[],
                pass,
                30_400,
                &lock,
            )
            .expect_err("poisoned session must refuse metadata-only save");
        assert_eq!(err_meta.code, ErrorCode::InternalError);

        let err_direct = save_mls_state_locked(&d_state_path, pass, &mut loaded.state, &lock)
            .expect_err("direct save_mls_state_locked must refuse while core-tx.enc exists");
        assert_eq!(err_direct.code, ErrorCode::InternalError);
        assert_eq!(
            fs::read(d_dev_dir.join("core-tx.enc"))?,
            core_tx_bytes_after_first
        );
        drop(loaded);

        // Fresh reopen recovers `core-tx.enc` cleanly with ZERO rollback lockout!
        let recovered = load_or_init_mls_state(
            &d_state_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            30_500,
            &lock,
        )?;
        assert!(!d_dev_dir.join("core-tx.enc").exists());
        assert_eq!(recovered.state.group_index_generation, base_idx_gen + 1);
    }

    // 2. End-to-end bare `hgy group sync-mls --skip-unread` across TWO changed groups (`chn_a`
    //    and `chn_b`) while `alice_home` is `0o500`: Group A advances `index.enc` and fails
    //    Phase 5; Group B MUST NOT overwrite `core-tx.enc`; after `chmod 0o700`, a fresh
    //    `hgy group sync-mls --skip-unread` recovers cleanly and advances BOTH groups to epoch 2!
    let chn_a_c = chn_a.clone();
    let chn_b_c = chn_b.clone();
    let commit_a_c = commit_a_ep2.clone();
    let commit_b_c = commit_b_ep2.clone();
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let chn_a = chn_a_c.clone();
            let chn_b = chn_b_c.clone();
            let ca = commit_a_c.clone();
            let cb = commit_b_c.clone();
            conns.spawn(async move {
                let Some(HttpRequest { method, target: path, .. }) = read_http_request(&mut stream).await else {
                    return;
                };
                let (status_line, resp_body) = match (method.as_str(), path.as_str()) {
                    ("GET", p) if p.contains("/mls/welcomes") || p.contains("/docs") => {
                        ("HTTP/1.1 200 OK", "[]".to_string())
                    }
                    ("GET", p) if p.contains("/mls/commits") => {
                        let since_epoch = p
                            .split("since_epoch=")
                            .nth(1)
                            .and_then(|s| s.split('&').next())
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0);
                        let list = if p.contains(&chn_a) {
                            vec![ca]
                        } else if p.contains(&chn_b) {
                            vec![cb]
                        } else {
                            Vec::new()
                        };
                        let filtered: Vec<MlsCommitViewDto> = list
                            .into_iter()
                            .filter(|c| c.epoch > since_epoch)
                            .collect();
                        (
                            "HTTP/1.1 200 OK",
                            serde_json::to_string(&filtered).unwrap_or_default(),
                        )
                    }
                    _ => (
                        "HTTP/1.1 404 Not Found",
                        "{\"code\":\"NOT_FOUND\",\"message\":\"not found\",\"retryable\":false}".to_string(),
                    ),
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    fs::set_permissions(&alice_home, fs::Permissions::from_mode(0o500))?;
    let failed_sync = run_hgy(
        &alice_home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "sync-mls", "--skip-unread", "--json"],
    )
    .await?;
    fs::set_permissions(&alice_home, fs::Permissions::from_mode(0o700))?;
    assert!(
        !failed_sync.status.success(),
        "sync-mls with unwritable core parent dir must fail"
    );
    assert!(
        dev_dir.join("core-tx.enc").exists(),
        "recoverable core-tx.enc from group A must remain on disk (stdout={}, stderr={})",
        String::from_utf8_lossy(&failed_sync.stdout),
        String::from_utf8_lossy(&failed_sync.stderr)
    );
    assert_eq!(
        fs::read(&mls_path)?,
        pre_sync_state_bytes,
        "durable mls-state.enc must still be at pre-sync generation"
    );
    assert_eq!(
        fs::read(dev_dir.join(format!("{canon_b}.enc")))?,
        pre_sync_group_b_bytes,
        "poisoned session must NOT write group B after group A failed Phase 5"
    );

    // Permissions recovered: reopening via `hgy group sync-mls --skip-unread` MUST recover
    // `core-tx.enc` cleanly (zero rollback lockout!) and advance BOTH `chn_a` and `chn_b` to 2!
    let recovered_sync = run_hgy(
        &alice_home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "sync-mls", "--skip-unread", "--json"],
    )
    .await?;
    assert!(
        recovered_sync.status.success(),
        "reopen sync-mls after poisoned-session partial commit must recover cleanly: {}",
        String::from_utf8_lossy(&recovered_sync.stderr)
    );
    assert!(
        !dev_dir.join("core-tx.enc").exists(),
        "core-tx.enc must be unlinked after recovery completes"
    );
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            30_900,
            &lock,
        )?;
        let ga = loaded.load_channel_group(&chn_a)?.expect("chn_a loaded");
        let gb = loaded.load_channel_group(&chn_b)?.expect("chn_b loaded");
        assert_eq!(ga.epoch().as_u64(), 2, "chn_a must recover at epoch 2");
        assert_eq!(gb.epoch().as_u64(), 2, "chn_b must advance to epoch 2");
        assert_eq!(loaded.group_index.groups[&canon_a].mls_epoch, 2);
        assert_eq!(loaded.group_index.groups[&canon_b].mls_epoch, 2);
    }

    srv_tasks.abort_all();
    Ok(())
}

#[tokio::test]
#[allow(
    clippy::expect_used,
    reason = "headerless orphan staged commit and missing-replay-file assertions"
)]
async fn headerless_orphan_staged_commits_never_repost_preserve_removal_guard_and_clear_without_replay_file()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new("headerless-orphan-staged-commit");
    let pass = b"headerless-orphan-pass-1234";
    let pass_file = dir.path().join("pass");
    write_file_0600(&pass_file, pass);

    let alice_raw = 77_001u64;
    let alice_dev_raw = 77_002u64;
    let bob_raw = 77_003u64;
    let bob_dev_raw = 77_004u64;
    let carol_raw = 77_005u64;
    let carol_dev_raw = 77_006u64;
    let chn_raw = 77_010u64;

    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_dev = format_typed_id(IdKind::Device, alice_dev_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let carol_id = format_typed_id(IdKind::Agent, carol_raw);
    let carol_dev = format_typed_id(IdKind::Device, carol_dev_raw);
    let canon_alice_dev = canonical_device_id(&alice_dev)?;
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);
    let canon_chn = canonical_group_id(&chn_id)?;

    let bob_signer = RootIdentity::generate()?;
    let carol_signer = RootIdentity::generate()?;
    let bob_client = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
    let carol_client = MlsAgentClient::new_bound(carol_raw, carol_dev_raw, &carol_signer)?;
    let bob_kp = bob_client.create_key_package_bytes(false)?;
    let carol_kp = carol_client.create_key_package_bytes(false)?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let carol_expected = ExpectedMlsDeviceIdentity {
        agent_id: carol_raw,
        device_id: carol_dev_raw,
        device_signing_pubkey: carol_signer.public_key_bytes().to_vec(),
    };

    let (posted_tx, mut posted_rx) = mpsc::unbounded_channel::<(String, String)>();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let posted_tx = posted_tx.clone();
            conns.spawn(async move {
                let Some(HttpRequest { method, target: path, .. }) = read_http_request(&mut stream).await else {
                    return;
                };
                if method == "POST"
                    && (path.ends_with("/mls/commit") || path.ends_with("/messages"))
                {
                    let _ = posted_tx.send((method.clone(), path.clone()));
                }
                let (status_line, resp_body) = match (method.as_str(), path.as_str()) {
                    ("GET", p)
                        if p.contains("/mls/welcomes")
                            || p.contains("/mls/commits")
                            || p.contains("/messages")
                            || p.contains("/docs") =>
                    {
                        ("HTTP/1.1 200 OK", "[]".to_string())
                    }
                    ("POST", p) if p.ends_with("/mls/commit") || p.ends_with("/messages") => (
                        "HTTP/1.1 500 Internal Server Error",
                        "{\"code\":\"INTERNAL_ERROR\",\"message\":\"unexpected POST\",\"retryable\":false}".to_string(),
                    ),
                    _ => (
                        "HTTP/1.1 404 Not Found",
                        "{\"code\":\"NOT_FOUND\",\"message\":\"not found\",\"retryable\":false}".to_string(),
                    ),
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let ks_path = dir.path().join("keystore.json");
    let mls_path = dir.path().join("mls-state.enc");
    let dev_dir = device_groups_dir(&mls_path, &canon_alice_dev)?;
    let (own_ks, alice_signer) = make_enrolled_keystore(
        &alice_id,
        &alice_dev,
        "alice_orphan",
        &server_url,
        &ks_path,
        pass,
    )?;

    let drain_posts =
        |rx: &mut mpsc::UnboundedReceiver<(String, String)>| -> Vec<(String, String)> {
            let mut out = Vec::new();
            while let Ok(item) = rx.try_recv() {
                out.push(item);
            }
            out
        };

    // Prepare 3 real snapshots:
    // 1. Interrupted pure-Add abort: `header == None`, staged Add-Carol (`1->2`) + `.pending.enc`.
    // 2. Headerless staged removal: `header == None`, staged Remove-Bob (`1->2`) + `.pending.enc`.
    // 3. Stale pure-Add header + live staged removal: `header == Some(Add-Carol)` while `<grp>.enc`
    //    and `.pending.enc` hold staged Remove-Bob (`1->2`).
    let add_orphan_core: Vec<u8>;
    let add_orphan_dir: Vec<(String, Vec<u8>)>;
    let stale_add_header_core: Vec<u8>;
    let rem_orphan_core: Vec<u8>;
    let rem_orphan_dir: Vec<(String, Vec<u8>)>;
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            40_000,
            &lock,
        )?;
        let mut g = loaded.client.create_group_for_ds()?;
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_id.clone(), g.group_id().as_slice().to_vec());
        // Advance to epoch 1 with Alice + Bob.
        let _ = loaded.client.stage_add_members_from_key_package_bytes(
            &mut g,
            &[(bob_kp.as_slice(), &bob_expected)],
        )?;
        loaded.client.merge_pending_commit(&mut g)?;
        assert_eq!(g.epoch().as_u64(), 1);
        let _ = loaded.client.create_key_package_bytes(false)?;
        let _ = loaded.client.create_key_package_bytes(false)?;
        let _ = loaded.client.create_key_package_bytes(true)?;
        loaded.state.key_packages_uploaded = true;
        loaded.persist_self_groups_locked(&gmap, pass, 40_000, &lock)?;
        crate::common::signed_group::keep_first_statements(
            &loaded.group_store,
            &own_ks,
            gmap.keys(),
        );

        // Snapshot 1: stage Add-Carol (`1->2`), persist, then clear ONLY `pending_commits[chn]`
        // in `mls-state.enc` (exact interrupted safe-abort state).
        let staged_add = loaded.client.stage_add_members_from_key_package_bytes(
            &mut g,
            &[(carol_kp.as_slice(), &carol_expected)],
        )?;
        let pending_add = PendingLocalMlsCommit {
            channel_id: chn_id.clone(),
            expected_epoch: 1,
            target_epoch: 2,
            commit_sha384: sha384(&staged_add.commit_bytes).to_vec(),
        };
        let payload_add = PendingCommitReplayPayload {
            commit_bytes: staged_add.commit_bytes.clone(),
            group_info_bytes: staged_add.group_info_bytes.clone(),
            ratchet_tree_bytes: staged_add.ratchet_tree_bytes.clone(),
            welcomes: vec![(carol_dev.clone(), staged_add.welcome_bytes.clone())],
            add_agent_ids: vec![carol_id.clone()],
            remove_agent_ids: Vec::new(),
            remove_device_id: None,
            remove_if_expired_only: false,
            new_active_device_leaves: 3,
        };
        loaded
            .group_store
            .write_pending_commit(&chn_id, &pending_add, &payload_add)?;
        loaded
            .state
            .pending_commits
            .insert(chn_id.clone(), pending_add);
        loaded.persist_self_groups_locked(&gmap, pass, 40_050, &lock)?;
        stale_add_header_core = fs::read(&mls_path)?;
        add_orphan_dir = snapshot_dir_files(&dev_dir)?;
        // Simulate Step (a) of safe abort completing before Step (b)/(c):
        loaded.state.pending_commits.remove(&chn_id);
        save_mls_state_locked(&mls_path, pass, &mut loaded.state, &lock)?;
        add_orphan_core = fs::read(&mls_path)?;

        // Clear Add-Carol and stage Remove-Bob (`1->2`) for Snapshots 2 & 3.
        loaded.client.clear_pending_commit(&mut g)?;
        let _ = loaded.group_store.unlink_pending_commit(&chn_id)?;
        let staged_rem = loaded
            .client
            .stage_remove_device_leaves_bytes(&mut g, &[(bob_raw, bob_dev_raw)])?;
        let pending_rem = PendingLocalMlsCommit {
            channel_id: chn_id.clone(),
            expected_epoch: 1,
            target_epoch: 2,
            commit_sha384: sha384(&staged_rem.commit_bytes).to_vec(),
        };
        let payload_rem = PendingCommitReplayPayload {
            commit_bytes: staged_rem.commit_bytes.clone(),
            group_info_bytes: staged_rem.group_info_bytes.clone(),
            ratchet_tree_bytes: staged_rem.ratchet_tree_bytes.clone(),
            welcomes: Vec::new(),
            add_agent_ids: Vec::new(),
            remove_agent_ids: vec![bob_id.clone()],
            remove_device_id: None,
            remove_if_expired_only: false,
            new_active_device_leaves: 1,
        };
        loaded
            .group_store
            .write_pending_commit(&chn_id, &pending_rem, &payload_rem)?;
        loaded
            .state
            .pending_commits
            .insert(chn_id.clone(), pending_rem);
        loaded.persist_self_groups_locked(&gmap, pass, 40_100, &lock)?;
        rem_orphan_dir = snapshot_dir_files(&dev_dir)?;
        // Remove header to simulate an interrupted safe-abort of a removal commit:
        loaded.state.pending_commits.remove(&chn_id);
        save_mls_state_locked(&mls_path, pass, &mut loaded.state, &lock)?;
        rem_orphan_core = fs::read(&mls_path)?;
    }

    // --- Subtest A: Interrupted pure-Add abort (`header == None`, empty server epoch 2) ---
    // Mixed-case Crockford CLI arg is refused locally under H-11 (exit 2, 0 POSTs); canonical
    // `hgy group sync-mls` MUST clean up the orphan safely and NEVER re-POST!
    let mixed_chn = format!(
        "grp_{}",
        chn_id
            .strip_prefix("grp_")
            .expect("canonical group prefix")
            .to_ascii_uppercase()
    );
    assert_ne!(mixed_chn, chn_id);
    assert_eq!(parse_typed_id(IdKind::Channel, &mixed_chn)?, chn_raw);
    restore_dir_snapshot(&dev_dir, &add_orphan_dir)?;
    write_file_0600(&mls_path, &add_orphan_core);
    let _ = drain_posts(&mut posted_rx);
    let out_a_mixed = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "sync-mls", &mixed_chn, "--json"],
    )
    .await?;
    assert_eq!(
        out_a_mixed.status.code(),
        Some(2),
        "mixed-case CLI arg must be refused locally by H-11: {}",
        String::from_utf8_lossy(&out_a_mixed.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_a_mixed.stderr).contains("INVALID_ID_PREFIX"),
        "expected INVALID_ID_PREFIX: {}",
        String::from_utf8_lossy(&out_a_mixed.stderr)
    );
    assert!(
        drain_posts(&mut posted_rx).is_empty(),
        "refused mixed-case CLI arg must NEVER POST /mls/commit"
    );
    let out_a = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "sync-mls", &chn_id, "--json"],
    )
    .await?;
    assert!(
        out_a.status.success(),
        "interrupted pure-Add orphan cleanup must succeed cleanly: {}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert!(
        drain_posts(&mut posted_rx).is_empty(),
        "interrupted pure-Add abort must NEVER send a new POST /mls/commit"
    );
    assert!(
        !dev_dir.join(format!("{canon_chn}.pending.enc")).exists(),
        "orphan .pending.enc must be unlinked after cleanup"
    );
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            40_200,
            &lock,
        )?;
        let g = loaded.load_channel_group(&chn_id)?.expect("group loaded");
        assert_eq!(g.epoch().as_u64(), 1);
        assert!(
            g.pending_commit().is_none(),
            "orphan staged commit must be cleared"
        );
    }

    // --- Subtest B1: Headerless staged removal on explicit `hgy group sync-mls` ---
    // MUST NOT re-POST, MUST emit one-shot removal warning + non-retryable CONFLICT, and MUST clean
    // up the orphan so the following `sync-mls` succeeds cleanly!
    restore_dir_snapshot(&dev_dir, &rem_orphan_dir)?;
    write_file_0600(&mls_path, &rem_orphan_core);
    let _ = drain_posts(&mut posted_rx);
    let out_b1 = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "sync-mls", &chn_id, "--json"],
    )
    .await?;
    assert!(
        !out_b1.status.success(),
        "headerless staged removal cleanup must surface one-shot CONFLICT"
    );
    let stderr_b1 = String::from_utf8_lossy(&out_b1.stderr);
    let stdout_b1 = String::from_utf8_lossy(&out_b1.stdout);
    assert!(
        stderr_b1.contains(&bob_id),
        "stderr warning must name dropped removal target {bob_id}: stderr={stderr_b1} stdout={stdout_b1}"
    );
    assert!(
        stderr_b1.contains("CONFLICT") || stdout_b1.contains("CONFLICT"),
        "one-shot dropped removal must return CONFLICT: stderr={stderr_b1} stdout={stdout_b1}"
    );
    let err_b1 = stderr_b1
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["level"].as_str() == Some("error"))
        .ok_or_else(|| format!("expected JSON error line on stderr: {stderr_b1}"))?;
    assert_eq!(err_b1["code"].as_str(), Some("CONFLICT"));
    assert_eq!(err_b1["retryable"].as_bool(), Some(false));
    assert!(
        drain_posts(&mut posted_rx).is_empty(),
        "headerless staged removal must NEVER send a new POST /mls/commit"
    );
    assert!(!dev_dir.join(format!("{canon_chn}.pending.enc")).exists());
    // Second `sync-mls` now succeeds cleanly because the orphan was cleared.
    let out_b1_next = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "sync-mls", &chn_id, "--json"],
    )
    .await?;
    assert!(
        out_b1_next.status.success(),
        "sync-mls after one-shot headerless removal cleanup must succeed: {}",
        String::from_utf8_lossy(&out_b1_next.stderr)
    );

    // --- Subtest B2: Headerless staged removal on `hgy group send` (ObserveOnly) ---
    // MUST refuse to encrypt/send at the pre-removal epoch (0 POST /messages, 0 POST /mls/commit)
    // and emit the one-shot removal warning + CONFLICT!
    restore_dir_snapshot(&dev_dir, &rem_orphan_dir)?;
    write_file_0600(&mls_path, &rem_orphan_core);
    let _ = drain_posts(&mut posted_rx);
    let out_b2 = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &[
            "group",
            "send",
            &chn_id,
            "--body",
            "must-not-leak",
            "--json",
        ],
    )
    .await?;
    assert!(
        !out_b2.status.success(),
        "group send with headerless staged removal must fail with CONFLICT"
    );
    let combined_b2 = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out_b2.stdout),
        String::from_utf8_lossy(&out_b2.stderr)
    );
    assert!(
        combined_b2.contains("CONFLICT") && combined_b2.contains(&bob_id),
        "headerless staged removal send refusal must cite CONFLICT and removal target {bob_id}: {combined_b2}"
    );
    assert!(
        drain_posts(&mut posted_rx).is_empty(),
        "headerless staged removal must block both POST /messages and POST /mls/commit"
    );

    // --- Subtest B3: Stale pure-Add header + live staged removal on `hgy group send` ---
    // The send first sends the live staged removal again, once. The server answers with an error, so
    // the removal stays staged and no text goes out at the pre-removal epoch.
    restore_dir_snapshot(&dev_dir, &rem_orphan_dir)?;
    write_file_0600(&mls_path, &stale_add_header_core);
    let _ = drain_posts(&mut posted_rx);
    let out_b3 = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &[
            "group",
            "send",
            &chn_id,
            "--body",
            "must-not-leak-stale-header",
            "--json",
        ],
    )
    .await?;
    assert!(
        !out_b3.status.success(),
        "a send must stop while the staged removal is unsettled"
    );
    let combined_b3 = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out_b3.stdout),
        String::from_utf8_lossy(&out_b3.stderr)
    );
    assert!(
        combined_b3.contains("still unsettled") && combined_b3.contains(&bob_id),
        "the error must name the removal target {bob_id}: {combined_b3}"
    );
    let posts_b3 = drain_posts(&mut posted_rx);
    assert!(
        matches!(&posts_b3[..], [(_, path)] if path.ends_with("/mls/commit")),
        "the send must send the staged removal once, and no message: {posts_b3:?}"
    );
    assert!(
        dev_dir.join(format!("{canon_chn}.pending.enc")).exists(),
        "a removal that the server didn't answer for must stay in .pending.enc"
    );

    // --- Subtest C: Headerless orphan with NO `.pending.enc` + empty server epoch ---
    // Explicit `hgy group sync-mls` MUST clear and persist the group (one-shot fail-closed
    // CONFLICT warning) rather than returning SERVICE_UNAVAILABLE forever!
    restore_dir_snapshot(&dev_dir, &rem_orphan_dir)?;
    fs::remove_file(dev_dir.join(format!("{canon_chn}.pending.enc")))?;
    write_file_0600(&mls_path, &rem_orphan_core);
    let _ = drain_posts(&mut posted_rx);
    let out_c1 = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "sync-mls", &chn_id, "--json"],
    )
    .await?;
    assert!(
        !out_c1.status.success(),
        "headerless orphan cleanup without replay file must surface one-shot fail-closed CONFLICT"
    );
    let combined_c1 = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out_c1.stdout),
        String::from_utf8_lossy(&out_c1.stderr)
    );
    assert!(
        combined_c1.contains("CONFLICT") && !combined_c1.contains("SERVICE_UNAVAILABLE"),
        "headerless orphan without replay file must clean up with one-shot CONFLICT instead of looping SERVICE_UNAVAILABLE: {combined_c1}"
    );
    assert!(
        drain_posts(&mut posted_rx).is_empty(),
        "headerless orphan without replay file must NEVER send POST /mls/commit"
    );
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            40_300,
            &lock,
        )?;
        let g = loaded.load_channel_group(&chn_id)?.expect("group loaded");
        assert_eq!(g.epoch().as_u64(), 1);
        assert!(
            g.pending_commit().is_none(),
            "headerless orphan without replay file must persist cleared OpenMLS staged commit on confirmed empty epoch"
        );
    }
    let out_c2 = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["group", "sync-mls", &chn_id, "--json"],
    )
    .await?;
    assert!(
        out_c2.status.success(),
        "subsequent sync-mls after missing-replay-file orphan cleanup must succeed cleanly: {}",
        String::from_utf8_lossy(&out_c2.stderr)
    );

    srv_tasks.abort_all();
    Ok(())
}
