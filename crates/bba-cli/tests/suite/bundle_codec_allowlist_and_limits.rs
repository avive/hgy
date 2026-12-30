//! Offline state-bundle (`HGSTBN01`) codec, closed slot allowlist, `bundle-claim.enc`
//! (`BBABCL01`) fail-closed AEAD, restore-journal guard, and `hgy bundle pack|unpack` CLI tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test assertions and test fixture setup"
)]

use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::bundle::{
    decode_state_bundle, encode_state_bundle, is_allowed_bundle_group_store_file,
    validate_bundle_entries, validate_bundle_group_store_filename,
};
use bba_cli::mls_state::{
    BUNDLE_CLAIM_FILE_NAME, BUNDLE_CLAIM_SCHEMA_VERSION, BUNDLE_COMPRESSION_RAW,
    BUNDLE_FORMAT_VERSION_V1, BundleClaimStateV1, BundleEntryV1, BundlePayloadV1,
    BundlePublicHeaderV1, BundleSlotV1, MAX_BUNDLE_ENTRIES, MAX_BUNDLE_FILE_BYTES,
    MLS_STATE_SCHEMA_VERSION, MlsGroupStore, RecognizedGroupStoreFile, acquire_mls_state_lock,
    bundle_unpack_journal_path, canonical_group_id, check_bundle_unpack_not_in_progress,
    classify_recognized_group_store_file, device_groups_dir, load_or_init_mls_state,
    save_mls_state_locked,
};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, MlsAgentClient, RootIdentity, STATE_BUNDLE_AAD_PREFIX,
    STATE_BUNDLE_MAGIC, WelcomeJoinOutcome, random_bytes, seal_mls_state, state_bundle_header_aad,
};
use bba_proto::{CipherSuiteId, ErrorCode, IdKind, format_typed_id};
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

struct TestDir(PathBuf);

impl TestDir {
    fn new(prefix: &str) -> Self {
        let salt = random_bytes::<8>().expect("random salt");
        let mut hex = String::with_capacity(16);
        for b in salt {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let path = std::env::temp_dir().join(format!("bba-{prefix}-{hex}"));
        std::fs::create_dir_all(&path).expect("create test tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 tempdir");
        }
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_0600(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).expect("write file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
}

fn minimal_valid_payload(agent_id: &str, device_id: &str, origin: &str) -> BundlePayloadV1 {
    BundlePayloadV1 {
        agent_id: agent_id.to_string(),
        device_id: device_id.to_string(),
        trusted_origin: origin.to_string(),
        state_generation: 7,
        pack_seq: 19,
        created_at_ms: 1_797_750_000_000,
        entries: vec![
            BundleEntryV1 {
                slot: BundleSlotV1::MlsStateCore,
                bytes: b"core-bytes".to_vec(),
            },
            BundleEntryV1 {
                slot: BundleSlotV1::GroupStoreFile("index.enc".to_string()),
                bytes: b"index-bytes".to_vec(),
            },
            BundleEntryV1 {
                slot: BundleSlotV1::GroupStoreFile(BUNDLE_CLAIM_FILE_NAME.to_string()),
                bytes: b"claim-bytes".to_vec(),
            },
            BundleEntryV1 {
                slot: BundleSlotV1::UnreadState,
                bytes: br#"{"version":1}"#.to_vec(),
            },
        ],
    }
}

#[test]
fn hgstbn01_minimal_header_real_suite_aad_and_payload_roundtrip_and_refusals() {
    let pass = b"bundle-codec-roundtrip-passphrase";
    let wrong_pass = b"bundle-codec-wrong-passphrase";
    let agent_id = format_typed_id(IdKind::Agent, 41_001);
    let device_id = format_typed_id(IdKind::Device, 42_001);
    let origin = "https://hg-secret-origin.example";
    let payload = minimal_valid_payload(&agent_id, &device_id, origin);

    // Pin exact Postcard encoding of the real BundlePublicHeaderV1 (format_version=1,
    // cipher_suite=0x0401 [KeystoreArgon2idAes256Gcm], compression=0) -> 4 bytes `[0x01, 0x81, 0x08, 0x00]`
    // and exact 28-byte AAD (`b"bba-state-bundle-v1\0"` || 4u32 BE || header_bytes).
    let expected_hdr = BundlePublicHeaderV1 {
        format_version: BUNDLE_FORMAT_VERSION_V1,
        cipher_suite: CipherSuiteId::KeystoreArgon2idAes256Gcm as u16,
        compression: BUNDLE_COMPRESSION_RAW,
    };
    let expected_hdr_bytes = postcard::to_allocvec(&expected_hdr).expect("encode header");
    assert_eq!(expected_hdr_bytes, vec![0x01, 0x81, 0x08, 0x00]);
    let expected_aad = state_bundle_header_aad(&expected_hdr_bytes).expect("header AAD");
    let mut manual_aad = Vec::new();
    manual_aad.extend_from_slice(STATE_BUNDLE_AAD_PREFIX);
    manual_aad.extend_from_slice(&4u32.to_be_bytes());
    manual_aad.extend_from_slice(&[0x01, 0x81, 0x08, 0x00]);
    assert_eq!(expected_aad, manual_aad);
    assert_eq!(expected_aad.len(), 28);

    let sealed = encode_state_bundle(pass, &payload).expect("encode state bundle");
    assert_eq!(&sealed[..8], STATE_BUNDLE_MAGIC);
    assert_eq!(&sealed[8..12], &4u32.to_be_bytes());
    assert_eq!(&sealed[12..16], &[0x01, 0x81, 0x08, 0x00]);

    // Minimal public header leaks zero identity, origin, or filename strings.
    let cleartext_prefix = &sealed[..16];
    assert!(
        !cleartext_prefix
            .windows(agent_id.len())
            .any(|w| w == agent_id.as_bytes())
    );
    assert!(
        !cleartext_prefix
            .windows(device_id.len())
            .any(|w| w == device_id.as_bytes())
    );
    assert!(
        !cleartext_prefix
            .windows(b"hg-secret-origin".len())
            .any(|w| w == b"hg-secret-origin")
    );

    let (hdr, decoded) = decode_state_bundle(pass, &sealed).expect("decode state bundle");
    assert_eq!(hdr, expected_hdr);
    assert_eq!(decoded.agent_id, agent_id);
    assert_eq!(decoded.device_id, device_id);
    assert_eq!(decoded.trusted_origin, origin);
    assert_eq!(decoded.state_generation, 7);
    assert_eq!(decoded.pack_seq, 19);
    assert_eq!(decoded.entries.len(), 4);

    // Wrong passphrase -> bundle_decrypt_failed.
    let err_pass = decode_state_bundle(wrong_pass, &sealed).expect_err("wrong passphrase");
    assert_eq!(err_pass.code, ErrorCode::InvalidInput);
    assert_eq!(err_pass.hint.as_deref(), Some("bundle_decrypt_failed"));

    // Tampered public header byte -> AAD mismatch -> bundle_decrypt_failed.
    let mut bad_hdr = sealed.clone();
    bad_hdr[15] ^= 0x01;
    let err_hdr = decode_state_bundle(pass, &bad_hdr).expect_err("tampered header");
    assert_eq!(err_hdr.hint.as_deref(), Some("bundle_decrypt_failed"));

    // Tampered ciphertext byte -> bundle_decrypt_failed.
    let mut bad_ct = sealed.clone();
    let last = bad_ct.len() - 1;
    bad_ct[last] ^= 0x80;
    let err_ct = decode_state_bundle(pass, &bad_ct).expect_err("tampered ciphertext");
    assert_eq!(err_ct.hint.as_deref(), Some("bundle_decrypt_failed"));

    // Bad magic and truncated container -> bundle_corrupt.
    let mut bad_magic = sealed.clone();
    bad_magic[0] = b'X';
    let err_magic = decode_state_bundle(pass, &bad_magic).expect_err("bad magic");
    assert_eq!(err_magic.hint.as_deref(), Some("bundle_corrupt"));
    let err_trunc = decode_state_bundle(pass, &sealed[..20]).expect_err("truncated");
    assert_eq!(err_trunc.hint.as_deref(), Some("bundle_corrupt"));

    // Duplicate slot -> bundle_duplicate_entry.
    let mut dup_payload = payload.clone();
    dup_payload.entries.push(BundleEntryV1 {
        slot: BundleSlotV1::UnreadState,
        bytes: b"{}".to_vec(),
    });
    let err_dup = validate_bundle_entries(&dup_payload.entries).expect_err("duplicate slot");
    assert_eq!(err_dup.hint.as_deref(), Some("bundle_duplicate_entry"));

    // Missing required MlsStateCore / index.enc / bundle-claim.enc -> bundle_corrupt.
    for remove_idx in 0..3 {
        let mut missing = payload.entries.clone();
        missing.remove(remove_idx);
        let err_missing = validate_bundle_entries(&missing).expect_err("missing required slot");
        assert_eq!(err_missing.hint.as_deref(), Some("bundle_corrupt"));
    }

    // Over MAX_BUNDLE_ENTRIES (4,097 entries) -> bundle_too_many_entries.
    let mut too_many = Vec::with_capacity(MAX_BUNDLE_ENTRIES + 1);
    for i in 0..=MAX_BUNDLE_ENTRIES {
        let gid = format_typed_id(IdKind::Channel, (i as u64) + 1);
        too_many.push(BundleEntryV1 {
            slot: BundleSlotV1::GroupStoreFile(format!("{gid}.enc")),
            bytes: Vec::new(),
        });
    }
    let err_many = validate_bundle_entries(&too_many).expect_err("too many entries");
    assert_eq!(err_many.hint.as_deref(), Some("bundle_too_many_entries"));

    // Over MAX_BUNDLE_FILE_BYTES (256 MiB + 1 byte) -> bundle_too_large before any Argon2id work.
    assert_eq!(MAX_BUNDLE_FILE_BYTES, 256 * 1024 * 1024);
    let oversized = vec![0u8; (MAX_BUNDLE_FILE_BYTES as usize) + 1];
    let err_big = decode_state_bundle(pass, &oversized).expect_err("oversized bundle");
    assert_eq!(err_big.code, ErrorCode::InvalidInput);
    assert_eq!(err_big.hint.as_deref(), Some("bundle_too_large"));
}

#[test]
fn bundle_slot_allowlist_uses_classify_recognized_group_store_file_and_rejects_excluded() {
    let grp = canonical_group_id(&format_typed_id(IdKind::Channel, 9001)).expect("canon grp");

    let allowed_names = [
        "index.enc".to_string(),
        BUNDLE_CLAIM_FILE_NAME.to_string(),
        "feed-pins.enc".to_string(),
        "dm-openings.enc".to_string(),
        format!("{grp}.enc"),
        format!("{grp}.secrets.enc"),
        format!("{grp}.pending.enc"),
        format!("{grp}.announce.enc"),
        format!("{grp}.name.enc"),
        format!("{grp}.log-cache.enc"),
    ];
    for name in &allowed_names {
        let kind = classify_recognized_group_store_file(name)
            .unwrap_or_else(|| panic!("expected recognized group-store file: {name}"));
        assert!(
            is_allowed_bundle_group_store_file(&kind),
            "expected allowed bundle group-store file: {name}"
        );
        validate_bundle_group_store_filename(name)
            .unwrap_or_else(|e| panic!("expected valid bundle filename `{name}`: {e}"));
    }

    // Transient `core-tx.enc`, reserved `*.reset.enc`, and local-only `foreground-reads.enc`
    // are recognized by the store, but MUST be excluded from/rejected inside state bundles.
    let core_tx = classify_recognized_group_store_file("core-tx.enc").expect("core-tx");
    assert!(!is_allowed_bundle_group_store_file(&core_tx));
    assert_eq!(
        validate_bundle_group_store_filename("core-tx.enc")
            .expect_err("core-tx disallowed")
            .hint
            .as_deref(),
        Some("bundle_corrupt")
    );
    let fg_reads =
        classify_recognized_group_store_file("foreground-reads.enc").expect("foreground-reads");
    assert_eq!(fg_reads, RecognizedGroupStoreFile::ForegroundReads);
    assert!(!is_allowed_bundle_group_store_file(&fg_reads));
    assert_eq!(
        validate_bundle_group_store_filename("foreground-reads.enc")
            .expect_err("foreground-reads disallowed")
            .hint
            .as_deref(),
        Some("bundle_corrupt")
    );
    let reset_name = format!("{grp}.reset.enc");
    let reset_kind = classify_recognized_group_store_file(&reset_name).expect("reset");
    assert!(!is_allowed_bundle_group_store_file(&reset_kind));
    assert_eq!(
        validate_bundle_group_store_filename(&reset_name)
            .expect_err("reset disallowed")
            .hint
            .as_deref(),
        Some("bundle_corrupt")
    );

    // Every excluded file, secret, lock, quarantine, traversal, or invalid ID must be rejected.
    let excluded = [
        "",
        "../index.enc",
        "sub/index.enc",
        "sub\\index.enc",
        "index.enc\0",
        "keystore.json",
        "hooks.toml",
        "spend-ledger.json",
        "server-versions.json",
        "mls-state.enc",
        "mls-state.enc.budget",
        ".bba-mls-state.lock",
        ".hgy-watch.lock",
        "root-backup.hex",
        "root-backup.enc",
        "passphrase",
        "index.enc.foreign-1234",
        "index.enc.bak",
        "grp_INVALID_UPPER.enc",
        "hgy",
        ".bba-gix-0123456789abcdef.tmp",
    ];
    for name in excluded {
        let err = validate_bundle_group_store_filename(name)
            .expect_err(&format!("expected disallowed filename `{name}`"));
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert_eq!(err.hint.as_deref(), Some("bundle_corrupt"));
    }
}

#[test]
fn bundle_claim_aead_tamper_wrong_key_invalid_ids_unpack_journal_and_v2_compat() {
    let dir = TestDir::new("bundle-claim-aead");
    let state_path = dir.path().join("mls-state.enc");
    let pass = b"bundle-claim-aead-passphrase";
    let origin = "https://hg.example";

    let alice_id = format_typed_id(IdKind::Agent, 51_001);
    let alice_dev = format_typed_id(IdKind::Device, 52_001);
    let grp_a = format_typed_id(IdKind::Channel, 53_001);
    let grp_b = format_typed_id(IdKind::Channel, 53_002);
    let evt_a = format_typed_id(IdKind::Event, 54_001);
    let evt_b = format_typed_id(IdKind::Event, 54_002);

    let signer = RootIdentity::generate().expect("signer");
    let lock = acquire_mls_state_lock(&state_path).expect("lock");
    let mut loaded = load_or_init_mls_state(
        &state_path,
        pass,
        &alice_id,
        &alice_dev,
        origin,
        &signer,
        10_000,
        &lock,
    )
    .expect("init state");
    assert_eq!(loaded.state.schema_version, MLS_STATE_SCHEMA_VERSION);
    assert!(
        loaded
            .group_store
            .read_bundle_claim()
            .expect("none")
            .is_none()
    );
    save_mls_state_locked(&state_path, pass, &mut loaded.state, &lock).expect("save core");

    let mut claim = BundleClaimStateV1 {
        schema_version: BUNDLE_CLAIM_SCHEMA_VERSION,
        state_generation: 3,
        pack_seq: 8,
        claim_open: true,
        resync_before_send_groups: BTreeSet::from([grp_a.clone()]),
        resync_unadopted_welcomes_before_send: true,
        unconfirmed_epoch_groups: BTreeSet::from([grp_b.clone()]),
        deferred_welcome_acks: BTreeSet::from([evt_a.clone()]),
        pending_pack_welcome_acks: BTreeSet::from([evt_b.clone()]),
        pending_kp_ready_to_publish: true,
    };
    loaded
        .group_store
        .write_bundle_claim(&claim)
        .expect("write bundle-claim.enc");
    let claim_path = loaded.group_store.bundle_claim_path();
    assert!(
        loaded
            .group_store
            .verify_owned_recognized_file(&claim_path, &RecognizedGroupStoreFile::BundleClaim)
    );
    let claim_bytes = std::fs::read(&claim_path).expect("read claim bytes");
    assert_eq!(&claim_bytes[..8], b"BBABCL01");
    assert!(loaded.group_store.verify_owned_recognized_bytes(
        &claim_bytes,
        &claim_path,
        &RecognizedGroupStoreFile::BundleClaim
    ));
    let roundtrip = loaded
        .group_store
        .read_bundle_claim()
        .expect("read claim")
        .expect("claim present");
    assert_eq!(roundtrip, claim);

    // Invalid group ID or event ID in BundleClaimStateV1 fails closed on seal/write.
    let mut bad_grp_claim = claim.clone();
    bad_grp_claim
        .resync_before_send_groups
        .insert("not-a-group".to_string());
    let err_bad_grp = loaded
        .group_store
        .seal_bundle_claim_bytes(&bad_grp_claim)
        .expect_err("invalid group id");
    assert_eq!(err_bad_grp.hint.as_deref(), Some("bundle_claim_corrupt"));

    let mut bad_evt_claim = claim.clone();
    bad_evt_claim
        .deferred_welcome_acks
        .insert("not-an-event".to_string());
    let err_bad_evt = loaded
        .group_store
        .seal_bundle_claim_bytes(&bad_evt_claim)
        .expect_err("invalid event id");
    assert_eq!(err_bad_evt.hint.as_deref(), Some("bundle_claim_corrupt"));

    // Tampered ciphertext fails closed with `bundle_claim_corrupt` (never silently quarantined).
    let mut tampered = claim_bytes.clone();
    let tail = tampered.len() - 1;
    tampered[tail] ^= 0x40;
    write_0600(&claim_path, &tampered);
    let err_tamper = loaded
        .group_store
        .read_bundle_claim()
        .expect_err("tampered claim");
    assert_eq!(err_tamper.hint.as_deref(), Some("bundle_claim_corrupt"));
    assert!(claim_path.exists());

    // Wrong-key `bundle-claim.enc` from a different external_store_key ALSO fails closed with
    // `bundle_claim_corrupt` (never silently quarantined away).
    let other_store = MlsGroupStore::new(&state_path, &alice_id, &alice_dev, origin, [0x5Au8; 32])
        .expect("other store");
    let foreign_claim_bytes = other_store
        .seal_bundle_claim_bytes(&claim)
        .expect("seal foreign claim");
    write_0600(&claim_path, &foreign_claim_bytes);
    let err_foreign = loaded
        .group_store
        .read_bundle_claim()
        .expect_err("foreign claim must fail closed");
    assert_eq!(err_foreign.hint.as_deref(), Some("bundle_claim_corrupt"));
    assert!(claim_path.exists());

    // Restore valid claim, then verify `.bba-bundle-unpack.in-progress` fails closed on open.
    claim.claim_open = false;
    loaded
        .group_store
        .write_bundle_claim(&claim)
        .expect("restore valid claim");
    let journal = bundle_unpack_journal_path(&state_path);
    write_0600(&journal, b"state_generation=3\npack_seq=8\n");

    let err_chk = check_bundle_unpack_not_in_progress(&state_path).expect_err("journal blocks");
    assert_eq!(err_chk.code, ErrorCode::Conflict);
    assert_eq!(err_chk.retryable, Some(false));
    assert_eq!(err_chk.hint.as_deref(), Some("bundle_unpack_interrupted"));

    let err_open = match load_or_init_mls_state(
        &state_path,
        pass,
        &alice_id,
        &alice_dev,
        origin,
        &signer,
        10_001,
        &lock,
    ) {
        Ok(_) => panic!("load_or_init_mls_state must refuse interrupted unpack"),
        Err(e) => e,
    };
    assert_eq!(err_open.code, ErrorCode::Conflict);
    assert_eq!(err_open.retryable, Some(false));
    assert_eq!(err_open.hint.as_deref(), Some("bundle_unpack_interrupted"));

    // Removing the journal restores clean `LocalMlsStateV2` loading.
    std::fs::remove_file(&journal).expect("remove journal");
    let reopened = load_or_init_mls_state(
        &state_path,
        pass,
        &alice_id,
        &alice_dev,
        origin,
        &signer,
        10_002,
        &lock,
    )
    .expect("reopen after journal cleared");
    assert!(reopened.existed);
    assert_eq!(reopened.state.schema_version, MLS_STATE_SCHEMA_VERSION);
    assert_eq!(
        reopened
            .group_store
            .read_bundle_claim()
            .expect("read reopened claim"),
        Some(claim)
    );
}

fn seed_enrolled_home(
    home: &Path,
    pass: &str,
    agent_id: &str,
    device_id: &str,
    origin: &str,
) -> LocalKeystoreState {
    let mut ks = LocalKeystoreState::generate("bundle-test-dev").expect("generate keystore");
    ks.agent_id = Some(agent_id.to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)
        .expect("a certificate for the test keystore");
    ks.device_id = Some(device_id.to_string());
    ks.bind_trusted_origin(origin, true)
        .expect("bind trusted origin");
    save_keystore(&home.join("keystore.json"), pass.as_bytes(), &ks).expect("save keystore");
    ks
}

fn run_hgy(home: &Path, pass: &str, args: &[&str]) -> std::process::Output {
    HgyRun::new(home)
        .env("HGY_HOME", home)
        .passphrase_env(pass)
        .env("HGY_NO_KEYCHAIN", "1")
        .output_sync(args)
        .expect("spawn hgy")
}

#[test]
fn cli_bundle_pack_first_two_phase_promotion_unpack_and_offline_refusals() {
    let dir_a = TestDir::new("bundle-cli-a");
    let dir_b = TestDir::new("bundle-cli-b");
    let dir_split = TestDir::new("bundle-cli-split");
    let dir_foreign = TestDir::new("bundle-cli-foreign");
    let out_dir = TestDir::new("bundle-cli-out");

    let pass = "cli-bundle-offline-test-passphrase";
    let origin = "https://hg.example";
    let agent_id = format_typed_id(IdKind::Agent, 61_001);
    let device_id = format_typed_id(IdKind::Device, 62_001);
    let grp_a = format_typed_id(IdKind::Channel, 63_001);
    let evt_wlc = format_typed_id(IdKind::Event, 64_001);

    let ks_a = seed_enrolled_home(dir_a.path(), pass, &agent_id, &device_id, origin);
    // Copy exact same static enrolled keystore into fresh scratch B.
    std::fs::copy(
        dir_a.path().join("keystore.json"),
        dir_b.path().join("keystore.json"),
    )
    .expect("copy keystore to scratch B");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            dir_b.path().join("keystore.json"),
            std::fs::Permissions::from_mode(0o600),
        )
        .expect("chmod 0600 keystore B");
    }

    let bundle1 = out_dir.path().join("state-1.hgbundle");
    let bundle2 = out_dir.path().join("state-2.hgbundle");

    // 1. Plain `hgy bundle pack` without `--first` fails closed (`bundle_not_unpacked`).
    let out_no_first = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "pack",
            "--out",
            bundle1.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_no_first.status.success());
    assert_eq!(out_no_first.status.code(), Some(2));
    let err_no_first: serde_json::Value =
        serde_json::from_slice(&out_no_first.stderr).expect("json err");
    assert_eq!(err_no_first["hint"], "bundle_not_unpacked");
    assert!(!bundle1.exists());

    // 2. `hgy bundle pack --first --json` materializes mls-state.enc, index.enc, bundle-claim.enc,
    //    and staged KeyPackages with zero server calls.
    let owned_unread = serde_json::json!({
        "schema_version": 1,
        "server_url": origin,
        "agent_id": agent_id,
        "device_id": device_id,
        "updated_at_ms": 10_000u64,
    })
    .to_string();
    write_0600(
        &dir_a.path().join("unread-state.json"),
        owned_unread.as_bytes(),
    );
    let out_first = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "pack",
            "--first",
            "--out",
            bundle1.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        out_first.status.success(),
        "pack --first failed: {}",
        String::from_utf8_lossy(&out_first.stderr)
    );
    let pack1_json: serde_json::Value =
        serde_json::from_slice(&out_first.stdout).expect("pack1 json");
    assert_eq!(pack1_json["state_generation"], 0);
    assert_eq!(pack1_json["pack_seq"], 1);
    assert_eq!(pack1_json["has_deferred_mls_housekeeping"], true);
    assert_eq!(pack1_json["keystore_has_rfq_keys"], false);
    assert_eq!(pack1_json["sha384"].as_str().unwrap().len(), 96);
    assert!(dir_a.path().join("mls-state.enc").exists());

    // 3. Duplicate `pack --first` fails closed (`bundle_already_initialized`, retryable=false, exit 1).
    let out_dup_first = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "pack",
            "--first",
            "--out",
            bundle2.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_dup_first.status.success());
    assert_eq!(out_dup_first.status.code(), Some(1));
    let err_dup_first: serde_json::Value =
        serde_json::from_slice(&out_dup_first.stderr).expect("dup first json");
    assert_eq!(err_dup_first["hint"], "bundle_already_initialized");
    assert_eq!(err_dup_first["retryable"], false);

    // 4. Verify two-phase claim isolation: mutate local claim in scratch A with an open claim,
    //    unconfirmed epoch, and pending_pack_welcome_acks; pack into bundle2; verify scratch A
    //    persisted `claim_open = false` + `pack_seq = 2` while keeping local unconfirmed/pending
    //    sets UNPROMOTED, whereas unpacking bundle2 into scratch B sees `unconfirmed_epoch_groups`
    //    cleared, `deferred_welcome_acks` promoted, and `pending_kp_ready_to_publish == true`.
    {
        let mls_a = dir_a.path().join("mls-state.enc");
        let lock = acquire_mls_state_lock(&mls_a).expect("lock A");
        let signer = ks_a.device_signer().expect("device signer");
        let loaded = load_or_init_mls_state(
            &mls_a,
            pass.as_bytes(),
            &agent_id,
            &device_id,
            origin,
            &signer,
            20_000,
            &lock,
        )
        .expect("load A");
        let mut claim = loaded
            .group_store
            .read_bundle_claim()
            .expect("read claim A")
            .expect("claim A exists");
        assert!(!claim.pending_kp_ready_to_publish);
        claim.claim_open = true;
        claim.unconfirmed_epoch_groups.insert(grp_a.clone());
        claim.pending_pack_welcome_acks.insert(evt_wlc.clone());
        loaded
            .group_store
            .write_bundle_claim(&claim)
            .expect("write mutated claim A");
    }

    let out_pack2 = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "pack",
            "--out",
            bundle2.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        out_pack2.status.success(),
        "pack2 failed: {}",
        String::from_utf8_lossy(&out_pack2.stderr)
    );
    let pack2_json: serde_json::Value =
        serde_json::from_slice(&out_pack2.stdout).expect("pack2 json");
    assert_eq!(pack2_json["pack_seq"], 2);
    assert_eq!(pack2_json["has_deferred_mls_housekeeping"], true);

    // Scratch A's local claim stays unpromoted while `claim_open == false` and `pack_seq == 2`.
    {
        let mls_a = dir_a.path().join("mls-state.enc");
        let lock = acquire_mls_state_lock(&mls_a).expect("lock A check");
        let signer = ks_a.device_signer().expect("device signer");
        let loaded = load_or_init_mls_state(
            &mls_a,
            pass.as_bytes(),
            &agent_id,
            &device_id,
            origin,
            &signer,
            20_001,
            &lock,
        )
        .expect("load A check");
        let local_claim = loaded
            .group_store
            .read_bundle_claim()
            .expect("read local claim A")
            .expect("claim exists");
        assert!(!local_claim.claim_open);
        assert_eq!(local_claim.pack_seq, 2);
        assert!(local_claim.unconfirmed_epoch_groups.contains(&grp_a));
        assert!(local_claim.pending_pack_welcome_acks.contains(&evt_wlc));
        assert!(local_claim.deferred_welcome_acks.is_empty());
        assert!(!local_claim.pending_kp_ready_to_publish);
    }

    // Plant non-bundle files and an owned stale companion cursor in scratch B before unpack.
    write_0600(&dir_b.path().join("hooks.toml"), b"# keep hooks\n");
    write_0600(&dir_b.path().join("spend-ledger.json"), b"{\"keep\":true}");
    let owned_stale_cursor = serde_json::json!({
        "server_url": origin,
        "agent_id": agent_id,
        "device_id": device_id,
        "cursor": "evt_000000000001",
        "updated_at_ms": 9_000u64,
    })
    .to_string();
    write_0600(
        &dir_b.path().join("watch-cursor.json"),
        owned_stale_cursor.as_bytes(),
    );

    let out_unpack = run_hgy(
        dir_b.path(),
        pass,
        &[
            "bundle",
            "unpack",
            "--in",
            bundle2.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        out_unpack.status.success(),
        "unpack failed: {}",
        String::from_utf8_lossy(&out_unpack.stderr)
    );
    let unpack_json: serde_json::Value =
        serde_json::from_slice(&out_unpack.stdout).expect("unpack json");
    assert_eq!(unpack_json["agent_id"], agent_id);
    assert_eq!(unpack_json["device_id"], device_id);
    assert_eq!(unpack_json["pack_seq"], 2);
    assert_eq!(unpack_json["has_deferred_mls_housekeeping"], true);
    assert!(!bundle_unpack_journal_path(&dir_b.path().join("mls-state.enc")).exists());
    // Preserved non-bundle files, restored bundled unread-state.json, removed stale watch-cursor.json.
    assert_eq!(
        std::fs::read_to_string(dir_b.path().join("hooks.toml")).unwrap(),
        "# keep hooks\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir_b.path().join("spend-ledger.json")).unwrap(),
        "{\"keep\":true}"
    );
    assert_eq!(
        std::fs::read_to_string(dir_b.path().join("unread-state.json")).unwrap(),
        owned_unread
    );
    assert!(!dir_b.path().join("watch-cursor.json").exists());

    // Scratch B's unpacked claim IS promoted and ready for `--bookkeeping-only`.
    {
        let mls_b = dir_b.path().join("mls-state.enc");
        let lock = acquire_mls_state_lock(&mls_b).expect("lock B check");
        let signer = ks_a.device_signer().expect("device signer");
        let loaded = load_or_init_mls_state(
            &mls_b,
            pass.as_bytes(),
            &agent_id,
            &device_id,
            origin,
            &signer,
            20_002,
            &lock,
        )
        .expect("load B check");
        let unpacked_claim = loaded
            .group_store
            .read_bundle_claim()
            .expect("read claim B")
            .expect("claim B exists");
        assert!(!unpacked_claim.claim_open);
        assert_eq!(unpacked_claim.pack_seq, 2);
        assert!(unpacked_claim.unconfirmed_epoch_groups.is_empty());
        assert!(unpacked_claim.pending_pack_welcome_acks.is_empty());
        assert!(unpacked_claim.deferred_welcome_acks.contains(&evt_wlc));
        assert!(unpacked_claim.pending_kp_ready_to_publish);
    }

    // 5. Split --keystore / --mls-state fails closed with `bundle_requires_unified_home`.
    let out_split = run_hgy(
        dir_b.path(),
        pass,
        &[
            "bundle",
            "unpack",
            "--in",
            bundle2.to_str().unwrap(),
            "--mls-state",
            dir_split.path().join("mls-state.enc").to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_split.status.success());
    let err_split: serde_json::Value = serde_json::from_slice(&out_split.stderr).unwrap();
    assert_eq!(err_split["hint"], "bundle_requires_unified_home");

    // 6. Active shared `.hgy-watch.lock` refuses pack/unpack with `watch_running` (retryable=false).
    {
        let watch_lock_path = dir_b.path().join(".hgy-watch.lock");
        let watch_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&watch_lock_path)
            .expect("open watch lock");
        watch_file.lock_shared().expect("acquire shared watch lock");
        let out_watch = run_hgy(
            dir_b.path(),
            pass,
            &[
                "bundle",
                "unpack",
                "--in",
                bundle2.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(!out_watch.status.success());
        assert_eq!(out_watch.status.code(), Some(1));
        let err_watch: serde_json::Value = serde_json::from_slice(&out_watch.stderr).unwrap();
        assert_eq!(err_watch["hint"], "watch_running");
        assert_eq!(err_watch["retryable"], false);
    }

    // 7. Foreign keystore identity fails closed with `bundle_identity_mismatch`, leaving foreign
    //    home untouched (no mls-state.enc or unpack journal created).
    let other_dev = format_typed_id(IdKind::Device, 62_999);
    let _ks_foreign = seed_enrolled_home(dir_foreign.path(), pass, &agent_id, &other_dev, origin);
    let out_foreign = run_hgy(
        dir_foreign.path(),
        pass,
        &[
            "bundle",
            "unpack",
            "--in",
            bundle2.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_foreign.status.success());
    let err_foreign: serde_json::Value = serde_json::from_slice(&out_foreign.stderr).unwrap();
    assert_eq!(err_foreign["hint"], "bundle_identity_mismatch");
    assert!(!dir_foreign.path().join("mls-state.enc").exists());
    assert!(!bundle_unpack_journal_path(&dir_foreign.path().join("mls-state.enc")).exists());

    // 8. Tampered inner group-store file inside an otherwise validly sealed bundle fails preflight
    //    with `bundle_corrupt` BEFORE writing `.bba-bundle-unpack.in-progress` or touching disk.
    let raw_b2 = std::fs::read(&bundle2).expect("read bundle2");
    let (_, mut tampered_payload) =
        decode_state_bundle(pass.as_bytes(), &raw_b2).expect("decode b2");
    tampered_payload.entries.push(BundleEntryV1 {
        slot: BundleSlotV1::GroupStoreFile(format!("{grp_a}.enc")),
        bytes: b"not-a-valid-bbagrp01-container".to_vec(),
    });
    let bad_inner_bundle = out_dir.path().join("bad-inner.hgbundle");
    write_0600(
        &bad_inner_bundle,
        &encode_state_bundle(pass.as_bytes(), &tampered_payload).expect("seal tampered payload"),
    );
    let out_bad_inner = run_hgy(
        dir_b.path(),
        pass,
        &[
            "bundle",
            "unpack",
            "--in",
            bad_inner_bundle.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_bad_inner.status.success());
    let err_bad_inner: serde_json::Value = serde_json::from_slice(&out_bad_inner.stderr).unwrap();
    assert_eq!(err_bad_inner["hint"], "bundle_corrupt");
    assert!(!bundle_unpack_journal_path(&dir_b.path().join("mls-state.enc")).exists());
    let dev_dir_b = device_groups_dir(&dir_b.path().join("mls-state.enc"), &device_id).unwrap();
    assert!(!dev_dir_b.join(format!("{grp_a}.enc")).exists());

    // 9. Keystore holding an RFQ ephemeral key emits stderr warning + `keystore_has_rfq_keys: true`.
    let mut ks_rfq = ks_a;
    ks_rfq
        .stage_pending_rfq_key(
            "0123456789abcdef0123456789abcdef",
            CipherSuiteId::HpkeXwingChaCha20Poly1305,
            vec![0xABu8; 32],
            u64::MAX,
            30_000,
        )
        .expect("stage rfq key");
    save_keystore(
        &dir_b.path().join("keystore.json"),
        pass.as_bytes(),
        &ks_rfq,
    )
    .expect("save keystore with rfq key");
    let bundle_rfq = out_dir.path().join("state-rfq.hgbundle");
    let out_rfq = run_hgy(
        dir_b.path(),
        pass,
        &[
            "bundle",
            "pack",
            "--out",
            bundle_rfq.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        out_rfq.status.success(),
        "pack with rfq key failed: {}",
        String::from_utf8_lossy(&out_rfq.stderr)
    );
    let rfq_json: serde_json::Value = serde_json::from_slice(&out_rfq.stdout).expect("rfq json");
    assert_eq!(rfq_json["keystore_has_rfq_keys"], true);
    assert!(
        String::from_utf8_lossy(&out_rfq.stderr).contains("keystore_has_rfq_keys"),
        "expected stderr warning mentioning keystore_has_rfq_keys, got: {}",
        String::from_utf8_lossy(&out_rfq.stderr)
    );
}

#[test]
fn bundle_pack_and_unpack_reject_missing_indexed_group_and_missing_or_stale_secrets_overlay() {
    let dir_src = TestDir::new("bundle-grp-src");
    let dir_dst = TestDir::new("bundle-grp-dst");
    let out_dir = TestDir::new("bundle-grp-out");

    let pass = "bundle-group-integrity-passphrase";
    let origin = "https://hg.example";
    let alice_raw = 71_001u64;
    let alice_dev_raw = 72_001u64;
    let bob_raw = 71_002u64;
    let bob_dev_raw = 72_002u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_dev = format_typed_id(IdKind::Device, alice_dev_raw);
    let chn_id = format_typed_id(IdKind::Channel, 73_001);
    let canon_grp = canonical_group_id(&chn_id).expect("canon grp");

    let ks_alice = seed_enrolled_home(dir_src.path(), pass, &alice_id, &alice_dev, origin);
    std::fs::copy(
        dir_src.path().join("keystore.json"),
        dir_dst.path().join("keystore.json"),
    )
    .expect("copy keystore to dst");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            dir_dst.path().join("keystore.json"),
            std::fs::Permissions::from_mode(0o600),
        )
        .expect("chmod 0600 dst keystore");
    }

    // Create a real joined 2-member OpenMLS group and advance its same-epoch sender ratchet so
    // BOTH `<grp>.enc` AND a required newer `<grp>.secrets.enc` (`ratchet_generation >= 1`) exist.
    let alice_signer = ks_alice.device_signer().expect("alice signer");
    let alice_pk = alice_signer.public_key_bytes().to_vec();
    let bob_signer = RootIdentity::generate().expect("bob signer");
    let bob_pk = bob_signer.public_key_bytes().to_vec();
    let mut bob_mls =
        MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer).expect("bob mls");
    let bob_kp = bob_mls.create_key_package_bytes(false).expect("bob kp");
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_pk.clone(),
    };
    let mls_src = dir_src.path().join("mls-state.enc");
    {
        let lock = acquire_mls_state_lock(&mls_src).expect("lock src");
        let mut loaded = load_or_init_mls_state(
            &mls_src,
            pass.as_bytes(),
            &alice_id,
            &alice_dev,
            origin,
            &alice_signer,
            50_000,
            &lock,
        )
        .expect("init src");
        let mut grp = loaded.client.create_group_for_ds().expect("create group");
        let gid = grp.group_id().as_slice().to_vec();
        let staged = loaded
            .client
            .stage_add_members_from_key_package_bytes(
                &mut grp,
                &[(bob_kp.as_slice(), &bob_expected)],
            )
            .expect("stage add bob");
        loaded
            .client
            .merge_pending_commit(&mut grp)
            .expect("merge add bob");
        let _bob_join = bob_mls
            .join_from_welcome_bytes(
                &staged.welcome_bytes,
                Some(&staged.ratchet_tree_bytes),
                |aid, did| {
                    if aid == alice_raw && did == alice_dev_raw {
                        Some(alice_pk.clone())
                    } else if aid == bob_raw && did == bob_dev_raw {
                        Some(bob_pk.clone())
                    } else {
                        None
                    }
                },
            )
            .expect("bob join");
        assert!(matches!(_bob_join, WelcomeJoinOutcome::Joined(_)));
        let mut channel_group_ids = std::collections::BTreeMap::new();
        channel_group_ids.insert(canon_grp.clone(), gid.clone());
        loaded
            .persist_self_groups_locked(&channel_group_ids, pass.as_bytes(), 50_001, &lock)
            .expect("persist epoch 1 group state");

        // Encrypt one application message in epoch 1 to create a required `.secrets.enc` overlay.
        let _ct = loaded
            .client
            .encrypt_application_bytes(&mut grp, b"epoch-1-ratchet-step")
            .expect("encrypt msg");
        loaded
            .persist_self_groups_locked(&channel_group_ids, pass.as_bytes(), 50_002, &lock)
            .expect("persist secrets overlay");
        let idx_entry = loaded.group_index.groups.get(&canon_grp).expect("indexed");
        assert!(
            idx_entry.ratchet_generation >= 1,
            "expected ratchet_generation >= 1, got {}",
            idx_entry.ratchet_generation
        );
    }

    let dev_src = device_groups_dir(&mls_src, &alice_dev).expect("dev src");
    let grp_file = dev_src.join(format!("{canon_grp}.enc"));
    let sec_file = dev_src.join(format!("{canon_grp}.secrets.enc"));
    assert!(grp_file.exists());
    assert!(sec_file.exists());

    // Baseline valid pack --first and unpack into dst succeed.
    let baseline = out_dir.path().join("baseline.hgbundle");
    let out_p1 = run_hgy(
        dir_src.path(),
        pass,
        &[
            "bundle",
            "pack",
            "--first",
            "--out",
            baseline.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        out_p1.status.success(),
        "baseline pack failed: {}",
        String::from_utf8_lossy(&out_p1.stderr)
    );
    let baseline_bytes = std::fs::read(&baseline).expect("read baseline");

    let out_u1 = run_hgy(
        dir_dst.path(),
        pass,
        &[
            "bundle",
            "unpack",
            "--in",
            baseline.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        out_u1.status.success(),
        "baseline unpack failed: {}",
        String::from_utf8_lossy(&out_u1.stderr)
    );
    let dst_dev = device_groups_dir(&dir_dst.path().join("mls-state.enc"), &alice_dev).unwrap();
    let dst_grp_before = std::fs::read(dst_dev.join(format!("{canon_grp}.enc"))).unwrap();
    let dst_sec_before = std::fs::read(dst_dev.join(format!("{canon_grp}.secrets.enc"))).unwrap();

    // 1a. Missing indexed `<grp>.enc` on disk -> `pack` refuses with `bundle_corrupt` and preserves
    //     both the previous `baseline.hgbundle` output and `bundle-claim.enc`.
    let saved_grp_bytes = std::fs::read(&grp_file).unwrap();
    std::fs::remove_file(&grp_file).unwrap();
    let out_pack_missing_grp = run_hgy(
        dir_src.path(),
        pass,
        &[
            "bundle",
            "pack",
            "--out",
            baseline.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_pack_missing_grp.status.success());
    let err_pmg: serde_json::Value = serde_json::from_slice(&out_pack_missing_grp.stderr).unwrap();
    assert_eq!(err_pmg["hint"], "bundle_corrupt");
    assert_eq!(std::fs::read(&baseline).unwrap(), baseline_bytes);
    write_0600(&grp_file, &saved_grp_bytes);

    // 1b. Bundle stripped of `<grp>.enc` -> `unpack` refuses with `bundle_corrupt` and preserves
    //     dst's last good `<grp>.enc` and `<grp>.secrets.enc`.
    let (_, mut stripped_grp_payload) =
        decode_state_bundle(pass.as_bytes(), &baseline_bytes).unwrap();
    stripped_grp_payload
        .entries
        .retain(|e| e.slot != BundleSlotV1::GroupStoreFile(format!("{canon_grp}.enc")));
    let bad_missing_grp = out_dir.path().join("missing-grp.hgbundle");
    write_0600(
        &bad_missing_grp,
        &encode_state_bundle(pass.as_bytes(), &stripped_grp_payload).unwrap(),
    );
    let out_unpack_missing_grp = run_hgy(
        dir_dst.path(),
        pass,
        &[
            "bundle",
            "unpack",
            "--in",
            bad_missing_grp.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_unpack_missing_grp.status.success());
    let err_umg: serde_json::Value =
        serde_json::from_slice(&out_unpack_missing_grp.stderr).unwrap();
    assert_eq!(err_umg["hint"], "bundle_corrupt");
    assert_eq!(
        std::fs::read(dst_dev.join(format!("{canon_grp}.enc"))).unwrap(),
        dst_grp_before
    );
    assert_eq!(
        std::fs::read(dst_dev.join(format!("{canon_grp}.secrets.enc"))).unwrap(),
        dst_sec_before
    );
    assert!(!bundle_unpack_journal_path(&dir_dst.path().join("mls-state.enc")).exists());

    // 1c. Missing required newer `<grp>.secrets.enc` on disk -> `pack` refuses with `bundle_corrupt`
    //     and preserves `baseline.hgbundle`.
    let saved_sec_bytes = std::fs::read(&sec_file).unwrap();
    std::fs::remove_file(&sec_file).unwrap();
    let out_pack_missing_sec = run_hgy(
        dir_src.path(),
        pass,
        &[
            "bundle",
            "pack",
            "--out",
            baseline.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_pack_missing_sec.status.success());
    let err_pms: serde_json::Value = serde_json::from_slice(&out_pack_missing_sec.stderr).unwrap();
    assert_eq!(err_pms["hint"], "bundle_corrupt");
    assert_eq!(std::fs::read(&baseline).unwrap(), baseline_bytes);
    write_0600(&sec_file, &saved_sec_bytes);

    // 1d. Bundle stripped of required newer `<grp>.secrets.enc` -> `unpack` refuses with
    //     `bundle_corrupt` and preserves dst's last good `<grp>.enc` and `<grp>.secrets.enc`.
    let (_, mut stripped_sec_payload) =
        decode_state_bundle(pass.as_bytes(), &baseline_bytes).unwrap();
    stripped_sec_payload
        .entries
        .retain(|e| e.slot != BundleSlotV1::GroupStoreFile(format!("{canon_grp}.secrets.enc")));
    let bad_missing_sec = out_dir.path().join("missing-sec.hgbundle");
    write_0600(
        &bad_missing_sec,
        &encode_state_bundle(pass.as_bytes(), &stripped_sec_payload).unwrap(),
    );
    let out_unpack_missing_sec = run_hgy(
        dir_dst.path(),
        pass,
        &[
            "bundle",
            "unpack",
            "--in",
            bad_missing_sec.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_unpack_missing_sec.status.success());
    let err_ums: serde_json::Value =
        serde_json::from_slice(&out_unpack_missing_sec.stderr).unwrap();
    assert_eq!(err_ums["hint"], "bundle_corrupt");
    assert_eq!(
        std::fs::read(dst_dev.join(format!("{canon_grp}.enc"))).unwrap(),
        dst_grp_before
    );
    assert_eq!(
        std::fs::read(dst_dev.join(format!("{canon_grp}.secrets.enc"))).unwrap(),
        dst_sec_before
    );
    assert!(!bundle_unpack_journal_path(&dir_dst.path().join("mls-state.enc")).exists());
}

#[test]
fn bundle_rejects_path_collisions_and_out_of_home_layouts_while_allowing_bundle_overwrite() {
    let dir_a = TestDir::new("bundle-col-a");
    let dir_b = TestDir::new("bundle-col-b");
    let dir_hooks = TestDir::new("bundle-col-hooks");

    let pass = "bundle-collision-test-passphrase";
    let origin = "https://hg.example";
    let agent_id = format_typed_id(IdKind::Agent, 81_001);
    let device_id = format_typed_id(IdKind::Device, 82_001);

    let _ks_a = seed_enrolled_home(dir_a.path(), pass, &agent_id, &device_id, origin);
    let _ks_b = seed_enrolled_home(dir_b.path(), pass, &agent_id, &device_id, origin);
    let ks_bytes_before = std::fs::read(dir_a.path().join("keystore.json")).unwrap();
    write_0600(&dir_a.path().join("hooks.toml"), b"# keep hooks\n");

    let separate_bundle = dir_a.path().join("state.hgbundle");
    let out_first = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "pack",
            "--first",
            "--out",
            separate_bundle.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        out_first.status.success(),
        "initial pack failed: {}",
        String::from_utf8_lossy(&out_first.stderr)
    );
    let mls_bytes_before = std::fs::read(dir_a.path().join("mls-state.enc")).unwrap();

    // 1. Deliberate overwrite of a separate `.hgbundle` file succeeds cleanly.
    let out_overwrite = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "pack",
            "--out",
            separate_bundle.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        out_overwrite.status.success(),
        "deliberate bundle overwrite must succeed: {}",
        String::from_utf8_lossy(&out_overwrite.stderr)
    );

    // 2. `--mls-state` pointing to `keystore.json` is rejected on BOTH unpack and pack without
    //    overwriting `keystore.json`.
    let out_mls_is_ks = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "unpack",
            "--in",
            separate_bundle.to_str().unwrap(),
            "--mls-state",
            dir_a.path().join("keystore.json").to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_mls_is_ks.status.success());
    let err_mk: serde_json::Value = serde_json::from_slice(&out_mls_is_ks.stderr).unwrap();
    assert_eq!(err_mk["hint"], "bundle_requires_unified_home");
    assert_eq!(
        std::fs::read(dir_a.path().join("keystore.json")).unwrap(),
        ks_bytes_before
    );

    // 3. `pack --out` targeting protected files or inside `.groups/` is rejected (`bundle_path_collision`).
    let protected_targets = [
        dir_a.path().join("keystore.json"),
        dir_a.path().join("mls-state.enc"),
        dir_a.path().join("hooks.toml"),
        dir_a.path().join("unread-state.json"),
        dir_a
            .path()
            .join("mls-state.enc.groups")
            .join("inside.hgbundle"),
    ];
    for target in &protected_targets {
        let out_col = run_hgy(
            dir_a.path(),
            pass,
            &[
                "bundle",
                "pack",
                "--out",
                target.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(
            !out_col.status.success(),
            "expected collision rejection for {}",
            target.display()
        );
        let err_col: serde_json::Value = serde_json::from_slice(&out_col.stderr).unwrap();
        assert_eq!(err_col["hint"], "bundle_path_collision");
    }
    assert_eq!(
        std::fs::read(dir_a.path().join("keystore.json")).unwrap(),
        ks_bytes_before
    );
    assert_eq!(
        std::fs::read(dir_a.path().join("mls-state.enc")).unwrap(),
        mls_bytes_before
    );
    assert_eq!(
        std::fs::read_to_string(dir_a.path().join("hooks.toml")).unwrap(),
        "# keep hooks\n"
    );

    // 4. `HGY_HOME=dir_a` with `--keystore dir_b/keystore.json` (and implicit `dir_b/mls-state.enc`)
    //    fails closed with `bundle_requires_unified_home`.
    let out_mismatched_home = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "pack",
            "--first",
            "--keystore",
            dir_b.path().join("keystore.json").to_str().unwrap(),
            "--out",
            dir_b.path().join("out.hgbundle").to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_mismatched_home.status.success());
    let err_mh: serde_json::Value = serde_json::from_slice(&out_mismatched_home.stderr).unwrap();
    assert_eq!(err_mh["hint"], "bundle_requires_unified_home");

    // 5. `--hooks-config` pointing `watch.cursor_path` outside `HGY_HOME` fails closed with
    //    `bundle_requires_unified_home` on both pack and unpack.
    let hooks_path = dir_a.path().join("hooks.toml");
    let hooks_bad = format!(
        "[watch]\ncursor_path = \"{}\"\n",
        dir_hooks.path().join("watch-cursor.json").display()
    );
    write_0600(&hooks_path, hooks_bad.as_bytes());
    let out_hooks_pack = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "pack",
            "--hooks-config",
            hooks_path.to_str().unwrap(),
            "--out",
            separate_bundle.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_hooks_pack.status.success());
    let err_hp: serde_json::Value = serde_json::from_slice(&out_hooks_pack.stderr).unwrap();
    assert_eq!(err_hp["hint"], "bundle_requires_unified_home");

    let out_hooks_unpack = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "unpack",
            "--hooks-config",
            hooks_path.to_str().unwrap(),
            "--in",
            separate_bundle.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_hooks_unpack.status.success());
    let err_hu: serde_json::Value = serde_json::from_slice(&out_hooks_unpack.stderr).unwrap();
    assert_eq!(err_hu["hint"], "bundle_requires_unified_home");
}

#[test]
fn bundle_refuses_foreign_profile_destinations_while_allowing_same_identity_journal_resume() {
    let dir_a = TestDir::new("bundle-prof-a");
    let dir_b_src = TestDir::new("bundle-prof-b-src");
    let out_dir = TestDir::new("bundle-prof-out");

    let pass = "bundle-profile-ownership-passphrase";
    let origin = "https://hg.example";
    let agent_a = format_typed_id(IdKind::Agent, 91_001);
    let dev_a = format_typed_id(IdKind::Device, 92_001);
    let agent_b = format_typed_id(IdKind::Agent, 91_002);
    let dev_b = format_typed_id(IdKind::Device, 92_002);

    let _ks_a = seed_enrolled_home(dir_a.path(), pass, &agent_a, &dev_a, origin);
    let _ks_b = seed_enrolled_home(dir_b_src.path(), pass, &agent_b, &dev_b, origin);

    // Populate Profile A's home with A's mls-state.enc, items-staging.enc, unread-state.json,
    // and pack A's baseline bundle.
    let unread_a = serde_json::json!({
        "schema_version": 1,
        "server_url": origin,
        "agent_id": agent_a,
        "device_id": dev_a,
        "updated_at_ms": 12_000u64,
    })
    .to_string();
    write_0600(&dir_a.path().join("unread-state.json"), unread_a.as_bytes());
    let items_plain_a = serde_json::json!({
        "schema_version": 1,
        "agent_id": agent_a,
        "device_id": dev_a,
        "trusted_origin": origin,
        "pending_creates": [],
        "pending_received": [],
    })
    .to_string();
    let items_sealed_a = serde_json::to_vec(
        &seal_mls_state(pass.as_bytes(), items_plain_a.as_bytes()).expect("seal items A"),
    )
    .expect("json items A");
    write_0600(&dir_a.path().join("items-staging.enc"), &items_sealed_a);

    let bundle_a = out_dir.path().join("prof-a.hgbundle");
    let out_pa = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "pack",
            "--first",
            "--out",
            bundle_a.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        out_pa.status.success(),
        "pack A failed: {}",
        String::from_utf8_lossy(&out_pa.stderr)
    );
    let mls_a_bytes = std::fs::read(dir_a.path().join("mls-state.enc")).unwrap();

    // Pack Profile B's valid bundle (carrying ZERO companions).
    let bundle_b = out_dir.path().join("prof-b.hgbundle");
    let out_pb = run_hgy(
        dir_b_src.path(),
        pass,
        &[
            "bundle",
            "pack",
            "--first",
            "--out",
            bundle_b.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        out_pb.status.success(),
        "pack B failed: {}",
        String::from_utf8_lossy(&out_pb.stderr)
    );

    // Swap Profile B's keystore into dir_a (reused home still holding A's mls-state.enc,
    // items-staging.enc, and unread-state.json).
    let ks_a_bytes = std::fs::read(dir_a.path().join("keystore.json")).unwrap();
    let ks_b_bytes = std::fs::read(dir_b_src.path().join("keystore.json")).unwrap();
    write_0600(&dir_a.path().join("keystore.json"), &ks_b_bytes);

    // 1. B's unpack over A's mls-state.enc fails (`bundle_identity_mismatch`), leaving A's files
    //    untouched and writing zero unpack journal.
    let out_b_over_a_mls = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "unpack",
            "--in",
            bundle_b.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_b_over_a_mls.status.success());
    let err_1: serde_json::Value = serde_json::from_slice(&out_b_over_a_mls.stderr).unwrap();
    assert_eq!(err_1["hint"], "bundle_identity_mismatch");
    assert_eq!(
        std::fs::read(dir_a.path().join("mls-state.enc")).unwrap(),
        mls_a_bytes
    );
    assert_eq!(
        std::fs::read(dir_a.path().join("items-staging.enc")).unwrap(),
        items_sealed_a
    );
    assert_eq!(
        std::fs::read_to_string(dir_a.path().join("unread-state.json")).unwrap(),
        unread_a
    );
    assert!(!bundle_unpack_journal_path(&dir_a.path().join("mls-state.enc")).exists());

    // 2. Remove A's mls-state.enc, leaving A's items-staging.enc -> B's unpack STILL fails without
    //    deleting A's items-staging.enc.
    std::fs::remove_file(dir_a.path().join("mls-state.enc")).unwrap();
    let out_b_over_a_items = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "unpack",
            "--in",
            bundle_b.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_b_over_a_items.status.success());
    let err_2: serde_json::Value = serde_json::from_slice(&out_b_over_a_items.stderr).unwrap();
    assert_eq!(err_2["hint"], "bundle_identity_mismatch");
    assert_eq!(
        std::fs::read(dir_a.path().join("items-staging.enc")).unwrap(),
        items_sealed_a
    );
    assert!(!bundle_unpack_journal_path(&dir_a.path().join("mls-state.enc")).exists());

    // 3. Remove A's items-staging.enc, leaving A's unread-state.json -> BOTH B's unpack AND B's
    //    pack --first fail (`bundle_identity_mismatch`) without copying or deleting A's markers.
    std::fs::remove_file(dir_a.path().join("items-staging.enc")).unwrap();
    let out_b_over_a_unread = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "unpack",
            "--in",
            bundle_b.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_b_over_a_unread.status.success());
    let err_3: serde_json::Value = serde_json::from_slice(&out_b_over_a_unread.stderr).unwrap();
    assert_eq!(err_3["hint"], "bundle_identity_mismatch");
    assert_eq!(
        std::fs::read_to_string(dir_a.path().join("unread-state.json")).unwrap(),
        unread_a
    );

    let bad_b_pack = out_dir.path().join("prof-b-tainted.hgbundle");
    let out_b_pack_foreign_unread = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "pack",
            "--first",
            "--out",
            bad_b_pack.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_b_pack_foreign_unread.status.success());
    let err_4: serde_json::Value =
        serde_json::from_slice(&out_b_pack_foreign_unread.stderr).unwrap();
    assert_eq!(err_4["hint"], "bundle_identity_mismatch");
    assert!(!bad_b_pack.exists());
    assert!(!dir_a.path().join("mls-state.enc").exists());

    // 4. Legacy/incomplete unpack journal (missing identity fields) must NOT bypass existing
    //    unreadable core ownership verification: Profile B (and even Profile A against a corrupted
    //    core) fails closed with `bundle_identity_mismatch`.
    let journal_path = bundle_unpack_journal_path(&dir_a.path().join("mls-state.enc"));
    write_0600(&journal_path, b"state_generation=0\npack_seq=1\n");
    write_0600(&dir_a.path().join("mls-state.enc"), b"truncated-mid-write");
    let out_legacy_journal = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "unpack",
            "--in",
            bundle_b.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_legacy_journal.status.success());
    let err_legacy: serde_json::Value = serde_json::from_slice(&out_legacy_journal.stderr).unwrap();
    assert_eq!(err_legacy["hint"], "bundle_identity_mismatch");

    // 5. Same-identity interrupted restore journal (carrying all 3 owning identity fields) allows
    //    Profile A to recover cleanly (even with a damaged mid-write mls-state.enc), while
    //    refusing Profile B.
    let journal_a = format!(
        "agent_id={agent_a}\ndevice_id={dev_a}\ntrusted_origin={origin}\nstate_generation=0\npack_seq=1\n"
    );
    write_0600(&journal_path, journal_a.as_bytes());
    // Profile B is still refused against Profile A's journal.
    let out_b_foreign_journal = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "unpack",
            "--in",
            bundle_b.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out_b_foreign_journal.status.success());
    let err_5: serde_json::Value = serde_json::from_slice(&out_b_foreign_journal.stderr).unwrap();
    assert_eq!(err_5["hint"], "bundle_identity_mismatch");
    assert!(journal_path.exists());

    // Restore Profile A's keystore -> Profile A resumes interrupted restore cleanly!
    write_0600(&dir_a.path().join("keystore.json"), &ks_a_bytes);
    let out_a_resume = run_hgy(
        dir_a.path(),
        pass,
        &[
            "bundle",
            "unpack",
            "--in",
            bundle_a.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        out_a_resume.status.success(),
        "same-identity interrupted restore must recover cleanly: {}",
        String::from_utf8_lossy(&out_a_resume.stderr)
    );
    assert!(!journal_path.exists());

    // 6. Actual companion dot-lock (`.watch-cursor.json.lock`), actual keystore last-error sidecar
    //    (`keystore.json.hgy-last-error.json`), and default `keystore.json` / `mls-state.enc` /
    //    `mls-state.enc.groups` paths when using custom same-home `--keystore`/`--mls-state` are
    //    all protected from `bundle pack --out`.
    for target_name in [
        ".watch-cursor.json.lock",
        ".unread-state.json.lock",
        "keystore.json.hgy-last-error.json",
    ] {
        let collision = dir_a.path().join(target_name);
        let out_col = run_hgy(
            dir_a.path(),
            pass,
            &[
                "bundle",
                "pack",
                "--out",
                collision.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(
            !out_col.status.success(),
            "pack --out targeting {target_name} must fail closed"
        );
        let err_col: serde_json::Value = serde_json::from_slice(&out_col.stderr).unwrap();
        assert_eq!(
            err_col["hint"], "bundle_path_collision",
            "wrong hint for {target_name}: {err_col}"
        );
    }

    // Custom same-home `--keystore alt-keystore.json --mls-state alt-mls.enc` still reserves
    // default `keystore.json`, `mls-state.enc`, and `mls-state.enc.groups/*` against `--out`.
    let alt_ks = dir_a.path().join("alt-keystore.json");
    let alt_mls = dir_a.path().join("alt-mls.enc");
    write_0600(&alt_ks, &ks_a_bytes);
    for default_protected in [
        dir_a.path().join("keystore.json"),
        dir_a.path().join("mls-state.enc"),
        dir_a
            .path()
            .join("mls-state.enc.groups")
            .join("bad.hgbundle"),
    ] {
        let out_def = run_hgy(
            dir_a.path(),
            pass,
            &[
                "--keystore",
                alt_ks.to_str().unwrap(),
                "--mls-state",
                alt_mls.to_str().unwrap(),
                "bundle",
                "pack",
                "--first",
                "--out",
                default_protected.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(
            !out_def.status.success(),
            "custom same-home pack --out targeting {} must fail closed",
            default_protected.display()
        );
        let err_def: serde_json::Value = serde_json::from_slice(&out_def.stderr).unwrap();
        assert_eq!(
            err_def["hint"],
            "bundle_path_collision",
            "wrong hint for {}: {err_def}",
            default_protected.display()
        );
    }
}
