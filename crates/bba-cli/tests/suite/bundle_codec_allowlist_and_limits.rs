//! Offline state-bundle (`HGSTBN01`) codec, closed slot allowlist, `bundle-claim.enc`
//! (`BBABCL01`) fail-closed AEAD, restore-journal guard, and `hgy bundle pack|unpack` CLI tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test assertions and test fixture setup"
)]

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
    RootIdentity, STATE_BUNDLE_AAD_PREFIX, STATE_BUNDLE_MAGIC, random_bytes,
    state_bundle_header_aad,
};
use bba_proto::{CipherSuiteId, ErrorCode, IdKind, format_typed_id};
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::process::Command;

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
        format!("{grp}.enc"),
        format!("{grp}.secrets.enc"),
        format!("{grp}.pending.enc"),
        format!("{grp}.announce.enc"),
        format!("{grp}.name.enc"),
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

    // Transient core-tx.enc and reserved *.reset.enc are recognized by the store, but MUST be
    // rejected from state bundles.
    let core_tx = classify_recognized_group_store_file("core-tx.enc").expect("core-tx");
    assert!(!is_allowed_bundle_group_store_file(&core_tx));
    assert_eq!(
        validate_bundle_group_store_filename("core-tx.enc")
            .expect_err("core-tx disallowed")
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
    ks.device_id = Some(device_id.to_string());
    ks.bind_trusted_origin(origin, true)
        .expect("bind trusted origin");
    save_keystore(&home.join("keystore.json"), pass.as_bytes(), &ks).expect("save keystore");
    ks
}

fn run_hgy(home: &Path, pass: &str, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env("HGY_HOME", home)
        .env("HGY_PASSPHRASE", pass)
        .env("HGY_NO_KEYCHAIN", "1")
        .args(args)
        .output()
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
    write_0600(
        &dir_a.path().join("unread-state.json"),
        br#"{"cursor":"first-run"}"#,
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

    // Plant non-bundle files and a stale companion cursor in scratch B before unpack.
    write_0600(&dir_b.path().join("hooks.toml"), b"# keep hooks\n");
    write_0600(&dir_b.path().join("spend-ledger.json"), b"{\"keep\":true}");
    write_0600(&dir_b.path().join("watch-cursor.json"), b"{\"stale\":true}");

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
        r#"{"cursor":"first-run"}"#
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
