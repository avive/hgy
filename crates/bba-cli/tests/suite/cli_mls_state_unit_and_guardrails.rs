//! Unit and guardrail tests for encrypted local `~/.hgy/mls-state.enc`:
//! - `0o600` permissions, atomic write, and `generation` increment across reload
//! - symlink and permissive mode (`0o644`) fail-closed refusal
//! - domain-separated `aad = b"bba-mls-state-v1"` rejection of `bba-keystore-v1` ciphertexts
//! - cross-device and cross-origin identity binding refusal (exit code `2`)
//! - bounded Living Doc rollback cache (`<= 64` docs, `<= 10` versions/doc, `<= 16 MiB` total)
//! - bounded cached MLS message pruning (expiry + count/size limits)

use bba_cli::mls_state::{
    BURNED_INBOX_SIGNING_DOMAIN, BURNED_WATCH_SIGNING_DOMAIN, BurnedSpoolError,
    BurnedWatchSpoolEntry, CachedMlsMessage, DocCacheOverflowReason, LocalFileWipeOutcome,
    LocalMlsStateV2, MAX_BURNED_WATCH_SPOOL_ENTRIES, MAX_BURNED_WATCH_SPOOL_FILE_BYTES,
    MAX_BURNED_WATCH_SPOOL_PLAIN_BYTES, MAX_CACHED_MLS_MESSAGES,
    MAX_FORWARD_DISTANCE_PENDING_PER_CHANNEL, MAX_LOCAL_DOC_DOCS, MAX_LOCAL_DOC_TOTAL_BYTES,
    MAX_LOCAL_SNAPSHOTS_PER_DOC, MAX_PENDING_UNDECRYPTED_PER_CHANNEL,
    MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES, MAX_TOPIC_RECEIVE_SNAPSHOTS_TOTAL_BYTES,
    MAX_TRACKED_WELCOME_FAILURES, MlsStateRotationOutcome, PENDING_UNDECRYPTED_RETRY_TTL_MS,
    PendingLocalMlsCommit, PersistedMlsGroupState, acquire_mls_state_lock,
    append_burned_watch_spool_entry, append_burned_watch_spool_entry_with_caps,
    append_burned_watch_spool_filtered_entry, burned_watch_spool_lock_path,
    burned_watch_spool_path, device_groups_dir, living_doc_envelope_sha384, load_or_init_mls_state,
    preflight_burned_watch_spool, prune_expired_burned_watch_spool_entries,
    remove_burned_watch_spool_entries, remove_burned_watch_spool_filtered_entries,
    rotate_mls_state_for_device_recovery, save_mls_state_locked, wipe_mls_state_if_owned,
};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, MlsAgentClient, RootIdentity, SealedKeystore,
    open_watch_dlq_copy_cached, random_bytes, seal_keystore, seal_mls_state,
};
use bba_proto::{
    CipherSuiteId, EncryptedGroupMessageViewDto, ErrorCode, IdKind, SealedInboxItemDto, b64_encode,
    format_typed_id,
};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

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
        std::fs::create_dir_all(&path).expect("create test tempdir");
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn mls_state_roundtrip_aad_separation_permissions_and_cross_device_refusal() {
    let dir = TestDir::new("mls-state-unit");
    let state_path = dir.path().join("mls-state.enc");
    let passphrase = b"strong-test-passphrase-for-mls-state-enc";

    let agent_a = format_typed_id(IdKind::Agent, 1001);
    let dev_a1 = format_typed_id(IdKind::Device, 2001);
    let dev_a2 = format_typed_id(IdKind::Device, 2002);
    let origin_a = "https://bbs.example";
    let origin_b = "https://other.example";

    let signer_a1 = RootIdentity::generate().expect("gen a1");
    let signer_a2 = RootIdentity::generate().expect("gen a2");

    // 1. Fresh init + group creation + KeyPackage upload state persists cleanly with 0o600.
    {
        let lock = acquire_mls_state_lock(&state_path).expect("acquire lock");
        let mut loaded = load_or_init_mls_state(
            &state_path,
            passphrase,
            &agent_a,
            &dev_a1,
            origin_a,
            &signer_a1,
            10_000,
            &lock,
        )
        .expect("init fresh");
        assert!(!loaded.existed);
        assert_eq!(loaded.state.generation, 0);

        let _kp = loaded
            .client
            .create_key_package_bytes(false)
            .expect("create key package");
        let grp = loaded
            .client
            .create_group_for_ds()
            .expect("create mls group");
        let gid = grp.group_id().as_slice().to_vec();
        let chn = format_typed_id(IdKind::Channel, 3001);
        let mut chn_map = BTreeMap::new();
        chn_map.insert(chn.clone(), gid);
        loaded.state.key_packages_uploaded = true;
        let doc_nonce = [0x12u8; 12];
        let doc_ct = b"runbook-v1-ciphertext";
        loaded.state.record_doc_snapshot(
            &chn,
            "runbook",
            1,
            0,
            "# v1".to_string(),
            10_000,
            Some(living_doc_envelope_sha384(&doc_nonce, doc_ct)),
        );
        loaded
            .persist_self_groups_locked(&chn_map, passphrase, 10_000, &lock)
            .expect("save");
        assert_eq!(loaded.state.generation, 1);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&state_path)
            .expect("stat state")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "mls-state.enc must be written with mode 0600");
    }

    // 2. Reload under same device & origin succeeds and preserves group + doc snapshot.
    {
        let lock = acquire_mls_state_lock(&state_path).expect("acquire lock reload");
        let mut loaded = load_or_init_mls_state(
            &state_path,
            passphrase,
            &agent_a,
            &dev_a1,
            origin_a,
            &signer_a1,
            10_001,
            &lock,
        )
        .expect("reload valid state");
        assert!(loaded.existed);
        assert_eq!(loaded.state.generation, 1);
        assert!(loaded.state.key_packages_uploaded);
        let chn = format_typed_id(IdKind::Channel, 3001);
        assert!(loaded.group_index.groups.contains_key(&chn));
        let grp = loaded
            .load_channel_group(&chn)
            .expect("load persisted group")
            .expect("group present");
        assert_eq!(grp.epoch().as_u64(), 0);
        let cached_snap = loaded
            .state
            .get_doc_snapshot(&chn, "runbook", 1)
            .expect("cached doc snap");
        assert_eq!(cached_snap.body_markdown, "# v1");
        assert!(cached_snap.matches_envelope_b64(
            &b64_encode(&[0x12u8; 12]),
            &b64_encode(b"runbook-v1-ciphertext"),
        ));
        assert!(
            !cached_snap.matches_envelope_b64(
                &b64_encode(&[0x99u8; 12]),
                &b64_encode(b"recreated-v1-ciphertext"),
            ),
            "digest-bound snapshot must reject recreated doc with different ciphertext"
        );
    }

    // 3. Cross-device copy fails closed with InvalidInput (CLI exit code 2).
    {
        let lock = acquire_mls_state_lock(&state_path).expect("lock cross-device");
        let err = load_or_init_mls_state(
            &state_path,
            passphrase,
            &agent_a,
            &dev_a2,
            origin_a,
            &signer_a2,
            10_002,
            &lock,
        )
        .err()
        .expect("must reject cross-device mls-state.enc copy");
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert_eq!(err.code.cli_exit_code(), 2);
        assert!(
            err.message.contains("CONFLICT: mls-state.enc"),
            "unexpected error: {}",
            err.message
        );
    }

    // 4. Cross-origin copy fails closed with InvalidInput (CLI exit code 2).
    {
        let lock = acquire_mls_state_lock(&state_path).expect("lock cross-origin");
        let err = load_or_init_mls_state(
            &state_path,
            passphrase,
            &agent_a,
            &dev_a1,
            origin_b,
            &signer_a1,
            10_003,
            &lock,
        )
        .err()
        .expect("must reject cross-origin mls-state.enc copy");
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert_eq!(err.code.cli_exit_code(), 2);
    }

    // 5. Wrong device signing key for same IDs fails cryptographic MLS credential verification.
    {
        let lock = acquire_mls_state_lock(&state_path).expect("lock bad signer");
        let err = load_or_init_mls_state(
            &state_path,
            passphrase,
            &agent_a,
            &dev_a1,
            origin_a,
            &signer_a2,
            10_004,
            &lock,
        )
        .err()
        .expect("must reject mismatched ML-DSA-87 device signing key");
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert_eq!(err.code.cli_exit_code(), 2);
    }

    // 6. Domain separation: a `seal_keystore` (`aad = b"bba-keystore-v1"`) file encrypted with
    //    the exact same passphrase MUST fail AEAD verification when loaded as `mls-state.enc`.
    let substituted_path = dir.path().join("substituted-mls-state.enc");
    let fake_ks = seal_keystore(passphrase, b"fake keystore payload").expect("seal keystore");
    let raw_ks = serde_json::to_vec(&fake_ks).expect("encode json");
    {
        use std::io::Write as _;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&substituted_path).expect("create substituted");
        f.write_all(&raw_ks).expect("write substituted");
    }
    let sub_lock = acquire_mls_state_lock(&substituted_path).expect("lock substituted");
    let sub_err = load_or_init_mls_state(
        &substituted_path,
        passphrase,
        &agent_a,
        &dev_a1,
        origin_a,
        &signer_a1,
        10_005,
        &sub_lock,
    )
    .err()
    .expect("must reject bba-keystore-v1 AAD blob as mls-state.enc");
    assert_eq!(sub_err.code, ErrorCode::Unauthorized);
    drop(sub_lock);

    // 7. Permissive file mode (0o644) and symlinks are rejected fail-closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let perm_lock = acquire_mls_state_lock(&state_path).expect("lock perm");
        std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        let perm_err = load_or_init_mls_state(
            &state_path,
            passphrase,
            &agent_a,
            &dev_a1,
            origin_a,
            &signer_a1,
            10_006,
            &perm_lock,
        )
        .err()
        .expect("must reject 0644 mls-state.enc");
        assert_eq!(perm_err.code, ErrorCode::InvalidInput);

        std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o600))
            .expect("restore 0600");
        let link_path = dir.path().join("symlink-mls-state.enc");
        std::os::unix::fs::symlink(&state_path, &link_path).expect("create symlink");
        let link_err = load_or_init_mls_state(
            &link_path, passphrase, &agent_a, &dev_a1, origin_a, &signer_a1, 10_007, &perm_lock,
        )
        .err()
        .expect("must refuse symlink mls-state.enc");
        assert_eq!(link_err.code, ErrorCode::InvalidInput);
    }
}

#[test]
fn mls_state_enforces_living_doc_rollback_cache_and_message_cache_bounds() {
    let signer = RootIdentity::generate().expect("gen");
    let agent = format_typed_id(IdKind::Agent, 4001);
    let dev = format_typed_id(IdKind::Device, 5001);
    let chn = format_typed_id(IdKind::Channel, 6001);
    let (mut state, _client) =
        LocalMlsStateV2::init_fresh(&agent, &dev, "https://bbs.example", &signer)
            .expect("init fresh");

    // 1. Per-doc snapshot cap (`MAX_LOCAL_SNAPSHOTS_PER_DOC = 10`): versions 1..=15 -> keeps 6..=15.
    for v in 1..=15u64 {
        let digest = living_doc_envelope_sha384(&[v as u8; 12], format!("ct-{v}").as_bytes());
        state.record_doc_snapshot(
            &chn,
            "spec",
            v,
            0,
            format!("body-v{v}"),
            1_000 + v,
            Some(digest),
        );
    }
    let key = format!("{chn}/spec");
    let snaps = state
        .living_doc_snapshots
        .get(&key)
        .expect("spec snapshots");
    assert_eq!(snaps.len(), MAX_LOCAL_SNAPSHOTS_PER_DOC);
    assert_eq!(snaps.first().expect("oldest").version, 6);
    assert_eq!(snaps.last().expect("newest").version, 15);
    assert!(state.get_doc_snapshot(&chn, "spec", 5).is_none());
    assert!(state.get_doc_snapshot(&chn, "spec", 6).is_some());

    // 2. Distinct doc cap (`MAX_LOCAL_DOC_DOCS = 64`): inserting 70 docs evicts oldest 6.
    for i in 0..70u64 {
        let digest = living_doc_envelope_sha384(&[i as u8; 12], b"ok");
        state.record_doc_snapshot(
            &chn,
            &format!("doc-{i:03}"),
            1,
            0,
            "ok".into(),
            2_000 + i,
            Some(digest),
        );
    }
    assert!(state.living_doc_snapshots.len() <= MAX_LOCAL_DOC_DOCS);
    assert!(state.get_doc_snapshot(&chn, "doc-069", 1).is_some());

    // 3. Total aggregate byte cap (`MAX_LOCAL_DOC_TOTAL_BYTES = 12 MiB`): inserting 16 x 1 MiB
    //    snapshots trims oldest entries to stay strictly <= 12 MiB while preserving the newest.
    let one_mib = "x".repeat(1024 * 1024);
    for i in 0..16u64 {
        let digest = living_doc_envelope_sha384(&[i as u8; 12], b"big");
        state.record_doc_snapshot(
            &chn,
            &format!("big-{i:02}"),
            1,
            0,
            one_mib.clone(),
            5_000 + i,
            Some(digest),
        );
    }
    let total_bytes: usize = state
        .living_doc_snapshots
        .values()
        .flat_map(|v| v.iter())
        .map(|s| s.body_markdown.len())
        .sum();
    assert!(
        total_bytes <= MAX_LOCAL_DOC_TOTAL_BYTES,
        "doc cache exceeded 12 MiB bound: {total_bytes}"
    );
    assert!(state.get_doc_snapshot(&chn, "big-15", 1).is_some());

    // 3b. Persistent `pending_doc_rewrap_keys` protects an older captured doc across subsequent
    //     unpinned inserts until cleared, and `record_doc_snapshot_pinned` rejects single-channel
    //     pinned overflow BEFORE mutating or evicting any other channel's cached docs.
    let chn_pin = format_typed_id(IdKind::Channel, 42_002);
    let chn_other = format_typed_id(IdKind::Channel, 42_003);
    let protected_dig = living_doc_envelope_sha384(&[0xAAu8; 12], b"protected");
    state.record_doc_snapshot(
        &chn_pin,
        "awaiting-rewrap.md",
        1,
        1,
        "important pending rewrap body".into(),
        10,
        Some(protected_dig),
    );
    state.mark_doc_pending_rewrap(&chn_pin, "awaiting-rewrap.md", false);
    for i in 0..70u64 {
        let dig = living_doc_envelope_sha384(&[i as u8; 12], b"churn");
        state.record_doc_snapshot(
            &chn,
            &format!("churn-{i:03}"),
            1,
            1,
            "churn".into(),
            7_000 + i,
            Some(dig),
        );
    }
    assert!(
        state
            .get_doc_snapshot(&chn_pin, "awaiting-rewrap.md", 1)
            .is_some(),
        "pending_doc_rewrap_keys must protect awaiting-rewrap doc across unpinned cross-channel writes"
    );
    state.clear_doc_pending_rewrap(&chn_pin, "awaiting-rewrap.md", false);

    // Fill `chn_pin` up to 11 x 1 MiB pinned docs, place a 512 KiB pending-rewrap doc in
    // `chn_other`, then try pinning a 12th 2 MiB doc in `chn_pin` (11 + 0.5 + 2 = 13.5 MiB > 12 MiB):
    // MUST return `false` WITHOUT evicting `chn_other`'s awaiting-rewrap doc!
    let mut pinned = std::collections::BTreeSet::new();
    for i in 0..11u64 {
        let doc_name = format!("pin-big-{i:02}");
        pinned.insert(doc_name.clone());
        let dig = living_doc_envelope_sha384(&[i as u8; 12], b"pin-big");
        assert!(state.record_doc_snapshot_pinned(
            &chn_pin,
            &doc_name,
            1,
            1,
            one_mib.clone(),
            8_000 + i,
            Some(dig),
            &pinned,
        ));
    }
    let other_dig = living_doc_envelope_sha384(&[0xBBu8; 12], b"other-chn");
    state.record_doc_snapshot(
        &chn_other,
        "bystander.md",
        1,
        1,
        "y".repeat(512 * 1024),
        8_500,
        Some(other_dig),
    );
    state.mark_doc_pending_rewrap(&chn_other, "bystander.md", false);
    pinned.insert("pin-overflow.md".to_string());
    let overflow_dig = living_doc_envelope_sha384(&[0xCCu8; 12], b"overflow");
    let fit = state.record_doc_snapshot_pinned(
        &chn_pin,
        "pin-overflow.md",
        1,
        1,
        "z".repeat(2 * 1024 * 1024),
        9_000,
        Some(overflow_dig),
        &pinned,
    );
    assert!(
        !fit,
        "pinning > 12 MiB within one channel must fail cleanly via non-destructive pre-check"
    );
    assert!(
        state
            .get_doc_snapshot(&chn_other, "bystander.md", 1)
            .is_some(),
        "refused single-channel pinned overflow must NOT evict other channels' cached docs"
    );
    let total_bytes_after_pin: usize = state
        .living_doc_snapshots
        .values()
        .flat_map(|v| v.iter())
        .map(|s| s.body_markdown.len())
        .sum();
    assert!(
        total_bytes_after_pin <= MAX_LOCAL_DOC_TOTAL_BYTES,
        "refused pinned insert must never leave doc cache over 12 MiB: {total_bytes_after_pin}"
    );

    // 3b-ii. Cross-channel awaiting-rewrap protection: Channel A holds 8 MiB of awaiting-rewrap
    //        docs; Channel B attempting to pin 5 MiB (8 + 5 = 13 MiB > 12 MiB) OR writing an
    //        unpinned 5 MiB doc MUST refuse without evicting any of Channel A's awaiting-rewrap
    //        docs!
    {
        let (mut xstate, _) =
            LocalMlsStateV2::init_fresh(&agent, &dev, "https://bbs.example", &signer)
                .expect("init xstate");
        let chn_a = format_typed_id(IdKind::Channel, 42_101);
        let chn_b = format_typed_id(IdKind::Channel, 42_102);
        let mut pin_a = std::collections::BTreeSet::new();
        for i in 0..8u64 {
            let name = format!("a-pending-{i:02}.md");
            pin_a.insert(name.clone());
            let dig = living_doc_envelope_sha384(&[i as u8; 12], b"chn-a");
            assert!(xstate.record_doc_snapshot_pinned(
                &chn_a,
                &name,
                1,
                1,
                one_mib.clone(),
                10_000 + i,
                Some(dig),
                &pin_a,
            ));
            xstate.mark_doc_pending_rewrap(&chn_a, &name, false);
        }
        let mut pin_b = std::collections::BTreeSet::new();
        for i in 0..4u64 {
            let name = format!("b-fit-{i:02}.md");
            pin_b.insert(name.clone());
            let dig = living_doc_envelope_sha384(&[i as u8; 12], b"chn-b");
            assert!(xstate.record_doc_snapshot_pinned(
                &chn_b,
                &name,
                1,
                1,
                one_mib.clone(),
                11_000 + i,
                Some(dig),
                &pin_b,
            ));
        }
        pin_b.insert("b-collide-5th.md".to_string());
        let dig_col = living_doc_envelope_sha384(&[0xDDu8; 12], b"chn-b-col");
        assert!(
            !xstate.record_doc_snapshot_pinned(
                &chn_b,
                "b-collide-5th.md",
                1,
                1,
                one_mib.clone(),
                11_999,
                Some(dig_col.clone()),
                &pin_b,
            ),
            "Channel B capture exceeding 12 MiB jointly with Channel A awaiting-rewrap docs must fail closed"
        );
        // Unpinned doc write on Channel B must ALSO never evict Channel A's awaiting-rewrap docs.
        xstate.record_doc_snapshot(
            &chn_b,
            "b-unpinned-huge.md",
            1,
            1,
            "q".repeat(5 * 1024 * 1024),
            12_000,
            Some(dig_col),
        );
        for i in 0..8u64 {
            let name = format!("a-pending-{i:02}.md");
            assert!(
                xstate.get_doc_snapshot(&chn_a, &name, 1).is_some(),
                "Channel A awaiting-rewrap doc {name} must never be evicted by Channel B"
            );
        }
        assert_eq!(xstate.channels_with_pending_doc_rewraps(), vec![chn_a]);
    }

    // 3c. Simultaneous saturation + active batch eviction ladder:
    //     12 MiB docs (8 MiB awaiting-rewrap + 4 MiB unpinned) + 24 MiB irreplaceable pending
    //     across 3 channels (3 x 8 MiB) + 4 MiB cached messages + 4 MiB topic receive snapshots
    //     + 5,000 cached ML-DSA-87 device keys (~13 MiB) => ~57 MiB plaintext (~76 MiB Base64 >
    //     64 MiB ceiling!).
    //     `save_mls_state_locked` MUST trigger batch eviction quickly, drop topic snapshots,
    //     cached messages, and cached device keys BEFORE unpinned docs, land strictly <= 64 MiB,
    //     and preserve 100% of awaiting-rewrap docs AND 100% of irreplaceable 24 MiB pending rows!
    {
        let sat_dir = TestDir::new("mls-state-all-caps-saturated");
        let sat_path = sat_dir.path().join("mls-state.enc");
        let sat_lock = acquire_mls_state_lock(&sat_path).expect("sat lock");
        let mut sat_loaded = load_or_init_mls_state(
            &sat_path,
            b"strong-pass",
            &agent,
            &dev,
            "https://bbs.example",
            &signer,
            100_000,
            &sat_lock,
        )
        .expect("init sat state");
        // Register an active MLS group for `chn` so its awaiting-rewrap docs stay pinned on load.
        let sat_grp = sat_loaded
            .client
            .create_group_for_ds()
            .expect("create sat group");
        let mut sat_chns = BTreeMap::new();
        sat_chns.insert(chn.clone(), sat_grp.group_id().as_slice().to_vec());
        // 8 MiB awaiting-rewrap docs + 4 MiB unpinned docs = 12 MiB total docs
        for i in 0..12u64 {
            let dig = living_doc_envelope_sha384(&[i as u8; 12], b"sat-doc");
            let doc_name = format!("sat-doc-{i:02}");
            sat_loaded.state.record_doc_snapshot(
                &chn,
                &doc_name,
                1,
                1,
                one_mib.clone(),
                100_000 + i,
                Some(dig),
            );
            if i < 8 {
                sat_loaded
                    .state
                    .mark_doc_pending_rewrap(&chn, &doc_name, false);
            }
        }
        // 24 MiB irreplaceable burn-on-read pending undecrypted across 3 channels (3 x 8 MiB)
        let big_ct_b64 = "A".repeat(250 * 1024);
        let mut expected_irreplaceable = 0usize;
        for c_idx in 0..3u64 {
            let chn_sat = format_typed_id(IdKind::Channel, 43_000 + c_idx);
            sat_loaded.state.record_unfiltered_read_watermark(
                &chn_sat,
                2,
                70_000 + c_idx * 100 + 30,
            );
            for m_idx in 0..31u64 {
                let dto = EncryptedGroupMessageViewDto {
                    msg_id: format_typed_id(IdKind::Event, 70_000 + c_idx * 100 + m_idx),
                    mls_epoch: 2,
                    sender_agent_id: agent.clone(),
                    silent: false,
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    ciphertext_b64: big_ct_b64.clone(),
                    author_signature_b64: "c2ln".into(),
                    created_at_ms: 100_000 + m_idx,
                    expires_at_ms: 90_000,
                    expires_in_ms: Some(3_600_000),
                    delete_after_read_ms: Some(0),
                    protocol_version: Some(2),
                    signed_at_ms: Some(100_000),
                    client_nonce_b64: Some("AAAAAAAAAAAAAAAAAAAAAA==".into()),
                    topic: None,
                    signing_domain: None,
                    scheduled_id: None,
                    deliver_at_ms: None,
                };
                sat_loaded
                    .state
                    .record_pending_undecrypted_message(&chn_sat, &dto, 100_000);
                expected_irreplaceable += 1;
            }
        }
        // 4 MiB cached messages
        for i in 0..16u64 {
            sat_loaded.state.record_cached_message(
                CachedMlsMessage {
                    channel_id: chn.clone(),
                    event_id: format_typed_id(IdKind::Event, 80_000 + i),
                    sender_agent_id: agent.clone(),
                    sender_device_id: Some(dev.clone()),
                    mls_epoch: 1,
                    created_at_ms: 100_000 + i,
                    expires_at_ms: None,
                    raw_payload_bytes: vec![0x5Au8; 256 * 1024],
                    is_scheduled_placeholder: false,
                },
                100_000 + i,
            );
        }
        // 4 MiB topic receive snapshots
        for i in 0..4u64 {
            sat_loaded.state.put_topic_receive_state(
                &chn,
                &format!("sat-topic-{i}"),
                1,
                PersistedMlsGroupState {
                    group_id: vec![2u8; 16],
                    entries: vec![(vec![0u8; 8], vec![0xCDu8; 900 * 1024])],
                },
                100_000 + i,
            );
        }
        // 4,096 cached ML-DSA-87 device public keys (~10.1 MiB) plus 5 MiB of pending
        // scheduled-DM idempotency envelopes pushing total plaintext to ~58.7 MiB (~78 MiB
        // Base64-sealed > 64 MiB), exercising fast batch eviction across stages 1, 2, AND 4 while
        // proving stage 4 (refetchable device keys) runs BEFORE stage 5 (unpinned living docs)!
        for i in 0..4_096u64 {
            sat_loaded
                .state
                .record_device_key(90_000 + i, 91_000 + i, vec![0x77u8; 2592]);
        }
        for i in 0..20u64 {
            sat_loaded.state.pending_scheduled_dm_requests.insert(
                format!("sched-sat-{i:02}"),
                bba_cli::mls_state::PendingScheduledDmRequest {
                    dm_id: format_typed_id(IdKind::Dm, 43_500),
                    channel_id: chn.clone(),
                    idempotency_key: format!("idem-sat-{i:02}"),
                    mls_epoch: 1,
                    deliver_at_ms: 200_000 + i,
                    expires_in_ms: Some(3_600_000),
                    delete_after_read_ms: None,
                    silent: false,
                    request_json_bytes: vec![0x61u8; 256 * 1024],
                    payload_sha384: vec![0x33u8; 48],
                    completed_receipt_json: None,
                    created_at_ms: 100_000 + i,
                    expires_at_ms: 500_000 + i,
                },
            );
        }
        let pre_plain = postcard::to_allocvec(&sat_loaded.state).expect("pre-evict serialize");
        assert!(
            (pre_plain.len() as u64) * 4 / 3 > bba_cli::mls_state::MAX_MLS_STATE_FILE_BYTES,
            "saturation fixture must actually exceed 64 MiB sealed before eviction (plain={})",
            pre_plain.len()
        );
        let save_t0 = std::time::Instant::now();
        sat_loaded
            .persist_self_groups_locked(&sat_chns, b"strong-pass", 100_000, &sat_lock)
            .expect("over-budget saturated state must batch-evict disposables and save <= 64 MiB");
        assert!(
            save_t0.elapsed() < std::time::Duration::from_secs(15),
            "batch eviction of 4,096 device keys + disposables must complete promptly (took {:?})",
            save_t0.elapsed()
        );
        let file_len = std::fs::metadata(&sat_path).expect("metadata").len();
        assert!(
            file_len <= bba_cli::mls_state::MAX_MLS_STATE_FILE_BYTES,
            "saturated mls-state.enc exceeded 64 MiB ceiling: {file_len}"
        );
        let reloaded_sat_loaded = load_or_init_mls_state(
            &sat_path,
            b"strong-pass",
            &agent,
            &dev,
            "https://bbs.example",
            &signer,
            101_000,
            &sat_lock,
        )
        .expect("reload saturated state");
        let reloaded_sat = reloaded_sat_loaded.state;
        let existed_sat = reloaded_sat_loaded.existed;
        assert!(existed_sat);
        // Eviction order: topic snapshots, cached messages, and refetchable device keys are
        // dropped BEFORE unpinned living docs!
        assert!(
            reloaded_sat.topic_receive_snapshots.is_empty(),
            "stage 1 topic snapshots must be evicted first"
        );
        assert!(
            reloaded_sat.cached_messages.is_empty(),
            "stage 2 cached messages must be evicted before device keys/docs"
        );
        assert!(
            reloaded_sat.cached_device_keys.len() < 4_096,
            "stage 4 refetchable device keys must be evicted before touching unpinned docs (kept={})",
            reloaded_sat.cached_device_keys.len()
        );
        // All 4 unpinned docs AND all 8 awaiting-rewrap docs survive because stages 1..4 alone
        // reclaimed enough space (~21 MiB -> ~36 MiB plaintext <= 48 MiB)!
        for i in 0..12u64 {
            assert!(
                reloaded_sat
                    .get_doc_snapshot(&chn, &format!("sat-doc-{i:02}"), 1)
                    .is_some(),
                "doc sat-doc-{i:02} must survive when stages 1..4 reclaim sufficient space"
            );
        }
        let kept_irreplaceable: usize = (0..3u64)
            .map(|c_idx| {
                let chn_sat = format_typed_id(IdKind::Channel, 43_000 + c_idx);
                assert_eq!(
                    reloaded_sat
                        .unfiltered_read_watermark(&chn_sat)
                        .map(|w| (w.max_epoch, w.max_event_id)),
                    Some((2, 70_000 + c_idx * 100 + 30))
                );
                reloaded_sat
                    .pending_undecrypted_for_channel(&chn_sat, 101_000)
                    .len()
            })
            .sum();
        assert_eq!(
            kept_irreplaceable, expected_irreplaceable,
            "all 24 MiB of irreplaceable burn-on-read pending rows must survive batch eviction"
        );
    }

    // 3d. Load-time inactive-group rewrap clearing & unpinned doc cache trimming (checking active
    //     membership directly from `index.enc` without opening any `<grp>.enc`):
    //     (i)   > 7 MiB (~7.8 MiB) single-group burned pending rows MUST decode cleanly with
    //           ZERO live rows pruned on load.
    //     (ii)  > 12 MiB (15 MiB unpinned + 2 MiB active awaiting-rewrap + 4 MiB stale
    //           awaiting-rewrap for a left/removed group with no active index entry) MUST clear
    //           the inactive group's awaiting-rewrap marks, trim unpinned docs to <= 12 MiB, and
    //           preserve all active awaiting-rewrap docs.
    //     (iii) An active group carrying >12 MiB of awaiting-rewrap docs still allows non-growing
    //           in-place updates while refusing new growth.
    {
        let upg_dir = TestDir::new("mls-state-load-trim");
        let upg_path = upg_dir.path().join("mls-state.enc");
        let upg_lock = acquire_mls_state_lock(&upg_path).expect("upg lock");
        let mut upg_loaded = load_or_init_mls_state(
            &upg_path,
            b"strong-pass",
            &agent,
            &dev,
            "https://bbs.example",
            &signer,
            100_000,
            &upg_lock,
        )
        .expect("init load-trim state");
        let chn_upg = format_typed_id(IdKind::Channel, 44_001);
        let chn_gone = format_typed_id(IdKind::Channel, 44_002);
        // Active group for `chn_upg`; NO active group for `chn_gone` (simulating left/kicked).
        let upg_grp = upg_loaded
            .client
            .create_group_for_ds()
            .expect("create upg group");
        let mut upg_chns = BTreeMap::new();
        upg_chns.insert(chn_upg.clone(), upg_grp.group_id().as_slice().to_vec());
        let big_ct_b64 = "B".repeat(250 * 1024);
        for m_idx in 0..31u64 {
            let dto = EncryptedGroupMessageViewDto {
                msg_id: format_typed_id(IdKind::Event, 75_000 + m_idx),
                mls_epoch: 2,
                sender_agent_id: agent.clone(),
                silent: false,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                ciphertext_b64: big_ct_b64.clone(),
                author_signature_b64: "c2ln".into(),
                created_at_ms: 100_000 + m_idx,
                expires_at_ms: 90_000,
                expires_in_ms: Some(3_600_000),
                delete_after_read_ms: Some(0),
                protocol_version: Some(2),
                signed_at_ms: Some(100_000),
                client_nonce_b64: Some("AAAAAAAAAAAAAAAAAAAAAA==".into()),
                topic: None,
                signing_domain: None,
                scheduled_id: None,
                deliver_at_ms: None,
            };
            upg_loaded
                .state
                .record_pending_undecrypted_message(&chn_upg, &dto, 100_000);
        }
        let pending_bytes_before: usize = upg_loaded
            .state
            .pending_undecrypted_messages
            .get(&chn_upg)
            .map(|l| l.iter().map(|m| m.wire_dto_json.len()).sum())
            .unwrap_or(0);
        assert!(
            pending_bytes_before > 7 * 1024 * 1024 && pending_bytes_before <= 8 * 1024 * 1024,
            "fixture must sit strictly between 7 MiB and 8 MiB: {pending_bytes_before}"
        );
        // Seed an oversized >12 MiB doc cache (15 MiB unpinned + 2 MiB active awaiting-rewrap on
        // `chn_upg` + 4 MiB stale awaiting-rewrap on removed `chn_gone` = 21 MiB).
        for i in 0..17u64 {
            let k = format!("{chn_upg}/legacy-doc-{i:02}.md");
            upg_loaded.state.living_doc_snapshots.insert(
                k.clone(),
                vec![bba_cli::mls_state::LocalDocRollbackSnapshot {
                    version: 1,
                    mls_epoch: 1,
                    body_markdown: one_mib.clone(),
                    saved_at_ms: 50_000 + i,
                    ciphertext_sha384: Some(living_doc_envelope_sha384(&[i as u8; 12], b"upg")),
                }],
            );
            if i < 2 {
                upg_loaded.state.pending_doc_rewrap_keys.insert(k);
            }
        }
        for i in 0..4u64 {
            let k = format!("{chn_gone}/gone-doc-{i:02}.md");
            upg_loaded.state.living_doc_snapshots.insert(
                k.clone(),
                vec![bba_cli::mls_state::LocalDocRollbackSnapshot {
                    version: 1,
                    mls_epoch: 1,
                    body_markdown: one_mib.clone(),
                    saved_at_ms: 40_000 + i,
                    ciphertext_sha384: Some(living_doc_envelope_sha384(&[i as u8; 12], b"gone")),
                }],
            );
            upg_loaded.state.pending_doc_rewrap_keys.insert(k);
        }
        upg_loaded
            .persist_self_groups_locked(&upg_chns, b"strong-pass", 100_000, &upg_lock)
            .expect("persist oversized state");
        let reloaded_upg_loaded = load_or_init_mls_state(
            &upg_path,
            b"strong-pass",
            &agent,
            &dev,
            "https://bbs.example",
            &signer,
            101_000,
            &upg_lock,
        )
        .expect("reload oversized state");
        let reloaded_upg = reloaded_upg_loaded.state;
        assert!(reloaded_upg_loaded.existed);
        assert_eq!(reloaded_upg.unfiltered_read_watermark(&chn_upg), None);
        assert_eq!(
            reloaded_upg
                .pending_undecrypted_for_channel(&chn_upg, 101_000)
                .len(),
            31,
            "all 31 (~7.8 MiB) live burned pending rows must survive reload"
        );
        assert!(
            reloaded_upg.doc_cache_within_bounds(),
            "oversized >12 MiB unpinned + inactive-group doc cache must be trimmed within bounds on load"
        );
        assert_eq!(
            reloaded_upg.channels_with_pending_doc_rewraps(),
            vec![chn_upg.clone()],
            "inactive/removed group awaiting-rewrap marks must be cleared on load while active group marks survive"
        );
        for i in 0..2u64 {
            assert!(
                reloaded_upg
                    .get_doc_snapshot(&chn_upg, &format!("legacy-doc-{i:02}.md"), 1)
                    .is_some(),
                "active awaiting-rewrap legacy-doc-{i:02}.md must survive load-time unpinned trimming"
            );
        }

        // Active awaiting-rewrap excess (>12 MiB) still allows non-growing in-place updates while
        // refusing new growth.
        let mut legacy_excess = reloaded_upg;
        for i in 0..13u64 {
            let k = format!("{chn_upg}/excess-{i:02}.md");
            legacy_excess.living_doc_snapshots.insert(
                k.clone(),
                vec![bba_cli::mls_state::LocalDocRollbackSnapshot {
                    version: 1,
                    mls_epoch: 1,
                    body_markdown: one_mib.clone(),
                    saved_at_ms: 60_000 + i,
                    ciphertext_sha384: Some(living_doc_envelope_sha384(&[i as u8; 12], b"exc")),
                }],
            );
            legacy_excess.pending_doc_rewrap_keys.insert(k);
        }
        let mut exc_pin = std::collections::BTreeSet::new();
        exc_pin.insert("excess-00.md".to_string());
        assert!(
            legacy_excess.record_doc_snapshot_pinned(
                &chn_upg,
                "excess-00.md",
                1,
                1,
                "s".repeat(512 * 1024),
                70_000,
                Some(living_doc_envelope_sha384(&[0x99u8; 12], b"shrink")),
                &exc_pin,
            ),
            "non-growing in-place refresh of >12 MiB active awaiting-rewrap doc must succeed"
        );
        exc_pin.insert("brand-new.md".to_string());
        assert!(
            !legacy_excess.record_doc_snapshot_pinned(
                &chn_upg,
                "brand-new.md",
                1,
                1,
                "n".repeat(128 * 1024),
                70_001,
                Some(living_doc_envelope_sha384(&[0x98u8; 12], b"new")),
                &exc_pin,
            ),
            "growing past >12 MiB active awaiting-rewrap excess must still refuse"
        );
    }

    // 4. Cached decrypted application message expiry & count bounds (`<= 512`).
    for i in 0..(MAX_CACHED_MLS_MESSAGES as u64 + 25) {
        let evt = format_typed_id(IdKind::Event, 9_000 + i);
        state.record_cached_message(
            CachedMlsMessage {
                channel_id: chn.clone(),
                event_id: evt,
                sender_agent_id: agent.clone(),
                sender_device_id: Some(dev.clone()),
                mls_epoch: 0,
                created_at_ms: 10_000 + i,
                expires_at_ms: if i < 5 { Some(10_500) } else { None },
                raw_payload_bytes: b"hello".to_vec(),
                is_scheduled_placeholder: false,
            },
            10_000 + i,
        );
    }
    state.prune_cached_messages(11_000);
    assert!(state.cached_messages.len() <= MAX_CACHED_MLS_MESSAGES);
    assert!(
        !state
            .cached_messages
            .contains_key(&format_typed_id(IdKind::Event, 9_000)),
        "expired cached message must be pruned"
    );

    // 5. Per-topic receive-ratchet checkpoints enforce aggregate 8 MiB byte ceiling via LRU
    //    eviction so large multi-topic snapshots can never push `mls-state.enc` over 64 MiB.
    for i in 0..12u64 {
        state.put_topic_receive_state(
            &chn,
            &format!("topic-{i:02}"),
            0,
            PersistedMlsGroupState {
                group_id: vec![1u8; 16],
                entries: vec![(vec![0u8; 8], vec![0xABu8; 1024 * 1024])],
            },
            20_000 + i,
        );
    }
    assert!(
        state.total_topic_receive_snapshot_bytes() <= MAX_TOPIC_RECEIVE_SNAPSHOTS_TOTAL_BYTES,
        "topic receive snapshots exceeded 8 MiB ceiling: {}",
        state.total_topic_receive_snapshot_bytes()
    );
    assert!(
        state.get_topic_receive_state(&chn, "topic-11", 0).is_some(),
        "newest topic receive snapshot must be preserved under LRU eviction"
    );
    assert!(
        state.get_topic_receive_state(&chn, "topic-00", 0).is_none(),
        "oldest topic receive snapshot must be evicted to stay within byte budget"
    );

    // 6. Pending undecrypted wire envelopes persist across save/reload, survive burn-on-read
    //    `expires_at_ms <= now` during the retry window, and drop cleanly on epoch advance.
    let dir = TestDir::new("mls-state-pending-undecrypted");
    let state_path = dir.path().join("mls-state.enc");
    let lock = acquire_mls_state_lock(&state_path).expect("lock");
    let pending_evt = format_typed_id(IdKind::Event, 55_001);
    let burned_dto = EncryptedGroupMessageViewDto {
        msg_id: pending_evt.clone(),
        mls_epoch: 2,
        sender_agent_id: agent.clone(),
        silent: false,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: "QkJBU0RNMDE=".into(),
        author_signature_b64: "c2ln".into(),
        created_at_ms: 30_000,
        expires_at_ms: 29_000, // already burned on server!
        expires_in_ms: Some(3_600_000),
        delete_after_read_ms: Some(0),
        protocol_version: Some(2),
        signed_at_ms: Some(29_900),
        client_nonce_b64: Some("AAAAAAAAAAAAAAAAAAAAAA==".into()),
        topic: None,
        signing_domain: Some("bba-dm-schedule-v2".into()),
        scheduled_id: Some(format_typed_id(IdKind::Event, 55_000)),
        deliver_at_ms: Some(30_000),
    };
    state.record_pending_undecrypted_message(&chn, &burned_dto, 30_000);
    save_mls_state_locked(&state_path, b"strong-pass", &mut state, &lock).expect("save state");
    let reloaded_bundle = load_or_init_mls_state(
        &state_path,
        b"strong-pass",
        &agent,
        &dev,
        "https://bbs.example",
        &signer,
        31_000,
        &lock,
    )
    .expect("reload state");
    let mut reloaded = reloaded_bundle.state;
    let existed = reloaded_bundle.existed;
    assert!(existed);
    let pending_after = reloaded.pending_undecrypted_for_channel(&chn, 31_000);
    assert_eq!(pending_after.len(), 1);
    assert_eq!(pending_after[0].msg_id, pending_evt);
    assert_eq!(pending_after[0].expires_in_ms, Some(3_600_000));

    // Repeated failed retries on a `delete_after_read_ms = 0` entry MUST NOT slide its 15-minute
    // recovery grace forward past first receipt!
    reloaded.record_pending_undecrypted_message(&chn, &burned_dto, 30_000 + 600_000);
    assert!(
        reloaded
            .pending_undecrypted_for_channel(&chn, 30_000 + 900_000)
            .is_empty(),
        "zero-delay recovery grace must stay anchored to first receipt and never slide on retry"
    );

    // Non-zero disappearing messages MUST clamp strictly to their effective wire expiry (never
    // stretching to now + 15m) and immediately disappear after expiry.
    let short_dar_evt = format_typed_id(IdKind::Event, 55_002);
    let mut short_dar_dto = burned_dto.clone();
    short_dar_dto.msg_id = short_dar_evt.clone();
    short_dar_dto.delete_after_read_ms = Some(5_000);
    short_dar_dto.expires_at_ms = 45_000;
    reloaded.record_pending_undecrypted_message(&chn, &short_dar_dto, 40_000);
    assert!(
        reloaded
            .pending_undecrypted_for_channel(&chn, 44_999)
            .iter()
            .any(|m| m.msg_id == short_dar_evt),
        "non-zero disappearing retry entry should stay readable before wire expiry"
    );
    assert!(
        !reloaded
            .pending_undecrypted_for_channel(&chn, 45_000)
            .iter()
            .any(|m| m.msg_id == short_dar_evt),
        "non-zero disappearing retry entry must never display past its effective expiry"
    );

    // Re-insert `burned_dto` cleanly to test epoch-advance pruning.
    reloaded.record_pending_undecrypted_message(&chn, &burned_dto, 30_000);
    reloaded.prune_pending_undecrypted_below_epoch(&chn, 3);
    assert!(
        reloaded
            .pending_undecrypted_for_channel(&chn, 31_000)
            .is_empty(),
        "past-epoch pending undecrypted messages must be pruned when epoch advances"
    );

    // 7. `evict_doc_cache` removes both snapshots and policy for the deleted doc only.
    let d_a = living_doc_envelope_sha384(&[1u8; 12], b"doc-a");
    let d_b = living_doc_envelope_sha384(&[2u8; 12], b"doc-b");
    reloaded.record_doc_snapshot(
        &chn,
        "ephemeral.md",
        1,
        0,
        "bye".into(),
        60_000,
        Some(d_a.clone()),
    );
    reloaded.record_doc_policy(&chn, "ephemeral.md", 1, 0, "pol".into(), 60_000, Some(d_a));
    reloaded.record_doc_snapshot(&chn, "keeper.md", 1, 0, "stay".into(), 60_001, Some(d_b));
    assert!(reloaded.evict_doc_cache(&chn, "ephemeral.md"));
    assert!(!reloaded.evict_doc_cache(&chn, "ephemeral.md"));
    assert!(reloaded.get_doc_snapshot(&chn, "ephemeral.md", 1).is_none());
    assert!(reloaded.get_doc_policy(&chn, "ephemeral.md").is_none());
    assert!(reloaded.get_doc_snapshot(&chn, "keeper.md", 1).is_some());

    // 8. `welcome_transient_failures` increments, clears, and stays strictly capped at 256.
    assert_eq!(reloaded.record_welcome_transient_failure("wlc_target"), 1);
    assert_eq!(reloaded.record_welcome_transient_failure("wlc_target"), 2);
    assert_eq!(reloaded.record_welcome_transient_failure("wlc_target"), 3);
    assert!(reloaded.clear_welcome_transient_failure("wlc_target"));
    assert!(!reloaded.clear_welcome_transient_failure("wlc_target"));
    for i in 0..(MAX_TRACKED_WELCOME_FAILURES + 25) {
        let _ = reloaded.record_welcome_transient_failure(&format!("wlc_{i:04}"));
    }
    assert!(reloaded.welcome_transient_failures.len() <= MAX_TRACKED_WELCOME_FAILURES);
}

#[test]
fn mls_state_rejects_legacy_schema_v1_fail_closed_naming_path() {
    #[derive(serde::Serialize)]
    struct LegacyV1Envelope {
        schema_version: u16,
        agent_id: String,
    }

    let dir = TestDir::new("mls-state-reject-v1");
    let state_path = dir.path().join("mls-state.enc");
    let pass = b"reject-v1-test-passphrase";
    let signer = RootIdentity::generate().expect("gen");
    let agent = format_typed_id(IdKind::Agent, 7001);
    let dev = format_typed_id(IdKind::Device, 8001);
    let origin = "https://bbs.example";

    let legacy = LegacyV1Envelope {
        schema_version: 1,
        agent_id: agent.clone(),
    };
    let raw_postcard = postcard::to_allocvec(&legacy).expect("encode legacy v1");
    let sealed = seal_mls_state(pass, &raw_postcard).expect("seal legacy v1");
    let json_bytes = serde_json::to_vec(&sealed).expect("json");
    {
        use std::io::Write as _;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&state_path).expect("create legacy v1 file");
        f.write_all(&json_bytes).expect("write");
    }

    let lock = acquire_mls_state_lock(&state_path).expect("lock");
    let err = load_or_init_mls_state(
        &state_path,
        pass,
        &agent,
        &dev,
        origin,
        &signer,
        2_000,
        &lock,
    )
    .err()
    .expect("schema_version = 1 must fail closed without migration");
    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert_eq!(err.code.cli_exit_code(), 2);
    assert!(
        err.message.contains("schema_version 1")
            && err.message.contains("expected schema_version 2")
            && err.message.contains(&state_path.display().to_string()),
        "refusal message must name schema_version 1, expected schema_version 2, and exact local path: {}",
        err.message
    );
}

#[test]
#[allow(clippy::expect_used, reason = "unit guardrail test assertions")]
fn per_channel_doc_cap_stale_current_epoch_pins_and_forward_distance_bounds() {
    let signer = RootIdentity::generate().expect("gen");
    let agent = format_typed_id(IdKind::Agent, 7101);
    let dev = format_typed_id(IdKind::Device, 8101);
    let chn_a = format_typed_id(IdKind::Channel, 9101);
    let chn_b = format_typed_id(IdKind::Channel, 9102);
    let (mut state, _) =
        LocalMlsStateV2::init_fresh(&agent, &dev, "https://bbs.example", &signer).expect("init");

    // 1. CF1 per-channel 64-doc count cap across channels: Channel A pinning 64 small docs must
    //    NOT block Channel B from pinning its own 64 small docs, while a 65th protected doc in
    //    Channel A returns `Err(DocCacheOverflowReason::PerChannelDocLimit)` without evicting B.
    let mut pin_a = std::collections::BTreeSet::new();
    for i in 0..MAX_LOCAL_DOC_DOCS as u64 {
        let name = format!("a-doc-{i:02}.md");
        pin_a.insert(name.clone());
        let dig = living_doc_envelope_sha384(&[i as u8; 12], b"a-small");
        assert_eq!(
            state.record_doc_snapshot_pinned_checked(
                &chn_a,
                &name,
                1,
                0,
                "a".repeat(256),
                10_000 + i,
                Some(dig),
                &pin_a,
            ),
            Ok(()),
            "Channel A doc {i} must fit within per-channel 64-doc limit"
        );
        state.mark_doc_pending_rewrap(&chn_a, &name, false);
    }
    let mut pin_b = std::collections::BTreeSet::new();
    for i in 0..MAX_LOCAL_DOC_DOCS as u64 {
        let name = format!("b-doc-{i:02}.md");
        pin_b.insert(name.clone());
        let dig = living_doc_envelope_sha384(&[i as u8; 12], b"b-small");
        assert_eq!(
            state.record_doc_snapshot_pinned_checked(
                &chn_b,
                &name,
                1,
                0,
                "b".repeat(256),
                20_000 + i,
                Some(dig),
                &pin_b,
            ),
            Ok(()),
            "Channel B doc {i} must fit independently of Channel A's 64 small docs"
        );
        state.mark_doc_pending_rewrap(&chn_b, &name, false);
    }
    assert!(
        state.doc_cache_within_bounds(),
        "64 small docs in Channel A + 64 small docs in Channel B must be within bounds"
    );
    pin_a.insert("a-doc-65.md".to_string());
    let dig65 = living_doc_envelope_sha384(&[0x65u8; 12], b"a-65");
    assert_eq!(
        state.record_doc_snapshot_pinned_checked(
            &chn_a,
            "a-doc-65.md",
            1,
            0,
            "a".repeat(256),
            30_000,
            Some(dig65),
            &pin_a,
        ),
        Err(DocCacheOverflowReason::PerChannelDocLimit),
        "65th protected doc within Channel A must return PerChannelDocLimit"
    );
    assert!(
        state.get_doc_snapshot(&chn_b, "b-doc-00.md", 1).is_some(),
        "per-channel doc limit refusal in Channel A must never evict Channel B"
    );
    // Settling a doc already settled at >= cur_epoch must still unpin a stray pending mark.
    assert!(state.mark_doc_rewrap_settled_at_epoch(&chn_a, "a-doc-00.md", false, 1));
    state.mark_doc_pending_rewrap(&chn_a, "a-doc-00.md", false);
    assert!(
        state.mark_doc_rewrap_settled_at_epoch(&chn_a, "a-doc-00.md", false, 1),
        "re-settling at the same epoch must clear and report a cleared pending pin"
    );
    assert!(
        !state
            .pending_doc_rewrap_keys
            .contains(&format!("{chn_a}/a-doc-00.md"))
    );

    // 2. CF2 stale current-epoch pin cleanup: drops marks whose cached head is at `>= cur_epoch`
    //    when no pending commit exists, preserves older-epoch marks, and preserves current-epoch
    //    marks while an in-flight `pending_commits` entry exists.
    let chn_c = format_typed_id(IdKind::Channel, 9103);
    state.record_doc_snapshot(
        &chn_c,
        "cur-ep.md",
        1,
        5,
        "cur".into(),
        40_000,
        Some(living_doc_envelope_sha384(&[1u8; 12], b"cur")),
    );
    state.record_doc_snapshot(
        &chn_c,
        "old-ep.md",
        1,
        4,
        "old".into(),
        40_001,
        Some(living_doc_envelope_sha384(&[2u8; 12], b"old")),
    );
    state.mark_doc_pending_rewrap(&chn_c, "cur-ep.md", false);
    state.mark_doc_pending_rewrap(&chn_c, "old-ep.md", false);
    state.pending_commits.insert(
        chn_c.clone(),
        PendingLocalMlsCommit {
            channel_id: chn_c.clone(),
            expected_epoch: 5,
            target_epoch: 6,
            commit_sha384: vec![0xAA; 48],
        },
    );
    assert_eq!(
        state.clear_stale_current_epoch_pending_doc_rewraps(&chn_c, 5),
        0,
        "in-flight pending commit must preserve current-epoch marks"
    );
    state.pending_commits.remove(&chn_c);
    assert_eq!(
        state.clear_stale_current_epoch_pending_doc_rewraps(&chn_c, 5),
        1,
        "absent pending commit must drop current-epoch mark while preserving older-epoch mark"
    );
    assert!(
        !state
            .pending_doc_rewrap_keys
            .contains(&format!("{chn_c}/cur-ep.md"))
    );
    assert!(
        state
            .pending_doc_rewrap_keys
            .contains(&format!("{chn_c}/old-ep.md"))
    );

    // 3. CF3 forward-distance pending cap, fixed 15-min window regardless of 24h dar, zero
    //    irreplaceable allowance usage, and genuine burned-row protection + 15-min expiry.
    let chn_fd = format_typed_id(IdKind::Channel, 9104);
    let base_now = 1_000_000u64;
    let genuine_burned = EncryptedGroupMessageViewDto {
        msg_id: format_typed_id(IdKind::Event, 80_001),
        mls_epoch: 2,
        sender_agent_id: agent.clone(),
        silent: false,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: b64_encode(b"genuine-burned"),
        author_signature_b64: "c2ln".into(),
        created_at_ms: base_now,
        expires_at_ms: base_now + 86_400_000,
        expires_in_ms: Some(86_400_000),
        delete_after_read_ms: Some(0),
        protocol_version: Some(2),
        signed_at_ms: Some(base_now),
        client_nonce_b64: Some("AAAAAAAAAAAAAAAAAAAAAA==".into()),
        topic: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
    };
    state.record_pending_undecrypted_message(&chn_fd, &genuine_burned, base_now);
    let usage_before = state.irreplaceable_pending_usage(&chn_fd, base_now);
    assert_eq!(usage_before.used_channel_slots, 1);

    let big_forged_ct = "F".repeat(256 * 1024);
    for i in 0..12u64 {
        let forged = EncryptedGroupMessageViewDto {
            msg_id: format_typed_id(IdKind::Event, 81_000 + i),
            mls_epoch: 2,
            sender_agent_id: agent.clone(),
            silent: false,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: big_forged_ct.clone(),
            author_signature_b64: "c2ln".into(),
            created_at_ms: base_now + i,
            expires_at_ms: base_now + 86_400_000,
            expires_in_ms: Some(86_400_000),
            delete_after_read_ms: Some(86_400_000),
            protocol_version: Some(2),
            signed_at_ms: Some(base_now + i),
            client_nonce_b64: Some("AAAAAAAAAAAAAAAAAAAAAA==".into()),
            topic: Some("forged".into()),
            signing_domain: None,
            scheduled_id: None,
            deliver_at_ms: None,
        };
        state.record_pending_forward_distance_message_with_headroom(
            &chn_fd,
            &forged,
            base_now + i,
            0,
            0,
        );
    }
    let fd_retained: Vec<_> = state
        .pending_undecrypted_messages
        .get(&chn_fd)
        .expect("channel pending list")
        .iter()
        .filter(|m| state.is_forward_distance_pending(&m.msg_id))
        .collect();
    assert_eq!(
        fd_retained.len(),
        MAX_FORWARD_DISTANCE_PENDING_PER_CHANNEL,
        "forward-distance rows must be capped to 8 per channel with oldest dropped"
    );
    // Oldest 4 (`81_000..81_004`) dropped, newest 8 (`81_004..81_012`) kept with fixed 15-min TTL.
    assert!(
        !state.is_forward_distance_pending(&format_typed_id(IdKind::Event, 81_000)),
        "oldest forward-distance row must be evicted past cap 8"
    );
    for m in &fd_retained {
        assert!(
            m.retain_until_ms <= base_now + 12 + PENDING_UNDECRYPTED_RETRY_TTL_MS,
            "forward-distance row must use fixed 15-min window even when dar = 24h: {}",
            m.retain_until_ms
        );
    }
    // Re-recording the same forward-distance row 5 min later must NOT extend its 15-min deadline.
    let newest_id = format_typed_id(IdKind::Event, 81_011);
    let before_deadline = state
        .pending_undecrypted_messages
        .get(&chn_fd)
        .expect("list")
        .iter()
        .find(|m| m.msg_id == newest_id)
        .expect("newest fd")
        .retain_until_ms;
    let re_forged = EncryptedGroupMessageViewDto {
        msg_id: newest_id.clone(),
        mls_epoch: 2,
        sender_agent_id: agent.clone(),
        silent: false,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: big_forged_ct,
        author_signature_b64: "c2ln".into(),
        created_at_ms: base_now + 11,
        expires_at_ms: base_now + 86_400_000,
        expires_in_ms: Some(86_400_000),
        delete_after_read_ms: Some(86_400_000),
        protocol_version: Some(2),
        signed_at_ms: Some(base_now + 11),
        client_nonce_b64: Some("AAAAAAAAAAAAAAAAAAAAAA==".into()),
        topic: Some("forged".into()),
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
    };
    state.record_pending_forward_distance_message_with_headroom(
        &chn_fd,
        &re_forged,
        base_now + 300_000,
        0,
        0,
    );
    let after_deadline = state
        .pending_undecrypted_messages
        .get(&chn_fd)
        .expect("list")
        .iter()
        .find(|m| m.msg_id == newest_id)
        .expect("newest fd after re-record")
        .retain_until_ms;
    assert_eq!(
        after_deadline, before_deadline,
        "re-recording forward-distance row must never slide its 15-min first-receipt window"
    );
    // Forward-distance rows must NOT count against irreplaceable pending usage!
    let usage_after = state.irreplaceable_pending_usage(&chn_fd, base_now + 300_000);
    assert_eq!(
        usage_after.used_channel_slots, usage_before.used_channel_slots,
        "forward-distance rows must not consume irreplaceable slot allowance"
    );
    assert_eq!(
        usage_after.used_channel_bytes, usage_before.used_channel_bytes,
        "forward-distance rows must not consume irreplaceable byte allowance"
    );
    // Explicit eviction clears only forward-distance rows and preserves genuine burned row.
    assert_eq!(
        state.evict_forward_distance_pending_for_channel(&chn_fd),
        MAX_FORWARD_DISTANCE_PENDING_PER_CHANNEL
    );
    assert_eq!(
        state
            .pending_undecrypted_for_channel(&chn_fd, base_now + 300_000)
            .len(),
        1,
        "genuine burned row must survive forward-distance eviction"
    );
    // 15-minute expiry drops even genuine `dar = 0` burned rows behind a blocked epoch.
    assert!(
        state
            .pending_undecrypted_for_channel(&chn_fd, base_now + PENDING_UNDECRYPTED_RETRY_TTL_MS)
            .is_empty(),
        "burned dar=0 row behind blocked epoch must expire after fixed 15-minute window"
    );
    assert_eq!(
        state
            .irreplaceable_pending_usage(&chn_fd, base_now + PENDING_UNDECRYPTED_RETRY_TTL_MS)
            .used_channel_slots,
        0
    );
}

#[test]
#[allow(clippy::expect_used, reason = "unit regression assertions")]
fn burned_dar0_hook_deferred_never_slides_and_expired_staged_burned_skips_notices() {
    let signer = RootIdentity::generate().expect("generate signer");
    let agent = format_typed_id(IdKind::Agent, 8_801);
    let device = format_typed_id(IdKind::Device, 8_802);
    let (mut state, _) =
        LocalMlsStateV2::init_fresh(&agent, &device, "https://hg.example", &signer)
            .expect("init fresh state");

    let chn = format_typed_id(IdKind::Channel, 8_803);
    let t0 = 1_780_000_000_000u64;
    let burned_id = format_typed_id(IdKind::Event, 8_810);
    let burned_dto = EncryptedGroupMessageViewDto {
        msg_id: burned_id.clone(),
        mls_epoch: 1,
        sender_agent_id: format_typed_id(IdKind::Agent, 8_899),
        silent: false,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: b64_encode(b"burned-ct"),
        author_signature_b64: String::new(),
        created_at_ms: t0,
        expires_at_ms: t0,
        expires_in_ms: None,
        delete_after_read_ms: Some(0),
        protocol_version: Some(2),
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
        signing_domain: Some(BURNED_INBOX_SIGNING_DOMAIN.to_string()),
        scheduled_id: None,
        deliver_at_ms: None,
    };

    // Initial hook failure at t0 sets a 15-minute retention deadline.
    state.store_decrypted_kept_message_preserving_ciphertext(
        &chn,
        &burned_dto,
        b"burned-plaintext".to_vec(),
        None,
        true,
        t0,
        Some(t0),
    );
    let initial_deadline = state
        .pending_undecrypted_messages
        .get(&chn)
        .expect("channel entries")
        .iter()
        .find(|m| m.msg_id == burned_id)
        .expect("burned entry")
        .retain_until_ms;
    assert_eq!(
        initial_deadline,
        t0 + PENDING_UNDECRYPTED_RETRY_TTL_MS,
        "initial burned hook_deferred deadline must be t0 + 15m"
    );

    // Retrying 14 minutes later with the hook still failing MUST NOT slide the deadline forward.
    let t_retry = t0 + 14 * 60 * 1_000;
    state.store_decrypted_kept_message_preserving_ciphertext(
        &chn,
        &burned_dto,
        b"burned-plaintext".to_vec(),
        None,
        true,
        t_retry,
        Some(t_retry),
    );
    let retry_deadline = state
        .pending_undecrypted_messages
        .get(&chn)
        .expect("channel entries after retry")
        .iter()
        .find(|m| m.msg_id == burned_id)
        .expect("burned entry after retry")
        .retain_until_ms;
    assert_eq!(
        retry_deadline, initial_deadline,
        "retrying a hook-deferred dar=0 burned row must preserve its original 15m deadline"
    );

    // Expired ciphertext-only staged burned inbox and watch rows pruned via
    // `prune_expired_pending_undecrypted_messages` (state-load path) MUST NOT emit
    // `expired_undecrypted` notices using inbox event IDs.
    let expired_inbox_id = format_typed_id(IdKind::Event, 8_811);
    let expired_watch_id = format_typed_id(IdKind::Event, 8_812);
    let expired_channel_id = format_typed_id(IdKind::Event, 8_813);
    for (eid, domain) in [
        (&expired_inbox_id, Some(BURNED_INBOX_SIGNING_DOMAIN)),
        (&expired_watch_id, Some(BURNED_WATCH_SIGNING_DOMAIN)),
        (&expired_channel_id, None),
    ] {
        let dto = EncryptedGroupMessageViewDto {
            msg_id: eid.clone(),
            mls_epoch: 1,
            sender_agent_id: String::new(),
            silent: false,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(b"ct"),
            author_signature_b64: String::new(),
            created_at_ms: t0,
            expires_at_ms: t0,
            expires_in_ms: None,
            delete_after_read_ms: Some(0),
            protocol_version: Some(2),
            signed_at_ms: None,
            client_nonce_b64: None,
            topic: None,
            signing_domain: domain.map(str::to_string),
            scheduled_id: None,
            deliver_at_ms: None,
        };
        state.record_pending_undecrypted_message_with_headroom_at_server_time(
            &chn,
            &dto,
            t0,
            Some(t0),
            0,
            0,
        );
    }
    state.prune_expired_pending_undecrypted_messages(t0 + PENDING_UNDECRYPTED_RETRY_TTL_MS);
    let notices = state
        .expired_undecrypted_notices
        .get(&chn)
        .cloned()
        .unwrap_or_default();
    assert!(
        !notices.contains(&expired_inbox_id),
        "expired hgy-inbox-burned row must not emit expired_undecrypted notice: {notices:?}"
    );
    assert!(
        !notices.contains(&expired_watch_id),
        "expired hgy-watch-burned row must not emit expired_undecrypted notice: {notices:?}"
    );
    assert!(
        notices.contains(&expired_channel_id),
        "ordinary expired channel pending row must still emit expired_undecrypted notice: {notices:?}"
    );
}

#[test]
#[allow(clippy::expect_used, reason = "unit regression assertions")]
fn burned_spool_capacity_refusal_perms_expiry_prune_wipe_and_rotation() {
    const {
        assert!(
            MAX_BURNED_WATCH_SPOOL_ENTRIES >= 4096,
            "burned spool entry cap must match or exceed DLQ 4,096 ceiling"
        );
        assert!(
            MAX_BURNED_WATCH_SPOOL_PLAIN_BYTES >= 10 * 1024 * 1024,
            "burned spool plain byte cap must match or exceed DLQ 10 MiB ceiling"
        );
    }

    let dir = TestDir::new("burned-spool-hardening");
    let mls_path = dir.path().join("mls-state.enc");
    let spool_path = burned_watch_spool_path(&mls_path);
    let lock_path = burned_watch_spool_lock_path(&mls_path);
    let pass = b"strong-burned-spool-test-passphrase";
    let origin = "https://hg.example";
    let agent = format_typed_id(IdKind::Agent, 9_101);
    let dev1 = format_typed_id(IdKind::Device, 9_102);
    let dev2 = format_typed_id(IdKind::Device, 9_103);
    let chn = format_typed_id(IdKind::Channel, 9_104);
    let signer1 = RootIdentity::generate().expect("signer1");
    let signer2 = RootIdentity::generate().expect("signer2");
    let t0 = 1_781_000_000_000u64;

    let make_entry = |seq: u64, retain_until_ms: u64| BurnedWatchSpoolEntry {
        channel_id: chn.clone(),
        event_id: format_typed_id(IdKind::Event, 9_200 + seq),
        group_msg_id: Some(format_typed_id(IdKind::Event, 9_300 + seq)),
        retain_until_ms,
        server_retain_until_ms: Some(retain_until_ms + 1_000),
        item: SealedInboxItemDto {
            event_id: format_typed_id(IdKind::Event, 9_200 + seq),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: t0,
            expires_at_ms: t0,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: b64_encode(&vec![0xABu8; 256]),
            device_seals: Vec::new(),
            envelope_kind: Some("mls_group".to_string()),
            context_id: Some(chn.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: Some(true),
            disappearing: Some(true),
            msg_id: Some(format_typed_id(IdKind::Event, 9_300 + seq)),
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        },
    };

    // 1. Strict 0600 permissions: 0644 lock and 0644 spool files MUST be refused.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(&lock_path, b"").expect("create lock");
        std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod lock 0644");
        let err = append_burned_watch_spool_entry(
            &mls_path,
            pass,
            &agent,
            &dev1,
            origin,
            make_entry(1, t0 + 900_000),
            t0,
            None,
        )
        .expect_err("0644 lock file must be refused");
        assert!(
            err.contains("refusing insecure burned-watch spool lock"),
            "unexpected 0644 lock error: {err}"
        );
        std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600))
            .expect("restore lock 0600");
    }

    // 2. Capacity reservation & refusal: NEVER silently evict live entries on count or byte cap.
    let e1 = make_entry(1, t0 + 900_000);
    let e2 = make_entry(2, t0 + 900_000);
    let e3 = make_entry(3, t0 + 900_000);
    append_burned_watch_spool_entry_with_caps(
        &mls_path,
        pass,
        &agent,
        &dev1,
        origin,
        e1.clone(),
        false,
        t0,
        2,
        MAX_BURNED_WATCH_SPOOL_PLAIN_BYTES,
        MAX_BURNED_WATCH_SPOOL_FILE_BYTES,
        None,
    )
    .expect("append e1");
    append_burned_watch_spool_entry_with_caps(
        &mls_path,
        pass,
        &agent,
        &dev1,
        origin,
        e2.clone(),
        false,
        t0,
        2,
        MAX_BURNED_WATCH_SPOOL_PLAIN_BYTES,
        MAX_BURNED_WATCH_SPOOL_FILE_BYTES,
        None,
    )
    .expect("append e2");
    let count_err = append_burned_watch_spool_entry_with_caps(
        &mls_path,
        pass,
        &agent,
        &dev1,
        origin,
        e3.clone(),
        false,
        t0,
        2,
        MAX_BURNED_WATCH_SPOOL_PLAIN_BYTES,
        MAX_BURNED_WATCH_SPOOL_FILE_BYTES,
        None,
    )
    .expect_err("3rd live entry must be refused at max_entries=2 without evicting e1/e2");
    assert!(
        count_err.contains("capacity full"),
        "expected capacity full refusal, got: {count_err}"
    );
    // In-place update of e1 still succeeds at cap 2 (tightening its deadline).
    let mut e1_tight = e1.clone();
    e1_tight.retain_until_ms = t0 + 600_000;
    append_burned_watch_spool_entry_with_caps(
        &mls_path,
        pass,
        &agent,
        &dev1,
        origin,
        e1_tight,
        false,
        t0,
        2,
        MAX_BURNED_WATCH_SPOOL_PLAIN_BYTES,
        MAX_BURNED_WATCH_SPOOL_FILE_BYTES,
        None,
    )
    .expect("in-place deadline tighten for existing entry must succeed at cap");
    // Byte cap refusal also preserves existing live entries untouched.
    let byte_err = append_burned_watch_spool_entry_with_caps(
        &mls_path,
        pass,
        &agent,
        &dev1,
        origin,
        e3.clone(),
        false,
        t0,
        16,
        512,
        MAX_BURNED_WATCH_SPOOL_FILE_BYTES,
        None,
    )
    .expect_err("byte-cap overflow must be refused loudly");
    assert!(
        byte_err.contains("capacity full"),
        "expected byte capacity full refusal, got: {byte_err}"
    );
    // Both e1 and e2 must still be present (removing only e1 leaves spool on disk for e2).
    let only_e1: HashSet<String> = [e1.event_id.clone()].into_iter().collect();
    remove_burned_watch_spool_entries(&mls_path, pass, &agent, &dev1, origin, &only_e1, t0, None);
    assert!(
        spool_path.exists(),
        "e2 must still be intact on disk after refusing e3 and removing only e1"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&spool_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod spool 0644");
        let err = append_burned_watch_spool_entry(
            &mls_path,
            pass,
            &agent,
            &dev1,
            origin,
            e3.clone(),
            t0,
            None,
        )
        .expect_err("0644 spool file must be refused");
        assert!(
            err.contains("refusing insecure burned-watch spool"),
            "unexpected 0644 spool error: {err}"
        );
        let pf_err = preflight_burned_watch_spool(&mls_path, pass, &agent, &dev1, origin, t0, None)
            .expect_err(
                "preflight_burned_watch_spool must refuse 0644 spool BEFORE connecting SSE",
            );
        assert!(
            pf_err
                .to_string()
                .contains("refusing insecure burned-watch spool"),
            "unexpected preflight 0644 spool error: {pf_err}"
        );
        assert!(
            matches!(pf_err, BurnedSpoolError::Other(_)),
            "an unsafe spool is not reported as another device's: {pf_err:?}"
        );
        std::fs::set_permissions(&spool_path, std::fs::Permissions::from_mode(0o600))
            .expect("restore spool 0600");
        preflight_burned_watch_spool(&mls_path, pass, &agent, &dev1, origin, t0, None)
            .expect("preflight succeeds on valid 0600 spool");
        // The same spool, asked about by another device or for another origin, is refused
        // with the variant a caller matches to tell it from a broken spool.
        let other_device =
            preflight_burned_watch_spool(&mls_path, pass, &agent, &dev2, origin, t0, None)
                .expect_err("another device's spool must be refused");
        assert!(
            matches!(other_device, BurnedSpoolError::OtherDeviceOrOrigin(_)),
            "{other_device:?}"
        );
        let other_origin = preflight_burned_watch_spool(
            &mls_path,
            pass,
            &agent,
            &dev1,
            "https://other.example",
            t0,
            None,
        )
        .expect_err("a spool written for another origin must be refused");
        assert!(
            matches!(other_origin, BurnedSpoolError::OtherDeviceOrOrigin(_)),
            "{other_origin:?}"
        );
    }

    // 3. Independent expiry pruning unlinks expired spool even with empty `event_ids`.
    prune_expired_burned_watch_spool_entries(
        &mls_path,
        pass,
        &agent,
        &dev1,
        origin,
        t0 + 900_000,
        None,
    );
    assert!(
        !spool_path.exists(),
        "prune_expired_burned_watch_spool_entries must unlink expired spool independently of callbacks"
    );
    // Also verify `remove_burned_watch_spool_entries` with an empty set prunes expired rows.
    append_burned_watch_spool_entry(&mls_path, pass, &agent, &dev1, origin, e2.clone(), t0, None)
        .expect("re-append e2");
    let empty_ids: HashSet<String> = HashSet::new();
    remove_burned_watch_spool_entries(
        &mls_path,
        pass,
        &agent,
        &dev1,
        origin,
        &empty_ids,
        t0 + 900_000,
        None,
    );
    assert!(
        !spool_path.exists(),
        "remove_burned_watch_spool_entries with empty set must still prune expired rows"
    );

    // 4. Filtered watch spool entries stay independent of active watch entries.
    let f1 = make_entry(4, t0 + 900_000);
    append_burned_watch_spool_entry(&mls_path, pass, &agent, &dev1, origin, e1.clone(), t0, None)
        .expect("append active watch entry");
    append_burned_watch_spool_filtered_entry(
        &mls_path,
        pass,
        &agent,
        &dev1,
        origin,
        f1.clone(),
        t0,
        None,
    )
    .expect("append filtered watch entry");
    remove_burned_watch_spool_entries(&mls_path, pass, &agent, &dev1, origin, &only_e1, t0, None);
    assert!(
        spool_path.exists(),
        "removing active watch entry must preserve independent filtered watch entry"
    );
    let only_f1: HashSet<String> = [f1.event_id.clone()].into_iter().collect();
    remove_burned_watch_spool_filtered_entries(
        &mls_path, pass, &agent, &dev1, origin, &only_f1, t0, None,
    );
    assert!(
        !spool_path.exists(),
        "removing last filtered entry must unlink empty spool"
    );

    // 5. Device recovery rotation moves owned spool aside so replacement device succeeds.
    {
        let lock = acquire_mls_state_lock(&mls_path).expect("lock");
        let mut loaded =
            load_or_init_mls_state(&mls_path, pass, &agent, &dev1, origin, &signer1, t0, &lock)
                .expect("init dev1 mls-state");
        save_mls_state_locked(&mls_path, pass, &mut loaded.state, &lock).expect("save dev1");
    }
    append_burned_watch_spool_entry(&mls_path, pass, &agent, &dev1, origin, e1.clone(), t0, None)
        .expect("append dev1 spool");
    assert!(spool_path.exists());
    let rot = rotate_mls_state_for_device_recovery(
        &mls_path,
        pass,
        &agent,
        &dev1,
        origin,
        pass,
        &agent,
        &dev2,
        &signer2,
        t0 + 1_000,
    )
    .expect("rotate dev1 -> dev2");
    let backup_path = match rot {
        MlsStateRotationOutcome::Rotated { backup_path, .. } => backup_path,
        other => panic!("expected Rotated, got {other:?}"),
    };
    assert!(
        !spool_path.exists(),
        "active spool path must be rotated away during device recovery"
    );
    assert!(
        burned_watch_spool_path(&backup_path).exists(),
        "old device's owned spool must be backed up beside rotated mls-state backup"
    );
    // Replacement device dev2 can immediately write to the same spool path without identity error.
    append_burned_watch_spool_entry(
        &mls_path,
        pass,
        &agent,
        &dev2,
        origin,
        e2.clone(),
        t0 + 1_000,
        None,
    )
    .expect("replacement device dev2 must write cleanly to rotated spool path");
    assert!(spool_path.exists());

    // 6. Account wipe removes ownership-verified spool and leaves foreign spool untouched.
    let foreign_wipe = wipe_mls_state_if_owned(&mls_path, pass, &agent, &dev1, origin)
        .expect("foreign wipe check");
    assert_eq!(foreign_wipe.outcome, LocalFileWipeOutcome::SkippedForeign);
    assert!(
        spool_path.exists(),
        "foreign wipe must never remove dev2's spool"
    );
    let owned_wipe =
        wipe_mls_state_if_owned(&mls_path, pass, &agent, &dev2, origin).expect("owned wipe");
    assert_eq!(owned_wipe.outcome, LocalFileWipeOutcome::Removed);
    assert!(!mls_path.exists());
    assert!(
        !spool_path.exists(),
        "owned wipe must remove owned burned-watch spool"
    );

    // Standalone owned spool (when `mls-state.enc` does not exist) is also wiped, while foreign stays.
    append_burned_watch_spool_entry(
        &mls_path,
        pass,
        &agent,
        &dev2,
        origin,
        e3.clone(),
        t0 + 2_000,
        None,
    )
    .expect("write standalone dev2 spool");
    let standalone_foreign =
        wipe_mls_state_if_owned(&mls_path, pass, &agent, &dev1, origin).expect("foreign wipe 2");
    assert_eq!(standalone_foreign.outcome, LocalFileWipeOutcome::NotPresent);
    assert!(
        spool_path.exists(),
        "foreign wipe without mls-state must leave dev2's standalone spool intact"
    );
    let standalone_owned =
        wipe_mls_state_if_owned(&mls_path, pass, &agent, &dev2, origin).expect("owned wipe 2");
    assert_eq!(standalone_owned.outcome, LocalFileWipeOutcome::NotPresent);
    assert!(
        !spool_path.exists(),
        "owned wipe without mls-state must still remove dev2's standalone spool"
    );
}

/// Codex 0110-DLc1 MED 2: Absorbing `<mls-state>.burned-watch.enc` into
/// `LocalMlsStateV2::pending_undecrypted_messages` MUST never exceed the 256-per-channel limit or
/// evict an older staged burned inbox row. When an older burned inbox row plus 256 newer spooled
/// current-epoch deliveries exist on a group:
/// - Attempting to advance that group via `MlsGroupStore::persist_dirty_groups_and_state` MUST
///   refuse with `ErrorCode::ServiceUnavailable`, rolling back `state`, keeping the older inbox
///   row intact, leaving all 256 spooled rows intact in the spool, and not advancing `<grp>.enc`.
/// - Advancing an unrelated group `grp2` succeeds while `grp1` absorbs at most 255 spool rows
///   (staying strictly at `<= 256` with the older inbox row preserved and the 256th spool row
///   retained safely inside `<mls-state>.burned-watch.enc`).
#[test]
#[allow(clippy::expect_used, reason = "unit regression assertions")]
fn burned_spool_absorption_respects_256_per_channel_cap_and_refuses_advancement_without_eviction() {
    let dir = TestDir::new("burned-spool-256-cap");
    let mls_path = dir.path().join("mls-state.enc");
    let spool_path = burned_watch_spool_path(&mls_path);
    let pass = b"strong-burned-spool-256-passphrase";
    let origin = "https://hg.example";
    let alice_raw = 9_401u64;
    let alice_dev_raw = 9_402u64;
    let bob_raw = 9_403u64;
    let bob_dev_raw = 9_404u64;
    let bob_agent = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev = format_typed_id(IdKind::Device, bob_dev_raw);
    let grp1_id = format_typed_id(IdKind::Channel, 9_410);
    let grp2_id = format_typed_id(IdKind::Channel, 9_411);
    let alice_signer = RootIdentity::generate().expect("alice signer");
    let bob_signer = RootIdentity::generate().expect("bob signer");
    let t0 = 1_782_000_000_000u64;

    // Initialize Bob's MLS state and a real 2-member group (`grp1`) plus an independent group (`grp2`).
    let lock = acquire_mls_state_lock(&mls_path).expect("lock");
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        pass,
        &bob_agent,
        &bob_dev,
        origin,
        &bob_signer,
        t0,
        &lock,
    )
    .expect("init bob mls state");
    let bob_kp1 = loaded
        .client
        .create_key_package_bytes(false)
        .expect("bob kp1");
    let bob_kp2 = loaded
        .client
        .create_key_package_bytes(false)
        .expect("bob kp2");

    let alice_mls =
        MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer).expect("alice mls");
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let resolve_pk = |a: u64, d: u64| -> Option<Vec<u8>> {
        if (a, d) == (alice_raw, alice_dev_raw) {
            Some(alice_signer.public_key_bytes().to_vec())
        } else if (a, d) == (bob_raw, bob_dev_raw) {
            Some(bob_signer.public_key_bytes().to_vec())
        } else {
            None
        }
    };

    let mut alice_grp1 = alice_mls.create_group().expect("alice create grp1");
    let add1 = alice_mls
        .stage_add_members_from_key_package_bytes(&mut alice_grp1, &[(&bob_kp1, &bob_expected)])
        .expect("add bob grp1");
    alice_mls
        .merge_pending_commit(&mut alice_grp1)
        .expect("merge add1");
    let mut bob_grp1 = match loaded
        .client
        .join_from_welcome_bytes(
            &add1.welcome_bytes,
            Some(&add1.ratchet_tree_bytes),
            resolve_pk,
        )
        .expect("bob join grp1")
    {
        bba_crypto::WelcomeJoinOutcome::Joined(g) => g,
        bba_crypto::WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected Joined grp1"),
    };
    let mut alice_grp2 = alice_mls.create_group().expect("alice create grp2");
    let add2 = alice_mls
        .stage_add_members_from_key_package_bytes(&mut alice_grp2, &[(&bob_kp2, &bob_expected)])
        .expect("add bob grp2");
    alice_mls
        .merge_pending_commit(&mut alice_grp2)
        .expect("merge add2");
    let bob_grp2 = match loaded
        .client
        .join_from_welcome_bytes(
            &add2.welcome_bytes,
            Some(&add2.ratchet_tree_bytes),
            resolve_pk,
        )
        .expect("bob join grp2")
    {
        bba_crypto::WelcomeJoinOutcome::Joined(g) => g,
        bba_crypto::WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected Joined grp2"),
    };

    let mut gmap = BTreeMap::new();
    gmap.insert(grp1_id.clone(), bob_grp1.group_id().as_slice().to_vec());
    gmap.insert(grp2_id.clone(), bob_grp2.group_id().as_slice().to_vec());

    // Stage 1 older burned inbox message `M_old` on `grp1`.
    let old_inbox_id = format_typed_id(IdKind::Event, 9_500);
    let old_ct = alice_mls
        .encrypt_application_bytes(&mut alice_grp1, b"older inbox burned secret")
        .expect("encrypt M_old");
    let old_wire = EncryptedGroupMessageViewDto {
        msg_id: old_inbox_id.clone(),
        mls_epoch: 1,
        sender_agent_id: String::new(),
        silent: false,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: b64_encode(&old_ct),
        author_signature_b64: String::new(),
        created_at_ms: t0,
        expires_at_ms: t0,
        expires_in_ms: None,
        delete_after_read_ms: Some(0),
        protocol_version: Some(bba_proto::WIRE_PROTOCOL_VERSION_V2),
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
        signing_domain: Some(BURNED_INBOX_SIGNING_DOMAIN.to_string()),
        scheduled_id: None,
        deliver_at_ms: None,
    };
    loaded
        .state
        .record_pending_undecrypted_message(&grp1_id, &old_wire, t0);
    assert_eq!(
        loaded
            .state
            .pending_undecrypted_messages
            .get(&grp1_id)
            .map_or(0, Vec::len),
        1
    );

    // Persist initial epoch-1 group states cleanly to disk BEFORE spooling the 256 watch entries.
    let mut idx_dirty = true;
    loaded
        .group_store
        .persist_dirty_groups_and_state(
            &mut loaded.state,
            &mut loaded.group_index,
            &mut idx_dirty,
            &loaded.client,
            &gmap,
            &[grp1_id.clone(), grp2_id.clone()],
            pass,
            t0 + 100,
            &lock,
        )
        .expect("persist initial grp1 + grp2");

    // Append 256 newer epoch-1 burned watch deliveries for `grp1` into `<mls-state>.burned-watch.enc`
    // (using one real epoch-1 MLS ciphertext header so every entry belongs to `(grp1, epoch 1)`).
    let spool_ct = alice_mls
        .encrypt_application_bytes(&mut alice_grp1, b"spooled watch burned payload")
        .expect("encrypt spool ct");
    let spool_ct_b64 = b64_encode(&spool_ct);
    for seq in 1..=256u64 {
        let ev_id = format_typed_id(IdKind::Event, 9_600 + seq);
        let entry = BurnedWatchSpoolEntry {
            channel_id: grp1_id.clone(),
            event_id: ev_id.clone(),
            group_msg_id: Some(format_typed_id(IdKind::Event, 9_900 + seq)),
            retain_until_ms: t0 + 900_000 + seq,
            server_retain_until_ms: Some(t0 + 901_000 + seq),
            item: SealedInboxItemDto {
                event_id: ev_id,
                lane: "dm".to_string(),
                silent: false,
                created_at_ms: t0 + 1_000 + seq,
                expires_at_ms: t0 + 1_000 + seq,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                encapsulated_key_b64: String::new(),
                ciphertext_b64: spool_ct_b64.clone(),
                device_seals: Vec::new(),
                envelope_kind: Some("mls_group".to_string()),
                context_id: Some(grp1_id.clone()),
                dm_initiator_agent_id: None,
                dm_recipient_agent_id: None,
                burned_on_read: Some(true),
                disappearing: Some(true),
                msg_id: Some(format_typed_id(IdKind::Event, 9_900 + seq)),
                sender_proof: None,
                milestone_submitted: None,
                bounty_id: None,
            },
        };
        append_burned_watch_spool_entry(
            &mls_path,
            pass,
            &bob_agent,
            &bob_dev,
            origin,
            entry,
            t0 + 1_000 + seq,
            None,
        )
        .expect("append spool entry");
    }

    // 1. Advancing `grp1` MUST FAIL CLOSED (`ServiceUnavailable`, with the way out as its hint) because
    //    `M_old` + 256 spool entries = 257 > 256 per-channel limit. Neither `M_old` nor any of the
    //    256 spooled entries may be evicted or deleted, and `<grp1>.enc` / `<grp1>.secrets.enc`
    //    ratchet files on disk must remain byte-for-byte unchanged.
    let read_spool_event_ids = |path: &std::path::Path| -> (Vec<String>, Vec<String>) {
        let raw = std::fs::read(path).expect("read spool file");
        let sealed: SealedKeystore = serde_json::from_slice(&raw).expect("parse sealed spool");
        let plain = open_watch_dlq_copy_cached(pass, &sealed, None).expect("decrypt spool");
        let val: serde_json::Value = serde_json::from_slice(&plain).expect("parse spool JSON");
        let extract = |key: &str| -> Vec<String> {
            val.get(key)
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|e| e.get("event_id").and_then(serde_json::Value::as_str))
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        (extract("entries"), extract("filtered_entries"))
    };
    let dev_dir = device_groups_dir(&mls_path, &bob_dev).expect("bob device groups dir");
    let grp1_enc_path = dev_dir.join(format!("{grp1_id}.enc"));
    let grp1_secrets_path = dev_dir.join(format!("{grp1_id}.secrets.enc"));
    let grp1_enc_before = std::fs::read(&grp1_enc_path).expect("read grp1.enc pre-refusal");
    let grp1_secrets_before = std::fs::read(&grp1_secrets_path).ok();

    let ordinary_ct1 = alice_mls
        .encrypt_application_bytes(&mut alice_grp1, b"ordinary message advancing grp1")
        .expect("encrypt ordinary grp1");
    let _ = loaded
        .client
        .decrypt_application_bytes(&mut bob_grp1, &ordinary_ct1)
        .expect("bob decrypt ordinary grp1");
    let mut idx_dirty_fail = false;
    let err = loaded
        .group_store
        .persist_dirty_groups_and_state(
            &mut loaded.state,
            &mut loaded.group_index,
            &mut idx_dirty_fail,
            &loaded.client,
            &gmap,
            std::slice::from_ref(&grp1_id),
            pass,
            t0 + 5_000,
            &lock,
        )
        .expect_err("advancing grp1 with 1 inbox + 256 spool entries must refuse without eviction");
    assert_eq!(err.code, ErrorCode::ServiceUnavailable);
    assert_eq!(err.retryable, Some(false));
    assert!(
        err.hint.as_deref().is_some_and(|hint| {
            hint.contains("run `hgy inbox --include-filtered`, and `hgy watch --replay-dlq`")
        }),
        "the refusal must name the bare way out when recovery_globals is None: {:?}",
        err.hint
    );
    assert_eq!(
        std::fs::read(&grp1_enc_path).expect("read grp1.enc post-refusal"),
        grp1_enc_before,
        "grp1.enc on disk must remain byte-for-byte unchanged after advancement refusal"
    );
    assert_eq!(
        std::fs::read(&grp1_secrets_path).ok(),
        grp1_secrets_before,
        "grp1.secrets.enc on disk must remain unchanged after advancement refusal"
    );
    let grp1_pending_after_refusal = loaded
        .state
        .pending_undecrypted_messages
        .get(&grp1_id)
        .expect("grp1 pending list must survive refusal");
    assert_eq!(
        grp1_pending_after_refusal.len(),
        1,
        "in-memory state must roll back cleanly on advancement refusal"
    );
    assert_eq!(
        grp1_pending_after_refusal[0].msg_id, old_inbox_id,
        "older burned inbox row M_old must never be evicted"
    );
    let expected_all_256: Vec<String> = (1..=256u64)
        .map(|seq| format_typed_id(IdKind::Event, 9_600 + seq))
        .collect();
    let (spool_ids_after_refusal, spool_filt_after_refusal) = read_spool_event_ids(&spool_path);
    assert_eq!(
        spool_ids_after_refusal, expected_all_256,
        "all 256 spooled event IDs must remain intact on advancement refusal"
    );
    assert!(spool_filt_after_refusal.is_empty());

    // 2. Advancing an UNRELATED group `grp2` (while `grp1` is NOT advancing) succeeds, absorbing
    //    at most 255 of `grp1`'s 256 spooled entries so `grp1` sits strictly at 256/256 with
    //    `M_old` preserved and the 256th spool entry still safely retained inside the spool.
    drop(loaded);
    let mut reloaded = load_or_init_mls_state(
        &mls_path,
        pass,
        &bob_agent,
        &bob_dev,
        origin,
        &bob_signer,
        t0 + 6_000,
        &lock,
    )
    .expect("reload clean bob state");
    let (bob_grp2_opt, _) = reloaded
        .group_store
        .load_group_lazy(&mut reloaded.group_index, &mut reloaded.client, &grp2_id)
        .expect("load grp2");
    let mut bob_grp2_re = bob_grp2_opt.expect("grp2 present");
    let ordinary_ct2 = alice_mls
        .encrypt_application_bytes(&mut alice_grp2, b"ordinary message advancing grp2")
        .expect("encrypt ordinary grp2");
    let _ = reloaded
        .client
        .decrypt_application_bytes(&mut bob_grp2_re, &ordinary_ct2)
        .expect("bob decrypt ordinary grp2");
    let mut idx_dirty2 = false;
    reloaded
        .group_store
        .persist_dirty_groups_and_state(
            &mut reloaded.state,
            &mut reloaded.group_index,
            &mut idx_dirty2,
            &reloaded.client,
            &gmap,
            std::slice::from_ref(&grp2_id),
            pass,
            t0 + 7_000,
            &lock,
        )
        .expect("advancing unrelated grp2 must succeed");
    let grp1_list = reloaded
        .state
        .pending_undecrypted_messages
        .get(&grp1_id)
        .expect("grp1 pending list present");
    assert_eq!(
        grp1_list.len(),
        MAX_PENDING_UNDECRYPTED_PER_CHANNEL,
        "grp1 pending_undecrypted_messages must never exceed 256"
    );
    assert!(
        grp1_list.iter().any(|m| m.msg_id == old_inbox_id),
        "older burned inbox message M_old must remain preserved after bounded spool absorption"
    );
    let absorbed_one = grp1_list
        .iter()
        .find(|m| m.msg_id == format_typed_id(IdKind::Event, 9_601))
        .expect("first absorbed spool row present");
    assert_eq!(
        absorbed_one.kept_server_retain_until_ms(),
        Some(t0 + 901_001),
        "absorbed spool rows must carry their original receipt-anchored server_retain_until_ms"
    );
    // Also verify a filtered spool entry carries `server_retain_until_ms` through absorption into
    // `grp2`'s pending set so `--include-filtered` enforces the server cutoff independently of
    // backward local clock steps.
    let filt_ev_id = format_typed_id(IdKind::Event, 9_888);
    let filt_srv_dl = t0 + 902_345;
    let filt_ct = alice_mls
        .encrypt_application_bytes(&mut alice_grp2, b"filtered spool server cutoff payload")
        .expect("encrypt filtered spool ct");
    append_burned_watch_spool_filtered_entry(
        &mls_path,
        pass,
        &bob_agent,
        &bob_dev,
        origin,
        BurnedWatchSpoolEntry {
            channel_id: grp2_id.clone(),
            event_id: filt_ev_id.clone(),
            group_msg_id: Some(format_typed_id(IdKind::Event, 9_889)),
            retain_until_ms: t0 + 900_000,
            server_retain_until_ms: Some(filt_srv_dl),
            item: SealedInboxItemDto {
                event_id: filt_ev_id.clone(),
                lane: "dm".to_string(),
                silent: false,
                created_at_ms: t0 + 1_000,
                expires_at_ms: t0 + 1_000,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                encapsulated_key_b64: String::new(),
                ciphertext_b64: b64_encode(&filt_ct),
                device_seals: Vec::new(),
                envelope_kind: Some("mls_group".to_string()),
                context_id: Some(grp2_id.clone()),
                dm_initiator_agent_id: None,
                dm_recipient_agent_id: None,
                burned_on_read: Some(true),
                disappearing: Some(true),
                msg_id: Some(format_typed_id(IdKind::Event, 9_889)),
                sender_proof: None,
                milestone_submitted: None,
                bounty_id: None,
            },
        },
        t0 + 7_000,
        None,
    )
    .expect("append filtered spool entry");
    let ordinary_ct3 = alice_mls
        .encrypt_application_bytes(&mut alice_grp2, b"second ordinary message advancing grp2")
        .expect("encrypt ordinary grp2 #2");
    let _ = reloaded
        .client
        .decrypt_application_bytes(&mut bob_grp2_re, &ordinary_ct3)
        .expect("bob decrypt ordinary grp2 #2");
    let mut idx_dirty3 = false;
    reloaded
        .group_store
        .persist_dirty_groups_and_state(
            &mut reloaded.state,
            &mut reloaded.group_index,
            &mut idx_dirty3,
            &reloaded.client,
            &gmap,
            std::slice::from_ref(&grp2_id),
            pass,
            t0 + 8_000,
            &lock,
        )
        .expect("absorb filtered spool on grp2 advance");
    let absorbed_filt = reloaded
        .state
        .pending_undecrypted_messages
        .get(&grp2_id)
        .and_then(|l| l.iter().find(|m| m.msg_id == filt_ev_id))
        .expect("filtered spool entry absorbed into grp2 pending list");
    assert_eq!(
        absorbed_filt.kept_server_retain_until_ms(),
        Some(filt_srv_dl),
        "filtered spool absorption must carry original server_retain_until_ms into kept wire metadata"
    );
    assert!(
        spool_path.exists(),
        "256th unabsorbed spool entry must remain safely protected on disk in burned-watch.enc"
    );
    let expected_256th = format_typed_id(IdKind::Event, 9_600 + 256);
    let (spool_ids_after_grp2, spool_filt_after_grp2) = read_spool_event_ids(&spool_path);
    assert_eq!(
        spool_ids_after_grp2,
        vec![expected_256th.clone()],
        "exactly the 256th overflow spool entry must remain in burned-watch.enc"
    );
    assert!(
        spool_filt_after_grp2.is_empty(),
        "filtered spool entry for grp2 must have drained cleanly after grp2 committed"
    );

    // Perform a FRESH reload of `mls-state.enc` from disk and verify durable preservation of
    // `M_old`, all 255 absorbed spool rows (`9_601..=9_855`), `grp2`'s filtered row, and 0
    // available channel slots on `grp1`.
    drop(reloaded);
    let fresh_reloaded = load_or_init_mls_state(
        &mls_path,
        pass,
        &bob_agent,
        &bob_dev,
        origin,
        &bob_signer,
        t0 + 8_500,
        &lock,
    )
    .expect("fresh reload after bounded spool absorption");
    let fresh_grp1 = fresh_reloaded
        .state
        .pending_undecrypted_messages
        .get(&grp1_id)
        .expect("grp1 pending list persisted across reload");
    assert_eq!(
        fresh_grp1.len(),
        MAX_PENDING_UNDECRYPTED_PER_CHANNEL,
        "persisted grp1 pending_undecrypted_messages must stay strictly at 256 after fresh reload"
    );
    let fresh_ids: HashSet<String> = fresh_grp1.iter().map(|m| m.msg_id.clone()).collect();
    assert!(
        fresh_ids.contains(&old_inbox_id),
        "older burned inbox row M_old must survive fresh reload"
    );
    for seq in 1..=255u64 {
        let ev_id = format_typed_id(IdKind::Event, 9_600 + seq);
        assert!(
            fresh_ids.contains(&ev_id),
            "absorbed spool entry {ev_id} must survive fresh reload"
        );
    }
    assert!(
        !fresh_ids.contains(&expected_256th),
        "256th overflow entry must stay in spool, not evicted or double-stored"
    );
    assert!(
        fresh_reloaded
            .state
            .pending_undecrypted_messages
            .get(&grp2_id)
            .is_some_and(|l| l.iter().any(|m| m.msg_id == filt_ev_id)),
        "filtered spool entry for grp2 must survive fresh reload"
    );
    assert_eq!(
        fresh_reloaded
            .state
            .irreplaceable_pending_usage(&grp1_id, t0 + 8_500)
            .avail_channel_slots,
        0,
        "freshly reloaded grp1 must report 0 available channel slots"
    );
}

/// Codex 0110-DLc2 MED: Cumulative plaintext byte reservations across batch spool absorption
/// enforce the 8 MiB per-channel (`MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES`) ceiling AFTER
/// materialization, not merely as ciphertext wire envelopes.
///
/// 64 burned messages with 60 KiB bodies (~5.2 MiB raw wire JSON < 8 MiB, but ~9.0 MiB once
/// materialized > 8 MiB):
/// - Attempting to advance `grp1` refuses (`ServiceUnavailable`), leaving `<grp1>.enc` /
///   `<grp1>.secrets.enc` untouched and all 64 exact event IDs intact in `<mls-state>.burned-watch.enc`.
/// - Advancing an unrelated group `grp2` absorbs strictly as many entries as fit inside 8 MiB
///   post-materialization and leaves the exact remaining overflow IDs in the spool.
/// - Once the remaining overflow spool IDs are drained and `grp1` advances so `MlsGroupStore`
///   materializes every absorbed row, a fresh reload proves every absorbed row carries decrypted
///   plaintext AND `irreplaceable_pending_usage(&grp1).used_channel_bytes <= 8 MiB`.
#[test]
#[allow(clippy::expect_used, reason = "unit regression assertions")]
fn burned_spool_cumulative_materialized_bytes_enforces_8mib_cap() {
    let dir = TestDir::new("burned-spool-8mib-cum");
    let mls_path = dir.path().join("mls-state.enc");
    let spool_path = burned_watch_spool_path(&mls_path);
    let pass = b"strong-burned-spool-8mib-passphrase";
    let origin = "https://hg.example";
    let alice_raw = 9_701u64;
    let alice_dev_raw = 9_702u64;
    let bob_raw = 9_703u64;
    let bob_dev_raw = 9_704u64;
    let bob_agent = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev = format_typed_id(IdKind::Device, bob_dev_raw);
    let grp1_id = format_typed_id(IdKind::Channel, 9_710);
    let grp2_id = format_typed_id(IdKind::Channel, 9_711);
    let alice_signer = RootIdentity::generate().expect("alice signer");
    let bob_signer = RootIdentity::generate().expect("bob signer");
    let t0 = 1_783_000_000_000u64;

    let read_spool_ids = |path: &std::path::Path| -> Vec<String> {
        if !path.exists() {
            return Vec::new();
        }
        let raw = std::fs::read(path).expect("read spool");
        let sealed: SealedKeystore = serde_json::from_slice(&raw).expect("parse spool");
        let plain = open_watch_dlq_copy_cached(pass, &sealed, None).expect("decrypt spool");
        let val: serde_json::Value = serde_json::from_slice(&plain).expect("parse spool JSON");
        val.get("entries")
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| e.get("event_id").and_then(serde_json::Value::as_str))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };

    let lock = acquire_mls_state_lock(&mls_path).expect("lock");
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        pass,
        &bob_agent,
        &bob_dev,
        origin,
        &bob_signer,
        t0,
        &lock,
    )
    .expect("init bob state");
    let bob_kp1 = loaded
        .client
        .create_key_package_bytes(false)
        .expect("bob kp1");
    let bob_kp2 = loaded
        .client
        .create_key_package_bytes(false)
        .expect("bob kp2");

    let alice_mls =
        MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer).expect("alice mls");
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let resolve_pk = |a: u64, d: u64| -> Option<Vec<u8>> {
        if (a, d) == (alice_raw, alice_dev_raw) {
            Some(alice_signer.public_key_bytes().to_vec())
        } else if (a, d) == (bob_raw, bob_dev_raw) {
            Some(bob_signer.public_key_bytes().to_vec())
        } else {
            None
        }
    };

    let mut alice_grp1 = alice_mls.create_group().expect("create grp1");
    let add1 = alice_mls
        .stage_add_members_from_key_package_bytes(&mut alice_grp1, &[(&bob_kp1, &bob_expected)])
        .expect("add bob grp1");
    alice_mls
        .merge_pending_commit(&mut alice_grp1)
        .expect("merge add1");
    let mut bob_grp1 = match loaded
        .client
        .join_from_welcome_bytes(
            &add1.welcome_bytes,
            Some(&add1.ratchet_tree_bytes),
            resolve_pk,
        )
        .expect("bob join grp1")
    {
        bba_crypto::WelcomeJoinOutcome::Joined(g) => g,
        bba_crypto::WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected Joined grp1"),
    };

    let mut alice_grp2 = alice_mls.create_group().expect("create grp2");
    let add2 = alice_mls
        .stage_add_members_from_key_package_bytes(&mut alice_grp2, &[(&bob_kp2, &bob_expected)])
        .expect("add bob grp2");
    alice_mls
        .merge_pending_commit(&mut alice_grp2)
        .expect("merge add2");
    let bob_grp2 = match loaded
        .client
        .join_from_welcome_bytes(
            &add2.welcome_bytes,
            Some(&add2.ratchet_tree_bytes),
            resolve_pk,
        )
        .expect("bob join grp2")
    {
        bba_crypto::WelcomeJoinOutcome::Joined(g) => g,
        bba_crypto::WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected Joined grp2"),
    };

    let mut gmap = BTreeMap::new();
    gmap.insert(grp1_id.clone(), bob_grp1.group_id().as_slice().to_vec());
    gmap.insert(grp2_id.clone(), bob_grp2.group_id().as_slice().to_vec());

    let mut idx_dirty = true;
    loaded
        .group_store
        .persist_dirty_groups_and_state(
            &mut loaded.state,
            &mut loaded.group_index,
            &mut idx_dirty,
            &loaded.client,
            &gmap,
            &[grp1_id.clone(), grp2_id.clone()],
            pass,
            t0 + 100,
            &lock,
        )
        .expect("persist initial grp1 + grp2");

    // Encrypt 64 distinct 60 KiB burned messages on `grp1` at epoch 1 (~5.2 MiB raw wire JSON,
    // which fits as ciphertext alone yet totals ~9.0 MiB > 8 MiB once materialized).
    let body_60k = vec![b'X'; 60 * 1024];
    let mut total_wire_only_est = 0usize;
    let mut all_64_ids = Vec::with_capacity(64);
    for seq in 1..=64u64 {
        let ct = alice_mls
            .encrypt_application_bytes(&mut alice_grp1, &body_60k)
            .expect("encrypt 60 KiB burned msg");
        let ct_b64 = b64_encode(&ct);
        total_wire_only_est = total_wire_only_est.saturating_add(ct_b64.len() + 300);
        let ev_id = format_typed_id(IdKind::Event, 9_800 + seq);
        all_64_ids.push(ev_id.clone());
        let entry = BurnedWatchSpoolEntry {
            channel_id: grp1_id.clone(),
            event_id: ev_id.clone(),
            group_msg_id: Some(format_typed_id(IdKind::Event, 9_900 + seq)),
            retain_until_ms: t0 + 900_000 + seq,
            server_retain_until_ms: Some(t0 + 901_000 + seq),
            item: SealedInboxItemDto {
                event_id: ev_id,
                lane: "dm".to_string(),
                silent: false,
                created_at_ms: t0 + 1_000 + seq,
                expires_at_ms: t0 + 1_000 + seq,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                encapsulated_key_b64: String::new(),
                ciphertext_b64: ct_b64,
                device_seals: Vec::new(),
                envelope_kind: Some("mls_group".to_string()),
                context_id: Some(grp1_id.clone()),
                dm_initiator_agent_id: None,
                dm_recipient_agent_id: None,
                burned_on_read: Some(true),
                disappearing: Some(true),
                msg_id: Some(format_typed_id(IdKind::Event, 9_900 + seq)),
                sender_proof: None,
                milestone_submitted: None,
                bounty_id: None,
            },
        };
        append_burned_watch_spool_entry(
            &mls_path,
            pass,
            &bob_agent,
            &bob_dev,
            origin,
            entry,
            t0 + 1_000 + seq,
            None,
        )
        .expect("append 60 KiB spool entry");
    }
    assert!(
        total_wire_only_est < MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES,
        "sanity: 64 x 60 KiB ciphertext wire bytes ({total_wire_only_est}) must sit below 8 MiB so this test exercises cumulative plaintext reservation"
    );

    // 1. Advancing `grp1` MUST refuse (`ServiceUnavailable`), leaving ratchet files and all 64
    //    spool IDs untouched.
    let dev_dir = device_groups_dir(&mls_path, &bob_dev).expect("device groups dir");
    let grp1_enc_path = dev_dir.join(format!("{grp1_id}.enc"));
    let grp1_secrets_path = dev_dir.join(format!("{grp1_id}.secrets.enc"));
    let grp1_enc_before = std::fs::read(&grp1_enc_path).expect("read grp1.enc");
    let grp1_secrets_before = std::fs::read(&grp1_secrets_path).ok();

    let ord_grp1 = alice_mls
        .encrypt_application_bytes(&mut alice_grp1, b"ordinary msg 65 on grp1")
        .expect("encrypt ord grp1");
    let _ = loaded
        .client
        .decrypt_application_bytes(&mut bob_grp1, &ord_grp1)
        .expect("decrypt ord grp1");
    let mut idx_fail = false;
    let err = loaded
        .group_store
        .persist_dirty_groups_and_state(
            &mut loaded.state,
            &mut loaded.group_index,
            &mut idx_fail,
            &loaded.client,
            &gmap,
            std::slice::from_ref(&grp1_id),
            pass,
            t0 + 5_000,
            &lock,
        )
        .expect_err("advancing grp1 with 64 x 60 KiB spool entries must refuse due to cumulative 8 MiB materialized cap");
    assert_eq!(err.code, ErrorCode::ServiceUnavailable);
    assert_eq!(err.retryable, Some(false));
    assert_eq!(
        std::fs::read(&grp1_enc_path).expect("grp1.enc after refusal"),
        grp1_enc_before
    );
    assert_eq!(std::fs::read(&grp1_secrets_path).ok(), grp1_secrets_before);
    assert_eq!(read_spool_ids(&spool_path), all_64_ids);

    // 2. Advancing unrelated `grp2` absorbs strictly the prefix that fits inside 8 MiB AFTER
    //    materialization and leaves the exact overflow suffix protected in `<mls-state>.burned-watch.enc`.
    drop(loaded);
    let mut rel = load_or_init_mls_state(
        &mls_path,
        pass,
        &bob_agent,
        &bob_dev,
        origin,
        &bob_signer,
        t0 + 6_000,
        &lock,
    )
    .expect("reload clean bob state");
    let (grp2_opt, _) = rel
        .group_store
        .load_group_lazy(&mut rel.group_index, &mut rel.client, &grp2_id)
        .expect("load grp2");
    let mut bob_grp2_re = grp2_opt.expect("grp2 present");
    let ord_grp2 = alice_mls
        .encrypt_application_bytes(&mut alice_grp2, b"ordinary msg on grp2")
        .expect("encrypt ord grp2");
    let _ = rel
        .client
        .decrypt_application_bytes(&mut bob_grp2_re, &ord_grp2)
        .expect("decrypt ord grp2");
    let mut idx_dirty2 = false;
    rel.group_store
        .persist_dirty_groups_and_state(
            &mut rel.state,
            &mut rel.group_index,
            &mut idx_dirty2,
            &rel.client,
            &gmap,
            std::slice::from_ref(&grp2_id),
            pass,
            t0 + 7_000,
            &lock,
        )
        .expect("advancing unrelated grp2 must succeed with bounded byte absorption");
    drop(rel);

    let fresh_pre_mat = load_or_init_mls_state(
        &mls_path,
        pass,
        &bob_agent,
        &bob_dev,
        origin,
        &bob_signer,
        t0 + 7_500,
        &lock,
    )
    .expect("fresh reload pre-materialization");
    let absorbed_ids: Vec<String> = fresh_pre_mat
        .state
        .pending_undecrypted_messages
        .get(&grp1_id)
        .expect("absorbed grp1 entries persisted")
        .iter()
        .map(|m| m.msg_id.clone())
        .collect();
    let remaining_ids = read_spool_ids(&spool_path);
    assert!(
        !absorbed_ids.is_empty() && absorbed_ids.len() < 64,
        "cumulative 8 MiB reservation must absorb a strict prefix (< 64), got {}",
        absorbed_ids.len()
    );
    assert!(
        !remaining_ids.is_empty(),
        "overflow entries exceeding 8 MiB post-materialization must stay in the spool"
    );
    let mut combined = absorbed_ids.clone();
    combined.extend(remaining_ids.iter().cloned());
    assert_eq!(
        combined, all_64_ids,
        "absorbed pending rows + remaining spool rows must form an exact lossless partition of all 64 IDs"
    );

    // 3. Drain the remaining overflow entries from the spool and advance `grp1` so `MlsGroupStore`
    //    materializes every absorbed 60 KiB row from `<grp1>.enc`, then reload fresh from disk and
    //    verify actual post-materialization byte usage stays strictly within 8 MiB!
    let rem_set: HashSet<String> = remaining_ids.into_iter().collect();
    remove_burned_watch_spool_entries(
        &mls_path,
        pass,
        &bob_agent,
        &bob_dev,
        origin,
        &rem_set,
        t0 + 7_600,
        None,
    );
    assert!(
        read_spool_ids(&spool_path).is_empty(),
        "overflow spool entries drained cleanly before materializing absorbed batch"
    );

    let mut mat_run = fresh_pre_mat;
    let (grp1_opt, _) = mat_run
        .group_store
        .load_group_lazy(&mut mat_run.group_index, &mut mat_run.client, &grp1_id)
        .expect("load grp1");
    let mut bob_grp1_re = grp1_opt.expect("grp1 present");
    let _ = mat_run
        .client
        .decrypt_application_bytes(&mut bob_grp1_re, &ord_grp1)
        .expect("decrypt ord grp1 on reloaded handle");
    let mut idx_mat = false;
    mat_run
        .group_store
        .persist_dirty_groups_and_state(
            &mut mat_run.state,
            &mut mat_run.group_index,
            &mut idx_mat,
            &mat_run.client,
            &gmap,
            std::slice::from_ref(&grp1_id),
            pass,
            t0 + 8_000,
            &lock,
        )
        .expect(
            "advancing grp1 after draining overflow must materialize every absorbed 60 KiB row",
        );
    drop(mat_run);

    let fresh_after_mat = load_or_init_mls_state(
        &mls_path,
        pass,
        &bob_agent,
        &bob_dev,
        origin,
        &bob_signer,
        t0 + 8_500,
        &lock,
    )
    .expect("fresh reload after materialization");
    let mat_list = fresh_after_mat
        .state
        .pending_undecrypted_messages
        .get(&grp1_id)
        .expect("materialized grp1 entries persisted");
    assert_eq!(mat_list.len(), absorbed_ids.len());
    for entry in mat_list {
        assert_eq!(
            entry.decrypted_plaintext.as_deref(),
            Some(body_60k.as_slice()),
            "every absorbed 60 KiB burned row must be durably materialized on disk"
        );
    }
    let post_mat_usage = fresh_after_mat
        .state
        .irreplaceable_pending_usage(&grp1_id, t0 + 8_500);
    assert!(
        post_mat_usage.used_channel_bytes <= MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES,
        "post-materialization byte usage ({}) must stay strictly within 8 MiB ({MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES})",
        post_mat_usage.used_channel_bytes
    );
}
