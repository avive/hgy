//! End-to-end tests proving `HGSTBN01` state bundle forward compatibility and slot 9
//! (`BundleSlotV1::GroupJoinEpochs`) pack and restore semantics:
//! - `hgy bundle pack` omits slot 9 (tags `0..=8`) when `group-join-epochs.json` is absent, writes
//!   slot 9 when a valid owned `group-join-epochs.json` is present, protects
//!   `group-join-epochs.json` from `--out` path collisions, and skips corrupt, oversized, foreign,
//!   or unsafe (`0o666` / symlink) `group-join-epochs.json` with one stderr warning instead of
//!   stopping the pack.
//! - `hgy bundle unpack` restores slot 9 (`group-join-epochs.json` at mode `0600`) when present
//!   and leaves an existing same-device `group-join-epochs.json` untouched when slot 9 is absent.
//! - Unknown optional sealed-payload slot tags (`10..=127`) decode and unpack cleanly with one
//!   warning line naming the skipped slot tag(s) (`bundle_skipped_optional_slots`), writing no
//!   unknown file to disk.
//! - Unknown required sealed-payload slot tags (`>= 128`), duplicate unknown optional tags,
//!   truncated optional slots, trailing payload bytes, corrupt/oversized/foreign slot 9, tampered
//!   ciphertexts, and foreign pre-existing `group-join-epochs.json` on disk all fail closed and
//!   leave `HGY_HOME` completely untouched (with zero `.bba-bundle-unpack.in-progress` left behind).

use crate::common::certified_keystore::certify_own_device;
use crate::common::files::{TempDir, temp_dir, write_mode};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::bundle::{
    decode_state_bundle, decode_state_bundle_with_skipped, encode_state_bundle,
};
use bba_cli::mls_state::{
    BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MAX, BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MIN, BundleEntryV1,
    BundleSlotV1, bundle_unpack_journal_path,
};
use bba_crypto::{open_state_bundle, seal_state_bundle};
use bba_proto::{ErrorCode, IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn seed_enrolled_home(
    home: &Path,
    pass: &str,
    agent_id: &str,
    device_id: &str,
    origin: &str,
) -> TestResult {
    fs::create_dir_all(home)?;
    #[cfg(unix)]
    fs::set_permissions(home, fs::Permissions::from_mode(0o700))?;
    let mut ks = LocalKeystoreState::generate("bundle-slot9-test")?;
    ks.agent_id = Some(agent_id.to_string());
    ks.device_id = Some(device_id.to_string());
    ks.username = Some("bundle_slot9_agent".to_string());
    certify_own_device(&mut ks)?;
    ks.bind_trusted_origin(origin, true)?;
    save_keystore(&home.join("keystore.json"), pass.as_bytes(), &ks)?;
    Ok(())
}

/// Append raw `(tag, bytes)` entries inside an authenticated `HGSTBN01` bundle's `BundlePayloadV1`
/// and optionally append trailing garbage or truncate the last declared length to test fail-closed
/// decoding without modifying `BundlePublicHeaderV1`.
fn mutate_sealed_bundle_entries(
    passphrase: &[u8],
    raw_bundle: &[u8],
    extra_entries: &[(u32, &[u8])],
    trailing_bytes: &[u8],
    declare_truncated_last_tag: Option<u32>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let (header_bytes, plain_bytes) = open_state_bundle(passphrase, raw_bundle)?;
    let mut rest = plain_bytes.as_slice();
    let (_agent_id, next) = postcard::take_from_bytes::<String>(rest)?;
    rest = next;
    let (_device_id, next) = postcard::take_from_bytes::<String>(rest)?;
    rest = next;
    let (_origin, next) = postcard::take_from_bytes::<String>(rest)?;
    rest = next;
    let (_gen, next) = postcard::take_from_bytes::<u64>(rest)?;
    rest = next;
    let (_seq, next) = postcard::take_from_bytes::<u64>(rest)?;
    rest = next;
    let (_created, next) = postcard::take_from_bytes::<u64>(rest)?;
    let prefix_end = plain_bytes.len() - next.len();
    let (entry_count, entries_tail) = postcard::take_from_bytes::<usize>(next)?;

    let added = extra_entries.len() + usize::from(declare_truncated_last_tag.is_some());
    let mut rebuilt = Vec::with_capacity(plain_bytes.len() + 256);
    rebuilt.extend_from_slice(&plain_bytes[..prefix_end]);
    rebuilt.extend_from_slice(&postcard::to_allocvec(&(entry_count + added))?);
    rebuilt.extend_from_slice(entries_tail);
    for (tag, bytes) in extra_entries {
        rebuilt.extend_from_slice(&postcard::to_allocvec(tag)?);
        rebuilt.extend_from_slice(&postcard::to_allocvec(bytes)?);
    }
    if let Some(trunc_tag) = declare_truncated_last_tag {
        rebuilt.extend_from_slice(&postcard::to_allocvec(&trunc_tag)?);
        rebuilt.extend_from_slice(&postcard::to_allocvec(&128usize)?);
        rebuilt.extend_from_slice(b"short");
    }
    rebuilt.extend_from_slice(trailing_bytes);
    Ok(seal_state_bundle(passphrase, &header_bytes, &rebuilt)?)
}

fn join_epochs_json(
    origin: &str,
    agent_id: &str,
    device_id: &str,
    grp_id: &str,
    ep: u64,
) -> Vec<u8> {
    serde_json::to_vec_pretty(&json!({
        "schema_version": 1,
        "server_url": origin,
        "agent_id": agent_id,
        "device_id": device_id,
        "updated_at_ms": 1_796_000_000_000u64,
        "groups": { grp_id: ep }
    }))
    .unwrap_or_default()
}

#[tokio::test]
async fn a_state_bundle_restores_join_epochs_and_skips_unknown_optional_slots() -> TestResult {
    let dir = TempDir::new(temp_dir("bundle-slot9-and-unknown")?);
    let pass = "bundle-slot9-unknown-passphrase-2026";
    let origin = "https://hg.example";
    let agent_id = format_typed_id(IdKind::Agent, 91_001);
    let device_id = format_typed_id(IdKind::Device, 91_002);
    let foreign_agent = format_typed_id(IdKind::Agent, 99_001);
    let foreign_device = format_typed_id(IdKind::Device, 99_002);
    let grp_a = format_typed_id(IdKind::Channel, 91_101);
    let grp_b = format_typed_id(IdKind::Channel, 91_102);

    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;

    // 1. Pack first WITHOUT `group-join-epochs.json`: every slot tag stays <= 8 (so older
    //    `hgy 0.1.21`-`0.1.27` unpacks it cleanly). Then write a valid owned
    //    `group-join-epochs.json`, verify `hgy bundle pack` writes slot 9 (`BundleSlotV1::GroupJoinEpochs`)
    //    with zero stderr warnings, and verify `--out group-join-epochs.json` is refused.
    let src_home = dir.join("src-home");
    seed_enrolled_home(&src_home, pass, &agent_id, &device_id, origin)?;

    let base_bundle_path = dir.join("base.hgbundle");
    let out_pack = HgyRun::new(&src_home)
        .env("HGY_HOME", src_home.as_os_str())
        .passphrase_file_env(&pass_file)
        .output(&[
            "bundle",
            "pack",
            "--first",
            "--out",
            base_bundle_path.to_str().ok_or("utf8")?,
            "--json",
        ])
        .await?;
    assert!(
        out_pack.status.success(),
        "bundle pack --first failed: {}",
        String::from_utf8_lossy(&out_pack.stderr)
    );
    let base_bundle_raw = fs::read(&base_bundle_path)?;
    let (_hdr, base_payload) = decode_state_bundle(pass.as_bytes(), &base_bundle_raw)?;
    for entry in &base_payload.entries {
        let tag = postcard::to_allocvec(&entry.slot)?;
        assert!(
            tag.first().copied().unwrap_or(255) <= 8,
            "pack without group-join-epochs.json must stay on tags <= 8: {:?}",
            entry.slot
        );
    }

    let je_bytes = join_epochs_json(origin, &agent_id, &device_id, &grp_a, 4);
    write_mode(&src_home.join("group-join-epochs.json"), &je_bytes, 0o600)?;

    let slot9_bundle_path = dir.join("slot9.hgbundle");
    let out_pack_slot9 = HgyRun::new(&src_home)
        .env("HGY_HOME", src_home.as_os_str())
        .passphrase_file_env(&pass_file)
        .output(&[
            "bundle",
            "pack",
            "--out",
            slot9_bundle_path.to_str().ok_or("utf8")?,
            "--json",
        ])
        .await?;
    assert!(
        out_pack_slot9.status.success(),
        "bundle pack with group-join-epochs.json failed: {}",
        String::from_utf8_lossy(&out_pack_slot9.stderr)
    );
    assert!(
        out_pack_slot9.stderr.is_empty(),
        "valid group-join-epochs.json pack must emit no warnings: {}",
        String::from_utf8_lossy(&out_pack_slot9.stderr)
    );
    let slot9_raw = fs::read(&slot9_bundle_path)?;
    let (_slot9_hdr, slot9_payload) = decode_state_bundle(pass.as_bytes(), &slot9_raw)?;
    let slot9_entry = slot9_payload
        .entries
        .iter()
        .find(|e| e.slot == BundleSlotV1::GroupJoinEpochs)
        .ok_or("live bundle pack must emit BundleSlotV1::GroupJoinEpochs")?;
    assert_eq!(slot9_entry.bytes, je_bytes);
    assert_eq!(postcard::to_allocvec(&slot9_entry.slot)?, vec![9]);

    let out_col = HgyRun::new(&src_home)
        .env("HGY_HOME", src_home.as_os_str())
        .passphrase_file_env(&pass_file)
        .output(&[
            "bundle",
            "pack",
            "--out",
            src_home
                .join("group-join-epochs.json")
                .to_str()
                .ok_or("utf8")?,
            "--json",
        ])
        .await?;
    assert!(!out_col.status.success());
    let err_col: Value = serde_json::from_slice(&out_col.stderr)?;
    assert_eq!(err_col["hint"], "bundle_path_collision", "{err_col}");

    // 2. Unpack that live-packed slot-9 bundle onto a clean home and verify `group-join-epochs.json`
    //    is restored at mode 0600, then unpack `base_bundle_path` (no slot 9) over the same home
    //    and verify existing same-device `group-join-epochs.json` stays intact.

    let clean_home = dir.join("clean-slot9-home");
    seed_enrolled_home(&clean_home, pass, &agent_id, &device_id, origin)?;
    let out_unpack_slot9 = HgyRun::new(&clean_home)
        .env("HGY_HOME", clean_home.as_os_str())
        .passphrase_file_env(&pass_file)
        .output(&[
            "bundle",
            "unpack",
            "--in",
            slot9_bundle_path.to_str().ok_or("utf8")?,
            "--json",
        ])
        .await?;
    assert!(
        out_unpack_slot9.status.success(),
        "unpack slot 9 failed: {}",
        String::from_utf8_lossy(&out_unpack_slot9.stderr)
    );
    assert!(
        out_unpack_slot9.stderr.is_empty(),
        "known slot 9 unpack must not emit warnings: {}",
        String::from_utf8_lossy(&out_unpack_slot9.stderr)
    );
    let restored_je_path = clean_home.join("group-join-epochs.json");
    assert!(restored_je_path.exists());
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&restored_je_path)?.permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read(&restored_je_path)?, je_bytes);

    // Unpacking a bundle WITHOUT slot 9 onto that same device leaves existing same-device
    // `group-join-epochs.json` intact (since `pack` does not write slot 9 yet).
    let out_unpack_no_slot9 = HgyRun::new(&clean_home)
        .env("HGY_HOME", clean_home.as_os_str())
        .passphrase_file_env(&pass_file)
        .output(&[
            "bundle",
            "unpack",
            "--in",
            base_bundle_path.to_str().ok_or("utf8")?,
            "--json",
        ])
        .await?;
    assert!(out_unpack_no_slot9.status.success());
    assert_eq!(
        fs::read(&restored_je_path)?,
        je_bytes,
        "absent slot 9 must not delete existing same-device group-join-epochs.json"
    );

    // 3. Unknown optional sealed-payload slots (`10` and `127`) open cleanly in both codec and
    //    CLI unpack (plain text and `--json`), warning once naming the skipped slot tags and
    //    restoring all known entries (including slot 9) without writing unknown files.
    let unknown_opt_raw = mutate_sealed_bundle_entries(
        pass.as_bytes(),
        &slot9_raw,
        &[
            (BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MIN, b"future-opt-10"),
            (BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MAX, b"future-opt-127"),
        ],
        &[],
        None,
    )?;
    let decoded_opt = decode_state_bundle_with_skipped(pass.as_bytes(), &unknown_opt_raw)?;
    assert_eq!(
        decoded_opt.skipped_optional_tags,
        vec![
            BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MIN,
            BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MAX
        ]
    );
    assert_eq!(
        decoded_opt.payload.entries.len(),
        slot9_payload.entries.len()
    );

    let unknown_opt_path = dir.join("unknown-opt.hgbundle");
    write_mode(&unknown_opt_path, &unknown_opt_raw, 0o600)?;

    for (label, args) in [
        (
            "plain",
            vec![
                "bundle",
                "unpack",
                "--in",
                unknown_opt_path.to_str().ok_or("utf8")?,
            ],
        ),
        (
            "json",
            vec![
                "bundle",
                "unpack",
                "--in",
                unknown_opt_path.to_str().ok_or("utf8")?,
                "--json",
            ],
        ),
    ] {
        let opt_home = dir.join(format!("opt-home-{label}"));
        seed_enrolled_home(&opt_home, pass, &agent_id, &device_id, origin)?;
        let out = HgyRun::new(&opt_home)
            .env("HGY_HOME", opt_home.as_os_str())
            .passphrase_file_env(&pass_file)
            .output(&args)
            .await?;
        assert!(
            out.status.success(),
            "unknown optional slot unpack ({label}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        let expected_skip_msg = format!(
            "skipped 2 unknown optional state bundle slots (tag {BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MIN}, {BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MAX})"
        );
        assert!(
            stderr.contains(&expected_skip_msg),
            "expected skipped-slots warning ({label}), got stderr:\n{stderr}"
        );
        if label == "json" {
            assert!(
                stderr.contains("bundle_skipped_optional_slots"),
                "expected structured hint in --json stderr:\n{stderr}"
            );
            let v: Value = serde_json::from_slice(&out.stdout)?;
            assert_eq!(
                v["restored_entries"].as_u64(),
                Some(slot9_payload.entries.len() as u64),
                "{v}"
            );
        }
        assert_eq!(fs::read(opt_home.join("group-join-epochs.json"))?, je_bytes);
        assert!(opt_home.join("mls-state.enc").exists());
        assert!(!bundle_unpack_journal_path(&opt_home.join("mls-state.enc")).exists());
    }

    // 4. Damaged, required-unknown, duplicate, truncated, trailing, and foreign bundles all fail
    //    closed and leave a pre-seeded `HGY_HOME` byte-for-byte untouched with zero journal.
    let guarded_home = dir.join("guarded-home");
    seed_enrolled_home(&guarded_home, pass, &agent_id, &device_id, origin)?;
    let init_unpack = HgyRun::new(&guarded_home)
        .env("HGY_HOME", guarded_home.as_os_str())
        .passphrase_file_env(&pass_file)
        .output(&[
            "bundle",
            "unpack",
            "--in",
            slot9_bundle_path.to_str().ok_or("utf8")?,
            "--json",
        ])
        .await?;
    assert!(init_unpack.status.success());
    let sentinel_je = join_epochs_json(origin, &agent_id, &device_id, &grp_b, 9);
    write_mode(
        &guarded_home.join("group-join-epochs.json"),
        &sentinel_je,
        0o600,
    )?;
    let mls_before = fs::read(guarded_home.join("mls-state.enc"))?;
    let je_before = fs::read(guarded_home.join("group-join-epochs.json"))?;

    let required_unknown_raw = mutate_sealed_bundle_entries(
        pass.as_bytes(),
        &base_bundle_raw,
        &[(BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MAX + 1, b"required-128")],
        &[],
        None,
    )?;
    let dup_unknown_opt_raw = mutate_sealed_bundle_entries(
        pass.as_bytes(),
        &base_bundle_raw,
        &[
            (BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MIN, b"first"),
            (BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MIN, b"second"),
        ],
        &[],
        None,
    )?;
    let truncated_unknown_opt_raw = mutate_sealed_bundle_entries(
        pass.as_bytes(),
        &base_bundle_raw,
        &[],
        &[],
        Some(BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MIN),
    )?;
    let trailing_bytes_raw = mutate_sealed_bundle_entries(
        pass.as_bytes(),
        &base_bundle_raw,
        &[(BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MIN, b"valid-opt")],
        b"junk",
        None,
    )?;
    let mut tampered_ct_raw = slot9_raw.clone();
    let last_idx = tampered_ct_raw.len() - 1;
    tampered_ct_raw[last_idx] ^= 0x55;

    let mut corrupt_slot9_payload = base_payload.clone();
    corrupt_slot9_payload.entries.push(BundleEntryV1 {
        slot: BundleSlotV1::GroupJoinEpochs,
        bytes: b"{not-json".to_vec(),
    });
    let corrupt_slot9_raw = encode_state_bundle(pass.as_bytes(), &corrupt_slot9_payload)?;

    let mut oversized_slot9_payload = base_payload.clone();
    oversized_slot9_payload.entries.push(BundleEntryV1 {
        slot: BundleSlotV1::GroupJoinEpochs,
        bytes: vec![b' '; 512 * 1024 + 1],
    });
    let oversized_slot9_raw = encode_state_bundle(pass.as_bytes(), &oversized_slot9_payload)?;

    let mut foreign_slot9_payload = base_payload.clone();
    foreign_slot9_payload.entries.push(BundleEntryV1 {
        slot: BundleSlotV1::GroupJoinEpochs,
        bytes: join_epochs_json(origin, &foreign_agent, &foreign_device, &grp_a, 2),
    });
    let foreign_slot9_raw = encode_state_bundle(pass.as_bytes(), &foreign_slot9_payload)?;

    let bad_cases: [(&str, Vec<u8>, &str); 8] = [
        (
            "required-unknown-128",
            required_unknown_raw,
            "bundle_corrupt",
        ),
        (
            "dup-unknown-opt-10",
            dup_unknown_opt_raw,
            "bundle_duplicate_entry",
        ),
        (
            "truncated-unknown-opt-10",
            truncated_unknown_opt_raw,
            "bundle_corrupt",
        ),
        ("trailing-bytes", trailing_bytes_raw, "bundle_corrupt"),
        (
            "tampered-ciphertext",
            tampered_ct_raw,
            "bundle_decrypt_failed",
        ),
        ("corrupt-slot9-json", corrupt_slot9_raw, "bundle_corrupt"),
        ("oversized-slot9", oversized_slot9_raw, "bundle_corrupt"),
        (
            "foreign-slot9",
            foreign_slot9_raw,
            "bundle_identity_mismatch",
        ),
    ];

    for (name, raw, expected_hint) in bad_cases {
        let p = dir.join(format!("bad-{name}.hgbundle"));
        write_mode(&p, &raw, 0o600)?;
        let out = HgyRun::new(&guarded_home)
            .env("HGY_HOME", guarded_home.as_os_str())
            .passphrase_file_env(&pass_file)
            .output(&[
                "bundle",
                "unpack",
                "--in",
                p.to_str().ok_or("utf8")?,
                "--json",
            ])
            .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "case `{name}` must fail closed with exit 2: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(
            err["code"],
            ErrorCode::InvalidInput.wire_name(),
            "{name}: {err}"
        );
        assert_eq!(err["hint"], expected_hint, "{name}: {err}");
        assert_eq!(
            fs::read(guarded_home.join("mls-state.enc"))?,
            mls_before,
            "case `{name}` must leave mls-state.enc untouched"
        );
        assert_eq!(
            fs::read(guarded_home.join("group-join-epochs.json"))?,
            je_before,
            "case `{name}` must leave group-join-epochs.json untouched"
        );
        assert!(
            !bundle_unpack_journal_path(&guarded_home.join("mls-state.enc")).exists(),
            "case `{name}` must not leave restore journal behind"
        );
    }

    // 5. Existing foreign `group-join-epochs.json` on disk blocks unpacking a slot-9 bundle
    //    before touching disk and stays byte-for-byte untouched.
    let foreign_disk_home = dir.join("foreign-disk-home");
    seed_enrolled_home(&foreign_disk_home, pass, &agent_id, &device_id, origin)?;
    let foreign_disk_je = join_epochs_json(origin, &foreign_agent, &foreign_device, &grp_a, 7);
    write_mode(
        &foreign_disk_home.join("group-join-epochs.json"),
        &foreign_disk_je,
        0o600,
    )?;
    let out_foreign_disk = HgyRun::new(&foreign_disk_home)
        .env("HGY_HOME", foreign_disk_home.as_os_str())
        .passphrase_file_env(&pass_file)
        .output(&[
            "bundle",
            "unpack",
            "--in",
            slot9_bundle_path.to_str().ok_or("utf8")?,
            "--json",
        ])
        .await?;
    assert_eq!(out_foreign_disk.status.code(), Some(2));
    let err_fd: Value = serde_json::from_slice(&out_foreign_disk.stderr)?;
    assert_eq!(err_fd["hint"], "bundle_identity_mismatch", "{err_fd}");
    assert_eq!(
        fs::read(foreign_disk_home.join("group-join-epochs.json"))?,
        foreign_disk_je
    );
    assert!(!foreign_disk_home.join("mls-state.enc").exists());

    // 6. A corrupt, oversized, foreign, or unsafe (`0o666` / symlink) `group-join-epochs.json` on
    //    disk must NEVER stop `hgy bundle pack`: `pack` omits slot 9, writes one warning line on
    //    stderr (in both plain text and `--json`), and saves the rest of the bundle cleanly.
    let pack_src_je = src_home.join("group-join-epochs.json");
    let bad_pack_cases: Vec<(&str, &str, bool)> = vec![
        ("corrupt", "group_join_epochs_corrupt", false),
        ("oversized", "group_join_epochs_corrupt", false),
        ("foreign", "group_join_epochs_identity_mismatch", false),
        ("unsafe-mode", "group_join_epochs_unsafe", true),
        ("symlink", "group_join_epochs_unsafe", true),
    ];
    let symlink_target = dir.join("symlink-je-target.json");
    write_mode(&symlink_target, &je_bytes, 0o600)?;

    for (case_name, expected_hint, check_plain_too) in bad_pack_cases {
        let _ = fs::remove_file(&pack_src_je);
        match case_name {
            "corrupt" => write_mode(&pack_src_je, b"{not-json", 0o600)?,
            "oversized" => write_mode(&pack_src_je, &vec![b' '; 512 * 1024 + 1], 0o600)?,
            "foreign" => write_mode(
                &pack_src_je,
                &join_epochs_json(origin, &foreign_agent, &foreign_device, &grp_a, 7),
                0o600,
            )?,
            "unsafe-mode" => write_mode(&pack_src_je, &je_bytes, 0o666)?,
            "symlink" => {
                #[cfg(unix)]
                std::os::unix::fs::symlink(&symlink_target, &pack_src_je)?;
                #[cfg(not(unix))]
                continue;
            }
            _ => unreachable!(),
        }

        let out_bundle = dir.join(format!("pack-skip-{case_name}.hgbundle"));
        let out_json = HgyRun::new(&src_home)
            .env("HGY_HOME", src_home.as_os_str())
            .passphrase_file_env(&pass_file)
            .output(&[
                "bundle",
                "pack",
                "--out",
                out_bundle.to_str().ok_or("utf8")?,
                "--json",
            ])
            .await?;
        assert!(
            out_json.status.success(),
            "pack must succeed when group-join-epochs.json is {case_name}: stderr={}",
            String::from_utf8_lossy(&out_json.stderr)
        );
        let stdout_val: Value = serde_json::from_slice(&out_json.stdout)?;
        assert!(
            stdout_val["sha384"].as_str().is_some(),
            "pack --json stdout must remain valid JSON for {case_name}: {stdout_val}"
        );
        let stderr_str = String::from_utf8_lossy(&out_json.stderr);
        let stderr_lines: Vec<&str> = stderr_str.lines().collect();
        assert_eq!(
            stderr_lines.len(),
            1,
            "expected exactly one warning line on stderr for {case_name}, got:\n{stderr_str}"
        );
        let warn_json: Value = serde_json::from_str(stderr_lines[0])?;
        assert_eq!(warn_json["warning"], true, "{case_name}: {warn_json}");
        assert_eq!(warn_json["hint"], expected_hint, "{case_name}: {warn_json}");

        let skipped_raw = fs::read(&out_bundle)?;
        let (_hdr, skipped_payload) = decode_state_bundle(pass.as_bytes(), &skipped_raw)?;
        assert!(
            skipped_payload
                .entries
                .iter()
                .all(|e| e.slot != BundleSlotV1::GroupJoinEpochs),
            "bad {case_name} group-join-epochs.json must be omitted from bundle"
        );
        for entry in &skipped_payload.entries {
            let tag = postcard::to_allocvec(&entry.slot)?;
            assert!(
                tag.first().copied().unwrap_or(255) <= 8,
                "omitted slot 9 bundle must stay on tags <= 8 ({case_name}): {:?}",
                entry.slot
            );
        }

        if check_plain_too {
            let out_bundle_plain = dir.join(format!("pack-skip-{case_name}-plain.hgbundle"));
            let out_plain = HgyRun::new(&src_home)
                .env("HGY_HOME", src_home.as_os_str())
                .passphrase_file_env(&pass_file)
                .output(&[
                    "bundle",
                    "pack",
                    "--out",
                    out_bundle_plain.to_str().ok_or("utf8")?,
                ])
                .await?;
            assert!(
                out_plain.status.success(),
                "plain pack must succeed for {case_name}: {}",
                String::from_utf8_lossy(&out_plain.stderr)
            );
            let plain_stderr = String::from_utf8_lossy(&out_plain.stderr);
            let plain_lines: Vec<&str> = plain_stderr.lines().collect();
            assert_eq!(
                plain_lines.len(),
                1,
                "expected one plain warning line for {case_name}, got:\n{plain_stderr}"
            );
            assert!(
                plain_lines[0].starts_with("warning: skipping group-join-epochs.json"),
                "unexpected plain warning for {case_name}: {}",
                plain_lines[0]
            );
        }
    }

    Ok(())
}
