//! CLI & mock-server integration tests for pre-join unread exclusion and `hgy group read` folding:
//! 1. Older server omitting `mls_epoch` on `GET /v1/inbox/unread-meta?group_id=...` keeps
//!    counting pre-join messages cleanly even when `group-join-epochs.json` has a higher epoch,
//!    while mixed responses skip only `Some(ep)` strictly below `first_join_epoch`.
//! 2. `group-join-epochs.json` safety invariants: `0o666` / `0o620` / symlink warn once on
//!    stderr (`group_join_epochs_unsafe`) and degrade cleanly without blocking `hgy inbox --unread`
//!    or `hgy group read` (and without trusting tampered epochs or writing symlinks);
//!    corrupt/invalid JSON warns (`group_join_epochs_corrupt`) and degrades cleanly; foreign-identity
//!    JSON warns (`group_join_epochs_identity_mismatch`), degrades cleanly, and is never overwritten.
//! 3. `group-join-epochs.json` is write-once across same-device External Commit rejoins and
//!    travels inside `HGSTBN01` state bundles as slot 9 (`BundleSlotV1::GroupJoinEpochs`).

use crate::common::files::now_unix_ms;
use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, install_prepared_mls_groups,
    make_group_meta_item, make_signed_group_info, prepare_two_party_mls_group_fixture,
    repin_and_save_keystore, run_hgy, seed_enrolled_agent, unread_temp_dir, write_private,
};
use bba_cli::mls_state::BundleSlotV1;
use bba_cli::mls_state::bundle::{decode_state_bundle, validate_bundle_entries};
use bba_proto::{
    CipherSuiteId, EncryptedGroupMessageViewDto, ExportGroupMembershipDto, IdKind,
    WIRE_PROTOCOL_VERSION_V2, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt as _, symlink};

#[tokio::test]
async fn older_server_without_mls_epoch_keeps_counting_and_mixed_epochs_filter_cleanly()
-> TestResult {
    let dir = unread_temp_dir("b2-old-srv")?;
    let peer_id = format_typed_id(IdKind::Agent, 71_001);
    let grp_id = format_typed_id(IdKind::Channel, 71_101);
    let msg_legacy = format_typed_id(IdKind::Event, 96_001);
    let msg_pre_2 = format_typed_id(IdKind::Event, 96_002);
    let msg_pre_4 = format_typed_id(IdKind::Event, 96_003);
    let msg_post_5 = format_typed_id(IdKind::Event, 96_004);
    let msg_legacy_2 = format_typed_id(IdKind::Event, 96_005);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "b2-old-pass", "b2_old")?;
    probe.shutdown().await;
    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;

    // Case A: legacy server omits `mls_epoch` (`None`) -> item still counts even with join epoch 5.
    let mut cfg_old = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 5,
            created_at_ms: 1_700_000_000_000,
            is_to_followers: false,
            stream_agent_id: None,
        }],
        ..UnreadMockConfig::default()
    };
    cfg_old.group_meta_by_group.insert(
        grp_id.clone(),
        vec![make_group_meta_item(
            &msg_legacy,
            &grp_id,
            &peer_id,
            false,
            false,
        )],
    );
    let srv_old = UnreadMockServer::start_http(cfg_old).await?;
    let url_old = srv_old.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url_old, "b2-old-pass")?;
    let join_epochs_path = dir.join("group-join-epochs.json");
    write_private(
        &join_epochs_path,
        serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "server_url": url_old,
            "agent_id": self_agent,
            "device_id": self_device,
            "updated_at_ms": 1_700_000_000_000u64,
            "groups": { &grp_id: 5 }
        }))?
        .as_slice(),
    )?;

    let out_old = run_hgy(
        &dir,
        &url_old,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(
        out_old.status.success(),
        "legacy server inbox --unread failed: {}",
        String::from_utf8_lossy(&out_old.stderr)
    );
    let v_old: Value = serde_json::from_slice(&out_old.stdout)?;
    assert_eq!(v_old["total_unread"], 1, "{v_old}");
    assert_eq!(v_old["groups"][0]["unread_count"], 1, "{v_old}");
    assert_eq!(v_old["groups"][0]["first_unread_id"], msg_legacy, "{v_old}");
    srv_old.shutdown().await;

    // Case B: mixed items — `Some(2)` and `Some(4)` (< 5) are skipped, while `Some(5)` and
    // `None` count cleanly without moving `read_event_id`.
    let _ = fs::remove_file(dir.join("unread-state.json"));
    let mut item_e2 = make_group_meta_item(&msg_pre_2, &grp_id, &peer_id, false, false);
    item_e2.mls_epoch = Some(2);
    let mut item_e4 = make_group_meta_item(&msg_pre_4, &grp_id, &peer_id, false, false);
    item_e4.mls_epoch = Some(4);
    let mut item_e5 = make_group_meta_item(&msg_post_5, &grp_id, &peer_id, false, false);
    item_e5.mls_epoch = Some(5);
    let item_none = make_group_meta_item(&msg_legacy_2, &grp_id, &peer_id, false, false);

    let mut cfg_mix = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 5,
            created_at_ms: 1_700_000_000_000,
            is_to_followers: false,
            stream_agent_id: None,
        }],
        ..UnreadMockConfig::default()
    };
    cfg_mix
        .group_meta_by_group
        .insert(grp_id.clone(), vec![item_e2, item_e4, item_e5, item_none]);
    let srv_mix = UnreadMockServer::start_http(cfg_mix).await?;
    let url_mix = srv_mix.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url_mix, "b2-old-pass")?;
    write_private(
        &join_epochs_path,
        serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "server_url": url_mix,
            "agent_id": self_agent,
            "device_id": self_device,
            "updated_at_ms": 1_700_000_000_000u64,
            "groups": { &grp_id: 5 }
        }))?
        .as_slice(),
    )?;

    let out_mix = run_hgy(
        &dir,
        &url_mix,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(
        out_mix.status.success(),
        "mixed epoch inbox --unread failed: {}",
        String::from_utf8_lossy(&out_mix.stderr)
    );
    let v_mix: Value = serde_json::from_slice(&out_mix.stdout)?;
    assert_eq!(v_mix["total_unread"], 2, "{v_mix}");
    assert_eq!(v_mix["groups"][0]["unread_count"], 2, "{v_mix}");
    assert_eq!(v_mix["groups"][0]["first_unread_id"], msg_post_5, "{v_mix}");
    assert_eq!(
        v_mix["groups"][0]["latest_event_id"], msg_legacy_2,
        "{v_mix}"
    );

    srv_mix.shutdown().await;

    // Case C: prefix-only Scan 1 -> post-join A -> `--unread --ack` (must advance
    // `read_event_id` contiguously past pre-join without leaving A in sparse `acked_event_ids`),
    // then post-join B -> `inbox --unread` must emit `next_command` with `--unread`, while
    // silent gap S1 before post-join C keeps `read_event_id` anchored behind S1; and deleting
    // `group-join-epochs.json` after prefix Scan 1 re-surfaces pre-join messages.
    let dir_c = unread_temp_dir("b2-scan-contig")?;
    let probe_c = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks_c) = seed_enrolled_agent(&dir_c, &probe_c.http_url(), "b2-c-pass", "b2_c")?;
    probe_c.shutdown().await;
    let c_agent = ks_c.agent_id.clone().ok_or("agent_id")?;
    let c_device = ks_c.device_id.clone().ok_or("device_id")?;

    let pre_c = format_typed_id(IdKind::Event, 96_050);
    let post_a = format_typed_id(IdKind::Event, 96_051);
    let post_b = format_typed_id(IdKind::Event, 96_052);
    let silent_s = format_typed_id(IdKind::Event, 96_053);
    let post_c = format_typed_id(IdKind::Event, 96_054);

    let mut it_pre = make_group_meta_item(&pre_c, &grp_id, &peer_id, false, false);
    it_pre.mls_epoch = Some(2);
    let mut it_post_a = make_group_meta_item(&post_a, &grp_id, &peer_id, false, false);
    it_post_a.mls_epoch = Some(5);
    let mut it_post_b = make_group_meta_item(&post_b, &grp_id, &peer_id, false, false);
    it_post_b.mls_epoch = Some(5);
    let mut it_silent = make_group_meta_item(&silent_s, &grp_id, &peer_id, true, false);
    it_silent.mls_epoch = Some(5);
    let mut it_post_c = make_group_meta_item(&post_c, &grp_id, &peer_id, false, false);
    it_post_c.mls_epoch = Some(5);

    // Sub-run 1: prefix-only [pre_c]
    let mut cfg_c1 = UnreadMockConfig {
        agent_id: c_agent.clone(),
        device_id: c_device.clone(),
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 5,
            created_at_ms: 1_700_000_000_000,
            is_to_followers: false,
            stream_agent_id: None,
        }],
        ..UnreadMockConfig::default()
    };
    cfg_c1
        .group_meta_by_group
        .insert(grp_id.clone(), vec![it_pre.clone()]);
    let srv_c1 = UnreadMockServer::start_http(cfg_c1).await?;
    let url_c1 = srv_c1.http_url();
    let (ks_c_path, pass_c_path) =
        repin_and_save_keystore(&dir_c, &mut ks_c, &url_c1, "b2-c-pass")?;
    let c_je_path = dir_c.join("group-join-epochs.json");
    write_private(
        &c_je_path,
        serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "server_url": url_c1,
            "agent_id": c_agent,
            "device_id": c_device,
            "updated_at_ms": 1_700_000_000_000u64,
            "groups": { &grp_id: 5 }
        }))?
        .as_slice(),
    )?;
    let scan_c1 = run_hgy(
        &dir_c,
        &url_c1,
        &ks_c_path,
        &pass_c_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(scan_c1.status.success());
    let vc1: Value = serde_json::from_slice(&scan_c1.stdout)?;
    assert_eq!(vc1["has_new"], false, "{vc1}");
    let us_c1: Value = serde_json::from_slice(&fs::read(dir_c.join("unread-state.json"))?)?;
    assert!(
        us_c1["groups"][&grp_id].get("read_event_id").is_none(),
        "prefix-only scan must not move read_event_id: {us_c1}"
    );
    assert_eq!(
        us_c1["groups"][&grp_id]["default_skipped_pre_join_through"], pre_c,
        "prefix-only scan must mark pre-join skip frontier: {us_c1}"
    );
    srv_c1.shutdown().await;

    // Sub-run 1b: now post_a arrives AFTER prefix Scan 1; `inbox --unread --ack` must see that
    // default_read_event_id crossed ONLY pre_c, advancing `read_event_id` contiguously to `post_a`
    // (no sparse acked_event_ids), so when post_b arrives next `next_command` includes `--unread`.
    let mut cfg_c1b = UnreadMockConfig {
        agent_id: c_agent.clone(),
        device_id: c_device.clone(),
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 5,
            created_at_ms: 1_700_000_000_000,
            is_to_followers: false,
            stream_agent_id: None,
        }],
        ..UnreadMockConfig::default()
    };
    cfg_c1b.group_meta_by_group.insert(
        grp_id.clone(),
        vec![it_pre.clone(), it_post_a.clone(), it_post_b.clone()],
    );
    let srv_c1b = UnreadMockServer::start_http(cfg_c1b).await?;
    let url_c1b = srv_c1b.http_url();
    let (ks_c_path, pass_c_path) =
        repin_and_save_keystore(&dir_c, &mut ks_c, &url_c1b, "b2-c-pass")?;
    let mut je_c1b: Value = serde_json::from_slice(&fs::read(&c_je_path)?)?;
    je_c1b["server_url"] = json!(url_c1b);
    write_private(&c_je_path, serde_json::to_vec_pretty(&je_c1b)?.as_slice())?;
    let mut us_c1b_raw: Value =
        serde_json::from_slice(&fs::read(dir_c.join("unread-state.json"))?)?;
    us_c1b_raw["server_url"] = json!(url_c1b);
    write_private(
        &dir_c.join("unread-state.json"),
        serde_json::to_vec_pretty(&us_c1b_raw)?.as_slice(),
    )?;
    // Ack post_a first (only through post_a via inbox --unread then --ack group:<g> --through post_a):
    let scan_c1b = run_hgy(
        &dir_c,
        &url_c1b,
        &ks_c_path,
        &pass_c_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(scan_c1b.status.success());
    let ack_c1b = run_hgy(
        &dir_c,
        &url_c1b,
        &ks_c_path,
        &pass_c_path,
        &[
            "--json",
            "inbox",
            "--ack",
            &format!("group:{grp_id}"),
            "--through",
            &post_a,
        ],
        &[],
    )
    .await?;
    assert!(ack_c1b.status.success());
    let us_after_a: Value = serde_json::from_slice(&fs::read(dir_c.join("unread-state.json"))?)?;
    assert_eq!(
        us_after_a["groups"][&grp_id]["read_event_id"], post_a,
        "two-scan prefix -> post_a ack must move read_event_id contiguously to post_a: {us_after_a}"
    );
    assert!(
        us_after_a["groups"][&grp_id]
            .get("acked_event_ids")
            .is_none(),
        "post_a must not be sparse: {us_after_a}"
    );
    let scan_c1c = run_hgy(
        &dir_c,
        &url_c1b,
        &ks_c_path,
        &pass_c_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(scan_c1c.status.success());
    let vc1c: Value = serde_json::from_slice(&scan_c1c.stdout)?;
    let expected_prefix_c1b = format!(
        "hgy --server {url_c1b} --keystore {} --passphrase-file {}",
        ks_c_path.display(),
        pass_c_path.display()
    );
    assert_eq!(
        vc1c["groups"][0]["next_command"],
        format!("{expected_prefix_c1b} group read {grp_id} --unread"),
        "next_command after two-scan pre-join -> ack must include --unread: {vc1c}"
    );
    srv_c1b.shutdown().await;

    // Reset to prefix-only [pre_c] again, then remove `group-join-epochs.json` to prove
    // invalidation back to `read_event_id = None` re-surfaces `pre_c`.
    let _ = fs::remove_file(dir_c.join("unread-state.json"));
    let mut cfg_c_pre = UnreadMockConfig {
        agent_id: c_agent.clone(),
        device_id: c_device.clone(),
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 5,
            created_at_ms: 1_700_000_000_000,
            is_to_followers: false,
            stream_agent_id: None,
        }],
        ..UnreadMockConfig::default()
    };
    cfg_c_pre
        .group_meta_by_group
        .insert(grp_id.clone(), vec![it_pre.clone()]);
    let srv_c_pre = UnreadMockServer::start_http(cfg_c_pre).await?;
    let url_c_pre = srv_c_pre.http_url();
    let (ks_c_path, pass_c_path) =
        repin_and_save_keystore(&dir_c, &mut ks_c, &url_c_pre, "b2-c-pass")?;
    let mut je_pre: Value = serde_json::from_slice(&fs::read(&c_je_path)?)?;
    je_pre["server_url"] = json!(url_c_pre);
    write_private(&c_je_path, serde_json::to_vec_pretty(&je_pre)?.as_slice())?;
    assert!(
        run_hgy(
            &dir_c,
            &url_c_pre,
            &ks_c_path,
            &pass_c_path,
            &["--json", "inbox", "--unread"],
            &[],
        )
        .await?
        .status
        .success()
    );
    srv_c_pre.shutdown().await;

    // If group-join-epochs.json is deleted right after prefix Scan 1, re-running inbox --unread
    // invalidates default_read_event_id and re-surfaces pre_c.
    fs::remove_file(&c_je_path)?;
    let mut cfg_c_del = UnreadMockConfig {
        agent_id: c_agent.clone(),
        device_id: c_device.clone(),
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 5,
            created_at_ms: 1_700_000_000_000,
            is_to_followers: false,
            stream_agent_id: None,
        }],
        ..UnreadMockConfig::default()
    };
    cfg_c_del
        .group_meta_by_group
        .insert(grp_id.clone(), vec![it_pre.clone()]);
    let srv_c_del = UnreadMockServer::start_http(cfg_c_del).await?;
    let url_c_del = srv_c_del.http_url();
    let (ks_c_path, pass_c_path) =
        repin_and_save_keystore(&dir_c, &mut ks_c, &url_c_del, "b2-c-pass")?;
    let mut us_raw: Value = serde_json::from_slice(&fs::read(dir_c.join("unread-state.json"))?)?;
    us_raw["server_url"] = json!(url_c_del);
    write_private(
        &dir_c.join("unread-state.json"),
        serde_json::to_vec_pretty(&us_raw)?.as_slice(),
    )?;
    let scan_c_del = run_hgy(
        &dir_c,
        &url_c_del,
        &ks_c_path,
        &pass_c_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(scan_c_del.status.success());
    let vc_del: Value = serde_json::from_slice(&scan_c_del.stdout)?;
    assert_eq!(vc_del["total_unread"], 1, "{vc_del}");
    assert_eq!(vc_del["groups"][0]["first_unread_id"], pre_c, "{vc_del}");
    srv_c_del.shutdown().await;

    // Sub-run 2: restore join epoch + unread-state from pre_c prefix, then post_a arrives ->
    // `inbox --unread --ack` must advance `read_event_id` contiguously to `post_a`.
    let _ = fs::remove_file(dir_c.join("unread-state.json"));
    let mut cfg_c2 = UnreadMockConfig {
        agent_id: c_agent.clone(),
        device_id: c_device.clone(),
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 5,
            created_at_ms: 1_700_000_000_000,
            is_to_followers: false,
            stream_agent_id: None,
        }],
        ..UnreadMockConfig::default()
    };
    cfg_c2.group_meta_by_group.insert(
        grp_id.clone(),
        vec![it_pre, it_post_a, it_post_b, it_silent, it_post_c],
    );
    let srv_c2 = UnreadMockServer::start_http(cfg_c2).await?;
    let url_c2 = srv_c2.http_url();
    let (ks_c_path, pass_c_path) =
        repin_and_save_keystore(&dir_c, &mut ks_c, &url_c2, "b2-c-pass")?;
    write_private(
        &c_je_path,
        serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "server_url": url_c2,
            "agent_id": c_agent,
            "device_id": c_device,
            "updated_at_ms": 1_700_000_000_000u64,
            "groups": { &grp_id: 5 }
        }))?
        .as_slice(),
    )?;
    // Ack via `inbox --unread --ack` across [pre_c, post_a, post_b, silent_s, post_c]:
    // `read_event_id` MUST step over `pre_c` cleanly onto `post_b` (contiguous) and stop before
    // `silent_s`, leaving `post_c` in sparse `acked_event_ids`!
    let ack_c2 = run_hgy(
        &dir_c,
        &url_c2,
        &ks_c_path,
        &pass_c_path,
        &["--json", "inbox", "--unread", "--ack"],
        &[],
    )
    .await?;
    assert!(ack_c2.status.success());
    let us_c2: Value = serde_json::from_slice(&fs::read(dir_c.join("unread-state.json"))?)?;
    assert_eq!(
        us_c2["groups"][&grp_id]["read_event_id"], post_b,
        "read_event_id must advance contiguously past pre-join onto post_b and stop before silent_s: {us_c2}"
    );
    assert_eq!(
        us_c2["groups"][&grp_id]["acked_event_ids"],
        json!([post_c]),
        "post_c after silent_s must stay sparse: {us_c2}"
    );
    srv_c2.shutdown().await;

    let _ = fs::remove_dir_all(&dir_c);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn group_join_epochs_safety_guards_corrupt_recovery_and_foreign_preservation() -> TestResult {
    let dir = unread_temp_dir("b2-je-safety")?;
    let peer_id = format_typed_id(IdKind::Agent, 71_201);
    let peer_dev_id = format_typed_id(IdKind::Device, 71_202);
    let grp_id = format_typed_id(IdKind::Channel, 71_203);
    let msg_e0 = format_typed_id(IdKind::Event, 96_101);
    let msg_e1 = format_typed_id(IdKind::Event, 96_102);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "b2-sec-pass", "b2_sec")?;
    probe.shutdown().await;
    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;

    let fix = prepare_two_party_mls_group_fixture(
        &ks,
        &grp_id,
        &peer_id,
        &peer_dev_id,
        &[(&msg_e1, "Hello at epoch 1", false)],
    )?;
    let (gi, gi_keys) = make_signed_group_info(&grp_id, &peer_id, &peer_dev_id, 1)?;
    let now = now_unix_ms();
    let e0_unreadable = EncryptedGroupMessageViewDto {
        msg_id: msg_e0.clone(),
        mls_epoch: 0,
        sender_agent_id: peer_id.clone(),
        silent: false,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: b64_encode(b"epoch0-opaque"),
        author_signature_b64: String::new(),
        created_at_ms: now,
        expires_at_ms: now.saturating_add(86_400_000),
        expires_in_ms: None,
        delete_after_read_ms: None,
        protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
        signed_at_ms: Some(now),
        client_nonce_b64: None,
        deliver_at_ms: None,
        signing_domain: Some("bba-channel-msg-v2".to_string()),
        scheduled_id: None,
        topic: None,
    };
    let mut grp_msgs = vec![e0_unreadable];
    grp_msgs.extend(fix.messages.clone());
    let mut meta_e0 = make_group_meta_item(&msg_e0, &grp_id, &peer_id, false, false);
    meta_e0.mls_epoch = Some(0);
    let mut meta_e1 = make_group_meta_item(&msg_e1, &grp_id, &peer_id, false, false);
    meta_e1.mls_epoch = Some(1);

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: 1_700_000_000_000,
            is_to_followers: false,
            stream_agent_id: None,
        }],
        ..UnreadMockConfig::default()
    };
    cfg.agent_keys_by_agent.insert(peer_id.clone(), gi_keys);
    cfg.group_info_by_group.insert(grp_id.clone(), gi);
    cfg.group_messages_by_group.insert(grp_id.clone(), grp_msgs);
    cfg.group_meta_by_group
        .insert(grp_id.clone(), vec![meta_e0, meta_e1]);

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "b2-sec-pass")?;
    install_prepared_mls_groups(&ks_path, &ks, &url, "b2-sec-pass", &[&fix])?;

    let join_epochs_path = dir.join("group-join-epochs.json");
    let untrusted_high_epoch_bytes = serde_json::to_vec_pretty(&json!({
        "schema_version": 1,
        "server_url": url,
        "agent_id": self_agent,
        "device_id": self_device,
        "updated_at_ms": 1_700_000_000_000u64,
        "groups": { &grp_id: 99 }
    }))?;

    // 1. Unsafe mode (`0o666`, `0o620`) & symlink NEVER block `inbox --unread` or `group read`:
    //    they warn in one line (`group_join_epochs_unsafe`), ignore the untrusted file (counting
    //    both e0 & e1, keeping `unreadable_before_join == 0` with `join_epoch_known == false`),
    //    and never follow symlinks.
    #[cfg(unix)]
    {
        for bad_mode in [0o666u32, 0o620u32] {
            let _ = fs::remove_file(&join_epochs_path);
            fs::write(&join_epochs_path, &untrusted_high_epoch_bytes)?;
            fs::set_permissions(&join_epochs_path, fs::Permissions::from_mode(bad_mode))?;

            let out_u = run_hgy(
                &dir,
                &url,
                &ks_path,
                &pass_path,
                &["--json", "inbox", "--unread"],
                &[],
            )
            .await?;
            assert!(
                out_u.status.success(),
                "mode {bad_mode:04o} inbox --unread must succeed: {}",
                String::from_utf8_lossy(&out_u.stderr)
            );
            let stderr_u = String::from_utf8_lossy(&out_u.stderr);
            assert_eq!(stderr_u.lines().count(), 1, "{stderr_u}");
            assert!(stderr_u.contains("group_join_epochs_unsafe"), "{stderr_u}");
            let vu: Value = serde_json::from_slice(&out_u.stdout)?;
            assert_eq!(vu["total_unread"], 2, "{vu}");

            let out_r = run_hgy(
                &dir,
                &url,
                &ks_path,
                &pass_path,
                &["--json", "group", "read", &grp_id],
                &[],
            )
            .await?;
            assert!(
                out_r.status.success(),
                "mode {bad_mode:04o} group read must succeed: {}",
                String::from_utf8_lossy(&out_r.stderr)
            );
            let stderr_r = String::from_utf8_lossy(&out_r.stderr);
            assert_eq!(stderr_r.lines().count(), 1, "{stderr_r}");
            assert!(stderr_r.contains("group_join_epochs_unsafe"), "{stderr_r}");
            let vr: Value = serde_json::from_slice(&out_r.stdout)?;
            assert_eq!(vr["unreadable_before_join"], 0, "{vr}");
            assert_eq!(
                vr["join_epoch_known"], false,
                "unknown join epoch must set join_epoch_known=false: {vr}"
            );
            assert_eq!(
                fs::read(&join_epochs_path)?,
                untrusted_high_epoch_bytes,
                "unsafe group-join-epochs.json must not be modified on read"
            );
            assert_eq!(
                fs::metadata(&join_epochs_path)?.permissions().mode() & 0o777,
                bad_mode,
                "unsafe group-join-epochs.json permissions must stay untouched"
            );
        }

        let target = dir.join("real-target.json");
        write_private(&target, &untrusted_high_epoch_bytes)?;
        let _ = fs::remove_file(&join_epochs_path);
        symlink(&target, &join_epochs_path)?;
        let out_sym_u = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &["--json", "inbox", "--unread"],
            &[],
        )
        .await?;
        assert!(out_sym_u.status.success());
        let stderr_su = String::from_utf8_lossy(&out_sym_u.stderr);
        assert_eq!(stderr_su.lines().count(), 1, "{stderr_su}");
        assert!(
            stderr_su.contains("group_join_epochs_unsafe"),
            "{stderr_su}"
        );
        let vsu: Value = serde_json::from_slice(&out_sym_u.stdout)?;
        assert_eq!(vsu["total_unread"], 2, "{vsu}");

        let out_sym_r = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &["--json", "group", "read", &grp_id],
            &[],
        )
        .await?;
        assert!(out_sym_r.status.success());
        let stderr_sr = String::from_utf8_lossy(&out_sym_r.stderr);
        assert_eq!(stderr_sr.lines().count(), 1, "{stderr_sr}");
        assert!(
            stderr_sr.contains("group_join_epochs_unsafe"),
            "{stderr_sr}"
        );
        let vsr: Value = serde_json::from_slice(&out_sym_r.stdout)?;
        assert_eq!(vsr["unreadable_before_join"], 0, "{vsr}");
        assert_eq!(
            vsr["join_epoch_known"], false,
            "unknown join epoch must set join_epoch_known=false: {vsr}"
        );
        assert_eq!(
            fs::read(&target)?,
            untrusted_high_epoch_bytes,
            "symlink target must never be modified on read"
        );
        let _ = fs::remove_file(&join_epochs_path);
    }

    // 2. Corrupt JSON warns (`group_join_epochs_corrupt`) and degrades cleanly to pre-upgrade
    //    behavior (counts both e0 & e1; `unreadable_before_join == 0`, `join_epoch_known == false`).
    write_private(&join_epochs_path, b"{not-valid-json")?;
    let out_corrupt_u = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(
        out_corrupt_u.status.success(),
        "corrupt join_epochs inbox --unread should degrade cleanly: {}",
        String::from_utf8_lossy(&out_corrupt_u.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_corrupt_u.stderr).contains("group_join_epochs_corrupt"),
        "expected warning: {}",
        String::from_utf8_lossy(&out_corrupt_u.stderr)
    );
    let vu: Value = serde_json::from_slice(&out_corrupt_u.stdout)?;
    assert_eq!(vu["total_unread"], 2, "{vu}");

    let out_corrupt_r = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &[],
    )
    .await?;
    assert!(out_corrupt_r.status.success());
    assert!(
        String::from_utf8_lossy(&out_corrupt_r.stderr).contains("group_join_epochs_corrupt"),
        "expected warning on group read: {}",
        String::from_utf8_lossy(&out_corrupt_r.stderr)
    );
    let vr: Value = serde_json::from_slice(&out_corrupt_r.stdout)?;
    assert_eq!(vr["unreadable_before_join"], 0, "{vr}");
    assert_eq!(
        vr["join_epoch_known"], false,
        "unknown join epoch must set join_epoch_known=false: {vr}"
    );

    // 3. Foreign-identity `group-join-epochs.json` warns (`group_join_epochs_identity_mismatch`),
    //    ignores the foreign epoch (`99`), and preserves foreign bytes untouched across reads AND
    //    joins.
    let foreign_bytes = serde_json::to_vec_pretty(&json!({
        "schema_version": 1,
        "server_url": url,
        "agent_id": format_typed_id(IdKind::Agent, 89_901),
        "device_id": format_typed_id(IdKind::Device, 89_902),
        "updated_at_ms": 1_700_000_000_000u64,
        "groups": { &grp_id: 99 }
    }))?;
    write_private(&join_epochs_path, &foreign_bytes)?;

    let out_for_u = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(out_for_u.status.success());
    assert!(
        String::from_utf8_lossy(&out_for_u.stderr).contains("group_join_epochs_identity_mismatch"),
        "{}",
        String::from_utf8_lossy(&out_for_u.stderr)
    );
    let vfu: Value = serde_json::from_slice(&out_for_u.stdout)?;
    assert_eq!(
        vfu["total_unread"], 2,
        "foreign epoch 99 must not hide unread messages: {vfu}"
    );
    assert_eq!(
        fs::read(&join_epochs_path)?,
        foreign_bytes,
        "foreign group-join-epochs.json must not be modified on unread scan"
    );

    let out_for_r = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &[],
    )
    .await?;
    assert!(out_for_r.status.success());
    assert!(
        String::from_utf8_lossy(&out_for_r.stderr).contains("group_join_epochs_identity_mismatch")
    );
    let vfr: Value = serde_json::from_slice(&out_for_r.stdout)?;
    assert_eq!(vfr["unreadable_before_join"], 0, "{vfr}");
    assert_eq!(
        vfr["join_epoch_known"], false,
        "unknown join epoch must set join_epoch_known=false: {vfr}"
    );
    assert_eq!(fs::read(&join_epochs_path)?, foreign_bytes);

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn join_epoch_recorded_write_once_across_rejoin_and_carried_in_state_bundle() -> TestResult {
    let dir = unread_temp_dir("b2-write-once-bundle")?;
    let peer_id = format_typed_id(IdKind::Agent, 71_301);
    let peer_dev_id = format_typed_id(IdKind::Device, 71_302);
    let grp_id = format_typed_id(IdKind::Channel, 71_303);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "b2-wo-pass", "b2_wo")?;
    probe.shutdown().await;
    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;

    // 1. Initial External Commit join at server epoch 4 -> records first_join_epoch = 5.
    let (gi_4, keys_4) = make_signed_group_info(&grp_id, &peer_id, &peer_dev_id, 4)?;
    let mut cfg1 = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        ..UnreadMockConfig::default()
    };
    cfg1.agent_keys_by_agent.insert(peer_id.clone(), keys_4);
    cfg1.group_info_by_group.insert(grp_id.clone(), gi_4);

    let srv1 = UnreadMockServer::start_http(cfg1).await?;
    let url = srv1.http_url();
    let dir_str = dir.to_str().ok_or("utf8")?;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "b2-wo-pass")?;

    let join1 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "group", "join", &grp_id],
        &[("HGY_HOME", dir_str)],
    )
    .await?;
    assert!(
        join1.status.success(),
        "initial join failed: {}",
        String::from_utf8_lossy(&join1.stderr)
    );
    let join1_v: Value = serde_json::from_slice(&join1.stdout)?;
    assert_eq!(join1_v["mls_epoch"], 5, "{join1_v}");

    let je_path = dir.join("group-join-epochs.json");
    assert!(je_path.exists());
    #[cfg(unix)]
    {
        let mode = fs::metadata(&je_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "group-join-epochs.json must be mode 0600");
    }
    let je_v: Value = serde_json::from_slice(&fs::read(&je_path)?)?;
    assert_eq!(je_v["schema_version"], 1, "{je_v}");
    assert_eq!(je_v["agent_id"], self_agent, "{je_v}");
    assert_eq!(je_v["device_id"], self_device, "{je_v}");
    assert_eq!(je_v["groups"][&grp_id], 5, "{je_v}");
    srv1.shutdown().await;

    // 2. Simulate same-device rejoin after removal/wipe at a higher epoch (server epoch 9 -> 10)
    //    on the same `(server_url, agent_id, device_id)` with `group-join-epochs.json` kept:
    //    write-once rule MUST retain `5`, never overwriting to `10`!
    let _ = fs::remove_file(dir.join("mls-state.enc"));
    let _ = fs::remove_dir_all(dir.join("mls-state.enc.groups"));
    let (gi_9, keys_9) = make_signed_group_info(&grp_id, &peer_id, &peer_dev_id, 9)?;
    let mut cfg2 = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        ..UnreadMockConfig::default()
    };
    cfg2.agent_keys_by_agent.insert(peer_id.clone(), keys_9);
    cfg2.group_info_by_group.insert(grp_id.clone(), gi_9);
    let srv2 = UnreadMockServer::start_http(cfg2).await?;
    let url2 = srv2.http_url();
    // Rebind keystore + group-join-epochs server_url ONLY to simulate same origin & device across mock ports.
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url2, "b2-wo-pass")?;
    let mut je_v2: Value = serde_json::from_slice(&fs::read(&je_path)?)?;
    je_v2["server_url"] = json!(url2);
    write_private(&je_path, serde_json::to_vec_pretty(&je_v2)?.as_slice())?;

    let join2 = run_hgy(
        &dir,
        &url2,
        &ks_path,
        &pass_path,
        &["--json", "group", "join", &grp_id],
        &[("HGY_HOME", dir_str)],
    )
    .await?;
    assert!(
        join2.status.success(),
        "rejoin failed: {}",
        String::from_utf8_lossy(&join2.stderr)
    );
    let join2_v: Value = serde_json::from_slice(&join2.stdout)?;
    assert_eq!(join2_v["mls_epoch"], 10, "{join2_v}");

    let je_after: Value = serde_json::from_slice(&fs::read(&je_path)?)?;
    assert_eq!(
        je_after["groups"][&grp_id], 5,
        "Q1 write-once: same-device rejoin at epoch 10 must keep original first_join_epoch=5: {je_after}"
    );
    srv2.shutdown().await;

    // 3. `hgy bundle pack --first` carries valid `group-join-epochs.json` as slot 9
    //    (`BundleSlotV1::GroupJoinEpochs`) and `hgy bundle unpack` restores it at mode `0600`
    //    with the preserved write-once first-join epoch (`5`).
    let bundle_path = dir.join("out.hgbundle");
    let bundle_str = bundle_path.to_str().ok_or("utf8")?;
    let pack = run_hgy(
        &dir,
        &url2,
        &ks_path,
        &pass_path,
        &["bundle", "pack", "--first", "--out", bundle_str, "--json"],
        &[("HGY_HOME", dir_str)],
    )
    .await?;
    assert!(
        pack.status.success(),
        "bundle pack --first failed: {}",
        String::from_utf8_lossy(&pack.stderr)
    );

    let bundle_bytes = fs::read(&bundle_path)?;
    let (_hdr, payload) = decode_state_bundle(b"b2-wo-pass", &bundle_bytes)
        .map_err(|e| format!("decode_state_bundle: {}", e.message))?;
    validate_bundle_entries(&payload.entries)
        .map_err(|e| format!("validate_bundle_entries: {}", e.message))?;
    let mut saw_slot9 = false;
    for entry in &payload.entries {
        if let BundleSlotV1::GroupStoreFile(name) = &entry.slot {
            assert_ne!(name, "group-join-epochs.json");
        }
        let encoded_slot = postcard::to_allocvec(&entry.slot)?;
        if entry.slot == BundleSlotV1::GroupJoinEpochs {
            assert_eq!(encoded_slot, vec![9]);
            saw_slot9 = true;
        } else {
            assert!(
                encoded_slot.first().copied().unwrap_or(255) <= 8,
                "unexpected non-GroupJoinEpochs slot tag: {:?}",
                entry.slot
            );
        }
    }
    assert!(
        saw_slot9,
        "bundle pack --first must include BundleSlotV1::GroupJoinEpochs (tag 9)"
    );

    let unpack_dir = unread_temp_dir("b2-unpack")?;
    let unpack_str = unpack_dir.to_str().ok_or("utf8")?;
    let (u_ks, u_pass) = repin_and_save_keystore(&unpack_dir, &mut ks, &url2, "b2-wo-pass")?;
    let unpack = run_hgy(
        &unpack_dir,
        &url2,
        &u_ks,
        &u_pass,
        &["bundle", "unpack", "--in", bundle_str, "--json"],
        &[("HGY_HOME", unpack_str)],
    )
    .await?;
    assert!(
        unpack.status.success(),
        "bundle unpack failed: {}",
        String::from_utf8_lossy(&unpack.stderr)
    );
    let unpacked_je_path = unpack_dir.join("group-join-epochs.json");
    assert!(
        unpacked_je_path.exists(),
        "bundle unpack must restore group-join-epochs.json"
    );
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&unpacked_je_path)?.permissions().mode() & 0o777,
        0o600
    );
    let unpacked_je: Value = serde_json::from_slice(&fs::read(&unpacked_je_path)?)?;
    assert_eq!(
        unpacked_je["groups"][&grp_id], 5,
        "restored group-join-epochs.json must preserve write-once first_join_epoch=5: {unpacked_je}"
    );

    // 4. When `group-join-epochs.json` cannot be written safely during `hgy group join`
    //    (e.g. symlink / open permissions / read-only lock), `hgy` does NOT write it, emits one
    //    warning line on stderr, saves MLS state cleanly so `group join` succeeds, and subsequent
    //    `inbox --unread` counts that group as before (`total_unread == 1`).
    let dir_uw = unread_temp_dir("b2-uw-join")?;
    let dir_uw_str = dir_uw.to_str().ok_or("utf8")?;
    let grp_unwritable = format_typed_id(IdKind::Channel, 71_304);
    let msg_uw_e0 = format_typed_id(IdKind::Event, 96_301);
    let (gi_uw, keys_uw) = make_signed_group_info(&grp_unwritable, &peer_id, &peer_dev_id, 4)?;
    let mut cfg_uw = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: grp_unwritable.clone(),
            role: "member".to_string(),
            mls_epoch: 5,
            created_at_ms: 1_700_000_000_000,
            is_to_followers: false,
            stream_agent_id: None,
        }],
        ..UnreadMockConfig::default()
    };
    cfg_uw.agent_keys_by_agent.insert(peer_id.clone(), keys_uw);
    cfg_uw
        .group_info_by_group
        .insert(grp_unwritable.clone(), gi_uw);
    let mut uw_meta = make_group_meta_item(&msg_uw_e0, &grp_unwritable, &peer_id, false, false);
    uw_meta.mls_epoch = Some(0);
    cfg_uw
        .group_meta_by_group
        .insert(grp_unwritable.clone(), vec![uw_meta]);
    let srv_uw = UnreadMockServer::start_http(cfg_uw).await?;
    let url_uw = srv_uw.http_url();
    let (_, _, mut ks_uw) = seed_enrolled_agent(&dir_uw, &url_uw, "b2-wo-pass", "b2_uw")?;
    ks_uw.agent_id = Some(self_agent.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks_uw)?;
    ks_uw.device_id = Some(self_device.clone());
    let (u_ks, u_pass) = repin_and_save_keystore(&dir_uw, &mut ks_uw, &url_uw, "b2-wo-pass")?;

    let target_uw = dir_uw.join("real-target-uw.json");
    let target_sentinel = b"{\"sentinel\":true}";
    write_private(&target_uw, target_sentinel)?;
    let uw_je_path = dir_uw.join("group-join-epochs.json");
    #[cfg(unix)]
    symlink(&target_uw, &uw_je_path)?;
    #[cfg(not(unix))]
    write_private(&uw_je_path, target_sentinel)?;

    let join_uw = run_hgy(
        &dir_uw,
        &url_uw,
        &u_ks,
        &u_pass,
        &["--json", "group", "join", &grp_unwritable],
        &[("HGY_HOME", dir_uw_str)],
    )
    .await?;
    assert!(
        join_uw.status.success(),
        "join with unwritable group-join-epochs.json must succeed: {}",
        String::from_utf8_lossy(&join_uw.stderr)
    );
    let join_uw_v: Value = serde_json::from_slice(&join_uw.stdout)?;
    assert_eq!(join_uw_v["mls_epoch"], 5, "{join_uw_v}");
    let stderr_uw = String::from_utf8_lossy(&join_uw.stderr);
    let about_the_epoch = stderr_uw
        .lines()
        .filter(|line| line.contains("could not record first join epoch"));
    assert_eq!(about_the_epoch.count(), 1, "{stderr_uw}");
    assert_eq!(
        fs::read(&target_uw)?,
        target_sentinel,
        "symlink target must never be modified on join"
    );

    // Confirm MLS state was persisted for `grp_unwritable`, while `inbox --unread` counts e0
    // normally and warns in one line.
    let list_uw = run_hgy(
        &dir_uw,
        &url_uw,
        &u_ks,
        &u_pass,
        &["--json", "group", "list"],
        &[("HGY_HOME", dir_uw_str)],
    )
    .await?;
    assert!(list_uw.status.success());
    let unread_uw = run_hgy(
        &dir_uw,
        &url_uw,
        &u_ks,
        &u_pass,
        &["--json", "inbox", "--unread"],
        &[("HGY_HOME", dir_uw_str)],
    )
    .await?;
    assert!(unread_uw.status.success());
    let unread_uw_err = String::from_utf8_lossy(&unread_uw.stderr);
    assert_eq!(unread_uw_err.lines().count(), 1, "{unread_uw_err}");
    assert!(
        unread_uw_err.contains("group_join_epochs_unsafe"),
        "{unread_uw_err}"
    );
    let unread_uw_v: Value = serde_json::from_slice(&unread_uw.stdout)?;
    assert_eq!(unread_uw_v["total_unread"], 1, "{unread_uw_v}");
    assert_eq!(
        unread_uw_v["groups"][0]["group_id"], grp_unwritable,
        "{unread_uw_v}"
    );

    // 5. A held lock on `.group-join-epochs.json.lock` during `hgy group join` also warns in one
    //    line without failing or stalling the join, leaving MLS state persisted.
    let dir_lk = unread_temp_dir("b2-lk-join")?;
    let dir_lk_str = dir_lk.to_str().ok_or("utf8")?;
    let grp_locked = format_typed_id(IdKind::Channel, 71_305);
    let (gi_lk, keys_lk) = make_signed_group_info(&grp_locked, &peer_id, &peer_dev_id, 4)?;
    let mut cfg_lk = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        ..UnreadMockConfig::default()
    };
    cfg_lk.agent_keys_by_agent.insert(peer_id.clone(), keys_lk);
    cfg_lk.group_info_by_group.insert(grp_locked.clone(), gi_lk);
    let srv_lk = UnreadMockServer::start_http(cfg_lk).await?;
    let url_lk = srv_lk.http_url();
    let (_, _, mut ks_lk) = seed_enrolled_agent(&dir_lk, &url_lk, "b2-wo-pass", "b2_lk")?;
    ks_lk.agent_id = Some(self_agent.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks_lk)?;
    ks_lk.device_id = Some(self_device.clone());
    let (lk_ks, lk_pass) = repin_and_save_keystore(&dir_lk, &mut ks_lk, &url_lk, "b2-wo-pass")?;

    let lock_path = dir_lk.join(".group-join-epochs.json.lock");
    write_private(&lock_path, b"")?;
    let held_lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)?;
    held_lock.lock()?;
    let join_lk = run_hgy(
        &dir_lk,
        &url_lk,
        &lk_ks,
        &lk_pass,
        &["--json", "group", "join", &grp_locked],
        &[("HGY_HOME", dir_lk_str)],
    )
    .await?;
    drop(held_lock);
    assert!(
        join_lk.status.success(),
        "join with contended lock must succeed: {}",
        String::from_utf8_lossy(&join_lk.stderr)
    );
    let join_lk_v: Value = serde_json::from_slice(&join_lk.stdout)?;
    assert_eq!(join_lk_v["mls_epoch"], 5, "{join_lk_v}");
    let stderr_lk = String::from_utf8_lossy(&join_lk.stderr);
    let about_the_epoch = stderr_lk
        .lines()
        .filter(|line| line.contains("could not record first join epoch"));
    assert_eq!(about_the_epoch.count(), 1, "{stderr_lk}");
    assert!(
        !dir_lk.join("group-join-epochs.json").exists(),
        "held lock must prevent partial group-join-epochs.json write"
    );

    srv_lk.shutdown().await;
    srv_uw.shutdown().await;
    let _ = fs::remove_dir_all(&dir_lk);
    let _ = fs::remove_dir_all(&dir_uw);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&unpack_dir);
    Ok(())
}
