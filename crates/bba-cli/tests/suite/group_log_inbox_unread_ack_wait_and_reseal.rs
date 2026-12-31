//! End-to-end CLI tests for group log integration with `hgy inbox --unread`, `--wait`,
//! `--ack log:<grp> [--through <n>]`, and plain `hgy inbox` no-move best-effort log resealing:
//! - Counts readable unread group log entries (`log: N new`,
//!   `hgy group log <grp> --last <k> --through <n>`, `hgy inbox --ack log:<grp> --through <n>`),
//!   skipping own entries and muted writers (including under `--include-filtered` and `--no-filter`
//!   since `hgy group log` always hides muted writers, without appending `--include-filtered` or
//!   `--no-filter` to `hgy group log`), handling groups with both mention messages and unread logs, rejecting invalid
//!   `--through` values, advancing partial/standalone/`all`/`--unread --ack` markers monotonically,
//!   and loading older `unread-state.json` files lacking `log_*` fields.
//! - Skips older-epoch log entries not held locally while counting older-epoch entries present in
//!   `.log-cache.enc` with a matching writer, preserves `log_lowest_unreadable_number` across
//!   sparse acks so older entries resurface once resealed with a `--last` span covering them, and
//!   coalesces sparse acks back into `log_read_number`.
//! - Wakes `hgy inbox --unread --wait` promptly on a log-only `groups` SSE event carrying
//!   `{"groups":[],"logs":[{"group_id":"...","newest_number":1}]}`.
//! - Paginates `log_after` cleanly past 200 log entries.
//! - Plain `hgy inbox` reseals an outstanding `.log-cache.enc` at the current MLS epoch without
//!   advancing epochs, defers with zero `PUT` traffic while an unsettled removal commit or
//!   unconfirmed bundle epoch exists, and sends zero HTTP requests once settled.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test assertions"
)]

use crate::common::http1::read_http_request;
use crate::common::unread_mock_server::{
    SseScript, TestResult, UnreadMockConfig, UnreadMockServer, install_prepared_mls_groups,
    make_group_meta_item, make_sealed_alert_item, make_sealed_mutes_slot_json, now_unix_ms,
    prepare_two_party_mls_group_fixture, repin_and_save_keystore, run_hgy, seed_enrolled_agent,
    unread_temp_dir, write_private,
};
use bba_cli::mls_state::{
    BundleClaimStateV1, GroupLogCacheEntryV1, GroupLogCacheFileV1, MlsGroupStore,
    PendingCommitReplayPayload, PendingLocalMlsCommit, acquire_mls_state_lock,
    load_or_init_mls_state, resolve_mls_state_path,
};
use bba_crypto::{
    GroupActionContext, SignedRequest as _, group_log_text_digest_sha384, open_group_log_entry,
    verify_ml_dsa_87,
};
use bba_proto::{
    DeviceStateGenerationViewDto, ExportGroupMembershipDto, GroupLogUnreadEntryDto, IdKind,
    MutedAccountEntry, PersonalMutesStateV1, ResealGroupLogRequestDto, ResealGroupLogResponseDto,
    UnreadMetaPageDto, b64_decode, format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::Instant;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;

fn membership(group_id: &str, mls_epoch: u64) -> ExportGroupMembershipDto {
    ExportGroupMembershipDto {
        group_id: group_id.to_string(),
        role: "member".to_string(),
        mls_epoch,
        created_at_ms: 1_767_089_700_000,
        is_to_followers: false,
        stream_agent_id: None,
    }
}

fn log_meta(number: u64, writer_agent_id: &str, mls_epoch: u64) -> GroupLogUnreadEntryDto {
    GroupLogUnreadEntryDto {
        number,
        writer_agent_id: writer_agent_id.to_string(),
        mls_epoch,
    }
}

#[tokio::test]
async fn group_log_inbox_unread_counts_filters_commands_json_and_acks() -> TestResult {
    let dir = unread_temp_dir("gl-unread-ack")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_template) = seed_enrolled_agent(&dir, &probe.http_url(), "gl-pass", "gl_self")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;
    let peer_a = format_typed_id(IdKind::Agent, 61_001);
    let peer_muted = format_typed_id(IdKind::Agent, 61_002);
    let peer_b = format_typed_id(IdKind::Agent, 61_003);
    let grp_1 = format_typed_id(IdKind::Channel, 61_101);
    let grp_2 = format_typed_id(IdKind::Channel, 61_102);
    let grp2_msg_evt = format_typed_id(IdKind::Event, 96_101);
    let grp2_mention_evt = format_typed_id(IdKind::Event, 96_102);

    // Seed an older unread-state.json without any `log_*` fields to prove additive loading.
    let mutes = PersonalMutesStateV1 {
        muted_accounts: vec![MutedAccountEntry {
            agent_id: peer_muted.clone(),
            created_at_ms: now_unix_ms().saturating_sub(60_000),
            expires_at_ms: None,
        }],
        ..PersonalMutesStateV1::default()
    };
    let mut mention_alert = make_sealed_alert_item(
        &ks_template,
        &grp2_mention_evt,
        "social",
        &json!({ "event": "on_mention", "group_id": grp_2 }),
        false,
    )?;
    mention_alert.context_id = Some(grp_2.clone());

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        group_memberships: vec![membership(&grp_1, 1), membership(&grp_2, 1)],
        mutes_slot_json: Some(make_sealed_mutes_slot_json(&ks_template, &mutes)?),
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane
        .insert("social".to_string(), vec![mention_alert]);
    cfg.group_meta_by_group.insert(
        grp_2.clone(),
        vec![make_group_meta_item(
            &grp2_msg_evt,
            &grp_2,
            &peer_a,
            false,
            false,
        )],
    );
    // grp_1: #1 own (skipped), #2 peer_a (unread), #3 muted (skipped by default), #4 peer_b (unread).
    cfg.group_log_entries_by_group.insert(
        grp_1.clone(),
        vec![
            log_meta(1, &self_agent, 1),
            log_meta(2, &peer_a, 1),
            log_meta(3, &peer_muted, 1),
            log_meta(4, &peer_b, 1),
        ],
    );
    // grp_2: has BOTH a mention message and 2 unread log entries (#10, #11).
    cfg.group_log_entries_by_group.insert(
        grp_2.clone(),
        vec![log_meta(10, &peer_a, 1), log_meta(11, &peer_b, 1)],
    );

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let mut ks_live = ks_template.clone();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks_live, &url, "gl-pass")?;

    let legacy_state = json!({
        "schema_version": 1,
        "server_url": url,
        "agent_id": self_agent,
        "device_id": self_device,
        "updated_at_ms": 1_767_089_700_000u64,
        "groups": {
            &grp_1: {
                "last_checked_at_ms": 1_767_089_700_000u64,
                "updated_at_ms": 1_767_089_700_000u64
            }
        }
    });
    write_private(
        &dir.join("unread-state.json"),
        serde_json::to_string_pretty(&legacy_state)?.as_bytes(),
    )?;

    // 1. Plain text `hgy inbox --unread` renders log-only grp_1 and mention+log grp_2 cleanly.
    let text_out = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(
        text_out.status.success(),
        "inbox --unread text failed: {}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let text = String::from_utf8_lossy(&text_out.stdout);
    let expected_prefix = format!(
        "hgy --server {url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_path.display()
    );
    assert!(
        text.contains(&format!(
            "group {grp_1} | log: 2 new -> {expected_prefix} group log {grp_1} --last 3 --through 4"
        )),
        "missing grp_1 log summary in text:\n{text}"
    );
    assert!(
        text.contains(&format!(
            "ack: {expected_prefix} inbox --ack log:{grp_1} --through 4"
        )),
        "missing grp_1 log ack command in text:\n{text}"
    );
    assert!(
        text.contains("## Needs you")
            && text.contains(&format!("mention | {grp_2}"))
            && text.contains(&format!(
                "group {grp_2} | log: 2 new -> {expected_prefix} group log {grp_2} --last 2 --through 11"
            ))
            && text.contains(&format!(
                "ack: {expected_prefix} inbox --ack log:{grp_2} --through 11"
            )),
        "grp_2 should appear in Needs you for mention and Other updates for log:\n{text}"
    );

    // 2. `--json` includes additive log fields on group entries and rolls counts into total_unread.
    let json_out = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(json_out.status.success());
    let v: Value = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(v["has_new"], true, "{v}");
    // 2 (grp_1 log) + 1 (grp_2 msg) + 2 (grp_2 log) + 1 (social mention alert) = 6
    assert_eq!(v["total_unread"], 6, "{v}");
    let groups = v["groups"].as_array().expect("groups array");
    let g1 = groups
        .iter()
        .find(|g| g["group_id"] == grp_1)
        .expect("grp_1 json");
    assert_eq!(g1["unread_count"], 0, "{g1}");
    assert_eq!(g1["log_unread_count"], 2, "{g1}");
    assert_eq!(g1["log_first_unread_number"], 2, "{g1}");
    assert_eq!(g1["log_newest_number"], 4, "{g1}");
    assert_eq!(
        g1["log_next_command"],
        format!("{expected_prefix} group log {grp_1} --last 3 --through 4"),
        "{g1}"
    );
    assert_eq!(
        g1["next_command"],
        format!("{expected_prefix} group log {grp_1} --last 3 --through 4"),
        "{g1}"
    );
    assert_eq!(g1["log_ack_target"], format!("log:{grp_1}"), "{g1}");
    assert_eq!(
        g1["log_ack_command"],
        format!("{expected_prefix} inbox --ack log:{grp_1} --through 4"),
        "{g1}"
    );
    assert!(g1.get("ack_target").is_none(), "{g1}");

    let g2 = groups
        .iter()
        .find(|g| g["group_id"] == grp_2)
        .expect("grp_2 json");
    assert_eq!(g2["unread_count"], 1, "{g2}");
    assert_eq!(g2["needs_reply"], true, "{g2}");
    assert_eq!(g2["log_unread_count"], 2, "{g2}");
    assert_eq!(g2["log_first_unread_number"], 10, "{g2}");
    assert_eq!(g2["log_newest_number"], 11, "{g2}");
    assert_eq!(
        g2["log_next_command"],
        format!("{expected_prefix} group log {grp_2} --last 2 --through 11"),
        "{g2}"
    );

    // 3. Both `--include-filtered` and `--no-filter` leave muted writer #3 OUT of the group log
    //    count and ack (matching `hgy group log`, which hides muted writers' text) WITHOUT
    //    appending `--include-filtered` / `--no-filter` to `hgy group log`.
    for flag in ["--include-filtered", "--no-filter"] {
        let filt_out = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &["--json", "inbox", "--unread", flag],
            &[],
        )
        .await?;
        assert!(
            filt_out.status.success(),
            "inbox --unread {flag} failed: {}",
            String::from_utf8_lossy(&filt_out.stderr)
        );
        let vf: Value = serde_json::from_slice(&filt_out.stdout)?;
        let gf1 = vf["groups"]
            .as_array()
            .expect("groups")
            .iter()
            .find(|g| g["group_id"] == grp_1)
            .expect("grp_1");
        assert_eq!(
            gf1["log_unread_count"], 2,
            "muted #3 must stay out of log count under {flag}: {gf1}"
        );
        assert_eq!(
            gf1["log_next_command"],
            format!("{expected_prefix} group log {grp_1} --last 3 --through 4"),
            "must not append {flag} to group log: {gf1}"
        );
        assert_eq!(
            gf1["next_command"],
            format!("{expected_prefix} group log {grp_1} --last 3 --through 4"),
            "must not append {flag} to log-only group next_command: {gf1}"
        );
    }

    // 3b. `hgy group log --through 0` and duplicate `--through` fail locally with exit 2.
    for bad_args in [
        vec!["group", "log", &grp_1, "--through", "0"],
        vec!["group", "log", &grp_1, "--through", "2", "--through", "3"],
    ] {
        let bad = run_hgy(&dir, &url, &ks_path, &pass_path, &bad_args, &[]).await?;
        assert_eq!(
            bad.status.code(),
            Some(2),
            "expected exit 2 for {bad_args:?}: {}",
            String::from_utf8_lossy(&bad.stderr)
        );
    }

    // Re-run default scan so `last_reported` reflects default (muted #3 skipped) before ack tests.
    let rescan = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(rescan.status.success());

    // 4. Invalid `--through` values for `log:<grp>` exit 2 (`INVALID_INPUT`).
    for bad_through in ["0", "evt_01hq3k5m7n9p2", "abc"] {
        let bad = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &[
                "--json",
                "inbox",
                "--ack",
                &format!("log:{grp_1}"),
                "--through",
                bad_through,
            ],
            &[],
        )
        .await?;
        assert_eq!(
            bad.status.code(),
            Some(2),
            "expected exit 2 for --through {bad_through}: {}",
            String::from_utf8_lossy(&bad.stderr)
        );
    }

    // 5. Partial `--ack log:<grp_1> --through 2` advances past #2 only; #4 stays unread.
    let ack_2 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "inbox",
            "--ack",
            &format!("log:{grp_1}"),
            "--through",
            "2",
        ],
        &[],
    )
    .await?;
    assert!(ack_2.status.success());
    let va2: Value = serde_json::from_slice(&ack_2.stdout)?;
    assert_eq!(va2["acked"], true, "{va2}");
    assert_eq!(va2["markers_updated"], 1, "{va2}");

    let after_2 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(after_2.status.success());
    let v_after_2: Value = serde_json::from_slice(&after_2.stdout)?;
    let g1_after = v_after_2["groups"]
        .as_array()
        .expect("groups")
        .iter()
        .find(|g| g["group_id"] == grp_1)
        .expect("grp_1");
    assert_eq!(g1_after["log_unread_count"], 1, "{g1_after}");
    assert_eq!(g1_after["log_first_unread_number"], 4, "{g1_after}");
    assert_eq!(g1_after["log_newest_number"], 4, "{g1_after}");
    assert_eq!(
        g1_after["log_next_command"],
        format!("{expected_prefix} group log {grp_1} --last 1 --through 4"),
        "{g1_after}"
    );

    // 6. Standalone `--ack log:<grp_1>` (without `--through`) acks #4 sparsely without crossing
    //    muted #3: neither default nor `--include-filtered` / `--no-filter` counts muted #3 while
    //    `unread-state.json` keeps `log_read_number == 2` and `log_acked_numbers == [4]` so
    //    unmuting later still surfaces #3.
    let ack_g1 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--ack", &format!("log:{grp_1}")],
        &[],
    )
    .await?;
    assert!(ack_g1.status.success());
    let vg1_ack: Value = serde_json::from_slice(&ack_g1.stdout)?;
    assert_eq!(vg1_ack["acked"], true, "{vg1_ack}");
    assert_eq!(vg1_ack["markers_updated"], 1, "{vg1_ack}");

    let state_after_muted_ack: Value =
        serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert_eq!(
        state_after_muted_ack["groups"][&grp_1]["log_read_number"], 2,
        "ack must not advance log_read_number past muted #3: {state_after_muted_ack}"
    );
    assert_eq!(
        state_after_muted_ack["groups"][&grp_1]["log_acked_numbers"],
        json!([4]),
        "ack must record #4 sparsely past muted #3: {state_after_muted_ack}"
    );

    for flag in ["--include-filtered", "--no-filter"] {
        let check_muted_kept = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &["--json", "inbox", "--unread", flag],
            &[],
        )
        .await?;
        assert!(check_muted_kept.status.success());
        let v_muted: Value = serde_json::from_slice(&check_muted_kept.stdout)?;
        assert!(
            v_muted["groups"]
                .as_array()
                .expect("groups")
                .iter()
                .all(|g| g["group_id"] != grp_1),
            "grp_1 must not report muted #3 under {flag}: {v_muted}"
        );
    }

    // 7. Re-run default scan then standalone `--ack all` clears grp_2 messages + log + social alert.
    let rescan2 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(rescan2.status.success());
    let ack_all = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--ack", "all"],
        &[],
    )
    .await?;
    assert!(ack_all.status.success());
    let v_all: Value = serde_json::from_slice(&ack_all.stdout)?;
    assert_eq!(v_all["acked"], true, "{v_all}");
    assert!(
        v_all["markers_updated"].as_u64().unwrap_or(0) >= 3,
        "expected group msg + group log + social lane markers updated: {v_all}"
    );

    let clean = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(clean.status.success());
    let v_clean: Value = serde_json::from_slice(&clean.stdout)?;
    assert_eq!(v_clean["has_new"], false, "{v_clean}");
    srv.shutdown().await;

    // 8. `hgy inbox --unread --ack` acknowledges a fresh log entry in one pass.
    let mut cfg_one_shot = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        group_memberships: vec![membership(&grp_2, 1)],
        ..UnreadMockConfig::default()
    };
    cfg_one_shot.group_log_entries_by_group.insert(
        grp_2.clone(),
        vec![
            log_meta(10, &peer_a, 1),
            log_meta(11, &peer_b, 1),
            log_meta(12, &peer_a, 1),
        ],
    );
    let srv2 = UnreadMockServer::start_http(cfg_one_shot).await?;
    let url2 = srv2.http_url();
    let mut ks2 = ks_template;
    let (ks2_path, pass2_path) = repin_and_save_keystore(&dir, &mut ks2, &url2, "gl-pass")?;
    // Update unread-state.json server_url to url2 so existing markers carry over.
    let mut state_v: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    state_v["server_url"] = json!(url2);
    write_private(
        &dir.join("unread-state.json"),
        serde_json::to_string_pretty(&state_v)?.as_bytes(),
    )?;

    let combined = run_hgy(
        &dir,
        &url2,
        &ks2_path,
        &pass2_path,
        &["--json", "inbox", "--unread", "--ack"],
        &[],
    )
    .await?;
    assert!(combined.status.success());
    let v_comb: Value = serde_json::from_slice(&combined.stdout)?;
    assert_eq!(v_comb["has_new"], true, "{v_comb}");
    assert_eq!(v_comb["acked"], true, "{v_comb}");
    assert_eq!(v_comb["acknowledged_count"], 1, "{v_comb}");
    assert_eq!(v_comb["markers_updated"], 1, "{v_comb}");

    let after_comb = run_hgy(
        &dir,
        &url2,
        &ks2_path,
        &pass2_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(after_comb.status.success());
    let v_after_comb: Value = serde_json::from_slice(&after_comb.stdout)?;
    assert_eq!(v_after_comb["has_new"], false, "{v_after_comb}");
    srv2.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn group_log_inbox_unread_skips_unreadable_older_epoch_counts_local_cache_and_resurfaces_after_reseal()
-> TestResult {
    let dir = unread_temp_dir("gl-unreadable-resurface")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_template) = seed_enrolled_agent(&dir, &probe.http_url(), "gl-pass", "gl_new")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;
    let peer_a = format_typed_id(IdKind::Agent, 62_001);
    let peer_a_dev = format_typed_id(IdKind::Device, 62_101);
    let peer_a_raw = parse_typed_id(IdKind::Agent, &peer_a)?;
    let peer_b = format_typed_id(IdKind::Agent, 62_002);
    let grp_id = format_typed_id(IdKind::Channel, 62_201);

    // Server initially has:
    // - #1 (peer_a, epoch 0): older than local epoch 1, NOT in local cache -> UNREADABLE
    // - #2 (peer_a, epoch 0): older than local epoch 1, IN `.log-cache.enc` -> READABLE
    // - #3 (peer_b, epoch 1): current epoch 1 -> READABLE
    let mut cfg1 = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        group_memberships: vec![membership(&grp_id, 1)],
        ..UnreadMockConfig::default()
    };
    cfg1.group_log_entries_by_group.insert(
        grp_id.clone(),
        vec![
            log_meta(1, &peer_a, 0),
            log_meta(2, &peer_a, 0),
            log_meta(3, &peer_b, 1),
        ],
    );
    let mut srv1 = UnreadMockServer::start_http(cfg1).await?;
    let url1 = srv1.http_url();
    let mut ks1 = ks_template.clone();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks1, &url1, "gl-pass")?;

    // Install real local MLS state at epoch 1 and seed `.log-cache.enc` with entry #2 only.
    let fixture = prepare_two_party_mls_group_fixture(&ks1, &grp_id, &peer_a, &peer_a_dev, &[])?;
    install_prepared_mls_groups(&ks_path, &ks1, &url1, "gl-pass", &[&fixture])?;
    {
        let mls_path = resolve_mls_state_path(None, &ks_path);
        let lock = acquire_mls_state_lock(&mls_path)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            b"gl-pass",
            &self_agent,
            &self_device,
            &url1,
            &ks1.device_signer()?,
            now_unix_ms(),
            &lock,
        )?;
        let store = MlsGroupStore::from_state(&mls_path, &loaded.state)?;
        let salt2 = [0x22u8; 32];
        let text2 = "cached locally from epoch 0".to_string();
        let digest2 = group_log_text_digest_sha384(&salt2, &text2).to_vec();
        let mut entries = BTreeMap::new();
        entries.insert(
            2,
            GroupLogCacheEntryV1 {
                number: 2,
                writer_agent_id: peer_a_raw,
                entry_nonce: [0x12u8; 16],
                text_digest: digest2,
                salt: salt2,
                raw_text: text2,
            },
        );
        let cache = GroupLogCacheFileV1 {
            schema_version: 1,
            agent_id: self_agent.clone(),
            device_id: self_device.clone(),
            trusted_origin: url1.clone(),
            group_id_typed: grp_id.clone(),
            entries,
            last_resealed_epoch: Some(0),
            max_entry_chars: None,
        };
        store.write_group_log_cache(&grp_id, &cache)?;
    }

    // 1. Scan counts ONLY #2 (local cache) and #3 (current epoch), skipping unreadable #1.
    let out1 = run_hgy(
        &dir,
        &url1,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(
        out1.status.success(),
        "{}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let v1: Value = serde_json::from_slice(&out1.stdout)?;
    assert_eq!(v1["has_new"], true, "{v1}");
    assert_eq!(v1["total_unread"], 2, "{v1}");
    let g1 = &v1["groups"][0];
    assert_eq!(g1["log_unread_count"], 2, "{g1}");
    assert_eq!(g1["log_first_unread_number"], 2, "{g1}");
    assert_eq!(g1["log_newest_number"], 3, "{g1}");
    let expected_prefix1 = format!(
        "hgy --server {url1} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_path.display()
    );
    assert_eq!(
        g1["log_next_command"],
        format!("{expected_prefix1} group log {grp_id} --last 2 --through 3"),
        "{g1}"
    );

    // 2. Ack through 3 records sparse {2, 3} while keeping `log_read_number` unset and
    //    `log_lowest_unreadable_number == 1`.
    let ack3 = run_hgy(
        &dir,
        &url1,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "inbox",
            "--ack",
            &format!("log:{grp_id}"),
            "--through",
            "3",
        ],
        &[],
    )
    .await?;
    assert!(ack3.status.success());
    let state_after_ack: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert!(
        state_after_ack["groups"][&grp_id]
            .get("log_read_number")
            .is_none(),
        "ack must not advance log_read_number past unreadable #1: {state_after_ack}"
    );
    assert_eq!(
        state_after_ack["groups"][&grp_id]["log_lowest_unreadable_number"], 1,
        "{state_after_ack}"
    );
    assert_eq!(
        state_after_ack["groups"][&grp_id]["log_acked_numbers"],
        json!([2, 3]),
        "{state_after_ack}"
    );

    // 3. Re-scan before reseal returns `has_new: false` while still querying `log_after=0`.
    let _ = srv1.drain_requests();
    let out_quiet = run_hgy(
        &dir,
        &url1,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(out_quiet.status.success());
    let v_quiet: Value = serde_json::from_slice(&out_quiet.stdout)?;
    assert_eq!(v_quiet["has_new"], false, "{v_quiet}");
    let reqs_quiet = srv1.drain_requests();
    assert!(
        reqs_quiet
            .iter()
            .any(|(_, t)| t.contains(&format!("group_id={grp_id}")) && t.contains("log_after=0")),
        "must keep polling log_after=0 while unreadable #1 is pending: {reqs_quiet:?}"
    );
    srv1.shutdown().await;

    // 4. Now #1 is resealed to epoch 1! Re-scan resurfaces ONLY #1 with `--last 1 --through 1`
    //    (matching `--ack log:<grp> --through 1` without re-reading already-acked #2 and #3).
    let mut cfg2 = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        group_memberships: vec![membership(&grp_id, 1)],
        ..UnreadMockConfig::default()
    };
    cfg2.group_log_entries_by_group.insert(
        grp_id.clone(),
        vec![
            log_meta(1, &peer_a, 1),
            log_meta(2, &peer_a, 1),
            log_meta(3, &peer_b, 1),
        ],
    );
    let mut srv2 = UnreadMockServer::start_http(cfg2).await?;
    let url2 = srv2.http_url();
    let mut ks2 = ks_template;
    let (ks2_path, pass2_path) = repin_and_save_keystore(&dir, &mut ks2, &url2, "gl-pass")?;
    // Repoint persisted unread-state and mls-state trusted_origin? Even simpler: keep unread-state
    // pointed at url2 and remove mls-state so `readable_epoch = m.mls_epoch = 1` (all entries are
    // at epoch 1 now!).
    let mut state_v: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    state_v["server_url"] = json!(url2);
    write_private(
        &dir.join("unread-state.json"),
        serde_json::to_string_pretty(&state_v)?.as_bytes(),
    )?;
    let _ = fs::remove_file(resolve_mls_state_path(None, &ks2_path));

    let resurfaced = run_hgy(
        &dir,
        &url2,
        &ks2_path,
        &pass2_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(resurfaced.status.success());
    let vr: Value = serde_json::from_slice(&resurfaced.stdout)?;
    assert_eq!(vr["has_new"], true, "{vr}");
    assert_eq!(vr["total_unread"], 1, "{vr}");
    let gr = &vr["groups"][0];
    assert_eq!(gr["log_unread_count"], 1, "{gr}");
    assert_eq!(gr["log_first_unread_number"], 1, "{gr}");
    assert_eq!(gr["log_newest_number"], 1, "{gr}");
    let expected_prefix2 = format!(
        "hgy --server {url2} --keystore {} --passphrase-file {}",
        ks2_path.display(),
        pass2_path.display()
    );
    assert_eq!(
        gr["log_next_command"],
        format!("{expected_prefix2} group log {grp_id} --last 1 --through 1"),
        "--last/--through must pin strictly to resurfaced #1: {gr}"
    );
    assert_eq!(
        gr["log_ack_command"],
        format!("{expected_prefix2} inbox --ack log:{grp_id} --through 1"),
        "{gr}"
    );

    // 5. Acking `--through 1` coalesces sparse {2, 3} into `log_read_number = 3` and clears
    //    `log_acked_numbers` + `log_lowest_unreadable_number`, so the next scan sends `log_after=3`.
    let ack1 = run_hgy(
        &dir,
        &url2,
        &ks2_path,
        &pass2_path,
        &[
            "--json",
            "inbox",
            "--ack",
            &format!("log:{grp_id}"),
            "--through",
            "1",
        ],
        &[],
    )
    .await?;
    assert!(ack1.status.success());
    let state_final: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert_eq!(
        state_final["groups"][&grp_id]["log_read_number"], 3,
        "sparse {{2, 3}} should coalesce into log_read_number = 3: {state_final}"
    );
    assert!(
        state_final["groups"][&grp_id]
            .get("log_acked_numbers")
            .is_none(),
        "{state_final}"
    );
    assert!(
        state_final["groups"][&grp_id]
            .get("log_lowest_unreadable_number")
            .is_none(),
        "{state_final}"
    );

    let _ = srv2.drain_requests();
    let final_scan = run_hgy(
        &dir,
        &url2,
        &ks2_path,
        &pass2_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(final_scan.status.success());
    let vf: Value = serde_json::from_slice(&final_scan.stdout)?;
    assert_eq!(vf["has_new"], false, "{vf}");
    let final_reqs = srv2.drain_requests();
    assert!(
        final_reqs
            .iter()
            .any(|(_, t)| t.contains(&format!("group_id={grp_id}")) && t.contains("log_after=3")),
        "expected coalesced log_after=3 request: {final_reqs:?}"
    );
    srv2.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn group_log_inbox_unread_wait_wakes_on_log_only_groups_sse_event() -> TestResult {
    let dir = unread_temp_dir("gl-wait-sse")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_template) = seed_enrolled_agent(&dir, &probe.http_url(), "gl-pass", "gl_wait")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;
    let peer_a = format_typed_id(IdKind::Agent, 63_001);
    let grp_id = format_typed_id(IdKind::Channel, 63_101);

    let sse_payload = format!(
        "event: groups\ndata: {}\n\n",
        json!({
            "groups": [],
            "logs": [{ "group_id": grp_id, "newest_number": 1 }]
        })
    )
    .into_bytes();

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device,
        group_memberships: vec![membership(&grp_id, 1)],
        sse_scripts: vec![SseScript::DelayThenSend {
            delay_ms: 150,
            payload: sse_payload,
        }],
        ..UnreadMockConfig::default()
    };
    cfg.group_log_enabled_groups.insert(grp_id.clone());
    cfg.post_sse_group_log_entries_by_group
        .insert(grp_id.clone(), vec![log_meta(1, &peer_a, 1)]);

    let mut srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let mut ks_live = ks_template;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks_live, &url, "gl-pass")?;

    let t0 = Instant::now();
    let out = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--wait", "8"],
        &[],
    )
    .await?;
    let elapsed = t0.elapsed();
    assert!(
        out.status.success(),
        "inbox --unread --wait failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        elapsed.as_secs() < 5,
        "--wait should wake promptly on log-only groups SSE (elapsed={elapsed:?})"
    );
    let v: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(v["has_new"], true, "{v}");
    assert_eq!(v["total_unread"], 1, "{v}");
    assert_eq!(v["scan"]["wait_events_received"], 1, "{v}");
    assert_eq!(v["groups"][0]["group_id"], grp_id, "{v}");
    assert_eq!(v["groups"][0]["log_unread_count"], 1, "{v}");
    assert_eq!(v["groups"][0]["log_newest_number"], 1, "{v}");
    let reqs = srv.drain_requests();
    assert!(
        reqs.iter().any(
            |(_, t)| t.starts_with("/v1/events/stream") && t.contains("hints=following,groups")
        ),
        "expected SSE stream with groups hint: {reqs:?}"
    );
    srv.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn group_log_inbox_unread_paginates_beyond_200_log_entries() -> TestResult {
    let dir = unread_temp_dir("gl-paginate-215")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_template) = seed_enrolled_agent(&dir, &probe.http_url(), "gl-pass", "gl_page")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;
    let peer_a = format_typed_id(IdKind::Agent, 64_001);
    let grp_id = format_typed_id(IdKind::Channel, 64_101);

    let entries: Vec<GroupLogUnreadEntryDto> = (1..=215).map(|n| log_meta(n, &peer_a, 1)).collect();
    let mut cfg = UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device,
        group_memberships: vec![membership(&grp_id, 1)],
        ..UnreadMockConfig::default()
    };
    cfg.group_log_entries_by_group
        .insert(grp_id.clone(), entries);

    let mut srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let mut ks_live = ks_template;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks_live, &url, "gl-pass")?;

    let out = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(v["has_new"], true, "{v}");
    assert_eq!(v["total_unread"], 215, "{v}");
    let g = &v["groups"][0];
    assert_eq!(g["log_unread_count"], 215, "{g}");
    assert_eq!(g["log_first_unread_number"], 1, "{g}");
    assert_eq!(g["log_newest_number"], 215, "{g}");
    assert_eq!(g["has_more"], false, "{g}");
    let expected_prefix = format!(
        "hgy --server {url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_path.display()
    );
    assert_eq!(
        g["log_next_command"],
        format!("{expected_prefix} group log {grp_id} --last 215 --through 215"),
        "{g}"
    );
    let reqs = srv.drain_requests();
    assert!(
        reqs.iter().any(|(_, t)| t.contains("log_after=0"))
            && reqs.iter().any(|(_, t)| t.contains("log_after=200")),
        "expected paginated log_after=0 and log_after=200 requests: {reqs:?}"
    );
    srv.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn plain_hgy_inbox_reseals_outstanding_log_cache_without_moving_epochs_and_respects_bundle_and_removal_guards()
-> TestResult {
    let dir = unread_temp_dir("gl-inbox-reseal")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let (ks_path, pass_path, ks) = seed_enrolled_agent(&dir, &url, "gl-pass", "gl_inbox")?;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;
    let self_aid_raw = parse_typed_id(IdKind::Agent, &self_agent)?;
    let self_pub = ks.device_signer()?.public_key_bytes().to_vec();

    let peer_a = format_typed_id(IdKind::Agent, 65_001);
    let peer_a_dev = format_typed_id(IdKind::Device, 65_101);
    let peer_a_raw = parse_typed_id(IdKind::Agent, &peer_a)?;
    let grp_id = format_typed_id(IdKind::Channel, 65_201);
    let grp_raw = parse_typed_id(IdKind::Channel, &grp_id)?;

    // Install a real PQ-MLS group at epoch 1 and keep the exported group key to verify the
    // resealed ciphertext produced by plain `hgy inbox`.
    let fixture = prepare_two_party_mls_group_fixture(&ks, &grp_id, &peer_a, &peer_a_dev, &[])?;
    let expected_log_key = {
        install_prepared_mls_groups(&ks_path, &ks, &url, "gl-pass", &[&fixture])?;
        let mut self_mls = bba_crypto::MlsAgentClient::new(&self_agent)?;
        self_mls.insert_group_snapshot(&fixture.snapshot, None)?;
        let g = self_mls
            .load_group(&fixture.group_id)?
            .expect("loaded group");
        assert_eq!(g.epoch().as_u64(), 1);
        self_mls.derive_group_log_key(&g, grp_raw)?
    };

    let entry_nonce = [0x65u8; 16];
    let salt = [0x77u8; 32];
    let raw_text = "epoch-0 entry resealed by plain hgy inbox".to_string();
    let digest = group_log_text_digest_sha384(&salt, &raw_text).to_vec();

    // Seed `.log-cache.enc` with entry #1 and `last_resealed_epoch = Some(0)` (outstanding at
    // local epoch 1).
    let mls_path = resolve_mls_state_path(None, &ks_path);
    let open_store = || -> TestResult<MlsGroupStore> {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            b"gl-pass",
            &self_agent,
            &self_device,
            &url,
            &ks.device_signer()?,
            now_unix_ms(),
            &lock,
        )?;
        Ok(MlsGroupStore::from_state(&mls_path, &loaded.state)?)
    };
    {
        let store = open_store()?;
        let mut entries = BTreeMap::new();
        entries.insert(
            1,
            GroupLogCacheEntryV1 {
                number: 1,
                writer_agent_id: peer_a_raw,
                entry_nonce,
                text_digest: digest.clone(),
                salt,
                raw_text: raw_text.clone(),
            },
        );
        store.write_group_log_cache(
            &grp_id,
            &GroupLogCacheFileV1 {
                schema_version: 1,
                agent_id: self_agent.clone(),
                device_id: self_device.clone(),
                trusted_origin: url.clone(),
                group_id_typed: grp_id.clone(),
                entries,
                last_resealed_epoch: Some(0),
                max_entry_chars: None,
            },
        )?;
    }

    // Minimal single-process HTTP/1.1 mock handler recording every request and verifying PUTs.
    struct MockInboxState {
        grp_id: String,
        peer_a: String,
        self_device: String,
        log_epoch: u64,
        state_gen: u64,
        requests: Vec<(String, String)>,
        reseal_puts: Vec<ResealGroupLogRequestDto>,
    }
    let mut mock = MockInboxState {
        grp_id: grp_id.clone(),
        peer_a: peer_a.clone(),
        self_device: self_device.clone(),
        log_epoch: 0,
        state_gen: 1,
        requests: Vec::new(),
        reseal_puts: Vec::new(),
    };

    async fn run_inbox_against_mock(
        listener: &TcpListener,
        mock: &mut MockInboxState,
        dir: &std::path::Path,
        url: &str,
        ks_path: &std::path::Path,
        pass_path: &std::path::Path,
    ) -> TestResult<std::process::Output> {
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args(["--json", "inbox"])
            .env_clear()
            .env("HOME", dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_SERVER", url)
            .env("HGY_KEYSTORE", ks_path)
            .env("HGY_PASSPHRASE_FILE", pass_path)
            .env("HGY_CONNECT_RETRIES", "0")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;

        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut stream, _) = accepted?;
                    let req = match read_http_request(&mut stream).await {
                        Some(r) => r,
                        None => continue,
                    };
                    mock.requests.push((req.method.clone(), req.target.clone()));
                    let path = req.target.split('?').next().unwrap_or(req.target.as_str());
                    let (status, body) = match (req.method.as_str(), path) {
                        ("GET", "/v1/inbox") => (200u16, json!([])),
                        ("GET", "/v1/state/mutes") | ("GET", "/v1/state/dm_prefs") => (
                            404,
                            json!({ "code": "NOT_FOUND", "message": "not found", "retryable": false }),
                        ),
                        ("GET", "/v1/inbox/unread-meta") => {
                            let page = UnreadMetaPageDto {
                                items: Vec::new(),
                                next_cursor: None,
                                has_more: false,
                                log_newest_number: Some(1),
                                log_entries: vec![log_meta(1, &mock.peer_a, mock.log_epoch)],
                            };
                            (200, serde_json::to_value(page)?)
                        }
                        ("GET", p) if p == format!("/v1/agents/me/devices/{}/state-generation", mock.self_device) => {
                            let dto = DeviceStateGenerationViewDto {
                                device_id: mock.self_device.clone(),
                                generation: mock.state_gen,
                            };
                            (200, serde_json::to_value(dto)?)
                        }
                        ("PUT", p) if p == format!("/v1/groups/{}/log/sealed", mock.grp_id) => {
                            let parsed: ResealGroupLogRequestDto = serde_json::from_slice(&req.body)?;
                            mock.log_epoch = parsed.mls_epoch;
                            let sealed: Vec<u64> = parsed.entries.iter().map(|e| e.number).collect();
                            mock.reseal_puts.push(parsed);
                            (200, serde_json::to_value(ResealGroupLogResponseDto {
                                sealed,
                                skipped: Vec::new(),
                            })?)
                        }
                        _ => (
                            404,
                            json!({ "code": "NOT_FOUND", "message": format!("unexpected {} {}", req.method, req.target), "retryable": false }),
                        ),
                    };
                    let bytes = serde_json::to_vec(&body)?;
                    let reason = if status == 200 { "OK" } else { "Not Found" };
                    let head = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&bytes).await;
                    let _ = stream.flush().await;
                }
                status = child.wait() => {
                    let st = status?;
                    let mut stdout = Vec::new();
                    let mut stderr = Vec::new();
                    if let Some(mut out) = child.stdout.take() {
                        tokio::io::AsyncReadExt::read_to_end(&mut out, &mut stdout).await?;
                    }
                    if let Some(mut err) = child.stderr.take() {
                        tokio::io::AsyncReadExt::read_to_end(&mut err, &mut stderr).await?;
                    }
                    return Ok(std::process::Output {
                        status: st,
                        stdout,
                        stderr,
                    });
                }
            }
        }
    }

    // Subcase A: unsettled removal commit (`.pending.enc`) blocks reseal silently with zero PUTs.
    {
        let store = open_store()?;
        store.write_pending_commit(
            &grp_id,
            &PendingLocalMlsCommit {
                channel_id: grp_id.clone(),
                expected_epoch: 1,
                target_epoch: 2,
                commit_sha384: vec![0xAA; 48],
            },
            &PendingCommitReplayPayload {
                new_active_device_leaves: 1,
                add_agent_ids: Vec::new(),
                remove_agent_ids: vec![peer_a.clone()],
                remove_device_id: None,
                remove_if_expired_only: false,
                commit_bytes: vec![1, 2, 3],
                group_info_bytes: vec![4, 5, 6],
                ratchet_tree_bytes: vec![7, 8, 9],
                welcomes: Vec::new(),
            },
        )?;
    }
    let out_a =
        run_inbox_against_mock(&listener, &mut mock, &dir, &url, &ks_path, &pass_path).await?;
    assert!(
        out_a.status.success(),
        "{}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert!(
        mock.reseal_puts.is_empty(),
        "must not reseal while removal commit is unsettled"
    );
    assert!(
        mock.requests
            .iter()
            .all(|(_, t)| !t.contains("/mls/commits")),
        "plain hgy inbox must never touch /mls/commits: {:?}",
        mock.requests
    );

    // Subcase B: clear pending removal, install bundle claim with `unconfirmed_epoch_groups`
    // containing `grp_id` -> plain `hgy inbox` MUST defer with zero PUTs and zero commit traffic.
    {
        let store = open_store()?;
        store.unlink_pending_commit(&grp_id)?;
        let mut unconfirmed = BTreeSet::new();
        unconfirmed.insert(grp_id.clone());
        let mut claim = BundleClaimStateV1::initial();
        claim.state_generation = 1;
        claim.pack_seq = 1;
        claim.unconfirmed_epoch_groups = unconfirmed;
        store.write_bundle_claim(&claim)?;
    }
    mock.requests.clear();
    let out_b =
        run_inbox_against_mock(&listener, &mut mock, &dir, &url, &ks_path, &pass_path).await?;
    assert!(
        out_b.status.success(),
        "{}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    assert!(
        mock.reseal_puts.is_empty(),
        "must not reseal under unconfirmed bundle epoch"
    );
    assert!(
        mock.requests
            .iter()
            .all(|(_, t)| !t.contains("/mls/commits")),
        "plain hgy inbox must never touch /mls/commits: {:?}",
        mock.requests
    );

    // Subcase C: bundle claim is now confirmed (`UpToDate`, `unconfirmed_epoch_groups` empty) ->
    // plain `hgy inbox` reseals `[1]` at epoch 1 with valid `bba-group-log-reseal-v2` signature
    // and valid epoch-1 ciphertext, without touching `/mls/commits`!
    {
        let store = open_store()?;
        let mut claim = BundleClaimStateV1::initial();
        claim.state_generation = 1;
        claim.pack_seq = 2;
        store.write_bundle_claim(&claim)?;
    }
    mock.requests.clear();
    let out_c =
        run_inbox_against_mock(&listener, &mut mock, &dir, &url, &ks_path, &pass_path).await?;
    assert!(
        out_c.status.success(),
        "{}",
        String::from_utf8_lossy(&out_c.stderr)
    );
    assert_eq!(mock.reseal_puts.len(), 1, "expected exactly one reseal PUT");
    assert!(
        mock.requests
            .iter()
            .all(|(_, t)| !t.contains("/mls/commits")),
        "plain hgy inbox must never advance MLS epochs: {:?}",
        mock.requests
    );
    let put = &mock.reseal_puts[0];
    assert_eq!(put.mls_epoch, 1);
    assert_eq!(put.entries.len(), 1);
    assert_eq!(put.entries[0].number, 1);
    let sig_bytes = put.signing_bytes(&GroupActionContext {
        agent_id: self_aid_raw,
        group_id: grp_raw,
    })?;
    let sig = b64_decode(&put.signature_b64)?;
    verify_ml_dsa_87(&self_pub, &sig_bytes, &sig)?;
    let nonce_raw = b64_decode(&put.entries[0].nonce_b64)?;
    let nonce_arr: [u8; 12] = nonce_raw.try_into().expect("12-byte nonce");
    let ct_raw = b64_decode(&put.entries[0].ciphertext_b64)?;
    let (opened_salt, opened_text) = open_group_log_entry(
        &expected_log_key,
        grp_raw,
        peer_a_raw,
        &entry_nonce,
        1,
        &nonce_arr,
        &ct_raw,
    )?;
    assert_eq!(opened_salt, salt);
    assert_eq!(opened_text, raw_text);
    assert_eq!(
        group_log_text_digest_sha384(&opened_salt, &opened_text).to_vec(),
        digest
    );
    {
        let store = open_store()?;
        let cache = store.read_group_log_cache(&grp_id)?.expect("log cache");
        assert_eq!(cache.last_resealed_epoch, Some(1));
    }

    // Subcase D: steady state — second plain `hgy inbox` sends ZERO unread-meta and ZERO PUTs.
    mock.requests.clear();
    mock.reseal_puts.clear();
    let out_d =
        run_inbox_against_mock(&listener, &mut mock, &dir, &url, &ks_path, &pass_path).await?;
    assert!(
        out_d.status.success(),
        "{}",
        String::from_utf8_lossy(&out_d.stderr)
    );
    assert!(mock.reseal_puts.is_empty());
    assert!(
        mock.requests
            .iter()
            .all(|(_, t)| !t.starts_with("/v1/inbox/unread-meta") && !t.contains("/log/sealed")),
        "settled log cache must send zero unread-meta or PUT requests on subsequent inbox: {:?}",
        mock.requests
    );

    Ok(())
}
