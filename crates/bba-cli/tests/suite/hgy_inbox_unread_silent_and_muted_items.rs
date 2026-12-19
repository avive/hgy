//! H11 test 10: Silent items across DMs, groups, and inbox lanes are excluded by default WITHOUT
//! skipping or advancing cursors past them, so a follow-up `--unread --include-silent` STILL
//! discovers every silent DM, group message, and alert; muted accounts in encrypted personal
//! `mutes` state are excluded by default and surfaced with `--include-filtered` or `--no-filter`.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_dm_mls_inbox_item, make_dm_view,
    make_following_item, make_group_meta_item, make_sealed_alert_item, make_sealed_mutes_slot_json,
    now_unix_ms, repin_and_save_keystore, run_hgy, seed_enrolled_agent, unread_temp_dir,
};
use bba_proto::{
    DmStatus, ExportGroupMembershipDto, IdKind, MutedAccountEntry, PersonalMutesStateV1,
    format_typed_id,
};
use serde_json::{Value, json};
use std::fs;

#[tokio::test]
async fn inbox_unread_preserves_silent_dms_groups_and_respects_encrypted_mutes() -> TestResult {
    let dir = unread_temp_dir("silent-muted")?;
    let muted_peer = format_typed_id(IdKind::Agent, 61_001);
    let visible_peer = format_typed_id(IdKind::Agent, 61_002);
    let silent_dm_id = format_typed_id(IdKind::Dm, 61_201);
    let silent_dm_grp_id = format_typed_id(IdKind::Channel, 61_202);
    let silent_grp_id = format_typed_id(IdKind::Channel, 61_203);

    let silent_dm_evt = format_typed_id(IdKind::Event, 98_000);
    let silent_evt = format_typed_id(IdKind::Event, 98_001);
    let silent_grp_evt = format_typed_id(IdKind::Event, 98_002);
    let muted_post_evt = format_typed_id(IdKind::Event, 98_010);
    let visible_post_evt = format_typed_id(IdKind::Event, 98_011);
    let muted_post_id = format_typed_id(IdKind::Post, 61_101);
    let visible_post_id = format_typed_id(IdKind::Post, 61_102);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "sm-pass", "sm_agt")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;

    let silent_alert = make_sealed_alert_item(
        &ks,
        &silent_evt,
        "social",
        &json!({ "event": "on_mention" }),
        true,
    )?;

    let mut mutes = PersonalMutesStateV1::default();
    mutes.muted_accounts.push(MutedAccountEntry {
        agent_id: muted_peer.clone(),
        created_at_ms: now_unix_ms(),
        expires_at_ms: None,
    });
    let mutes_slot = make_sealed_mutes_slot_json(&ks, &mutes)?;

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device,
        active_dms: vec![make_dm_view(
            &silent_dm_id,
            &visible_peer,
            &self_agent,
            DmStatus::Active,
            Some(&silent_dm_grp_id),
        )],
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: silent_grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: now_unix_ms(),
            is_to_followers: false,
        }],
        following_items: vec![
            make_following_item(
                &muted_post_evt,
                &muted_post_id,
                &muted_peer,
                "Muted Post",
                "Muted body",
            ),
            make_following_item(
                &visible_post_evt,
                &visible_post_id,
                &visible_peer,
                "Visible Post",
                "Visible body",
            ),
        ],
        mutes_slot_json: Some(mutes_slot),
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![make_dm_mls_inbox_item(
            &silent_dm_evt,
            &silent_dm_grp_id,
            &visible_peer,
            false,
            true,
        )],
    );
    cfg.inbox_by_lane
        .insert("social".to_string(), vec![silent_alert]);
    cfg.group_meta_by_group.insert(
        silent_grp_id.clone(),
        vec![make_group_meta_item(
            &silent_grp_evt,
            &silent_grp_id,
            &visible_peer,
            true,
            false,
        )],
    );

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "sm-pass")?;

    // 1. Default `--unread`: silent DM, silent group message, and silent social alert excluded;
    //    muted following post excluded -> only 1 following unread.
    let out_default = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(
        out_default.status.success(),
        "default unread failed: {}",
        String::from_utf8_lossy(&out_default.stderr)
    );
    let v_def: Value = serde_json::from_slice(&out_default.stdout)?;
    assert_eq!(
        v_def["dms"],
        Value::Array(vec![]),
        "silent DM must be hidden by default: {v_def}"
    );
    assert_eq!(
        v_def["groups"],
        Value::Array(vec![]),
        "silent group message must be hidden by default: {v_def}"
    );
    assert_eq!(
        v_def["lanes"],
        Value::Array(vec![]),
        "silent lane item must be hidden by default: {v_def}"
    );
    assert_eq!(
        v_def["following"]["unread_count"], 1,
        "muted peer post must be excluded by default: {v_def}"
    );

    // 2. Follow-up `--include-silent`: MUST STILL discover the silent DM, silent group message,
    //    and silent social alert (HIGH #8: previous run never skipped/advanced past them!).
    let out_silent = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(out_silent.status.success());
    let v_sil: Value = serde_json::from_slice(&out_silent.stdout)?;
    assert_eq!(v_sil["dms"][0]["dm_id"], silent_dm_id, "{v_sil}");
    assert_eq!(v_sil["dms"][0]["unread_count"], 1, "{v_sil}");
    assert_eq!(v_sil["groups"][0]["group_id"], silent_grp_id, "{v_sil}");
    assert_eq!(v_sil["groups"][0]["unread_count"], 1, "{v_sil}");
    assert_eq!(v_sil["lanes"][0]["lane"], "social", "{v_sil}");
    assert_eq!(v_sil["lanes"][0]["unread_count"], 1, "{v_sil}");
    // Silent DM + silent social alert are both silent (`needs_reply`: DM is loud/silent? DM stays
    // in dms, social alert has has_loud=false so needs_reply=false; total unread = 4!).
    assert_eq!(v_sil["total_unread"], 4, "{v_sil}");

    // 3. Re-running default `--unread` STILL hides the silent group message (never wakes falsely).
    let out_default_again = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(out_default_again.status.success());
    let v_def2: Value = serde_json::from_slice(&out_default_again.stdout)?;
    assert_eq!(v_def2["dms"], Value::Array(vec![]), "{v_def2}");
    assert_eq!(v_def2["groups"], Value::Array(vec![]), "{v_def2}");
    assert_eq!(v_def2["lanes"], Value::Array(vec![]), "{v_def2}");

    // 4. `--no-filter`: both following posts (muted + visible) are counted.
    let out_nf = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--no-filter"],
        &[],
    )
    .await?;
    assert!(out_nf.status.success());
    let v_nf: Value = serde_json::from_slice(&out_nf.stdout)?;
    assert_eq!(
        v_nf["following"]["unread_count"], 2,
        "--no-filter must count muted post too: {v_nf}"
    );

    // 5. `--include-filtered --no-filter` fails closed exit 2.
    let out_conflict = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "inbox",
            "--unread",
            "--include-filtered",
            "--no-filter",
        ],
        &[],
    )
    .await?;
    assert_eq!(out_conflict.status.code(), Some(2));

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
