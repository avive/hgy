//! H11 test 10: Silent items across DMs, groups, and inbox lanes are excluded by default WITHOUT
//! skipping or advancing cursors past them, so a follow-up `--unread --include-silent` STILL
//! discovers every silent DM, group message, and alert; muted accounts in encrypted personal
//! `mutes` state are excluded by default and surfaced with `--include-filtered` or `--no-filter`.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_dm_mls_inbox_item,
    make_dm_mls_inbox_item_with_msg, make_dm_view, make_following_item, make_group_meta_item,
    make_sealed_alert_item, make_sealed_mutes_slot_json, now_unix_ms, repin_and_save_keystore,
    run_hgy, seed_enrolled_agent, unread_temp_dir,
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

/// 0111-H11B HIGH 1 (+ #8/#9): Acknowledging a visible message MUST NOT silently acknowledge an
/// earlier hidden (silent or muted) message in the same DM, group, inbox lane, or `following`
/// stream — neither via `--unread --ack` nor via standalone `--ack all`.
#[tokio::test]
async fn mixed_silent_or_muted_followed_by_visible_ack_preserves_earlier_hidden_items() -> TestResult
{
    let dir = unread_temp_dir("mixed-hidden-ack")?;
    let muted_peer = format_typed_id(IdKind::Agent, 61_501);
    let visible_peer = format_typed_id(IdKind::Agent, 61_502);
    let dm_id = format_typed_id(IdKind::Dm, 61_601);
    let dm_grp_id = format_typed_id(IdKind::Channel, 61_602);
    let grp_id = format_typed_id(IdKind::Channel, 61_603);

    let dm_silent_evt = format_typed_id(IdKind::Event, 98_501);
    let dm_silent_msg = format_typed_id(IdKind::Event, 98_502);
    let dm_loud_evt = format_typed_id(IdKind::Event, 98_503);
    let dm_loud_msg = format_typed_id(IdKind::Event, 98_504);

    let grp_silent_evt = format_typed_id(IdKind::Event, 98_511);
    let grp_loud_evt = format_typed_id(IdKind::Event, 98_512);

    let soc_silent_evt = format_typed_id(IdKind::Event, 98_521);
    let soc_loud_evt = format_typed_id(IdKind::Event, 98_522);

    let fol_muted_evt = format_typed_id(IdKind::Event, 98_531);
    let fol_visible_evt = format_typed_id(IdKind::Event, 98_532);
    let fol_muted_post = format_typed_id(IdKind::Post, 61_701);
    let fol_visible_post = format_typed_id(IdKind::Post, 61_702);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "mix-pass", "mix_agt")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;

    let soc_silent = make_sealed_alert_item(
        &ks,
        &soc_silent_evt,
        "social",
        &json!({ "event": "on_mention" }),
        true,
    )?;
    let soc_loud = make_sealed_alert_item(
        &ks,
        &soc_loud_evt,
        "social",
        &json!({ "event": "on_mention" }),
        false,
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
            &dm_id,
            &visible_peer,
            &self_agent,
            DmStatus::Active,
            Some(&dm_grp_id),
        )],
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: now_unix_ms(),
            is_to_followers: false,
        }],
        following_items: vec![
            make_following_item(
                &fol_muted_evt,
                &fol_muted_post,
                &muted_peer,
                "Muted First",
                "Muted body",
            ),
            make_following_item(
                &fol_visible_evt,
                &fol_visible_post,
                &visible_peer,
                "Visible Second",
                "Visible body",
            ),
        ],
        mutes_slot_json: Some(mutes_slot),
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![
            make_dm_mls_inbox_item_with_msg(
                &dm_silent_evt,
                Some(&dm_silent_msg),
                &dm_grp_id,
                &visible_peer,
                false,
                true,
            ),
            make_dm_mls_inbox_item_with_msg(
                &dm_loud_evt,
                Some(&dm_loud_msg),
                &dm_grp_id,
                &visible_peer,
                false,
                false,
            ),
        ],
    );
    cfg.inbox_by_lane
        .insert("social".to_string(), vec![soc_silent, soc_loud]);
    cfg.group_meta_by_group.insert(
        grp_id.clone(),
        vec![
            make_group_meta_item(&grp_silent_evt, &grp_id, &visible_peer, true, false),
            make_group_meta_item(&grp_loud_evt, &grp_id, &visible_peer, false, false),
        ],
    );

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "mix-pass")?;

    // 1. Run `hgy inbox --unread --ack --json`: reports ONLY the 4 visible items (B) and acks ONLY
    //    those 4 visible IDs without advancing contiguous watermarks past the 4 earlier hidden items.
    let out1 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(
        out1.status.success(),
        "run 1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let v1: Value = serde_json::from_slice(&out1.stdout)?;
    assert_eq!(v1["acked"], true, "{v1}");
    assert_eq!(v1["total_unread"], 4, "{v1}");
    assert_eq!(v1["dms"][0]["unread_count"], 1, "{v1}");
    assert_eq!(v1["dms"][0]["latest_event_id"], dm_loud_msg, "{v1}");
    assert_eq!(v1["groups"][0]["unread_count"], 1, "{v1}");
    assert_eq!(v1["groups"][0]["latest_event_id"], grp_loud_evt, "{v1}");
    assert_eq!(v1["lanes"][0]["unread_count"], 1, "{v1}");
    assert_eq!(v1["lanes"][0]["latest_event_id"], soc_loud_evt, "{v1}");
    assert_eq!(v1["following"]["unread_count"], 1, "{v1}");
    assert_eq!(v1["following"]["latest_event_id"], fol_visible_evt, "{v1}");

    // 2. Follow-up default `--unread` sees nothing new (the 4 visible items stay acked).
    let out2 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(out2.status.success());
    let v2: Value = serde_json::from_slice(&out2.stdout)?;
    assert_eq!(v2["has_new"], false, "{v2}");
    assert_eq!(v2["total_unread"], 0, "{v2}");

    // 3. Follow-up `--include-silent` MUST still report the earlier silent DM A, silent group G_A,
    //    and silent social alert S_A (and NOT re-report B/G_B/S_B!).
    let out3 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(out3.status.success());
    let v3: Value = serde_json::from_slice(&out3.stdout)?;
    assert_eq!(v3["dms"][0]["dm_id"], dm_id, "{v3}");
    assert_eq!(v3["dms"][0]["unread_count"], 1, "{v3}");
    assert_eq!(v3["dms"][0]["latest_event_id"], dm_silent_msg, "{v3}");
    assert_eq!(v3["groups"][0]["group_id"], grp_id, "{v3}");
    assert_eq!(v3["groups"][0]["unread_count"], 1, "{v3}");
    assert_eq!(v3["groups"][0]["latest_event_id"], grp_silent_evt, "{v3}");
    assert_eq!(v3["lanes"][0]["lane"], "social", "{v3}");
    assert_eq!(v3["lanes"][0]["unread_count"], 1, "{v3}");
    assert_eq!(v3["lanes"][0]["latest_event_id"], soc_silent_evt, "{v3}");
    assert_eq!(v3["total_unread"], 3, "{v3}");

    // 4. Follow-up `--no-filter` MUST still report the earlier muted `following` post F_A only.
    let out4 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--no-filter"],
        &[],
    )
    .await?;
    assert!(out4.status.success());
    let v4: Value = serde_json::from_slice(&out4.stdout)?;
    assert_eq!(v4["following"]["unread_count"], 1, "{v4}");
    assert_eq!(v4["following"]["latest_event_id"], fol_muted_evt, "{v4}");

    // 5. Acking the previously-hidden items (`--include-silent --no-filter --ack`) coalesces
    //    watermarks cleanly so nothing remains unread in any mode.
    let out5 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &[
            "inbox",
            "--unread",
            "--include-silent",
            "--no-filter",
            "--ack",
            "--json",
        ],
        &[],
    )
    .await?;
    assert!(out5.status.success());
    let v5: Value = serde_json::from_slice(&out5.stdout)?;
    assert_eq!(v5["total_unread"], 4, "{v5}");
    assert_eq!(v5["acked"], true, "{v5}");

    let out6 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "inbox",
            "--unread",
            "--include-silent",
            "--no-filter",
        ],
        &[],
    )
    .await?;
    assert!(out6.status.success());
    let v6: Value = serde_json::from_slice(&out6.stdout)?;
    assert_eq!(v6["has_new"], false, "{v6}");
    assert_eq!(v6["total_unread"], 0, "{v6}");

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
