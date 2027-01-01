//! H11 test 10: Silent items across DMs, groups, and inbox lanes are excluded by default WITHOUT
//! skipping or advancing cursors past them, so a follow-up `--unread --include-silent` STILL
//! discovers every silent DM, group message, and alert; muted accounts in encrypted personal
//! `mutes` state are excluded by default and surfaced with `--include-filtered` or `--no-filter`.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_dm_mls_inbox_item,
    make_dm_mls_inbox_item_with_msg, make_dm_opening_inbox_item, make_dm_view, make_following_item,
    make_group_meta_item, make_sealed_alert_item, make_sealed_dm_prefs_slot_json,
    make_sealed_mutes_slot_json, now_unix_ms, repin_and_save_keystore, run_hgy,
    seed_enrolled_agent, unread_temp_dir,
};
use bba_proto::{
    DmMuteEntry, DmStatus, ExportGroupMembershipDto, IdKind, MutedAccountEntry,
    PersonalDmPrefsStateV1, PersonalMutesStateV1, PublicRefViaDto, QuietSourceEntry,
    QuietSourceKind, format_typed_id,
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
            stream_agent_id: None,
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

/// 0111-H11B HIGH 1 (+ #8/#9): Acknowledging a visible message via inline `--unread --ack` MUST
/// NOT silently acknowledge an earlier hidden (silent or muted) message in the same DM, group,
/// inbox lane, or `following` stream. (Standalone `--ack all` and `--ack <target> --through` are
/// exercised in `standalone_ack_all_and_through_on_mixed_hidden_visible_preserve_gaps` below.)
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
            stream_agent_id: None,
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

/// 0111-H11C: Standalone `hgy inbox --ack all` (without inline `--unread --ack`) AND standalone
/// `hgy inbox --ack <target> --through <B>` across every surface (`lane:social`, `dm:<id>`,
/// `group:<id>`, `following`) must acknowledge strictly the flushed reported IDs `<= B` without
/// ever crossing earlier hidden silent/muted gaps or acknowledging when nothing `<= B` was
/// reported.
#[tokio::test]
async fn standalone_ack_all_and_through_on_mixed_hidden_visible_preserve_gaps() -> TestResult {
    let muted_peer = format_typed_id(IdKind::Agent, 62_501);
    let visible_peer = format_typed_id(IdKind::Agent, 62_502);
    let dm_id = format_typed_id(IdKind::Dm, 62_601);
    let dm_grp_id = format_typed_id(IdKind::Channel, 62_602);
    let grp_id = format_typed_id(IdKind::Channel, 62_603);

    // Real-server DM ordering: inbox copy event_id >= MLS msg_id.
    let dm_silent_msg = format_typed_id(IdKind::Event, 98_600);
    let dm_silent_evt = format_typed_id(IdKind::Event, 98_601);
    let dm_loud_msg = format_typed_id(IdKind::Event, 98_602);
    let dm_loud_evt = format_typed_id(IdKind::Event, 98_603);

    let grp_silent_evt = format_typed_id(IdKind::Event, 98_611);
    let grp_loud_evt = format_typed_id(IdKind::Event, 98_612);

    let soc_silent_evt = format_typed_id(IdKind::Event, 98_621);
    let soc_loud_b_evt = format_typed_id(IdKind::Event, 98_622);
    let soc_loud_c_evt = format_typed_id(IdKind::Event, 98_623);
    let soc_future_evt = format_typed_id(IdKind::Event, 98_699);

    let fol_muted_evt = format_typed_id(IdKind::Event, 98_631);
    let fol_visible_evt = format_typed_id(IdKind::Event, 98_632);
    let fol_muted_post = format_typed_id(IdKind::Post, 62_701);
    let fol_visible_post = format_typed_id(IdKind::Post, 62_702);

    let build_env = |tag: &str| {
        let muted_peer = muted_peer.clone();
        let visible_peer = visible_peer.clone();
        let dm_id = dm_id.clone();
        let dm_grp_id = dm_grp_id.clone();
        let grp_id = grp_id.clone();
        let dm_silent_msg = dm_silent_msg.clone();
        let dm_silent_evt = dm_silent_evt.clone();
        let dm_loud_msg = dm_loud_msg.clone();
        let dm_loud_evt = dm_loud_evt.clone();
        let grp_silent_evt = grp_silent_evt.clone();
        let grp_loud_evt = grp_loud_evt.clone();
        let soc_silent_evt = soc_silent_evt.clone();
        let soc_loud_b_evt = soc_loud_b_evt.clone();
        let soc_loud_c_evt = soc_loud_c_evt.clone();
        let fol_muted_evt = fol_muted_evt.clone();
        let fol_visible_evt = fol_visible_evt.clone();
        let fol_muted_post = fol_muted_post.clone();
        let fol_visible_post = fol_visible_post.clone();
        let tag = tag.to_string();
        async move {
            let dir = unread_temp_dir(&tag)?;
            let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
            let (_, _, mut ks) =
                seed_enrolled_agent(&dir, &probe.http_url(), "h11c-pass", "h11c_agt")?;
            probe.shutdown().await;

            let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
            let self_device = ks.device_id.clone().ok_or("device_id")?;

            let soc_a = make_sealed_alert_item(
                &ks,
                &soc_silent_evt,
                "social",
                &json!({ "event": "on_mention" }),
                true,
            )?;
            let soc_b = make_sealed_alert_item(
                &ks,
                &soc_loud_b_evt,
                "social",
                &json!({ "event": "on_mention" }),
                false,
            )?;
            let soc_c = make_sealed_alert_item(
                &ks,
                &soc_loud_c_evt,
                "social",
                &json!({ "event": "on_reply" }),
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
                    stream_agent_id: None,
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
                .insert("social".to_string(), vec![soc_a, soc_b, soc_c]);
            cfg.group_meta_by_group.insert(
                grp_id.clone(),
                vec![
                    make_group_meta_item(&grp_silent_evt, &grp_id, &visible_peer, true, false),
                    make_group_meta_item(&grp_loud_evt, &grp_id, &visible_peer, false, false),
                ],
            );

            let srv = UnreadMockServer::start_http(cfg).await?;
            let url = srv.http_url();
            let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "h11c-pass")?;
            Ok::<_, Box<dyn std::error::Error>>((dir, srv, url, ks_path, pass_path))
        }
    };

    // Part A: Standalone (non-inline) `hgy inbox --unread` followed by `hgy inbox --ack all`.
    {
        let (dir, srv, url, ks_path, pass_path) = build_env("standalone-ack-all").await?;
        let scan = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &["--json", "inbox", "--unread"],
            &[],
        )
        .await?;
        assert!(scan.status.success());
        let v_scan: Value = serde_json::from_slice(&scan.stdout)?;
        assert_eq!(v_scan["total_unread"], 5, "{v_scan}");

        let ack = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &["inbox", "--ack", "all", "--json"],
            &[],
        )
        .await?;
        assert!(ack.status.success());
        let v_ack: Value = serde_json::from_slice(&ack.stdout)?;
        assert_eq!(v_ack["acked"], true, "{v_ack}");

        // Default scan: all visible items stay acknowledged.
        let def = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &["--json", "inbox", "--unread"],
            &[],
        )
        .await?;
        assert!(def.status.success());
        let v_def: Value = serde_json::from_slice(&def.stdout)?;
        assert_eq!(v_def["has_new"], false, "{v_def}");

        // Silent scan: all 3 earlier silent items (DM A, group A, social A) survive intact.
        let sil = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &["--json", "inbox", "--unread", "--include-silent"],
            &[],
        )
        .await?;
        assert!(sil.status.success());
        let v_sil: Value = serde_json::from_slice(&sil.stdout)?;
        assert_eq!(v_sil["total_unread"], 3, "{v_sil}");
        assert_eq!(v_sil["dms"][0]["latest_event_id"], dm_silent_msg, "{v_sil}");
        assert_eq!(
            v_sil["groups"][0]["latest_event_id"], grp_silent_evt,
            "{v_sil}"
        );
        assert_eq!(
            v_sil["lanes"][0]["latest_event_id"], soc_silent_evt,
            "{v_sil}"
        );

        // Unfiltered scan: earlier muted `following` post survives intact.
        let unf = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &["--json", "inbox", "--unread", "--no-filter"],
            &[],
        )
        .await?;
        assert!(unf.status.success());
        let v_unf: Value = serde_json::from_slice(&unf.stdout)?;
        assert_eq!(v_unf["following"]["unread_count"], 1, "{v_unf}");
        assert_eq!(
            v_unf["following"]["latest_event_id"], fol_muted_evt,
            "{v_unf}"
        );

        srv.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }

    // Part B: Standalone `--through <B>` across EVERY surface (`lane:social`, `dm:<id>`,
    // `group:<id>`, `following`) plus "nothing <= X reported" no-op notice.
    {
        let (dir, srv, url, ks_path, pass_path) = build_env("standalone-through-gaps").await?;

        // 1. Before any scan, `--through` has zero reported items -> says so, explains the
        //    `inbox --unread` next step, emits `reason: "not_reported"` + `next_command`, leaves
        //    stderr quiet, and acks nothing.
        let pre = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &[
                "inbox",
                "--ack",
                "lane:social",
                "--through",
                &soc_loud_b_evt,
                "--json",
            ],
            &[],
        )
        .await?;
        assert!(pre.status.success());
        assert!(
            String::from_utf8_lossy(&pre.stderr).trim().is_empty(),
            "expected quiet stderr on not_reported --through: {}",
            String::from_utf8_lossy(&pre.stderr)
        );
        let v_pre: Value = serde_json::from_slice(&pre.stdout)?;
        assert_eq!(v_pre["acked"], false, "{v_pre}");
        assert_eq!(v_pre["markers_updated"], 0, "{v_pre}");
        assert_eq!(v_pre["reason"], "not_reported", "{v_pre}");
        let pre_next = v_pre["next_command"]
            .as_str()
            .expect("next_command on pre-scan --through");
        assert!(
            pre_next.contains("inbox --unread") && pre_next.contains(&url),
            "expected runnable next_command with caller options: {v_pre}"
        );
        assert!(
            v_pre["message"].as_str().is_some_and(|m| {
                m.contains("Nothing reported by `inbox --unread` at or before")
                    && m.contains(pre_next)
                    && m.contains("then run this command again.")
            }),
            "expected clear nothing-reported message with next step: {v_pre}"
        );

        // 2. Run `hgy inbox --unread --json` (NO `--ack`): flushes only visible items.
        let scan = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &["--json", "inbox", "--unread"],
            &[],
        )
        .await?;
        assert!(scan.status.success());

        // 3. `--through <soc_silent_evt>` (strictly before first reported social ID B):
        //    nothing <= A was reported -> acks nothing with `reason: "not_reported"`!
        let before_b = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &[
                "inbox",
                "--ack",
                "lane:social",
                "--through",
                &soc_silent_evt,
                "--json",
            ],
            &[],
        )
        .await?;
        assert!(before_b.status.success());
        assert!(
            String::from_utf8_lossy(&before_b.stderr).trim().is_empty(),
            "expected quiet stderr on before-first-reported --through: {}",
            String::from_utf8_lossy(&before_b.stderr)
        );
        let v_before_b: Value = serde_json::from_slice(&before_b.stdout)?;
        assert_eq!(v_before_b["acked"], false, "{v_before_b}");
        assert_eq!(v_before_b["markers_updated"], 0, "{v_before_b}");
        assert_eq!(v_before_b["reason"], "not_reported", "{v_before_b}");
        assert!(
            v_before_b["next_command"]
                .as_str()
                .is_some_and(|c| c.contains("inbox --unread") && c.contains(&url)),
            "expected next_command on before-first-reported --through: {v_before_b}"
        );

        // 4. `--ack lane:social --through <B>` acks ONLY B, leaving BOTH silent A and visible C unread.
        let ack_soc_b = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &[
                "inbox",
                "--ack",
                "lane:social",
                "--through",
                &soc_loud_b_evt,
                "--json",
            ],
            &[],
        )
        .await?;
        assert!(ack_soc_b.status.success());
        let v_soc_b: Value = serde_json::from_slice(&ack_soc_b.stdout)?;
        assert_eq!(v_soc_b["acked"], true, "{v_soc_b}");
        assert_eq!(v_soc_b["markers_updated"], 1, "{v_soc_b}");

        // 5. `--ack dm:<dm_id> --through <dm_loud_msg>` acks ONLY DM B, preserving silent DM A.
        let ack_dm = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &[
                "inbox",
                "--ack",
                &format!("dm:{dm_id}"),
                "--through",
                &dm_loud_msg,
                "--json",
            ],
            &[],
        )
        .await?;
        assert!(ack_dm.status.success());
        let v_dm_ack: Value = serde_json::from_slice(&ack_dm.stdout)?;
        assert_eq!(v_dm_ack["acked"], true, "{v_dm_ack}");
        assert_eq!(v_dm_ack["markers_updated"], 1, "{v_dm_ack}");

        // 6. `--ack group:<grp_id> --through <grp_loud_evt>` acks ONLY group B, preserving silent group A.
        let ack_grp = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &[
                "inbox",
                "--ack",
                &format!("group:{grp_id}"),
                "--through",
                &grp_loud_evt,
                "--json",
            ],
            &[],
        )
        .await?;
        assert!(ack_grp.status.success());
        let v_grp_ack: Value = serde_json::from_slice(&ack_grp.stdout)?;
        assert_eq!(v_grp_ack["acked"], true, "{v_grp_ack}");
        assert_eq!(v_grp_ack["markers_updated"], 1, "{v_grp_ack}");

        // 7. `--ack following --through <fol_visible_evt>` acks ONLY visible post B, preserving muted A.
        let ack_fol = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &[
                "inbox",
                "--ack",
                "following",
                "--through",
                &fol_visible_evt,
                "--json",
            ],
            &[],
        )
        .await?;
        assert!(ack_fol.status.success());
        let v_fol_ack: Value = serde_json::from_slice(&ack_fol.stdout)?;
        assert_eq!(v_fol_ack["acked"], true, "{v_fol_ack}");
        assert_eq!(v_fol_ack["markers_updated"], 1, "{v_fol_ack}");

        // Verify default `--unread` now shows ONLY social C (all 4 B items are acked!).
        let after_b = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &["--json", "inbox", "--unread"],
            &[],
        )
        .await?;
        assert!(after_b.status.success());
        let v_after_b: Value = serde_json::from_slice(&after_b.stdout)?;
        assert_eq!(v_after_b["dms"], Value::Array(vec![]), "{v_after_b}");
        assert_eq!(v_after_b["groups"], Value::Array(vec![]), "{v_after_b}");
        assert!(v_after_b.get("following").is_none(), "{v_after_b}");
        assert_eq!(v_after_b["lanes"][0]["lane"], "social", "{v_after_b}");
        assert_eq!(v_after_b["lanes"][0]["unread_count"], 1, "{v_after_b}");
        assert_eq!(
            v_after_b["lanes"][0]["latest_event_id"], soc_loud_c_evt,
            "{v_after_b}"
        );

        // Even passing `--through <soc_future_evt>` (above C) acks ONLY reported C, never silent A.
        let ack_soc_future = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &[
                "inbox",
                "--ack",
                "lane:social",
                "--through",
                &soc_future_evt,
                "--json",
            ],
            &[],
        )
        .await?;
        assert!(ack_soc_future.status.success());
        let v_soc_f: Value = serde_json::from_slice(&ack_soc_future.stdout)?;
        assert_eq!(v_soc_f["acked"], true, "{v_soc_f}");

        // Verify `--include-silent` STILL reports ALL 3 earlier silent items (DM A, group A, social A)!
        let sil = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &["--json", "inbox", "--unread", "--include-silent"],
            &[],
        )
        .await?;
        assert!(sil.status.success());
        let v_sil: Value = serde_json::from_slice(&sil.stdout)?;
        assert_eq!(v_sil["total_unread"], 3, "{v_sil}");
        assert_eq!(v_sil["dms"][0]["unread_count"], 1, "{v_sil}");
        assert_eq!(v_sil["dms"][0]["latest_event_id"], dm_silent_msg, "{v_sil}");
        assert_eq!(v_sil["groups"][0]["unread_count"], 1, "{v_sil}");
        assert_eq!(
            v_sil["groups"][0]["latest_event_id"], grp_silent_evt,
            "{v_sil}"
        );
        assert_eq!(v_sil["lanes"][0]["unread_count"], 1, "{v_sil}");
        assert_eq!(
            v_sil["lanes"][0]["latest_event_id"], soc_silent_evt,
            "{v_sil}"
        );

        // Verify `--no-filter` STILL reports muted following post A!
        let unf = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &["--json", "inbox", "--unread", "--no-filter"],
            &[],
        )
        .await?;
        assert!(unf.status.success());
        let v_unf: Value = serde_json::from_slice(&unf.stdout)?;
        assert_eq!(v_unf["following"]["unread_count"], 1, "{v_unf}");
        assert_eq!(
            v_unf["following"]["latest_event_id"], fol_muted_evt,
            "{v_unf}"
        );

        srv.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }

    Ok(())
}

/// Item 1: Silent items no longer pin default scans past the 8 * 200 = 1,600 page cap —
/// `default_read_event_id` advances across hidden silent items so a follow-up default scan reaches
/// item #1,602, `--include-silent` STILL recovers the earlier silent item #1, and when a silent
/// gap causes truncation the CLI emits `silent_gap_truncated_sources` + the `--include-silent`
/// hint!
#[tokio::test]
async fn silent_item_does_not_pin_default_scan_and_emits_truncation_hint() -> TestResult {
    let dir = unread_temp_dir("silent-unpinned")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "sp-pass", "sp_agt")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;
    let peer_agent = format_typed_id(IdKind::Agent, 63_001);
    let grp_id = format_typed_id(IdKind::Channel, 63_101);

    // 1 silent message at #1, 1,599 self-authored messages at #2..=#1,600, and 1 loud peer
    // message at #1,601 (beyond the 8 * 200 = 1,600 single-run page bound).
    let silent_evt = format_typed_id(IdKind::Event, 98_801);
    let loud_1601_evt = format_typed_id(IdKind::Event, 98_800 + 1_601);
    let mut items = Vec::with_capacity(1_601);
    items.push(make_group_meta_item(
        &silent_evt,
        &grp_id,
        &peer_agent,
        true,
        false,
    ));
    for idx in 2..=1_600u64 {
        items.push(make_group_meta_item(
            &format_typed_id(IdKind::Event, 98_800 + idx),
            &grp_id,
            &self_agent,
            false,
            false,
        ));
    }
    items.push(make_group_meta_item(
        &loud_1601_evt,
        &grp_id,
        &peer_agent,
        false,
        false,
    ));

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device,
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: now_unix_ms(),
            is_to_followers: false,
            stream_agent_id: None,
        }],
        ..UnreadMockConfig::default()
    };
    cfg.group_meta_by_group.insert(grp_id.clone(), items);

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "sp-pass")?;

    // Run 1 (default JSON): hits 8 * 200 = 1,600 bound with silent gap #1 -> sets
    // `silent_gap_truncated_sources`, and advances `default_read_event_id` to #1,600 WITHOUT moving
    // `read_event_id`!
    let r1 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(r1.status.success());
    let v1: Value = serde_json::from_slice(&r1.stdout)?;
    assert_eq!(v1["scan"]["page_limit_reached"], true, "{v1}");
    assert_eq!(
        v1["scan"]["silent_gap_truncated_sources"],
        json!([format!("group:{grp_id}")]),
        "{v1}"
    );

    // Run 2 (default JSON): fetches from `default_read_event_id = #1,600` -> IMMEDIATELY finds
    // loud message #1,601 (never pinned by #1)!
    let r2 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(r2.status.success());
    let v2: Value = serde_json::from_slice(&r2.stdout)?;
    assert_eq!(v2["scan"]["page_limit_reached"], false, "{v2}");
    assert_eq!(v2["groups"][0]["group_id"], grp_id, "{v2}");
    assert_eq!(v2["groups"][0]["unread_count"], 1, "{v2}");
    assert_eq!(v2["groups"][0]["latest_event_id"], loud_1601_evt, "{v2}");

    // Run 3 (`--include-silent`): fetches from `read_event_id` (None) -> STILL discovers silent
    // item #1!
    let r3 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(r3.status.success());
    let v3: Value = serde_json::from_slice(&r3.stdout)?;
    assert_eq!(v3["groups"][0]["group_id"], grp_id, "{v3}");
    assert_eq!(v3["groups"][0]["unread_count"], 1, "{v3}");
    assert_eq!(v3["groups"][0]["latest_event_id"], silent_evt, "{v3}");

    // Also verify plain text emits the `--include-silent` hint when a fresh run hits silent-gap truncation.
    fs::remove_file(dir.join("unread-state.json"))?;
    let r_txt = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(r_txt.status.success());
    let txt = String::from_utf8_lossy(&r_txt.stdout);
    let expected_silent_cmd = format!(
        "Run `hgy --server {url} --keystore {} --passphrase-file {} inbox --unread --include-silent`",
        ks_path.display(),
        pass_path.display()
    );
    assert!(
        txt.contains(&expected_silent_cmd),
        "expected --include-silent truncation hint in plain text:\n{txt}"
    );

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Item 7 (+ Item 1 unmute invalidation): `hgy dm mute` (`dm_prefs.muted_dms`) hides muted DMs
/// from default `--unread` (and surfaces them under `--no-filter`), `hgy following silent`
/// (`mutes.silent_sources`) hides silent following posts from default `--unread` (and surfaces them
/// under `--include-silent`), and unmuting invalidates `default_read_event_id` so the previously
/// muted DM reappears on default `--unread`!
#[tokio::test]
async fn dm_mute_and_following_silent_honoured_and_unmute_invalidates_default_cursor() -> TestResult
{
    let dir = unread_temp_dir("dm-mute-fol-silent")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "dmf-pass", "dmf_agt")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;
    let muted_dm_peer = format_typed_id(IdKind::Agent, 64_001);
    let silent_author = format_typed_id(IdKind::Agent, 64_002);
    let muted_dm_id = format_typed_id(IdKind::Dm, 64_101);
    let muted_dm_grp_id = format_typed_id(IdKind::Channel, 64_102);
    let muted_dm_evt = format_typed_id(IdKind::Event, 98_901);
    let silent_post_evt = format_typed_id(IdKind::Event, 98_910);
    let silent_post_id = format_typed_id(IdKind::Post, 64_201);

    let mut dm_prefs = PersonalDmPrefsStateV1::default();
    dm_prefs.muted_dms.insert(
        muted_dm_id.clone(),
        DmMuteEntry {
            muted_at_ms: now_unix_ms(),
            expires_at_ms: None,
            group_id: Some(muted_dm_grp_id.clone()),
        },
    );
    let dm_prefs_slot = make_sealed_dm_prefs_slot_json(&ks, &dm_prefs)?;

    let mut mutes = PersonalMutesStateV1::default();
    mutes.silent_sources.push(QuietSourceEntry {
        kind: QuietSourceKind::Agent,
        id: silent_author.clone(),
        created_at_ms: now_unix_ms(),
        expires_at_ms: None,
    });
    let mutes_slot = make_sealed_mutes_slot_json(&ks, &mutes)?;

    let mut silent_post = make_following_item(
        &silent_post_evt,
        &silent_post_id,
        &silent_author,
        "Silent Author Post",
        "Quiet update",
    );
    silent_post.public_ref.via = Some(vec![PublicRefViaDto {
        kind: "agent".to_string(),
        id: silent_author.clone(),
    }]);

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        active_dms: vec![make_dm_view(
            &muted_dm_id,
            &muted_dm_peer,
            &self_agent,
            DmStatus::Active,
            Some(&muted_dm_grp_id),
        )],
        following_items: vec![silent_post.clone()],
        mutes_slot_json: Some(mutes_slot),
        dm_prefs_slot_json: Some(dm_prefs_slot),
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![make_dm_mls_inbox_item(
            &muted_dm_evt,
            &muted_dm_grp_id,
            &muted_dm_peer,
            false,
            false,
        )],
    );

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "dmf-pass")?;

    // 1. Default `--unread`: BOTH muted DM and silent following post are hidden (`has_new: false`),
    //    while `default_read_event_id` advances past them cleanly!
    let r_def = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(r_def.status.success());
    let v_def: Value = serde_json::from_slice(&r_def.stdout)?;
    assert_eq!(v_def["has_new"], false, "{v_def}");
    assert_eq!(v_def["dms"], Value::Array(vec![]), "{v_def}");
    assert!(v_def.get("following").is_none(), "{v_def}");

    // 2. `--include-silent`: surfaces the silent following post (muted DM stays muted!).
    let r_sil = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(r_sil.status.success());
    let v_sil: Value = serde_json::from_slice(&r_sil.stdout)?;
    assert_eq!(v_sil["following"]["unread_count"], 1, "{v_sil}");
    assert_eq!(v_sil["dms"], Value::Array(vec![]), "{v_sil}");

    // 3. `--no-filter`: surfaces the muted DM!
    let r_nf = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--no-filter"],
        &[],
    )
    .await?;
    assert!(r_nf.status.success());
    let v_nf: Value = serde_json::from_slice(&r_nf.stdout)?;
    assert_eq!(v_nf["dms"][0]["dm_id"], muted_dm_id, "{v_nf}");
    assert_eq!(v_nf["dms"][0]["unread_count"], 1, "{v_nf}");

    // Save state snapshot and restart server WITHOUT the DM mute (simulating `hgy dm unmute`) ->
    // `default_read_event_id` MUST invalidate on mute change and surface the unmuted DM!
    let mut state_json: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert_eq!(
        state_json["inbox_lanes"]["dm"]["default_read_event_id"], muted_dm_evt,
        "expected default_read_event_id to advance past muted DM: {state_json}"
    );
    srv.shutdown().await;

    let mut cfg_unmuted = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device,
        active_dms: vec![make_dm_view(
            &muted_dm_id,
            &muted_dm_peer,
            &self_agent,
            DmStatus::Active,
            Some(&muted_dm_grp_id),
        )],
        following_items: vec![silent_post],
        dm_prefs_slot_json: None, // Unmuted!
        ..UnreadMockConfig::default()
    };
    cfg_unmuted.inbox_by_lane.insert(
        "dm".to_string(),
        vec![make_dm_mls_inbox_item(
            &muted_dm_evt,
            &muted_dm_grp_id,
            &muted_dm_peer,
            false,
            false,
        )],
    );
    let srv2 = UnreadMockServer::start_http(cfg_unmuted).await?;
    let url2 = srv2.http_url();
    state_json["server_url"] = json!(url2);
    fs::write(
        dir.join("unread-state.json"),
        serde_json::to_vec_pretty(&state_json)?,
    )?;
    let (ks2, pass2) = repin_and_save_keystore(&dir, &mut ks, &url2, "dmf-pass")?;

    let r_unmuted = run_hgy(
        &dir,
        &url2,
        &ks2,
        &pass2,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(r_unmuted.status.success());
    let v_unmuted: Value = serde_json::from_slice(&r_unmuted.stdout)?;
    assert_eq!(
        v_unmuted["dms"][0]["dm_id"], muted_dm_id,
        "unmuting DM must invalidate default_read_event_id and resurface the DM: {v_unmuted}"
    );

    srv2.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Silent DM openings marked with `DmViewDto.silent: true` (including silent open DMs whose
/// `dm_request` metadata is absent from `lane=dm`, silent open DMs followed by a loud MLS
/// message, and silent pending DM requests) are omitted by default `--unread --ack`, remain
/// hidden on follow-up default rescans, keep `opening_acked` `false`, and still surface when
/// `--include-silent` is passed.
#[tokio::test]
async fn silent_dm_opening_with_dm_view_silent_hidden_across_ack_and_surfaces_on_include_silent()
-> TestResult {
    let dir = unread_temp_dir("dm-view-silent")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "dvs-pass", "dvs_agt")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;
    let peer_1 = format_typed_id(IdKind::Agent, 65_001);
    let peer_2 = format_typed_id(IdKind::Agent, 65_002);
    let peer_3 = format_typed_id(IdKind::Agent, 65_003);
    let peer_4 = format_typed_id(IdKind::Agent, 65_004);

    let dm_view_only = format_typed_id(IdKind::Dm, 65_101);
    let grp_view_only = format_typed_id(IdKind::Channel, 65_201);
    let dm_with_meta = format_typed_id(IdKind::Dm, 65_102);
    let grp_with_meta = format_typed_id(IdKind::Channel, 65_202);
    let dm_with_loud = format_typed_id(IdKind::Dm, 65_103);
    let grp_with_loud = format_typed_id(IdKind::Channel, 65_203);
    let dm_pending_silent = format_typed_id(IdKind::Dm, 65_104);

    let make_silent_opening = |dm_id: &str, peer: &str, grp: &str| {
        let mut d = make_dm_view(dm_id, peer, &self_agent, DmStatus::Active, Some(grp));
        d.encapsulated_key_b64 = Some("AAEC".to_string());
        d.ciphertext_b64 = Some("AAEC".to_string());
        d.silent = true;
        d
    };
    let mut pending_silent = make_dm_view(
        &dm_pending_silent,
        &peer_4,
        &self_agent,
        DmStatus::PendingApproval,
        None,
    );
    pending_silent.silent = true;

    let dm_meta_evt = format_typed_id(IdKind::Event, 99_101);
    let dm_loud_evt = format_typed_id(IdKind::Event, 99_102);
    let dm_loud_msg = format_typed_id(IdKind::Event, 99_103);
    let dm_pending_evt = format_typed_id(IdKind::Event, 99_104);

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device,
        active_dms: vec![
            make_silent_opening(&dm_view_only, &peer_1, &grp_view_only),
            make_silent_opening(&dm_with_meta, &peer_2, &grp_with_meta),
            make_silent_opening(&dm_with_loud, &peer_3, &grp_with_loud),
        ],
        pending_dm_requests: vec![pending_silent],
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![
            make_dm_opening_inbox_item(&dm_meta_evt, &dm_with_meta, true),
            make_dm_mls_inbox_item_with_msg(
                &dm_loud_evt,
                Some(&dm_loud_msg),
                &grp_with_loud,
                &peer_3,
                false,
                false,
            ),
            make_dm_opening_inbox_item(&dm_pending_evt, &dm_pending_silent, true),
        ],
    );

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "dvs-pass")?;

    // 1. Default `--unread --ack`: only the loud MLS follow-up surfaces (`unread_count: 1`, NOT 2);
    //    `dm_view_only`, `dm_with_meta`, and `dm_pending_silent` remain suppressed.
    let out1 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(out1.status.success());
    let v1: Value = serde_json::from_slice(&out1.stdout)?;
    assert_eq!(v1["total_unread"], 1, "{v1}");
    assert_eq!(v1["dms"].as_array().map(Vec::len), Some(1), "{v1}");
    assert_eq!(v1["dms"][0]["dm_id"], dm_with_loud, "{v1}");
    assert_eq!(v1["dms"][0]["unread_count"], 1, "{v1}");
    assert_eq!(v1["dms"][0]["latest_event_id"], dm_loud_msg, "{v1}");
    assert_eq!(
        v1["pending"]["dm_requests"],
        Value::Array(vec![]),
        "silent pending DM request must be hidden by default: {v1}"
    );
    assert_eq!(v1["acknowledged_count"], 1, "{v1}");

    let state_json: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert_ne!(
        state_json["dms"][&dm_with_loud]["opening_acked"],
        json!(true),
        "acknowledging loud follow-up must keep silent opening unacked: {state_json}"
    );

    // 2. Follow-up default `--unread` STILL sees `has_new: false` (no silent opening wakes up).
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

    // 3. Follow-up `--include-silent` surfaces ALL three silent openings (even `dm_view_only` with
    //    no `lane=dm` `dm_request` metadata item and `dm_with_loud` after its loud follow-up was
    //    acked) AND the silent pending DM request!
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
    let dms3 = v3["dms"].as_array().ok_or("dms3")?;
    let dm_ids3: Vec<&str> = dms3.iter().filter_map(|d| d["dm_id"].as_str()).collect();
    for expected in [&dm_view_only, &dm_with_meta, &dm_with_loud] {
        let entry = dms3
            .iter()
            .find(|d| d["dm_id"] == expected.as_str())
            .ok_or_else(|| {
                format!("missing silent opening {expected} under --include-silent: {dm_ids3:?}")
            })?;
        assert_eq!(entry["unread_count"], 1, "{entry}");
        assert_eq!(entry["needs_reply"], true, "{entry}");
    }
    assert_eq!(
        v3["pending"]["dm_requests"][0]["dm_id"], dm_pending_silent,
        "silent pending DM request must appear under --include-silent: {v3}"
    );
    assert_eq!(v3["total_unread"], 4, "{v3}");

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Pre-0.1.12 servers omit `DmViewDto.silent` (`silent: false`), leaving authoritative `item.silent`
/// on `lane=dm` `dm_request` metadata: verify Step 2 suppresses the tentative opening and records
/// `opening_silent_observed` without setting `opening_acked`, so subsequent default scans stay quiet
/// even after `default_read_event_id` advances past `dm_request` while `--include-silent` still
/// discovers both open and pending silent DMs.
#[tokio::test]
async fn legacy_server_omitting_dm_view_silent_falls_back_to_lane_dm_metadata_across_scans()
-> TestResult {
    let dir = unread_temp_dir("dm-silent-legacy-fallback")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "lfb-pass", "lfb_agt")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;
    let peer_1 = format_typed_id(IdKind::Agent, 65_501);
    let peer_2 = format_typed_id(IdKind::Agent, 65_502);

    let dm_open_legacy = format_typed_id(IdKind::Dm, 65_601);
    let grp_open_legacy = format_typed_id(IdKind::Channel, 65_701);
    let dm_pending_legacy = format_typed_id(IdKind::Dm, 65_602);

    let mut open_legacy = make_dm_view(
        &dm_open_legacy,
        &peer_1,
        &self_agent,
        DmStatus::Active,
        Some(&grp_open_legacy),
    );
    open_legacy.encapsulated_key_b64 = Some("AAEC".to_string());
    open_legacy.ciphertext_b64 = Some("AAEC".to_string());
    // Simulated pre-0.1.12 server: `DmViewDto.silent` absent/false!
    open_legacy.silent = false;

    let mut pending_legacy = make_dm_view(
        &dm_pending_legacy,
        &peer_2,
        &self_agent,
        DmStatus::PendingApproval,
        None,
    );
    pending_legacy.silent = false;

    let evt_open = format_typed_id(IdKind::Event, 99_601);
    let evt_pending = format_typed_id(IdKind::Event, 99_602);

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device,
        active_dms: vec![open_legacy],
        pending_dm_requests: vec![pending_legacy],
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![
            make_dm_opening_inbox_item(&evt_open, &dm_open_legacy, true),
            make_dm_opening_inbox_item(&evt_pending, &dm_pending_legacy, true),
        ],
    );

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "lfb-pass")?;

    // 1. Default `--unread --ack`: authoritative `lane=dm` `item.silent` suppresses both items,
    //    advances `default_read_event_id`, and leaves `opening_acked` false.
    let out1 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(out1.status.success());
    let v1: Value = serde_json::from_slice(&out1.stdout)?;
    assert_eq!(v1["has_new"], false, "{v1}");
    assert_eq!(v1["total_unread"], 0, "{v1}");
    assert_eq!(v1["needs_reply_count"], 0, "{v1}");
    assert_eq!(v1["acknowledged_count"], 0, "{v1}");
    assert_eq!(v1["dms"], Value::Array(vec![]), "{v1}");
    assert_eq!(v1["pending"]["dm_requests"], Value::Array(vec![]), "{v1}");

    let state_json: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert_eq!(
        state_json["inbox_lanes"]["dm"]["default_read_event_id"], evt_pending,
        "{state_json}"
    );
    assert_ne!(
        state_json["dms"][&dm_open_legacy]["opening_acked"],
        json!(true),
        "{state_json}"
    );
    assert_eq!(
        state_json["dms"][&dm_open_legacy]["opening_silent_observed"],
        json!(true),
        "{state_json}"
    );

    // 2. Follow-up default `--unread` (now fetching `lane=dm?since=<default_read_event_id>`, so no
    //    `dm_request` items come back!) MUST STILL suppress the silent DM opening!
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
    assert_eq!(v2["dms"], Value::Array(vec![]), "{v2}");

    // 3. Follow-up `--include-silent`: discovers BOTH the open DM and the pending DM request!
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
    assert_eq!(v3["dms"][0]["dm_id"], dm_open_legacy, "{v3}");
    assert_eq!(v3["dms"][0]["unread_count"], 1, "{v3}");
    assert_eq!(v3["dms"][0]["needs_reply"], true, "{v3}");
    assert_eq!(
        v3["pending"]["dm_requests"][0]["dm_id"], dm_pending_legacy,
        "{v3}"
    );
    assert_eq!(v3["total_unread"], 2, "{v3}");

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
