//! H11 test 3: "Needs you" triage appears before "Other updates" in both `--json` and plain text,
//! ordered strictly `dm` -> `mention`, surfaces active opening-only DMs (`dm_request` with zero
//! follow-up sends), does NOT escalate routine 2-member group chat to `mention`, and computes
//! triage strictly from non-consuming metadata with zero extra per-thread HTTP calls.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_dm_mls_inbox_item,
    make_dm_opening_inbox_item, make_dm_view, make_following_item, make_group_meta_item,
    make_group_mls_inbox_item, make_sealed_alert_item, now_unix_ms, repin_and_save_keystore,
    run_hgy, seed_enrolled_agent, unread_temp_dir,
};
use bba_proto::{DmStatus, ExportGroupMembershipDto, IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;

#[tokio::test]
async fn inbox_unread_orders_needs_you_dm_then_mention_covers_opening_dm_and_avoids_two_member_escalation()
-> TestResult {
    let dir = unread_temp_dir("needs-reply-order")?;
    let peer_id = format_typed_id(IdKind::Agent, 56_001);
    let peer_2 = format_typed_id(IdKind::Agent, 56_002);
    let dm_id = format_typed_id(IdKind::Dm, 56_101);
    let dm_grp_id = format_typed_id(IdKind::Channel, 56_102);
    let opening_dm_id = format_typed_id(IdKind::Dm, 56_104);
    let opening_dm_grp_id = format_typed_id(IdKind::Channel, 56_105);
    let pending_dm_id = format_typed_id(IdKind::Dm, 56_103);
    let two_member_grp_id = format_typed_id(IdKind::Channel, 56_201);
    let post_id = format_typed_id(IdKind::Post, 56_301);

    let dm_evt = format_typed_id(IdKind::Event, 91_001);
    let opening_dm_evt = format_typed_id(IdKind::Event, 91_002);
    let two_member_inbox_evt = format_typed_id(IdKind::Event, 91_003);
    let two_member_msg_evt = format_typed_id(IdKind::Event, 91_004);
    let mention_evt = format_typed_id(IdKind::Event, 91_010);
    let admin_info_evt = format_typed_id(IdKind::Event, 91_030);
    let following_evt = format_typed_id(IdKind::Event, 91_040);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_template) = seed_enrolled_agent(&dir, &probe.http_url(), "nr-pass", "nr_agent")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;

    let mention_alert = make_sealed_alert_item(
        &ks_template,
        &mention_evt,
        "social",
        &json!({ "event": "on_mention", "post_id": post_id }),
        false,
    )?;
    let info_alert = make_sealed_alert_item(
        &ks_template,
        &admin_info_evt,
        "admin",
        &json!({ "event": "standing_updated" }),
        false,
    )?;

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device,
        active_dms: vec![
            make_dm_view(
                &dm_id,
                &peer_id,
                &self_agent,
                DmStatus::Active,
                Some(&dm_grp_id),
            ),
            // Opening-only active DM: `dm_request` arrived in `lane=dm`, zero follow-up MLS sends.
            make_dm_view(
                &opening_dm_id,
                &peer_2,
                &self_agent,
                DmStatus::Active,
                Some(&opening_dm_grp_id),
            ),
        ],
        pending_dm_requests: vec![make_dm_view(
            &pending_dm_id,
            &peer_id,
            &self_agent,
            DmStatus::PendingApproval,
            None,
        )],
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: two_member_grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: now_unix_ms(),
            is_to_followers: false,
        }],
        following_items: vec![make_following_item(
            &following_evt,
            &post_id,
            &peer_id,
            "Regular update",
            "Regular body",
        )],
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![
            make_dm_mls_inbox_item(&dm_evt, &dm_grp_id, &peer_id, false, false),
            make_dm_opening_inbox_item(&opening_dm_evt, &opening_dm_id, false),
            // Automatic 2-member group inbox copy: must prioritize scanning, NOT escalate to mention.
            make_group_mls_inbox_item(
                &two_member_inbox_evt,
                &two_member_msg_evt,
                &two_member_grp_id,
                false,
                false,
            ),
        ],
    );
    cfg.group_meta_by_group.insert(
        two_member_grp_id.clone(),
        vec![make_group_meta_item(
            &two_member_msg_evt,
            &two_member_grp_id,
            &peer_id,
            false,
            false,
        )],
    );
    cfg.inbox_by_lane
        .insert("social".to_string(), vec![mention_alert]);
    cfg.inbox_by_lane
        .insert("admin".to_string(), vec![info_alert]);

    let mut srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let mut ks_final = ks_template;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks_final, &url, "nr-pass")?;

    let out_json = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(
        out_json.status.success(),
        "failed: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out_json.stdout)?;

    // Active opening-only DM MUST surface under `dms` and `needs_reply_items`!
    let dms = parsed["dms"].as_array().ok_or("dms array")?;
    assert!(
        dms.iter().any(|d| d["dm_id"] == opening_dm_id
            && d["unread_count"] == 1
            && d["next_command"] == format!("hgy dm read {opening_dm_id}")),
        "opening-only active DM must be reported: {parsed}"
    );

    // Ordinary 2-member group chat MUST appear under `groups` with `needs_reply: false`!
    let groups = parsed["groups"].as_array().ok_or("groups array")?;
    assert_eq!(groups.len(), 1, "{parsed}");
    assert_eq!(groups[0]["group_id"], two_member_grp_id, "{parsed}");
    assert_eq!(groups[0]["needs_reply"], false, "{parsed}");
    assert!(groups[0]["needs_reply_reason"].is_null(), "{parsed}");

    // Strict `dm -> mention` ordering (no `"question"` reason anywhere).
    let items = parsed["needs_reply_items"]
        .as_array()
        .ok_or("needs_reply_items array")?;
    let reasons: Vec<&str> = items
        .iter()
        .filter_map(|i| i["needs_reply_reason"].as_str())
        .collect();
    assert_eq!(
        reasons,
        vec!["dm", "dm", "dm", "mention"],
        "expected strict dm (active + opening + pending) -> mention ordering: {parsed}"
    );
    assert_eq!(parsed["needs_reply_count"], 4, "{parsed}");

    // Verify ZERO extra per-thread `/v1/posts/{id}` or `/v1/dms/{id}/messages` calls were made!
    let reqs = srv.drain_requests();
    assert!(
        reqs.iter()
            .all(|(_, t)| !t.starts_with("/v1/dms/") && !t.starts_with("/v1/posts/")),
        "needs_reply triage must not issue per-thread HTTP calls: {reqs:?}"
    );

    // Plain text: `## Needs you` precedes `## Other updates`, `dm` precedes `mention`, and the
    // 2-member group lands under `## Other updates`.
    let out_txt = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(out_txt.status.success());
    let txt = String::from_utf8_lossy(&out_txt.stdout);
    let needs_pos = txt
        .find("## Needs you")
        .ok_or("missing Needs you heading")?;
    let other_pos = txt
        .find("## Other updates")
        .ok_or("missing Other updates heading")?;
    assert!(needs_pos < other_pos, "Needs you must come first:\n{txt}");
    let dm_pos = txt.find("dm |").ok_or("missing dm row")?;
    let mention_pos = txt.find("mention |").ok_or("missing mention row")?;
    let grp_pos = txt
        .find(&two_member_grp_id)
        .ok_or("missing 2-member group row")?;
    assert!(
        dm_pos < mention_pos && mention_pos < other_pos && other_pos < grp_pos,
        "expected dm < mention < Other updates < 2-member group:\n{txt}"
    );

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// 0111-H11B HIGH 3: Short `/v1/dms` pages (< 200 entries with `next_cursor`, matching 3 MiB
/// serialized store cutoffs) continue pagination until `next_cursor` is `None`, so DMs on later
/// short pages are recognized as DMs and never misclassified as group hints; and if `/v1/dms`
/// actually hits `MAX_DMS_MAP_PAGES` (16 pages), `page_limit_reached` is reported and an unknown
/// `grp_...` in `lane=dm` is never acknowledged away.
#[tokio::test]
async fn short_dm_inventory_pages_continue_and_truncated_inventory_preserves_omitted_dm()
-> TestResult {
    let dir = unread_temp_dir("short-dm-pages")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_template) = seed_enrolled_agent(&dir, &probe.http_url(), "sdm-pass", "sdm_agt")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;
    let peer_id = format_typed_id(IdKind::Agent, 56_501);

    // 1. Short DM pages (page_size = 2 across 5 active DMs -> 3 pages, all < 200 items).
    //    Message arrives in DM #5 on page 3!
    let mut five_dms = Vec::with_capacity(5);
    for idx in 1..=5u64 {
        let did = format_typed_id(IdKind::Dm, 56_600 + idx);
        let gid = format_typed_id(IdKind::Channel, 56_700 + idx);
        five_dms.push(make_dm_view(
            &did,
            &peer_id,
            &self_agent,
            DmStatus::Active,
            Some(&gid),
        ));
    }
    let dm5_id = five_dms[4].dm_id.clone();
    let dm5_grp = five_dms[4].group_id.clone().ok_or("dm5 group_id")?;
    let dm5_evt = format_typed_id(IdKind::Event, 91_501);

    let mut cfg_short = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        active_dms: five_dms,
        dms_page_size: Some(2),
        ..UnreadMockConfig::default()
    };
    cfg_short.inbox_by_lane.insert(
        "dm".to_string(),
        vec![make_dm_mls_inbox_item(
            &dm5_evt, &dm5_grp, &peer_id, false, false,
        )],
    );
    let mut srv_short = UnreadMockServer::start_http(cfg_short).await?;
    let url_short = srv_short.http_url();
    let mut ks_short = ks_template.clone();
    let (ks_path, pass_path) =
        repin_and_save_keystore(&dir, &mut ks_short, &url_short, "sdm-pass")?;

    let out_short = run_hgy(
        &dir,
        &url_short,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(
        out_short.status.success(),
        "short DM pages failed: {}",
        String::from_utf8_lossy(&out_short.stderr)
    );
    let vs: Value = serde_json::from_slice(&out_short.stdout)?;
    assert_eq!(
        vs["dms"][0]["dm_id"], dm5_id,
        "DM #5 on short page 3 must be found: {vs}"
    );
    assert_eq!(vs["dms"][0]["unread_count"], 1, "{vs}");
    assert_eq!(vs["dms"][0]["needs_reply"], true, "{vs}");
    assert_eq!(vs["scan"]["page_limit_reached"], false, "{vs}");
    let dm_list_calls = srv_short
        .drain_requests()
        .into_iter()
        .filter(|(_, t)| t.starts_with("/v1/dms?"))
        .count();
    assert_eq!(dm_list_calls, 3, "expected 3 paginated /v1/dms calls");
    srv_short.shutdown().await;

    // 2. Truncated DM inventory (17 DMs with page_size = 1 > MAX_DMS_MAP_PAGES = 16):
    //    Message in omitted DM #17 followed by a visible generic alert in `lane=dm`.
    //    `--unread --ack` must report `page_limit_reached: true` with `"dms"`, ack ONLY the
    //    visible generic alert, and NEVER advance `lane=dm`'s contiguous cursor past DM #17!
    let dir_trunc = unread_temp_dir("trunc-dm-pages")?;
    let mut seventeen_dms = Vec::with_capacity(17);
    for idx in 1..=17u64 {
        let did = format_typed_id(IdKind::Dm, 56_800 + idx);
        let gid = format_typed_id(IdKind::Channel, 56_900 + idx);
        seventeen_dms.push(make_dm_view(
            &did,
            &peer_id,
            &self_agent,
            DmStatus::Active,
            Some(&gid),
        ));
    }
    let dm17_id = seventeen_dms[16].dm_id.clone();
    let dm17_grp = seventeen_dms[16].group_id.clone().ok_or("dm17 group_id")?;
    let dm17_evt = format_typed_id(IdKind::Event, 91_601);
    let generic_evt = format_typed_id(IdKind::Event, 91_602);
    let generic_alert = make_sealed_alert_item(
        &ks_template,
        &generic_evt,
        "dm",
        &json!({ "event": "on_dm_accepted" }),
        false,
    )?;

    let mut cfg_trunc = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        active_dms: seventeen_dms.clone(),
        dms_page_size: Some(1),
        ..UnreadMockConfig::default()
    };
    cfg_trunc.inbox_by_lane.insert(
        "dm".to_string(),
        vec![
            make_dm_mls_inbox_item(&dm17_evt, &dm17_grp, &peer_id, false, false),
            generic_alert.clone(),
        ],
    );
    let srv_trunc = UnreadMockServer::start_http(cfg_trunc).await?;
    let url_trunc = srv_trunc.http_url();
    let mut ks_trunc = ks_template.clone();
    let (ks_t_path, pass_t_path) =
        repin_and_save_keystore(&dir_trunc, &mut ks_trunc, &url_trunc, "sdm-pass")?;

    let out_trunc = run_hgy(
        &dir_trunc,
        &url_trunc,
        &ks_t_path,
        &pass_t_path,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(out_trunc.status.success());
    let vt: Value = serde_json::from_slice(&out_trunc.stdout)?;
    assert_eq!(vt["scan"]["page_limit_reached"], true, "{vt}");
    assert_eq!(vt["scan"]["truncated_sources"], json!(["dms"]), "{vt}");
    assert_eq!(vt["lanes"][0]["lane"], "dm", "{vt}");
    assert_eq!(vt["lanes"][0]["unread_count"], 1, "{vt}");
    assert_eq!(vt["acked"], true, "{vt}");

    // Verify `unread-state.json` did NOT advance `inbox_lanes["dm"].read_event_id` past `dm17_evt`
    // (only `generic_evt` sits in `acked_event_ids`)!
    let state_json: Value =
        serde_json::from_slice(&fs::read(dir_trunc.join(".hgy").join("unread-state.json"))?)?;
    assert!(
        state_json["inbox_lanes"]["dm"]["read_event_id"].is_null(),
        "lane=dm contiguous watermark must NOT advance past unknown DM under truncated inventory: {state_json}"
    );
    assert_eq!(
        state_json["inbox_lanes"]["dm"]["acked_event_ids"],
        json!([generic_evt]),
        "only the shown generic alert should be individually acked: {state_json}"
    );
    srv_trunc.shutdown().await;

    // Now verify with un-truncated DM inventory on the SAME server identity (`unread-state.json`
    // kept) that `dm17` is STILL discovered and `generic_evt` is NOT re-reported!
    let mut cfg_full = UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device,
        active_dms: seventeen_dms,
        dms_page_size: None,
        ..UnreadMockConfig::default()
    };
    cfg_full.inbox_by_lane.insert(
        "dm".to_string(),
        vec![
            make_dm_mls_inbox_item(&dm17_evt, &dm17_grp, &peer_id, false, false),
            generic_alert,
        ],
    );
    let srv_full = UnreadMockServer::start_http(cfg_full).await?;
    let url_full = srv_full.http_url();
    // Copy the unread-state.json bound to the new mock port so we verify exact persistence recovery.
    let state_path = dir_trunc.join(".hgy").join("unread-state.json");
    let mut rebound = state_json;
    rebound["server_url"] = json!(url_full);
    fs::write(&state_path, serde_json::to_vec_pretty(&rebound)?)?;
    let mut ks_full = ks_template;
    let (ks_f_path, pass_f_path) =
        repin_and_save_keystore(&dir_trunc, &mut ks_full, &url_full, "sdm-pass")?;

    let out_full = run_hgy(
        &dir_trunc,
        &url_full,
        &ks_f_path,
        &pass_f_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(out_full.status.success());
    let vf: Value = serde_json::from_slice(&out_full.stdout)?;
    assert_eq!(
        vf["dms"][0]["dm_id"], dm17_id,
        "omitted DM #17 must survive and be reported: {vf}"
    );
    assert_eq!(vf["dms"][0]["unread_count"], 1, "{vf}");
    assert_eq!(
        vf["lanes"],
        Value::Array(vec![]),
        "already-acked generic alert must not reappear: {vf}"
    );

    srv_full.shutdown().await;
    let _ = fs::remove_dir_all(&dir_trunc);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
