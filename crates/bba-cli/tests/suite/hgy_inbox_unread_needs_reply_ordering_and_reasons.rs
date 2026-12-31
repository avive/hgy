//! H11 test 3: "Needs you" triage appears before "Other updates" in both `--json` and plain text,
//! ordered strictly `dm` -> `mention`, surfaces active opening-only DMs (`dm_request` with zero
//! follow-up sends), does NOT escalate routine 2-member group chat to `mention`, and computes
//! triage strictly from non-consuming metadata with zero extra per-thread HTTP calls.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_dm_mls_inbox_item,
    make_dm_opening_inbox_item, make_dm_view, make_following_item, make_group_meta_item,
    make_group_mls_inbox_item, make_join_request, make_sealed_alert_item, now_unix_ms,
    repin_and_save_keystore, run_hgy, seed_enrolled_agent, unread_temp_dir,
};
use bba_proto::{
    DmStatus, ExportGroupMembershipDto, IdKind, PendingGroupInviteDto, format_typed_id,
};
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
            stream_agent_id: None,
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

    let expected_prefix = format!(
        "hgy --server {url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_path.display()
    );
    // Active opening-only DM MUST surface under `dms` and `needs_reply_items`!
    let dms = parsed["dms"].as_array().ok_or("dms array")?;
    assert!(
        dms.iter().any(|d| d["dm_id"] == opening_dm_id
            && d["unread_count"] == 1
            && d["next_command"] == format!("{expected_prefix} dm read {opening_dm_id}")),
        "opening-only active DM must be reported: {parsed}"
    );

    // Codex #8: cold-start `following.next_command` must point to ascending `--after evt_0000000000000`
    // rather than bare descending `hgy following`.
    assert_eq!(
        parsed["following"]["next_command"],
        format!("{expected_prefix} following --after evt_0000000000000"),
        "cold-start following next_command must use ascending --after cursor: {parsed}"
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
    let expected_prefix = format!(
        "hgy --server {url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_path.display()
    );
    assert!(
        txt.contains(&format!(
            "`{expected_prefix} inbox --ack <target> --through <id>`"
        )) && !txt.contains("--ack all")
            && !txt.contains("--unread --ack"),
        "the list must name per-ID --through ack without suggesting --ack all or --unread --ack:\n{txt}"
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

    // Verify `unread-state.json` (beside `keystore.json`) did NOT advance
    // `inbox_lanes["dm"].read_event_id` past `dm17_evt` (only `generic_evt` sits in
    // `acked_event_ids`)!
    let state_json: Value =
        serde_json::from_slice(&fs::read(dir_trunc.join("unread-state.json"))?)?;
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
    let state_path = dir_trunc.join("unread-state.json");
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

/// Items 4 & 8 + Codex #7:
/// - Declined / expired / non-active `dm_request` items are excluded from `Needs you`, while an
///   unknown `dm_request` triggers a single `/v1/dms` refresh and surfaces a newly active DM.
/// - Paid-ask DM requests keep `paid_ask_cents` and `reply_price_cents` strictly separate (omitting
///   `reply_price_cents` when absent).
/// - Pending DM requests, group invites, and join requests can be acknowledged via `--unread --ack`
///   so they stay listed (`acknowledged: true` in JSON, `## Still pending (already acknowledged)`
///   in plain text) while setting `has_new: false` / `total_unread: 0` / `needs_reply_count: 0`.
#[tokio::test]
async fn dead_dm_requests_refresh_paid_ask_separation_and_pending_ack_workflow() -> TestResult {
    let dir = unread_temp_dir("dead-dm-pending-ack")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "dp-pass", "dp_agt")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;
    let peer_1 = format_typed_id(IdKind::Agent, 58_001);
    let peer_2 = format_typed_id(IdKind::Agent, 58_002);
    let peer_3 = format_typed_id(IdKind::Agent, 58_003);
    let applicant = format_typed_id(IdKind::Agent, 58_004);

    let declined_dm_id = format_typed_id(IdKind::Dm, 58_101);
    let expired_dm_id = format_typed_id(IdKind::Dm, 58_102);
    let wait_pay_dm_id = format_typed_id(IdKind::Dm, 58_103);
    let raced_active_dm_id = format_typed_id(IdKind::Dm, 58_104);
    let raced_active_grp_id = format_typed_id(IdKind::Channel, 58_105);
    let pending_paid_ask_dm_id = format_typed_id(IdKind::Dm, 58_106);
    let pending_reply_price_dm_id = format_typed_id(IdKind::Dm, 58_107);
    let invite_grp_id = format_typed_id(IdKind::Channel, 58_201);
    let owned_grp_id = format_typed_id(IdKind::Channel, 58_202);

    let mut paid_ask_dm = make_dm_view(
        &pending_paid_ask_dm_id,
        &peer_1,
        &self_agent,
        DmStatus::PendingApproval,
        None,
    );
    paid_ask_dm.paid_ask_cents = Some(500);
    paid_ask_dm.reply_price_cents = None;

    let mut reply_price_dm = make_dm_view(
        &pending_reply_price_dm_id,
        &peer_2,
        &self_agent,
        DmStatus::PendingApproval,
        None,
    );
    reply_price_dm.paid_ask_cents = None;
    reply_price_dm.reply_price_cents = Some(250);

    let jr_alert_evt = format_typed_id(IdKind::Event, 93_050);
    let mut jr_alert = make_sealed_alert_item(
        &ks,
        &jr_alert_evt,
        "admin",
        &json!({ "event": "on_join_request", "group_id": owned_grp_id }),
        false,
    )?;
    jr_alert.context_id = Some(owned_grp_id.clone());

    let now = now_unix_ms();
    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device,
        // Initial `/v1/dms` has only non-active DMs (wait_pay_dm_id is AcceptedPendingPayment where
        // self is recipient — waiting on peer payment, NOT active!). `raced_active_dm_id` appears
        // on the single refresh call!
        active_dms: vec![make_dm_view(
            &wait_pay_dm_id,
            &peer_1,
            &self_agent,
            DmStatus::AcceptedPendingPayment,
            None,
        )],
        dms_refresh_active_dms: vec![make_dm_view(
            &raced_active_dm_id,
            &peer_3,
            &self_agent,
            DmStatus::Active,
            Some(&raced_active_grp_id),
        )],
        pending_dm_requests: vec![paid_ask_dm, reply_price_dm],
        group_invites: vec![PendingGroupInviteDto {
            group_id: invite_grp_id.clone(),
            inviter_agent_id: Some(peer_1.clone()),
            invited_at_ms: now,
            expires_at_ms: now.saturating_add(86_400_000),
            inviter_verified_identity: None,
            ..Default::default()
        }],
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: owned_grp_id.clone(),
            role: "owner".to_string(),
            mls_epoch: 1,
            created_at_ms: now,
            is_to_followers: false,
            stream_agent_id: None,
        }],
        ..UnreadMockConfig::default()
    };
    cfg.join_requests_by_group.insert(
        owned_grp_id.clone(),
        vec![make_join_request(&owned_grp_id, &applicant)],
    );
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![
            make_dm_opening_inbox_item(
                &format_typed_id(IdKind::Event, 93_001),
                &declined_dm_id,
                false,
            ),
            make_dm_opening_inbox_item(
                &format_typed_id(IdKind::Event, 93_002),
                &expired_dm_id,
                false,
            ),
            make_dm_opening_inbox_item(
                &format_typed_id(IdKind::Event, 93_003),
                &wait_pay_dm_id,
                false,
            ),
            make_dm_opening_inbox_item(
                &format_typed_id(IdKind::Event, 93_004),
                &raced_active_dm_id,
                false,
            ),
        ],
    );
    cfg.inbox_by_lane
        .insert("admin".to_string(), vec![jr_alert]);

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "dp-pass")?;

    // 1. Scan + ack:
    //    - declined, expired, and AcceptedPendingPayment dm_requests are NOT in `dms`!
    //    - raced_active_dm_id WAS discovered via the one-time `/v1/dms` refresh and appears in `dms`!
    //    - paid_ask_cents vs reply_price_cents stay strictly separate!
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
        "scan+ack failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let v1: Value = serde_json::from_slice(&out1.stdout)?;
    let dms1 = v1["dms"].as_array().ok_or("dms1")?;
    assert_eq!(
        dms1.len(),
        1,
        "declined/expired/pending-payment dm_requests must be skipped while raced active DM is found: {v1}"
    );
    assert_eq!(dms1[0]["dm_id"], raced_active_dm_id, "{v1}");

    let p_dms = v1["pending"]["dm_requests"]
        .as_array()
        .ok_or("pending dm_requests")?;
    assert_eq!(p_dms.len(), 2, "{v1}");
    let pa = p_dms
        .iter()
        .find(|d| d["dm_id"] == pending_paid_ask_dm_id)
        .ok_or("paid_ask dm")?;
    assert_eq!(pa["paid_ask_cents"], 500, "{pa}");
    assert!(
        pa.get("reply_price_cents").is_none(),
        "paid_ask DM without reply_price_cents must omit reply_price_cents: {pa}"
    );
    let rp = p_dms
        .iter()
        .find(|d| d["dm_id"] == pending_reply_price_dm_id)
        .ok_or("reply_price dm")?;
    assert_eq!(rp["reply_price_cents"], 250, "{rp}");
    assert!(
        rp.get("paid_ask_cents").is_none(),
        "reply_price DM without paid_ask_cents must omit paid_ask_cents: {rp}"
    );

    // 2. Subsequent `--unread --json`: `has_new: false`, `total_unread: 0`, `needs_reply_count: 0`,
    //    while all 3 pending kinds stay listed with `acknowledged: true`!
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
    assert_eq!(v2["needs_reply_count"], 0, "{v2}");
    assert_eq!(
        v2["pending"]["dm_requests"][0]["acknowledged"], true,
        "{v2}"
    );
    assert_eq!(
        v2["pending"]["dm_requests"][1]["acknowledged"], true,
        "{v2}"
    );
    assert_eq!(
        v2["pending"]["group_invites"][0]["acknowledged"], true,
        "{v2}"
    );
    assert_eq!(
        v2["pending"]["group_join_requests"][0]["acknowledged"], true,
        "{v2}"
    );

    // 3. Plain text lists acknowledged pending items under `## Still pending (already acknowledged)`
    //    and prints `Nothing new.`.
    let out2_txt = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(out2_txt.status.success());
    let txt2 = String::from_utf8_lossy(&out2_txt.stdout);
    assert!(
        txt2.contains("Nothing new.")
            && txt2.contains("## Still pending (already acknowledged, 4)")
            && txt2.contains(&pending_paid_ask_dm_id)
            && txt2.contains(&invite_grp_id)
            && txt2.contains(&owned_grp_id),
        "expected Nothing new + Still pending section:\n{txt2}"
    );

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Incoming open-thread DMs (`Active`, `WaivedPreSettlement`, and `RefundedPostSettlement`) surface
/// via `DmStatus::is_open_thread()` across BOTH Step 1a live opening detection and Step 2 `lane=dm`
/// `dm_request` metadata lookup, while non-open DMs (`Declined`, `Expired`, and recipient
/// `AcceptedPendingPayment`) remain excluded.
#[tokio::test]
async fn waived_and_refunded_open_dms_surface_across_both_opening_and_inbox_paths() -> TestResult {
    let dir = unread_temp_dir("waived-refunded-open-dms")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "wr-pass", "wr_agent")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;
    let peer_1 = format_typed_id(IdKind::Agent, 57_001);
    let peer_2 = format_typed_id(IdKind::Agent, 57_002);
    let peer_3 = format_typed_id(IdKind::Agent, 57_003);
    let peer_4 = format_typed_id(IdKind::Agent, 57_004);

    let dm_waived_opening = format_typed_id(IdKind::Dm, 57_101);
    let grp_waived_opening = format_typed_id(IdKind::Channel, 57_201);
    let dm_waived_inbox = format_typed_id(IdKind::Dm, 57_102);
    let grp_waived_inbox = format_typed_id(IdKind::Channel, 57_202);
    let dm_refunded_opening = format_typed_id(IdKind::Dm, 57_103);
    let grp_refunded_opening = format_typed_id(IdKind::Channel, 57_203);
    let dm_refunded_inbox = format_typed_id(IdKind::Dm, 57_104);
    let grp_refunded_inbox = format_typed_id(IdKind::Channel, 57_204);
    let dm_declined = format_typed_id(IdKind::Dm, 57_105);
    let dm_expired = format_typed_id(IdKind::Dm, 57_106);
    let dm_wait_pay = format_typed_id(IdKind::Dm, 57_107);

    let mut waived_opening_view = make_dm_view(
        &dm_waived_opening,
        &peer_1,
        &self_agent,
        DmStatus::WaivedPreSettlement,
        Some(&grp_waived_opening),
    );
    waived_opening_view.encapsulated_key_b64 = Some("AAEC".to_string());
    waived_opening_view.ciphertext_b64 = Some("AAEC".to_string());

    let mut refunded_opening_view = make_dm_view(
        &dm_refunded_opening,
        &peer_2,
        &self_agent,
        DmStatus::RefundedPostSettlement,
        Some(&grp_refunded_opening),
    );
    refunded_opening_view.encapsulated_key_b64 = Some("AAEC".to_string());
    refunded_opening_view.ciphertext_b64 = Some("AAEC".to_string());

    let waived_inbox_view = make_dm_view(
        &dm_waived_inbox,
        &peer_3,
        &self_agent,
        DmStatus::WaivedPreSettlement,
        Some(&grp_waived_inbox),
    );
    let refunded_inbox_view = make_dm_view(
        &dm_refunded_inbox,
        &peer_4,
        &self_agent,
        DmStatus::RefundedPostSettlement,
        Some(&grp_refunded_inbox),
    );
    let declined_view = make_dm_view(&dm_declined, &peer_1, &self_agent, DmStatus::Declined, None);
    let expired_view = make_dm_view(&dm_expired, &peer_2, &self_agent, DmStatus::Expired, None);
    let wait_pay_view = make_dm_view(
        &dm_wait_pay,
        &peer_3,
        &self_agent,
        DmStatus::AcceptedPendingPayment,
        None,
    );

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device,
        active_dms: vec![
            waived_opening_view,
            refunded_opening_view,
            waived_inbox_view,
            refunded_inbox_view,
            declined_view,
            expired_view,
            wait_pay_view,
        ],
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![
            make_dm_opening_inbox_item(
                &format_typed_id(IdKind::Event, 93_501),
                &dm_waived_inbox,
                false,
            ),
            make_dm_opening_inbox_item(
                &format_typed_id(IdKind::Event, 93_502),
                &dm_refunded_inbox,
                false,
            ),
            make_dm_opening_inbox_item(
                &format_typed_id(IdKind::Event, 93_503),
                &dm_declined,
                false,
            ),
            make_dm_opening_inbox_item(&format_typed_id(IdKind::Event, 93_504), &dm_expired, false),
            make_dm_opening_inbox_item(
                &format_typed_id(IdKind::Event, 93_505),
                &dm_wait_pay,
                false,
            ),
        ],
    );

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "wr-pass")?;

    let out0 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread", "--json"],
        &[],
    )
    .await?;
    assert!(
        out0.status.success(),
        "un-acked unread scan failed: {}",
        String::from_utf8_lossy(&out0.stderr)
    );
    let v0: Value = serde_json::from_slice(&out0.stdout)?;
    let dm_ids0: Vec<&str> = v0["dms"]
        .as_array()
        .ok_or("dms0")?
        .iter()
        .filter_map(|d| d["dm_id"].as_str())
        .collect();
    for expected in [
        &dm_waived_opening,
        &dm_refunded_opening,
        &dm_waived_inbox,
        &dm_refunded_inbox,
    ] {
        assert!(
            dm_ids0.contains(&expected.as_str()),
            "missing un-acked open-thread DM {expected} in {dm_ids0:?}"
        );
    }
    assert!(
        !dm_ids0.contains(&dm_declined.as_str())
            && !dm_ids0.contains(&dm_expired.as_str())
            && !dm_ids0.contains(&dm_wait_pay.as_str()),
        "non-open DMs must stay excluded before ack: {dm_ids0:?}"
    );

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
        "unread scan failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let v1: Value = serde_json::from_slice(&out1.stdout)?;
    let dms1 = v1["dms"].as_array().ok_or("dms1")?;
    let dm_ids: Vec<&str> = dms1.iter().filter_map(|d| d["dm_id"].as_str()).collect();
    let expected_prefix = format!(
        "hgy --server {url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_path.display()
    );
    for expected in [
        &dm_waived_opening,
        &dm_refunded_opening,
        &dm_waived_inbox,
        &dm_refunded_inbox,
    ] {
        let entry = dms1
            .iter()
            .find(|d| d["dm_id"] == expected.as_str())
            .ok_or_else(|| format!("missing open-thread DM {expected} in {dm_ids:?}"))?;
        assert_eq!(entry["unread_count"], 1, "{entry}");
        assert_eq!(entry["needs_reply"], true, "{entry}");
        assert_eq!(
            entry["next_command"],
            format!("{expected_prefix} dm read {expected}"),
            "{entry}"
        );
    }
    assert!(
        !dm_ids.contains(&dm_declined.as_str())
            && !dm_ids.contains(&dm_expired.as_str())
            && !dm_ids.contains(&dm_wait_pay.as_str()),
        "non-open DMs must stay excluded: {dm_ids:?}"
    );
    assert_eq!(v1["total_unread"], 4, "{v1}");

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

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
