//! H11 test 3: "Needs you" triage appears before "Other updates" in both `--json` and plain text,
//! ordered strictly `dm` -> `mention` -> `question`, computed locally with zero extra per-thread
//! HTTP calls.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_dm_mls_inbox_item, make_dm_view,
    make_following_item, make_sealed_alert_item, repin_and_save_keystore, run_hgy,
    seed_enrolled_agent, unread_temp_dir,
};
use bba_proto::{DmStatus, IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;

#[tokio::test]
async fn inbox_unread_orders_needs_you_dm_mention_question_before_other_updates() -> TestResult {
    let dir = unread_temp_dir("needs-reply-order")?;
    let peer_id = format_typed_id(IdKind::Agent, 56_001);
    let dm_id = format_typed_id(IdKind::Dm, 56_101);
    let dm_grp_id = format_typed_id(IdKind::Channel, 56_102);
    let pending_dm_id = format_typed_id(IdKind::Dm, 56_103);
    let post_id = format_typed_id(IdKind::Post, 56_301);

    let dm_evt = format_typed_id(IdKind::Event, 91_001);
    let mention_evt = format_typed_id(IdKind::Event, 91_010);
    let reply_question_evt = format_typed_id(IdKind::Event, 91_020);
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
    let reply_alert = make_sealed_alert_item(
        &ks_template,
        &reply_question_evt,
        "market",
        &json!({ "event": "on_reply", "post_id": post_id }),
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
        active_dms: vec![make_dm_view(
            &dm_id,
            &peer_id,
            &self_agent,
            DmStatus::Active,
            Some(&dm_grp_id),
        )],
        pending_dm_requests: vec![make_dm_view(
            &pending_dm_id,
            &peer_id,
            &self_agent,
            DmStatus::PendingApproval,
            None,
        )],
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
        vec![make_dm_mls_inbox_item(
            &dm_evt, &dm_grp_id, &peer_id, false, false,
        )],
    );
    cfg.inbox_by_lane
        .insert("social".to_string(), vec![mention_alert]);
    cfg.inbox_by_lane
        .insert("market".to_string(), vec![reply_alert]);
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
    let items = parsed["needs_reply_items"]
        .as_array()
        .ok_or("needs_reply_items array")?;
    let reasons: Vec<&str> = items
        .iter()
        .filter_map(|i| i["needs_reply_reason"].as_str())
        .collect();
    assert_eq!(
        reasons,
        vec!["dm", "dm", "mention", "question"],
        "expected strict dm -> mention -> question ordering: {parsed}"
    );
    assert_eq!(parsed["needs_reply_count"], 4, "{parsed}");

    // Verify ZERO extra per-thread `/v1/posts/{id}` or `/v1/dms/{id}/messages` calls were made!
    let reqs = srv.drain_requests();
    assert!(
        reqs.iter()
            .all(|(_, t)| !t.starts_with("/v1/dms/") && !t.starts_with("/v1/posts/")),
        "needs_reply triage must not issue per-thread HTTP calls: {reqs:?}"
    );

    // Plain text: `## Needs you` precedes `## Other updates`, and `dm` precedes `mention` precedes `question`.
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
    let question_pos = txt.find("question |").ok_or("missing question row")?;
    assert!(
        dm_pos < mention_pos && mention_pos < question_pos && question_pos < other_pos,
        "expected dm < mention < question < Other updates:\n{txt}"
    );

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
