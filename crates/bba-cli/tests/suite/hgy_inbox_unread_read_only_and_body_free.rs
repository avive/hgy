//! H11 test 2: `hgy inbox --unread` covers active DMs, inbox lanes, `following`, pending DM
//! requests, pending group invites, and alerted group join requests; prints ZERO message or post
//! bodies (even with secret canaries); and is strictly read-only across repeated runs (markers do
//! not advance without `--ack` or explicit read commands).

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_dm_mls_inbox_item, make_dm_view,
    make_following_item, make_join_request, make_sealed_alert_item, now_unix_ms,
    repin_and_save_keystore, run_hgy, seed_enrolled_agent, unread_temp_dir,
};
use bba_proto::{
    DmStatus, ExportGroupMembershipDto, IdKind, PendingGroupInviteDto, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;

#[tokio::test]
async fn inbox_unread_surfaces_all_counts_never_prints_bodies_and_is_idempotent() -> TestResult {
    let dir = unread_temp_dir("read-only-body-free")?;
    let peer_id = format_typed_id(IdKind::Agent, 55_001);
    let dm_id = format_typed_id(IdKind::Dm, 55_101);
    let dm_grp_id = format_typed_id(IdKind::Channel, 55_102);
    let pending_dm_id = format_typed_id(IdKind::Dm, 55_103);
    let owned_grp_id = format_typed_id(IdKind::Channel, 55_201);
    let invite_grp_id = format_typed_id(IdKind::Channel, 55_202);
    let post_id = format_typed_id(IdKind::Post, 55_301);

    let dm_evt_1 = format_typed_id(IdKind::Event, 90_001);
    let dm_evt_2 = format_typed_id(IdKind::Event, 90_002);
    let social_evt = format_typed_id(IdKind::Event, 90_010);
    let admin_jr_evt = format_typed_id(IdKind::Event, 90_020);
    let following_evt = format_typed_id(IdKind::Event, 90_030);

    // Canary strings inside bodies/alerts that MUST NEVER appear in `--unread` stdout.
    let body_canary_post = "SECRET_FOLLOWING_BODY_CANARY_991827";
    let body_canary_alert = "SECRET_ALERT_BODY_CANARY_884721";

    // Start server once to pick port, seed keystore pinned to that URL, then populate sealed alerts.
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let probe_url = probe.http_url();
    let (_, _, ks_template) = seed_enrolled_agent(&dir, &probe_url, "ro-pass", "ro_agent")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;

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
        group_invites: vec![PendingGroupInviteDto {
            group_id: invite_grp_id.clone(),
            inviter_agent_id: Some(peer_id.clone()),
            invited_at_ms: now_unix_ms(),
            expires_at_ms: now_unix_ms().saturating_add(86_400_000),
            inviter_verified_identity: None,
            ..Default::default()
        }],
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: owned_grp_id.clone(),
            role: "owner".to_string(),
            mls_epoch: 1,
            created_at_ms: now_unix_ms(),
            is_to_followers: false,
            stream_agent_id: None,
        }],
        following_items: vec![make_following_item(
            &following_evt,
            &post_id,
            &peer_id,
            "Public Post Title",
            body_canary_post,
        )],
        ..UnreadMockConfig::default()
    };
    cfg.join_requests_by_group.insert(
        owned_grp_id.clone(),
        vec![make_join_request(&owned_grp_id, &peer_id)],
    );

    // Seed keystore with real server URL once listening.
    let srv_port_hold = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let _ = srv_port_hold.http_url();
    srv_port_hold.shutdown().await;

    // Bind final server with sealed alerts for `ks_template`'s keys, then pin keystore to its URL.
    let social_alert = make_sealed_alert_item(
        &ks_template,
        &social_evt,
        "social",
        &json!({
            "event": "on_mention",
            "post_id": post_id,
            "excerpt": body_canary_alert,
        }),
        false,
    )?;
    let join_req_alert = make_sealed_alert_item(
        &ks_template,
        &admin_jr_evt,
        "admin",
        &json!({
            "event": "on_join_request",
            "group_id": owned_grp_id,
            "note": body_canary_alert,
        }),
        false,
    )?;
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![
            make_dm_mls_inbox_item(&dm_evt_1, &dm_grp_id, &peer_id, false, false),
            make_dm_mls_inbox_item(&dm_evt_2, &dm_grp_id, &peer_id, false, false),
        ],
    );
    cfg.inbox_by_lane
        .insert("social".to_string(), vec![social_alert]);
    cfg.inbox_by_lane
        .insert("admin".to_string(), vec![join_req_alert]);

    let mut srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let mut ks_final = ks_template;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks_final, &url, "ro-pass")?;

    // Run 1 (`--json`): verifies all surfaces + zero body leakage + strictly non-consuming routes.
    let out1 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(
        out1.status.success(),
        "run 1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let reqs1 = srv.drain_requests();
    assert!(
        reqs1
            .iter()
            .any(|(_, t)| t.starts_with("/v1/inbox/unread-meta")),
        "must call non-consuming /v1/inbox/unread-meta: {reqs1:?}"
    );
    assert!(
        reqs1.iter().all(|(_, t)| {
            let path = t.split('?').next().unwrap_or(t);
            path != "/v1/inbox"
                && !path.ends_with("/messages")
                && !path.ends_with("/mls/commits")
                && !path.ends_with("/mls/welcomes")
        }),
        "inbox --unread must NEVER call consuming inbox/group/MLS routes: {reqs1:?}"
    );
    assert!(
        !dir.join(".hgy").join("mls-state.enc").exists(),
        "inbox --unread must never create or mutate mls-state.enc"
    );
    let raw1 = String::from_utf8_lossy(&out1.stdout);
    assert!(!raw1.contains(body_canary_post), "post body leaked: {raw1}");
    assert!(
        !raw1.contains(body_canary_alert),
        "alert body leaked: {raw1}"
    );
    let v1: Value = serde_json::from_str(&raw1)?;
    assert_eq!(v1["has_new"], true, "{v1}");
    assert_eq!(v1["acked"], false, "{v1}");
    assert_eq!(v1["dms"][0]["dm_id"], dm_id, "{v1}");
    assert_eq!(v1["dms"][0]["unread_count"], 2, "{v1}");
    assert_eq!(v1["dms"][0]["latest_event_id"], dm_evt_2, "{v1}");
    let expected_prefix = format!(
        "hgy --server {url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_path.display()
    );
    assert_eq!(
        v1["dms"][0]["next_command"],
        format!("{expected_prefix} dm read {dm_id}"),
        "{v1}"
    );
    assert_eq!(
        v1["pending"]["dm_requests"][0]["dm_id"], pending_dm_id,
        "{v1}"
    );
    assert_eq!(
        v1["pending"]["group_invites"][0]["group_id"], invite_grp_id,
        "{v1}"
    );
    assert_eq!(
        v1["pending"]["group_join_requests"][0]["group_id"], owned_grp_id,
        "{v1}"
    );
    assert_eq!(
        v1["pending"]["group_join_requests"][0]["pending_count"], 1,
        "{v1}"
    );
    assert_eq!(v1["following"]["unread_count"], 1, "{v1}");
    assert_eq!(v1["following"]["latest_event_id"], following_evt, "{v1}");

    // Run 2 (`--json`): MUST report identical unread counts (read-only guarantee!).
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
    assert_eq!(v2["total_unread"], v1["total_unread"], "v1={v1}\nv2={v2}");
    assert_eq!(v2["dms"][0]["unread_count"], 2, "{v2}");
    assert_eq!(v2["following"]["unread_count"], 1, "{v2}");
    assert_eq!(
        v2["pending"]["group_join_requests"][0]["pending_count"], 1,
        "{v2}"
    );

    // Run 3 (plain text): single outer NonceFence, zero body canaries, exact next commands.
    let out3 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(out3.status.success());
    let txt = String::from_utf8_lossy(&out3.stdout);
    assert!(
        !txt.contains(body_canary_post),
        "post body leaked in text: {txt}"
    );
    assert!(
        !txt.contains(body_canary_alert),
        "alert body leaked in text: {txt}"
    );
    assert_eq!(txt.matches("<bba-untrusted-data ").count(), 1, "{txt}");
    assert!(
        txt.contains(&format!("{expected_prefix} dm read {dm_id}")),
        "{txt}"
    );
    assert!(
        txt.contains(&format!(
            "{expected_prefix} group accept-invite {invite_grp_id}"
        )),
        "{txt}"
    );
    assert!(
        txt.contains(&format!(
            "{expected_prefix} group join-requests {owned_grp_id}"
        )),
        "{txt}"
    );

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
