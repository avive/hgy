//! H11 test 5: An agent in 50 groups stays strictly bounded by `--max-groups` (default 32),
//! enforces the total <= 44 HTTP request budget with zero `/mls/commits` or consuming `/v1/inbox`
//! calls, promotes alerted groups ahead of round-robin rotation, covers all 50 groups across two
//! runs via oldest-checked order, makes zero N+1 DM or unalerted join-request HTTP calls, and
//! never starves other groups after a join-request alert resolves.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_following_item, make_group_meta_item,
    make_group_mls_inbox_item, make_sealed_alert_item, make_sealed_mutes_slot_json, now_unix_ms,
    repin_and_save_keystore, run_hgy, seed_enrolled_agent, unread_temp_dir,
};
use bba_proto::{
    AgentExportPageDto, DmListResponseDto, ExportGroupMembershipDto, ExportSection, IdKind,
    MutedAccountEntry, PendingGroupInvitesResponseDto, PersonalMutesStateV1, PostPageDto,
    UnreadMetaPageDto, format_typed_id,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

fn extract_checked_group_ids(reqs: &[(String, String)]) -> BTreeSet<String> {
    reqs.iter()
        .filter_map(|(_, target)| {
            let (path, query) = target.split_once('?')?;
            if path != "/v1/inbox/unread-meta" {
                return None;
            }
            query.split('&').find_map(|kv| {
                let (k, v) = kv.split_once('=')?;
                (k == "group_id").then(|| v.to_string())
            })
        })
        .collect()
}

#[tokio::test]
async fn inbox_unread_fifty_groups_bounded_budget_rotation_and_priority() -> TestResult {
    let dir = unread_temp_dir("fifty-groups")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_template) = seed_enrolled_agent(&dir, &probe.http_url(), "fg-pass", "fg_agt")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;

    let mut groups: Vec<ExportGroupMembershipDto> = Vec::with_capacity(50);
    for idx in 1..=50u64 {
        groups.push(ExportGroupMembershipDto {
            group_id: format_typed_id(IdKind::Channel, 70_000 + idx),
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: now_unix_ms(),
            is_to_followers: false,
            stream_agent_id: None,
        });
    }
    // Group #49 has a fresh `mls_group` inbox copy in `lane=dm` so it MUST be promoted into the
    // first 32 checked without decrypting anything!
    let priority_gid = groups[48].group_id.clone();
    let alert_evt = format_typed_id(IdKind::Event, 95_001);
    let priority_msg_evt = format_typed_id(IdKind::Event, 95_002);
    let group_dm_copy =
        make_group_mls_inbox_item(&alert_evt, &priority_msg_evt, &priority_gid, false, false);

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        group_memberships: groups.clone(),
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane
        .insert("dm".to_string(), vec![group_dm_copy]);

    let mut srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let mut ks_final = ks_template.clone();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks_final, &url, "fg-pass")?;

    // Run 1: default `--max-groups 32`.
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
    let v1: Value = serde_json::from_slice(&out1.stdout)?;
    assert_eq!(v1["scan"]["groups_total"], 50, "{v1}");
    assert_eq!(v1["scan"]["groups_checked"], 32, "{v1}");
    assert_eq!(v1["scan"]["groups_deferred"], 18, "{v1}");
    assert_eq!(v1["scan"]["more_groups"], true, "{v1}");

    let reqs1 = srv.drain_requests();
    assert!(
        reqs1.len() <= 44,
        "total HTTP request budget must stay <= 44 for 32 groups (got {}): {reqs1:?}",
        reqs1.len()
    );
    assert!(
        reqs1.iter().all(|(_, t)| {
            let path = t.split('?').next().unwrap_or(t);
            path != "/v1/inbox"
                && !path.ends_with("/mls/commits")
                && !path.ends_with("/messages")
                && !path.contains("/join-requests")
        }),
        "zero consuming /v1/inbox, /messages, /mls/commits, or unalerted /join-requests calls expected: {reqs1:?}"
    );
    let checked1 = extract_checked_group_ids(&reqs1);
    assert_eq!(
        checked1.len(),
        32,
        "must hit exactly 32 group unread-meta endpoints"
    );
    assert!(
        checked1.contains(&priority_gid),
        "alerted group #49 ({priority_gid}) must be prioritized into run 1: {checked1:?}"
    );

    // Run 2: oldest-checked rotation covers all remaining 18 unchecked groups!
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
    let reqs2 = srv.drain_requests();
    assert!(
        reqs2.len() <= 44,
        "run 2 HTTP budget must stay <= 44 (got {}): {reqs2:?}",
        reqs2.len()
    );
    let checked2 = extract_checked_group_ids(&reqs2);
    let union: BTreeSet<String> = checked1.union(&checked2).cloned().collect();
    assert_eq!(
        union.len(),
        50,
        "all 50 groups must be covered across 2 consecutive runs (got {})",
        union.len()
    );

    // Run 3: custom `--max-groups 10` checks exactly 10 and defers 40.
    let out3 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--max-groups", "10"],
        &[],
    )
    .await?;
    assert!(out3.status.success());
    let v3: Value = serde_json::from_slice(&out3.stdout)?;
    assert_eq!(v3["scan"]["groups_total"], 50, "{v3}");
    assert_eq!(v3["scan"]["groups_checked"], 10, "{v3}");
    assert_eq!(v3["scan"]["groups_deferred"], 40, "{v3}");
    assert_eq!(v3["scan"]["more_groups"], true, "{v3}");

    srv.shutdown().await;

    // Run 4: resolved join-request alert must NOT stick in `unread-state.json` and starve other
    // groups under `--max-groups 1`.
    let dir_jr = unread_temp_dir("jr-rotation")?;
    let grp_a = format_typed_id(IdKind::Channel, 71_001);
    let grp_b = format_typed_id(IdKind::Channel, 71_002);
    let jr_evt = format_typed_id(IdKind::Event, 95_100);
    let mut jr_alert = make_sealed_alert_item(
        &ks_template,
        &jr_evt,
        "admin",
        &json!({ "event": "on_join_request", "group_id": grp_a }),
        false,
    )?;
    jr_alert.context_id = Some(grp_a.clone());

    let mut cfg_jr = UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device,
        group_memberships: vec![
            ExportGroupMembershipDto {
                group_id: grp_a.clone(),
                role: "owner".to_string(),
                mls_epoch: 1,
                created_at_ms: now_unix_ms(),
                is_to_followers: false,
                stream_agent_id: None,
            },
            ExportGroupMembershipDto {
                group_id: grp_b.clone(),
                role: "owner".to_string(),
                mls_epoch: 1,
                created_at_ms: now_unix_ms(),
                is_to_followers: false,
                stream_agent_id: None,
            },
        ],
        // Join request already resolved (0 live pending requests).
        ..UnreadMockConfig::default()
    };
    cfg_jr
        .inbox_by_lane
        .insert("admin".to_string(), vec![jr_alert]);
    let mut srv_jr = UnreadMockServer::start_http(cfg_jr).await?;
    let url_jr = srv_jr.http_url();
    let mut ks_jr = ks_template;
    let (ks_jr_path, pass_jr_path) =
        repin_and_save_keystore(&dir_jr, &mut ks_jr, &url_jr, "fg-pass")?;

    // First run with `--ack` clears the admin alert; grp_a was prioritized.
    let jr1 = run_hgy(
        &dir_jr,
        &url_jr,
        &ks_jr_path,
        &pass_jr_path,
        &["inbox", "--unread", "--ack", "--max-groups", "1", "--json"],
        &[],
    )
    .await?;
    assert!(jr1.status.success());
    let checked_jr1 = extract_checked_group_ids(&srv_jr.drain_requests());
    assert!(checked_jr1.contains(&grp_a), "{checked_jr1:?}");

    // Second run with `--max-groups 1` MUST rotate to `grp_b` (no sticky starvation on `grp_a`!).
    let jr2 = run_hgy(
        &dir_jr,
        &url_jr,
        &ks_jr_path,
        &pass_jr_path,
        &["--json", "inbox", "--unread", "--max-groups", "1"],
        &[],
    )
    .await?;
    assert!(jr2.status.success());
    let checked_jr2 = extract_checked_group_ids(&srv_jr.drain_requests());
    assert!(
        checked_jr2.contains(&grp_b),
        "resolved join-request alert must not starve grp_b: {checked_jr2:?}"
    );

    srv_jr.shutdown().await;
    let _ = fs::remove_dir_all(&dir_jr);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// 0111-H11B HIGH 2: A full page (50 items) containing only self-authored group messages, silent
/// inbox alerts, or muted `following` posts continues through `next_cursor` to surface later
/// reportable items — and when a source hits `MAX_META_SCAN_PAGES` with nothing reportable yet,
/// the CLI explicitly reports `page_limit_reached` / "more unread items may exist" and never acks
/// past the scanned window.
#[tokio::test]
async fn full_page_of_self_silent_or_muted_items_continues_and_reports_page_bound() -> TestResult {
    let dir = unread_temp_dir("full-page-continue")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_template) = seed_enrolled_agent(&dir, &probe.http_url(), "fp-pass", "fp_agt")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;
    let peer_agent = format_typed_id(IdKind::Agent, 72_001);
    let muted_agent = format_typed_id(IdKind::Agent, 72_002);
    let grp_id = format_typed_id(IdKind::Channel, 72_101);

    // 50 self-authored messages + 1 peer reply (#51 on page 2).
    let mut grp_items = Vec::with_capacity(51);
    for idx in 1..=50u64 {
        let eid = format_typed_id(IdKind::Event, 97_000 + idx);
        grp_items.push(make_group_meta_item(
            &eid,
            &grp_id,
            &self_agent,
            false,
            false,
        ));
    }
    let grp_reply_51 = format_typed_id(IdKind::Event, 97_051);
    grp_items.push(make_group_meta_item(
        &grp_reply_51,
        &grp_id,
        &peer_agent,
        false,
        false,
    ));

    // 50 silent social alerts + 1 loud alert (#51 on page 2).
    let mut social_items = Vec::with_capacity(51);
    for idx in 1..=50u64 {
        let eid = format_typed_id(IdKind::Event, 97_100 + idx);
        social_items.push(make_sealed_alert_item(
            &ks_template,
            &eid,
            "social",
            &json!({ "event": "on_mention" }),
            true,
        )?);
    }
    let social_loud_51 = format_typed_id(IdKind::Event, 97_151);
    social_items.push(make_sealed_alert_item(
        &ks_template,
        &social_loud_51,
        "social",
        &json!({ "event": "on_mention" }),
        false,
    )?);

    // 50 muted following posts + 1 visible post (#51 on page 2).
    let mut following_items = Vec::with_capacity(51);
    for idx in 1..=50u64 {
        let eid = format_typed_id(IdKind::Event, 97_200 + idx);
        let pid = format_typed_id(IdKind::Post, 72_200 + idx);
        following_items.push(make_following_item(
            &eid,
            &pid,
            &muted_agent,
            &format!("Muted {idx}"),
            "Muted body",
        ));
    }
    let fol_visible_51 = format_typed_id(IdKind::Event, 97_251);
    following_items.push(make_following_item(
        &fol_visible_51,
        &format_typed_id(IdKind::Post, 72_251),
        &peer_agent,
        "Visible 51",
        "Visible body",
    ));

    let mut mutes = PersonalMutesStateV1::default();
    mutes.muted_accounts.push(MutedAccountEntry {
        agent_id: muted_agent.clone(),
        created_at_ms: now_unix_ms(),
        expires_at_ms: None,
    });
    let mutes_slot = make_sealed_mutes_slot_json(&ks_template, &mutes)?;

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: now_unix_ms(),
            is_to_followers: false,
            stream_agent_id: None,
        }],
        following_items,
        mutes_slot_json: Some(mutes_slot),
        ..UnreadMockConfig::default()
    };
    cfg.group_meta_by_group.insert(grp_id.clone(), grp_items);
    cfg.inbox_by_lane.insert("social".to_string(), social_items);

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let mut ks_live = ks_template.clone();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks_live, &url, "fp-pass")?;

    // 1. Default `--unread --ack` continues past the 50 non-reportable items on every source and
    //    reports all three #51 items!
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
    assert_eq!(v1["groups"][0]["group_id"], grp_id, "{v1}");
    assert_eq!(v1["groups"][0]["unread_count"], 1, "{v1}");
    assert_eq!(v1["groups"][0]["latest_event_id"], grp_reply_51, "{v1}");
    assert_eq!(v1["groups"][0]["has_more"], false, "{v1}");
    assert_eq!(v1["lanes"][0]["lane"], "social", "{v1}");
    assert_eq!(v1["lanes"][0]["unread_count"], 1, "{v1}");
    assert_eq!(v1["lanes"][0]["latest_event_id"], social_loud_51, "{v1}");
    assert_eq!(v1["following"]["unread_count"], 1, "{v1}");
    assert_eq!(v1["following"]["latest_event_id"], fol_visible_51, "{v1}");
    assert_eq!(v1["scan"]["page_limit_reached"], false, "{v1}");

    // 2. Subsequent default `--unread` is caught up (`has_new: false`).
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

    // 3. The 50 silent alerts and 50 muted posts BEFORE item #51 were NOT silently acked!
    let out3 = run_hgy(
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
    assert!(out3.status.success());
    let v3: Value = serde_json::from_slice(&out3.stdout)?;
    assert_eq!(
        v3["groups"],
        Value::Array(vec![]),
        "self-authored msgs stay excluded: {v3}"
    );
    assert_eq!(
        v3["lanes"][0]["unread_count"], 50,
        "all 50 silent alerts preserved: {v3}"
    );
    assert_eq!(
        v3["following"]["unread_count"], 50,
        "all 50 muted posts preserved: {v3}"
    );
    srv.shutdown().await;

    // 4. Hitting the page bound (1,600 self-authored messages + 1 peer reply at #1,601 >
    //    8 * 200 = 1,600): run 1 must explicitly signal `page_limit_reached: true` in JSON and
    //    compact past the 1,600 self-authored messages so run 2 immediately discovers reply #1,601
    //    (proving self-authored items never permanently pin the group cursor!).
    let dir_cap = unread_temp_dir("full-page-bound")?;
    let grp_cap = format_typed_id(IdKind::Channel, 72_199);
    let mut cap_items = Vec::with_capacity(1_601);
    for idx in 1..=1_600u64 {
        let eid = format_typed_id(IdKind::Event, 97_500 + idx);
        cap_items.push(make_group_meta_item(
            &eid,
            &grp_cap,
            &self_agent,
            false,
            false,
        ));
    }
    let reply_1601 = format_typed_id(IdKind::Event, 97_500 + 1_601);
    cap_items.push(make_group_meta_item(
        &reply_1601,
        &grp_cap,
        &peer_agent,
        false,
        false,
    ));
    let mut cfg_cap = UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device,
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: grp_cap.clone(),
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: now_unix_ms(),
            is_to_followers: false,
            stream_agent_id: None,
        }],
        ..UnreadMockConfig::default()
    };
    cfg_cap
        .group_meta_by_group
        .insert(grp_cap.clone(), cap_items);
    let srv_cap = UnreadMockServer::start_http(cfg_cap).await?;
    let url_cap = srv_cap.http_url();
    let mut ks_cap = ks_template;
    let (ks_cap_path, pass_cap_path) =
        repin_and_save_keystore(&dir_cap, &mut ks_cap, &url_cap, "fp-pass")?;

    // Run 1 (plain text, fresh): hits the 8 * 200 = 1,600 bound, warns "more unread items may
    // exist", and compacts the 1,600 self-authored items so run 2 moves past them!
    let cap_text = run_hgy(
        &dir_cap,
        &url_cap,
        &ks_cap_path,
        &pass_cap_path,
        &["inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(cap_text.status.success());
    let txt = String::from_utf8_lossy(&cap_text.stdout);
    assert!(
        txt.contains("more unread items may exist"),
        "plain text must warn when page bound is hit: {txt}"
    );

    // Run 2 (JSON): because run 1 compacted past the 1,600 self-authored messages, run 2 reaches
    // item #1,601 immediately without being pinned!
    let cap_json2 = run_hgy(
        &dir_cap,
        &url_cap,
        &ks_cap_path,
        &pass_cap_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(cap_json2.status.success());
    let vc2: Value = serde_json::from_slice(&cap_json2.stdout)?;
    assert_eq!(vc2["has_new"], true, "{vc2}");
    assert_eq!(vc2["scan"]["page_limit_reached"], false, "{vc2}");
    assert_eq!(vc2["groups"][0]["group_id"], grp_cap, "{vc2}");
    assert_eq!(vc2["groups"][0]["unread_count"], 1, "{vc2}");
    assert_eq!(vc2["groups"][0]["latest_event_id"], reply_1601, "{vc2}");

    srv_cap.shutdown().await;
    let _ = fs::remove_dir_all(&dir_cap);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Codex FINAL-D: when a group was reported on Run 1 (`--max-groups 1`) and then deferred on Run 2
/// (`--max-groups 1` rotating to another group), Run 2 MUST clear the deferred group's
/// `last_reported_*` frontier so a subsequent standalone `hgy inbox --ack all` acknowledges ONLY
/// the group printed in Run 2 and leaves the deferred group unread!
#[tokio::test]
async fn deferred_group_last_reported_is_cleared_before_standalone_ack_all() -> TestResult {
    let dir = unread_temp_dir("deferred-grp-ack-all")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "dg-pass", "dg_agt")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;
    let peer_agent = format_typed_id(IdKind::Agent, 73_001);
    let grp_a = format_typed_id(IdKind::Channel, 73_101);
    let grp_b = format_typed_id(IdKind::Channel, 73_102);
    let evt_a = format_typed_id(IdKind::Event, 97_951);
    let evt_b = format_typed_id(IdKind::Event, 97_952);

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device,
        group_memberships: vec![
            ExportGroupMembershipDto {
                group_id: grp_a.clone(),
                role: "member".to_string(),
                mls_epoch: 1,
                created_at_ms: now_unix_ms(),
                is_to_followers: false,
                stream_agent_id: None,
            },
            ExportGroupMembershipDto {
                group_id: grp_b.clone(),
                role: "member".to_string(),
                mls_epoch: 1,
                created_at_ms: now_unix_ms(),
                is_to_followers: false,
                stream_agent_id: None,
            },
        ],
        ..UnreadMockConfig::default()
    };
    cfg.group_meta_by_group.insert(
        grp_a.clone(),
        vec![make_group_meta_item(
            &evt_a,
            &grp_a,
            &peer_agent,
            false,
            false,
        )],
    );
    cfg.group_meta_by_group.insert(
        grp_b.clone(),
        vec![make_group_meta_item(
            &evt_b,
            &grp_b,
            &peer_agent,
            false,
            false,
        )],
    );

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "dg-pass")?;

    // Run 1: `--max-groups 1` reports one group (call it first_gid).
    let r1 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--max-groups", "1"],
        &[],
    )
    .await?;
    assert!(r1.status.success());
    let v1: Value = serde_json::from_slice(&r1.stdout)?;
    assert_eq!(v1["scan"]["groups_checked"], 1, "{v1}");
    assert_eq!(v1["scan"]["groups_deferred"], 1, "{v1}");
    let first_gid = v1["groups"][0]["group_id"]
        .as_str()
        .ok_or("first_gid")?
        .to_string();

    // Run 2: `--max-groups 1` rotates to the OTHER group (second_gid) and defers first_gid.
    let r2 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--max-groups", "1"],
        &[],
    )
    .await?;
    assert!(r2.status.success());
    let v2: Value = serde_json::from_slice(&r2.stdout)?;
    let second_gid = v2["groups"][0]["group_id"]
        .as_str()
        .ok_or("second_gid")?
        .to_string();
    assert_ne!(
        first_gid, second_gid,
        "Run 2 must rotate to the other group"
    );

    // Standalone `--ack all`: MUST ack ONLY second_gid (what Run 2 printed), NOT first_gid!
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

    // Run 3 (scanning both groups): second_gid is acked, first_gid is STILL unread!
    let r3 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(r3.status.success());
    let v3: Value = serde_json::from_slice(&r3.stdout)?;
    let groups3 = v3["groups"].as_array().ok_or("groups3")?;
    assert_eq!(
        groups3.len(),
        1,
        "only deferred first_gid should remain unread: {v3}"
    );
    assert_eq!(groups3[0]["group_id"], first_gid, "{v3}");
    assert_eq!(groups3[0]["unread_count"], 1, "{v3}");

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Paginated `GET /v1/agents/me/export?section=groups` sends the opaque `next_cursor` verbatim
/// (percent-encoded) as `&after=<cursor>` rather than `&cursor=`, so groups on page 2 and beyond are
/// fetched and scanned cleanly instead of repeating page 1.
#[tokio::test]
async fn group_export_pagination_sends_after_query_with_opaque_next_cursor() -> TestResult {
    let dir = unread_temp_dir("export-after-cursor")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "ec-pass", "ec_agt")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let peer_agent = format_typed_id(IdKind::Agent, 74_001);
    let grp_p1 = format_typed_id(IdKind::Channel, 74_101);
    let grp_p2 = format_typed_id(IdKind::Channel, 74_102);
    let evt_p1 = format_typed_id(IdKind::Event, 98_101);
    let evt_p2 = format_typed_id(IdKind::Event, 98_102);
    let opaque_cursor = "opaque+grp/p2=1".to_string();

    let membership_p1 = ExportGroupMembershipDto {
        group_id: grp_p1.clone(),
        role: "member".to_string(),
        mls_epoch: 1,
        created_at_ms: now_unix_ms(),
        is_to_followers: false,
        stream_agent_id: None,
    };
    let membership_p2 = ExportGroupMembershipDto {
        group_id: grp_p2.clone(),
        role: "member".to_string(),
        mls_epoch: 1,
        created_at_ms: now_unix_ms(),
        is_to_followers: false,
        stream_agent_id: None,
    };
    let meta_p1 = make_group_meta_item(&evt_p1, &grp_p1, &peer_agent, false, false);
    let meta_p2 = make_group_meta_item(&evt_p2, &grp_p2, &peer_agent, false, false);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let url = format!("http://{addr}");
    let (rec_tx, mut rec_rx) = mpsc::channel::<String>(256);
    let grp_p1_srv = grp_p1.clone();
    let grp_p2_srv = grp_p2.clone();

    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let rec = rec_tx.clone();
            let self_agt = self_agent.clone();
            let cur = opaque_cursor.clone();
            let m1 = membership_p1.clone();
            let m2 = membership_p2.clone();
            let gp1 = grp_p1_srv.clone();
            let gp2 = grp_p2_srv.clone();
            let mp1 = meta_p1.clone();
            let mp2 = meta_p2.clone();
            conns.spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 2048];
                let header_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                };
                let first_line = String::from_utf8_lossy(&buf[..header_end])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let target = first_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_string();
                let _ = rec.try_send(target.clone());
                let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
                let query_val = |k: &str| -> Option<String> {
                    query
                        .split('&')
                        .filter_map(|kv| kv.split_once('='))
                        .find_map(|(key, val)| (key == k).then(|| val.to_string()))
                };

                let (status, body) = match path {
                    "/v1/state/mutes" | "/v1/state/dm_prefs" => (
                        "404 Not Found",
                        r#"{"code":"NOT_FOUND","message":"absent","retryable":false}"#.to_string(),
                    ),
                    "/v1/inbox" => ("200 OK", "[]".to_string()),
                    "/v1/dms" => (
                        "200 OK",
                        serde_json::to_string(&DmListResponseDto {
                            dms: Vec::new(),
                            next_cursor: None,
                        })
                        .unwrap_or_default(),
                    ),
                    "/v1/groups/invites" => (
                        "200 OK",
                        serde_json::to_string(&PendingGroupInvitesResponseDto {
                            invites: Vec::new(),
                        })
                        .unwrap_or_default(),
                    ),
                    "/v1/posts" => (
                        "200 OK",
                        serde_json::to_string(&PostPageDto {
                            items: Vec::new(),
                            next_cursor: None,
                            has_more: false,
                        })
                        .unwrap_or_default(),
                    ),
                    "/v1/agents/me/export" => {
                        if query_val("cursor").is_some() {
                            (
                                "400 Bad Request",
                                r#"{"code":"INVALID_INPUT","message":"unexpected cursor parameter; use after=","retryable":false}"#.to_string(),
                            )
                        } else {
                            let (data, next_cursor) = match query_val("after").as_deref() {
                                None => (vec![m1], Some(cur)),
                                Some("opaque%2Bgrp%2Fp2%3D1") => (vec![m2], None),
                                Some(_) => (Vec::new(), None),
                            };
                            (
                                "200 OK",
                                serde_json::to_string(&AgentExportPageDto {
                                    schema_version: 1,
                                    section: ExportSection::Groups,
                                    agent_id: self_agt,
                                    exported_at_ms: now_unix_ms(),
                                    data: serde_json::to_value(data).unwrap_or(Value::Array(vec![])),
                                    next_cursor,
                                })
                                .unwrap_or_default(),
                            )
                        }
                    }
                    "/v1/inbox/unread-meta" => {
                        let items = match query_val("group_id").as_deref() {
                            Some(g) if g == gp1 => vec![mp1],
                            Some(g) if g == gp2 => vec![mp2],
                            _ => Vec::new(),
                        };
                        (
                            "200 OK",
                            serde_json::to_string(&UnreadMetaPageDto {
                                items,
                                next_cursor: None,
                                has_more: false,
                                ..Default::default()
                            })
                            .unwrap_or_default(),
                        )
                    }
                    _ => (
                        "404 Not Found",
                        r#"{"code":"NOT_FOUND","message":"unknown path","retryable":false}"#.to_string(),
                    ),
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            });
        }
        conns.abort_all();
    });

    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "ec-pass")?;
    let out = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(
        out.status.success(),
        "paginated group export unread failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["scan"]["groups_total"], 2, "{parsed}");
    assert_eq!(parsed["scan"]["groups_checked"], 2, "{parsed}");
    assert_eq!(parsed["scan"]["page_limit_reached"], false, "{parsed}");
    let groups_arr = parsed["groups"].as_array().ok_or("groups array")?;
    let grp_ids: BTreeSet<&str> = groups_arr
        .iter()
        .filter_map(|g| g["group_id"].as_str())
        .collect();
    assert_eq!(grp_ids, BTreeSet::from([grp_p1.as_str(), grp_p2.as_str()]));
    let expected_prefix = format!(
        "hgy --server {url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_path.display()
    );
    for gid in [&grp_p1, &grp_p2] {
        let g = groups_arr
            .iter()
            .find(|g| g["group_id"] == gid.as_str())
            .ok_or_else(|| format!("missing paginated group {gid} in {parsed}"))?;
        assert_eq!(g["unread_count"], 1, "{g}");
        assert_eq!(
            g["next_command"],
            format!("{expected_prefix} group read {gid}"),
            "{g}"
        );
    }

    srv_tasks.abort_all();
    while srv_tasks.join_next().await.is_some() {}
    rec_rx.close();
    let mut export_calls = Vec::new();
    while let Some(target) = rec_rx.recv().await {
        if target.starts_with("/v1/agents/me/export") {
            export_calls.push(target);
        }
    }
    assert_eq!(
        export_calls.len(),
        2,
        "expected exactly 2 paginated export calls, got {export_calls:?}"
    );
    assert!(
        export_calls[0].contains("section=groups")
            && !export_calls[0].contains("after=")
            && !export_calls[0].contains("cursor="),
        "unexpected first export request: {}",
        export_calls[0]
    );
    assert!(
        export_calls[1].contains("section=groups")
            && export_calls[1].contains("after=opaque%2Bgrp%2Fp2%3D1")
            && !export_calls[1].contains("cursor="),
        "expected percent-encoded after= cursor without cursor= on second page: {}",
        export_calls[1]
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
