//! H11 test 5: An agent in 50 groups stays strictly bounded by `--max-groups` (default 32),
//! enforces the total <= 44 HTTP request budget with zero `/mls/commits` or consuming `/v1/inbox`
//! calls, promotes alerted groups ahead of round-robin rotation, covers all 50 groups across two
//! runs via oldest-checked order, makes zero N+1 DM or unalerted join-request HTTP calls, and
//! never starves other groups after a join-request alert resolves.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_group_mls_inbox_item,
    make_sealed_alert_item, now_unix_ms, repin_and_save_keystore, run_hgy, seed_enrolled_agent,
    unread_temp_dir,
};
use bba_proto::{ExportGroupMembershipDto, IdKind, format_typed_id};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;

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
            },
            ExportGroupMembershipDto {
                group_id: grp_b.clone(),
                role: "owner".to_string(),
                mls_epoch: 1,
                created_at_ms: now_unix_ms(),
                is_to_followers: false,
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
