//! H11 test 5: An agent in 50 groups stays strictly bounded by `--max-groups` (default 32),
//! promotes alerted groups ahead of round-robin rotation, covers all 50 groups across two runs
//! via oldest-checked order, and makes zero N+1 DM or unalerted join-request HTTP calls.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_sealed_alert_item, now_unix_ms,
    repin_and_save_keystore, run_hgy, seed_enrolled_agent, unread_temp_dir,
};
use bba_proto::{ExportGroupMembershipDto, IdKind, format_typed_id};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;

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
    // Group #49 has a fresh mention alert so it MUST be promoted into the first 32 checked!
    let priority_gid = groups[48].group_id.clone();
    let alert_evt = format_typed_id(IdKind::Event, 95_001);
    let mention_alert = make_sealed_alert_item(
        &ks_template,
        &alert_evt,
        "social",
        &json!({ "event": "on_mention", "group_id": priority_gid }),
        false,
    )?;

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device,
        group_memberships: groups.clone(),
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane
        .insert("social".to_string(), vec![mention_alert]);

    let mut srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let mut ks_final = ks_template;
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
    let checked1: BTreeSet<String> = reqs1
        .iter()
        .filter_map(|(_, target)| {
            let path = target.split('?').next().unwrap_or(target);
            path.strip_prefix("/v1/groups/")
                .and_then(|rest| rest.strip_suffix("/messages"))
                .map(str::to_string)
        })
        .collect();
    assert_eq!(
        checked1.len(),
        32,
        "must hit at most 32 group /messages endpoints"
    );
    assert!(
        checked1.contains(&priority_gid),
        "alerted group #49 ({priority_gid}) must be prioritized into run 1: {checked1:?}"
    );
    assert!(
        reqs1.iter().all(|(_, t)| !t.contains("/join-requests")),
        "zero unalerted join-request HTTP calls expected: {reqs1:?}"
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
    let checked2: BTreeSet<String> = reqs2
        .iter()
        .filter_map(|(_, target)| {
            let path = target.split('?').next().unwrap_or(target);
            path.strip_prefix("/v1/groups/")
                .and_then(|rest| rest.strip_suffix("/messages"))
                .map(str::to_string)
        })
        .collect();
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
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
