//! H11 test 11: `hgy dm read <dm_id> --unread` and `hgy group read <grp_id> --unread` validate
//! mutually exclusive flags locally (exit 2), pass the locally saved explicit-ack markers
//! (`read_mls_event_id` for DMs, `read_event_id` for groups — keeping inbox vs MLS IDs strictly
//! separate) as `?since=<evt_id>`, and plain `hgy dm read`, `hgy group read`, `hgy inbox`, and
//! `hgy following` NEVER auto-advance unread markers (markers advance ONLY on explicit `--ack`).

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_dm_mls_inbox_item_with_msg, make_dm_view,
    make_following_item, make_group_meta_item, make_sealed_alert_item, repin_and_save_keystore,
    run_hgy, seed_enrolled_agent, seed_mls_unfiltered_watermarks, unread_temp_dir, write_private,
};
use bba_proto::{DmStatus, ExportGroupMembershipDto, IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;

#[tokio::test]
async fn dm_group_read_unread_uses_saved_ack_marker_and_plain_reads_never_auto_advance()
-> TestResult {
    let dir = unread_temp_dir("read-unread-flags")?;
    let peer_id = format_typed_id(IdKind::Agent, 59_001);
    let dm_id = format_typed_id(IdKind::Dm, 59_101);
    let dm_grp_id = format_typed_id(IdKind::Channel, 59_102);
    let grp_id = format_typed_id(IdKind::Channel, 59_201);
    let post_id = format_typed_id(IdKind::Post, 59_301);

    let dm_inbox_evt = format_typed_id(IdKind::Event, 94_001);
    let dm_mls_evt = format_typed_id(IdKind::Event, 94_005);
    let grp_marker_evt = format_typed_id(IdKind::Event, 94_009);
    let social_evt = format_typed_id(IdKind::Event, 94_015);
    let following_evt = format_typed_id(IdKind::Event, 94_025);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_template) = seed_enrolled_agent(&dir, &probe.http_url(), "ru-pass", "ru_agt")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;
    let social_alert = make_sealed_alert_item(
        &ks_template,
        &social_evt,
        "social",
        &json!({ "event": "on_mention" }),
        false,
    )?;

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        active_dms: vec![make_dm_view(
            &dm_id,
            &peer_id,
            &self_agent,
            DmStatus::Active,
            Some(&dm_grp_id),
        )],
        following_items: vec![make_following_item(
            &following_evt,
            &post_id,
            &peer_id,
            "Post Title",
            "Post body",
        )],
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane
        .insert("social".to_string(), vec![social_alert]);

    let mut srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let mut ks_final = ks_template;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks_final, &url, "ru-pass")?;

    // 1. Local mutual-exclusion refusals (exit 2, zero HTTP).
    for conflict_args in [
        vec!["dm", "read", &dm_id, "--unread", "--since", &dm_mls_evt],
        vec![
            "group",
            "read",
            &grp_id,
            "--unread",
            "--since",
            &grp_marker_evt,
        ],
        vec!["group", "read", &grp_id, "--unread", "--announcements"],
    ] {
        let out = run_hgy(&dir, &url, &ks_path, &pass_path, &conflict_args, &[]).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "args={conflict_args:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert!(
        srv.drain_requests().is_empty(),
        "conflict refusals must make zero network calls"
    );

    // 2. Seed `unread-state.json` (beside `keystore.json`) with distinct inbox vs MLS DM markers
    //    (`read_inbox_event_id` != `read_mls_event_id`) and a group read marker.
    let state_path = dir.join("unread-state.json");
    let seeded = json!({
        "schema_version": 1,
        "server_url": url,
        "agent_id": self_agent,
        "device_id": self_device,
        "updated_at_ms": 1_700_000_000_000u64,
        "inbox_lanes": {},
        "dms": {
            &dm_id: {
                "group_id": dm_grp_id,
                "peer_agent_id": peer_id,
                "read_inbox_event_id": dm_inbox_evt,
                "read_mls_event_id": dm_mls_evt,
                "updated_at_ms": 1_700_000_000_000u64,
            }
        },
        "groups": {
            &grp_id: {
                "read_event_id": grp_marker_evt,
                "last_checked_at_ms": 1_700_000_000_000u64,
                "updated_at_ms": 1_700_000_000_000u64,
            }
        },
        "following": {}
    });
    write_private(
        &state_path,
        serde_json::to_string_pretty(&seeded)?.as_bytes(),
    )?;

    // 3a. Codex #1 MLS ratchet safety: with NO `mls-state.enc` on disk (device has never decrypted
    //     any messages in this DM/group yet), `--unread` MUST omit `since=` so it never jumps over
    //     unread MLS generations!
    let dm_read_cold = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "dm", "read", &dm_id, "--unread"],
        &[],
    )
    .await?;
    assert!(
        dm_read_cold.status.success(),
        "cold dm read --unread failed: {}",
        String::from_utf8_lossy(&dm_read_cold.stderr)
    );
    let dm_cold_reqs = srv.drain_requests();
    assert!(
        dm_cold_reqs
            .iter()
            .any(|(_, t)| t.contains("/messages?") && !t.contains("since=")),
        "cold dm read --unread without device MLS watermark must omit since=: {dm_cold_reqs:?}"
    );

    let grp_read_cold = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id, "--unread"],
        &[],
    )
    .await?;
    assert!(
        grp_read_cold.status.success(),
        "cold group read --unread failed: {}",
        String::from_utf8_lossy(&grp_read_cold.stderr)
    );
    let grp_cold_reqs = srv.drain_requests();
    assert!(
        grp_cold_reqs.iter().any(
            |(_, t)| t.contains(&format!("/v1/groups/{grp_id}/messages?")) && !t.contains("since=")
        ),
        "cold group read --unread without device MLS watermark must omit since=: {grp_cold_reqs:?}"
    );

    // 3b. Seed `mls-state.enc` with device watermarks STRICTLY LOWER than the ack markers (as when
    //     an agent ran `inbox --unread --ack` before reading) -> `--unread` MUST clamp to the lower
    //     device MLS cursor (`dm_lower_evt` / `grp_lower_evt`)!
    let dm_lower_raw = 94_003u64;
    let grp_lower_raw = 94_007u64;
    let dm_lower_evt = format_typed_id(IdKind::Event, dm_lower_raw);
    let grp_lower_evt = format_typed_id(IdKind::Event, grp_lower_raw);
    seed_mls_unfiltered_watermarks(
        &ks_path,
        &ks_final,
        &url,
        "ru-pass",
        &[(&dm_grp_id, 1, dm_lower_raw), (&grp_id, 1, grp_lower_raw)],
    )?;

    let dm_read_clamped = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "dm", "read", &dm_id, "--unread"],
        &[],
    )
    .await?;
    assert!(dm_read_clamped.status.success());
    let dm_clamped_reqs = srv.drain_requests();
    assert!(
        dm_clamped_reqs
            .iter()
            .any(|(_, t)| t.contains("/messages?") && t.contains(&format!("since={dm_lower_evt}"))),
        "dm read --unread must clamp to lower device MLS cursor ({dm_lower_evt}): {dm_clamped_reqs:?}"
    );

    let grp_read_clamped = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id, "--unread"],
        &[],
    )
    .await?;
    assert!(grp_read_clamped.status.success());
    let grp_clamped_reqs = srv.drain_requests();
    assert!(
        grp_clamped_reqs.iter().any(|(_, t)| {
            t.contains(&format!("/v1/groups/{grp_id}/messages?"))
                && t.contains(&format!("since={grp_lower_evt}"))
        }),
        "group read --unread must clamp to lower device MLS cursor ({grp_lower_evt}): {grp_clamped_reqs:?}"
    );

    // 3c. Now seed `mls-state.enc` with device watermarks AT/ABOVE the ack markers -> `dm read
    //     --unread` sends `since=<dm_mls_evt>` (NOT `dm_inbox_evt`!) and `group read --unread`
    //     sends `since=<grp_marker_evt>`.
    seed_mls_unfiltered_watermarks(
        &ks_path,
        &ks_final,
        &url,
        "ru-pass",
        &[(&dm_grp_id, 1, 94_005), (&grp_id, 1, 94_009)],
    )?;

    let dm_read = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "dm", "read", &dm_id, "--unread"],
        &[],
    )
    .await?;
    assert!(
        dm_read.status.success(),
        "dm read --unread failed: {}",
        String::from_utf8_lossy(&dm_read.stderr)
    );
    let dm_reqs = srv.drain_requests();
    assert!(
        dm_reqs
            .iter()
            .any(|(_, t)| t.contains("/messages?") && t.contains(&format!("since={dm_mls_evt}"))),
        "dm read --unread must pass saved read_mls_event_id as since=: {dm_reqs:?}"
    );

    // 4. `hgy group read <grp_id> --unread` sends `since=<grp_marker_evt>` on `/v1/groups/{grp_id}/messages`.
    let grp_read = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id, "--unread"],
        &[],
    )
    .await?;
    assert!(
        grp_read.status.success(),
        "group read --unread failed: {}",
        String::from_utf8_lossy(&grp_read.stderr)
    );
    let grp_reqs = srv.drain_requests();
    assert!(
        grp_reqs.iter().any(
            |(_, t)| t.contains(&format!("/v1/groups/{grp_id}/messages?"))
                && t.contains(&format!("since={grp_marker_evt}"))
        ),
        "group read --unread must pass saved read_event_id as since=: {grp_reqs:?}"
    );

    // 5. Plain `hgy inbox --lane social` and `hgy following` MUST NOT advance `unread-state.json`
    //    (explicit `--ack` ONLY contract!).
    let inbox_out = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--lane", "social"],
        &[],
    )
    .await?;
    assert!(
        inbox_out.status.success(),
        "inbox --lane social failed: {}",
        String::from_utf8_lossy(&inbox_out.stderr)
    );
    let fol_out = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "following"],
        &[],
    )
    .await?;
    assert!(
        fol_out.status.success(),
        "following failed: {}",
        String::from_utf8_lossy(&fol_out.stderr)
    );

    let after_plain = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(after_plain.status.success());
    let v_plain: Value = serde_json::from_slice(&after_plain.stdout)?;
    assert_eq!(
        v_plain["has_new"], true,
        "plain inbox + following reads must NOT advance unread markers: {v_plain}"
    );
    assert_eq!(v_plain["lanes"][0]["unread_count"], 1, "{v_plain}");
    assert_eq!(v_plain["following"]["unread_count"], 1, "{v_plain}");

    // 6. Explicit `hgy inbox --unread --ack` DOES clear both cleanly!
    let ack_out = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(ack_out.status.success());
    let after_ack = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(after_ack.status.success());
    let v_ack: Value = serde_json::from_slice(&after_ack.stdout)?;
    assert_eq!(
        v_ack["has_new"], false,
        "explicit --ack must clear unread markers: {v_ack}"
    );

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Item 3 + Codex #1: `hgy inbox --unread --ack` suggests `hgy dm read <id> --since <pre-ack>` and
/// `hgy group read <id> --since <pre-ack>` (clamped to the device MLS read cursor, or plain
/// `hgy dm read <id>` / `hgy group read <id>` when no prior cursor exists) instead of `--unread`,
/// so running the printed command right after `--unread --ack` still fetches the messages.
#[tokio::test]
async fn inbox_unread_next_commands_use_pre_ack_since_cursor_never_unread_flag() -> TestResult {
    let dir = unread_temp_dir("next-cmd-since")?;
    let peer_id = format_typed_id(IdKind::Agent, 59_701);
    let dm_id = format_typed_id(IdKind::Dm, 59_711);
    let dm_grp_id = format_typed_id(IdKind::Channel, 59_712);
    let grp_id = format_typed_id(IdKind::Channel, 59_721);

    let dm_prev_raw = 94_500u64;
    let grp_prev_raw = 94_510u64;
    let dm_prev_evt = format_typed_id(IdKind::Event, dm_prev_raw);
    let grp_prev_evt = format_typed_id(IdKind::Event, grp_prev_raw);
    let dm_new_msg = format_typed_id(IdKind::Event, 94_600);
    let dm_new_inbox = format_typed_id(IdKind::Event, 94_601);
    let grp_new_evt = format_typed_id(IdKind::Event, 94_610);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "nc-pass", "nc_agt")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        active_dms: vec![make_dm_view(
            &dm_id,
            &peer_id,
            &self_agent,
            DmStatus::Active,
            Some(&dm_grp_id),
        )],
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: 1_700_000_000_000,
            is_to_followers: false,
        }],
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![make_dm_mls_inbox_item_with_msg(
            &dm_new_inbox,
            Some(&dm_new_msg),
            &dm_grp_id,
            &peer_id,
            false,
            false,
        )],
    );
    cfg.group_meta_by_group.insert(
        grp_id.clone(),
        vec![make_group_meta_item(
            &grp_new_evt,
            &grp_id,
            &peer_id,
            false,
            false,
        )],
    );

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "nc-pass")?;

    // Seed prior ack markers AND device MLS watermarks (device cursor == ack cursor for DM,
    // device cursor < ack cursor for group to verify clamping in suggested `next_command` too!).
    let grp_ack_evt = format_typed_id(IdKind::Event, 94_550);
    let seeded = json!({
        "schema_version": 1,
        "server_url": url,
        "agent_id": self_agent,
        "device_id": self_device,
        "updated_at_ms": 1_700_000_000_000u64,
        "inbox_lanes": {},
        "dms": {
            &dm_id: {
                "group_id": dm_grp_id,
                "peer_agent_id": peer_id,
                "read_inbox_event_id": dm_prev_evt,
                "read_mls_event_id": dm_prev_evt,
                "updated_at_ms": 1_700_000_000_000u64,
            }
        },
        "groups": {
            &grp_id: {
                "read_event_id": grp_ack_evt,
                "last_checked_at_ms": 1_700_000_000_000u64,
                "updated_at_ms": 1_700_000_000_000u64,
            }
        },
        "following": {}
    });
    write_private(
        &dir.join("unread-state.json"),
        serde_json::to_string_pretty(&seeded)?.as_bytes(),
    )?;
    seed_mls_unfiltered_watermarks(
        &ks_path,
        &ks,
        &url,
        "nc-pass",
        &[(&dm_grp_id, 1, dm_prev_raw), (&grp_id, 1, grp_prev_raw)],
    )?;

    let out = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(v["acked"], true, "{v}");
    assert_eq!(
        v["dms"][0]["next_command"],
        format!("hgy dm read {dm_id} --since {dm_prev_evt}"),
        "DM next_command must use pre-ack --since cursor, never --unread: {v}"
    );
    assert_eq!(
        v["groups"][0]["next_command"],
        format!("hgy group read {grp_id} --since {grp_prev_evt}"),
        "Group next_command must clamp to lower device MLS cursor ({grp_prev_evt}): {v}"
    );

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
