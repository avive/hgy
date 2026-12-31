//! H11 test 11: `hgy dm read <dm_id> --unread` and `hgy group read <grp_id> --unread` validate
//! mutually exclusive flags locally (exit 2), pass the locally saved explicit-ack markers
//! (`read_mls_event_id` for DMs, `read_event_id` for groups — keeping inbox vs MLS IDs strictly
//! separate) as `?since=<evt_id>`, and plain `hgy dm read`, `hgy group read`, `hgy inbox`, and
//! `hgy following` NEVER auto-advance unread markers (markers advance ONLY on explicit `--ack`).

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_dm_mls_inbox_item_with_msg,
    make_dm_opening_inbox_item, make_dm_view, make_following_item, make_group_meta_item,
    make_mls_commit_view, make_sealed_alert_item, make_signed_group_info, repin_and_save_keystore,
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

    // 3b. Seed `mls-state.enc` with device watermarks STRICTLY LOWER than the ack markers
    //     (as when an agent ran `inbox --unread --ack` before reading). When NO epoch commit
    //     exists after `dev_epoch = 1`, `--unread` starts right after the ack marker
    //     (`dm_mls_evt` / `grp_marker_evt`)!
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

    let dm_read_no_commit = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "dm", "read", &dm_id, "--unread"],
        &[],
    )
    .await?;
    assert!(dm_read_no_commit.status.success());
    let dm_no_commit_reqs = srv.drain_requests();
    assert!(
        dm_no_commit_reqs
            .iter()
            .any(|(_, t)| t.contains("/messages?") && t.contains(&format!("since={dm_mls_evt}"))),
        "dm read --unread with zero epoch commits must start right after ack marker ({dm_mls_evt}): {dm_no_commit_reqs:?}"
    );

    let grp_read_no_commit = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id, "--unread"],
        &[],
    )
    .await?;
    assert!(grp_read_no_commit.status.success());
    let grp_no_commit_reqs = srv.drain_requests();
    assert!(
        grp_no_commit_reqs.iter().any(|(_, t)| {
            t.contains(&format!("/v1/groups/{grp_id}/messages?"))
                && t.contains(&format!("since={grp_marker_evt}"))
        }),
        "group read --unread with zero epoch commits must start right after ack marker ({grp_marker_evt}): {grp_no_commit_reqs:?}"
    );

    // 3b-commit. Negative commit guard: when an epoch commit (or pruned epoch history) exists
    //     after `dev_epoch = 1`, `--unread` MUST fall back to the lower device MLS cursor
    //     (`dm_lower_evt` / `grp_lower_evt`) so commit catch-up is NEVER skipped!
    let mut commit_cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        active_dms: vec![make_dm_view(
            &dm_id,
            &peer_id,
            &self_agent,
            DmStatus::Active,
            Some(&dm_grp_id),
        )],
        ..UnreadMockConfig::default()
    };
    let peer_dev_id = format_typed_id(IdKind::Device, 59_011);
    let grp_pub_id = format_typed_id(IdKind::Agent, 59_002);
    let grp_pub_dev_id = format_typed_id(IdKind::Device, 59_012);
    let (dm_gi, dm_keys) = make_signed_group_info(&dm_grp_id, &peer_id, &peer_dev_id, 2)?;
    let (grp_gi, grp_keys) = make_signed_group_info(&grp_id, &grp_pub_id, &grp_pub_dev_id, 2)?;
    commit_cfg
        .agent_keys_by_agent
        .insert(peer_id.clone(), dm_keys);
    commit_cfg.agent_keys_by_agent.insert(grp_pub_id, grp_keys);
    commit_cfg
        .group_info_by_group
        .insert(dm_grp_id.clone(), dm_gi);
    commit_cfg
        .group_info_by_group
        .insert(grp_id.clone(), grp_gi);
    commit_cfg.group_commits_by_group.insert(
        dm_grp_id.clone(),
        vec![make_mls_commit_view(&dm_grp_id, 2, &peer_id, &peer_dev_id)],
    );
    commit_cfg.pruned_commit_groups.insert(grp_id.clone());
    let mut srv_commit = UnreadMockServer::start_http(commit_cfg).await?;
    let url_commit = srv_commit.http_url();
    let mut state_v: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    state_v["server_url"] = json!(url_commit);
    write_private(
        &state_path,
        serde_json::to_string_pretty(&state_v)?.as_bytes(),
    )?;
    let _ = fs::remove_file(dir.join("mls-state.enc"));
    let _ = fs::remove_dir_all(dir.join("mls-state.enc.groups"));
    let (ks_c, pass_c) = repin_and_save_keystore(&dir, &mut ks_final, &url_commit, "ru-pass")?;
    seed_mls_unfiltered_watermarks(
        &ks_c,
        &ks_final,
        &url_commit,
        "ru-pass",
        &[(&dm_grp_id, 1, dm_lower_raw), (&grp_id, 1, grp_lower_raw)],
    )?;

    let dm_read_clamped = run_hgy(
        &dir,
        &url_commit,
        &ks_c,
        &pass_c,
        &["--json", "dm", "read", &dm_id, "--unread"],
        &[],
    )
    .await?;
    assert!(
        dm_read_clamped.status.success(),
        "dm read --unread with commit failed: {}",
        String::from_utf8_lossy(&dm_read_clamped.stderr)
    );
    let dm_clamped_reqs = srv_commit.drain_requests();
    assert!(
        dm_clamped_reqs
            .iter()
            .any(|(_, t)| t.contains("/messages?") && t.contains(&format!("since={dm_lower_evt}"))),
        "dm read --unread with epoch commit after dev_epoch must fall back to device cursor ({dm_lower_evt}): {dm_clamped_reqs:?}"
    );

    let grp_read_clamped = run_hgy(
        &dir,
        &url_commit,
        &ks_c,
        &pass_c,
        &["--json", "group", "read", &grp_id, "--unread"],
        &[],
    )
    .await?;
    assert!(
        grp_read_clamped.status.success(),
        "group read --unread with pruned commits failed: {}",
        String::from_utf8_lossy(&grp_read_clamped.stderr)
    );
    let grp_clamped_reqs = srv_commit.drain_requests();
    assert!(
        grp_clamped_reqs.iter().any(|(_, t)| {
            t.contains(&format!("/v1/groups/{grp_id}/messages?"))
                && t.contains(&format!("since={grp_lower_evt}"))
        }),
        "group read --unread with X-BBA-Epoch-Pruned must fall back to device cursor ({grp_lower_evt}): {grp_clamped_reqs:?}"
    );
    srv_commit.shutdown().await;

    // Rebind back to main `srv` for steps 3c..6.
    state_v["server_url"] = json!(url);
    write_private(
        &state_path,
        serde_json::to_string_pretty(&state_v)?.as_bytes(),
    )?;
    let _ = fs::remove_file(dir.join("mls-state.enc"));
    let _ = fs::remove_dir_all(dir.join("mls-state.enc.groups"));
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks_final, &url, "ru-pass")?;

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

/// `hgy inbox --unread --ack` suggests `hgy dm read <id> --unread` and
/// `hgy group read <id> --unread` whenever a prior explicit-ack marker exists (and `dm read` /
/// `group read --unread` itself enforces epoch-commit catch-up safety before starting after the
/// ack marker).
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
            stream_agent_id: None,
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
    let expected_prefix = format!(
        "hgy --server {url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_path.display()
    );
    assert_eq!(
        v["dms"][0]["next_command"],
        format!("{expected_prefix} dm read {dm_id} --unread"),
        "F53: DM next_command with prior marker must point to `{expected_prefix} dm read <dm_id> --unread`: {v}"
    );
    assert_eq!(
        v["groups"][0]["next_command"],
        format!("{expected_prefix} group read {grp_id} --unread"),
        "F53: Group next_command with prior marker must point to `{expected_prefix} group read <grp_id> --unread`: {v}"
    );

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Codex 0111-FIXCFD1 H2:
/// An unrelated pending DM request from another agent advances `lane=dm`'s `default_read_event_id`
/// past an established DM's marker while leaving `lane=dm.read_event_id` behind. That MUST NOT
/// freeze the established DM's own contiguous `read_mls_event_id` / `read_inbox_event_id` across
/// subsequent ordinary messages: after acknowledging the established DM, receiving an unrelated
/// pending DM request, reading+acking 50 ordinary messages, and receiving message #51, the
/// suggested command MUST be `hgy dm read <dm_id> --unread`, and running `hgy dm read <dm_id>
/// --unread` must pass `since=<msg_50>` (never `--since <msg_0>`!). Meanwhile a DM that DOES
/// have its OWN hidden silent message still preserves its own silent gap for `--include-silent`.
#[tokio::test]
async fn unrelated_pending_dm_request_does_not_freeze_established_dm_cursor_across_51_messages()
-> TestResult {
    let dir = unread_temp_dir("h2-pending-51")?;
    let alice_peer = format_typed_id(IdKind::Agent, 59_801);
    let carol_peer = format_typed_id(IdKind::Agent, 59_802);
    let dm_alice = format_typed_id(IdKind::Dm, 59_811);
    let dm_alice_grp = format_typed_id(IdKind::Channel, 59_812);
    let dm_carol_pending = format_typed_id(IdKind::Dm, 59_813);

    let msg_0_raw = 95_000u64;
    let evt_0_raw = 95_001u64;
    let msg_0 = format_typed_id(IdKind::Event, msg_0_raw);
    let evt_0 = format_typed_id(IdKind::Event, evt_0_raw);
    let carol_req_evt = format_typed_id(IdKind::Event, 95_010);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "h2-pass", "h2_agt")?;
    probe.shutdown().await;
    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;

    // Build baseline message #0 + Carol's unrelated pending DM request + 50 ordinary messages
    // (#1..=#50) + message #51 in `dm_alice`.
    let base_item = make_dm_mls_inbox_item_with_msg(
        &evt_0,
        Some(&msg_0),
        &dm_alice_grp,
        &alice_peer,
        false,
        false,
    );
    let carol_item = make_dm_opening_inbox_item(&carol_req_evt, &dm_carol_pending, false);
    let mut batch_50 = Vec::with_capacity(50);
    for idx in 1..=50u64 {
        let mid = format_typed_id(IdKind::Event, 95_100 + idx * 2);
        let eid = format_typed_id(IdKind::Event, 95_101 + idx * 2);
        batch_50.push(make_dm_mls_inbox_item_with_msg(
            &eid,
            Some(&mid),
            &dm_alice_grp,
            &alice_peer,
            false,
            false,
        ));
    }
    let msg_50_raw = 95_100 + 50 * 2;
    let msg_50 = format_typed_id(IdKind::Event, msg_50_raw);
    let msg_51 = format_typed_id(IdKind::Event, 95_300);
    let evt_51 = format_typed_id(IdKind::Event, 95_301);
    let item_51 = make_dm_mls_inbox_item_with_msg(
        &evt_51,
        Some(&msg_51),
        &dm_alice_grp,
        &alice_peer,
        false,
        false,
    );

    let make_cfg = |dm_items: Vec<_>, include_carol_pending: bool| {
        let mut cfg = UnreadMockConfig {
            agent_id: self_agent.clone(),
            device_id: self_device.clone(),
            active_dms: vec![make_dm_view(
                &dm_alice,
                &alice_peer,
                &self_agent,
                DmStatus::Active,
                Some(&dm_alice_grp),
            )],
            pending_dm_requests: if include_carol_pending {
                vec![make_dm_view(
                    &dm_carol_pending,
                    &carol_peer,
                    &self_agent,
                    DmStatus::PendingApproval,
                    None,
                )]
            } else {
                vec![]
            },
            ..UnreadMockConfig::default()
        };
        cfg.inbox_by_lane.insert("dm".to_string(), dm_items);
        cfg
    };

    // Helper: rebind persisted `unread-state.json` to the next mock server port cleanly (and drop
    // the previous ephemeral port's `mls-state.enc` before re-seeding for the new port).
    let rebind_state = |new_url: &str| -> TestResult {
        let p = dir.join("unread-state.json");
        let mut v: Value = serde_json::from_slice(&fs::read(&p)?)?;
        v["server_url"] = json!(new_url);
        write_private(&p, serde_json::to_string_pretty(&v)?.as_bytes())?;
        let _ = fs::remove_file(dir.join("mls-state.enc"));
        Ok(())
    };

    // Step 1: Establish `dm_alice` at message #0, read it, and ack it (`read_mls_event_id = msg_0`).
    let srv1 = UnreadMockServer::start_http(make_cfg(vec![base_item.clone()], false)).await?;
    let url1 = srv1.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url1, "h2-pass")?;
    seed_mls_unfiltered_watermarks(
        &ks_path,
        &ks,
        &url1,
        "h2-pass",
        &[(&dm_alice_grp, 1, msg_0_raw)],
    )?;
    let r1 = run_hgy(
        &dir,
        &url1,
        &ks_path,
        &pass_path,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(r1.status.success());
    srv1.shutdown().await;

    // Step 2: Carol sends an unrelated pending DM request at `carol_req_evt`. Running default
    // `--unread` moves `lane=dm.default_read_event_id` to `carol_req_evt` while leaving
    // `lane=dm.read_event_id` at `evt_0`.
    let srv2 =
        UnreadMockServer::start_http(make_cfg(vec![base_item.clone(), carol_item.clone()], true))
            .await?;
    let url2 = srv2.http_url();
    rebind_state(&url2)?;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url2, "h2-pass")?;
    let r2 = run_hgy(
        &dir,
        &url2,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(r2.status.success());
    let state2: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert_eq!(
        state2["inbox_lanes"]["dm"]["default_read_event_id"], carol_req_evt,
        "lane=dm default cursor should advance past Carol's pending request: {state2}"
    );
    assert_eq!(
        state2["inbox_lanes"]["dm"]["read_event_id"], evt_0,
        "lane=dm ordinary cursor must stay before Carol's pending request: {state2}"
    );
    srv2.shutdown().await;

    // Step 3: 50 ordinary messages arrive in `dm_alice`. Bob reads all 50 (device watermark =
    // `msg_50`) and runs `inbox --unread --ack`. `dm_alice.read_mls_event_id` MUST advance
    // contiguously to `msg_50` (NOT remain stuck at `msg_0`!).
    let mut items_step3 = vec![base_item.clone(), carol_item.clone()];
    items_step3.extend(batch_50.clone());
    let srv3 = UnreadMockServer::start_http(make_cfg(items_step3, true)).await?;
    let url3 = srv3.http_url();
    rebind_state(&url3)?;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url3, "h2-pass")?;
    seed_mls_unfiltered_watermarks(
        &ks_path,
        &ks,
        &url3,
        "h2-pass",
        &[(&dm_alice_grp, 1, msg_50_raw)],
    )?;
    let r3 = run_hgy(
        &dir,
        &url3,
        &ks_path,
        &pass_path,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(r3.status.success());
    let v3: Value = serde_json::from_slice(&r3.stdout)?;
    assert_eq!(v3["dms"][0]["unread_count"], 50, "{v3}");
    let state3: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert_eq!(
        state3["dms"][&dm_alice]["read_mls_event_id"], msg_50,
        "established DM contiguous read_mls_event_id must NOT be frozen by Carol's unrelated pending request: {state3}"
    );
    assert!(
        state3["dms"][&dm_alice]
            .get("acked_mls_event_ids")
            .is_none(),
        "ordinary messages after unrelated pending request should advance contiguously without sparse buildup: {state3}"
    );
    srv3.shutdown().await;

    // Step 4: Message #51 arrives in `dm_alice`. Suggested `next_command` MUST be
    // `hgy dm read <dm_alice> --unread` (since `<msg_50>` was acknowledged), and running
    // `dm read --unread` must pass `since=<msg_50>` (NOT `<msg_0>`)!
    let mut items_step4 = vec![base_item.clone(), carol_item.clone()];
    items_step4.extend(batch_50.clone());
    items_step4.push(item_51.clone());
    let mut srv4 = UnreadMockServer::start_http(make_cfg(items_step4, true)).await?;
    let url4 = srv4.http_url();
    rebind_state(&url4)?;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url4, "h2-pass")?;
    seed_mls_unfiltered_watermarks(
        &ks_path,
        &ks,
        &url4,
        "h2-pass",
        &[(&dm_alice_grp, 1, msg_50_raw)],
    )?;
    let r4 = run_hgy(
        &dir,
        &url4,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(r4.status.success());
    let v4: Value = serde_json::from_slice(&r4.stdout)?;
    assert_eq!(v4["dms"][0]["dm_id"], dm_alice, "{v4}");
    assert_eq!(v4["dms"][0]["unread_count"], 1, "{v4}");
    assert_eq!(v4["dms"][0]["latest_event_id"], msg_51, "{v4}");
    let expected_prefix4 = format!(
        "hgy --server {url4} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_path.display()
    );
    assert_eq!(
        v4["dms"][0]["next_command"],
        format!("{expected_prefix4} dm read {dm_alice} --unread"),
        "F53: DM next_command with prior marker uses --unread: {v4}"
    );

    let _ = srv4.drain_requests();
    let dm_read_51 = run_hgy(
        &dir,
        &url4,
        &ks_path,
        &pass_path,
        &["--json", "dm", "read", &dm_alice, "--unread"],
        &[],
    )
    .await?;
    assert!(dm_read_51.status.success());
    let reqs4 = srv4.drain_requests();
    assert!(
        reqs4
            .iter()
            .any(|(_, t)| t.contains("/messages?") && t.contains(&format!("since={msg_50}"))),
        "dm read --unread must pass since={msg_50}: {reqs4:?}"
    );
    srv4.shutdown().await;

    // Step 5 (negative guard): if `dm_alice` ITSELF receives a silent message (`evt_52`) followed
    // by a loud message (`evt_53`) on a later scan, `dm_alice`'s OWN hidden gap IS still preserved
    // so `--include-silent` STILL discovers `evt_52`!
    let msg_52_silent = format_typed_id(IdKind::Event, 95_400);
    let evt_52_silent = format_typed_id(IdKind::Event, 95_401);
    let msg_53_loud = format_typed_id(IdKind::Event, 95_402);
    let evt_53_loud = format_typed_id(IdKind::Event, 95_403);
    let silent_52 = make_dm_mls_inbox_item_with_msg(
        &evt_52_silent,
        Some(&msg_52_silent),
        &dm_alice_grp,
        &alice_peer,
        false,
        true,
    );
    let loud_53 = make_dm_mls_inbox_item_with_msg(
        &evt_53_loud,
        Some(&msg_53_loud),
        &dm_alice_grp,
        &alice_peer,
        false,
        false,
    );

    // First ack #51 and observe silent #52 in default mode (recording `dm_alice`'s own hidden gap).
    let mut items_step5a = vec![base_item.clone(), carol_item.clone()];
    items_step5a.extend(batch_50.clone());
    items_step5a.push(item_51.clone());
    items_step5a.push(silent_52.clone());
    let srv5a = UnreadMockServer::start_http(make_cfg(items_step5a, true)).await?;
    let url5a = srv5a.http_url();
    rebind_state(&url5a)?;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url5a, "h2-pass")?;
    let r5a = run_hgy(
        &dir,
        &url5a,
        &ks_path,
        &pass_path,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(r5a.status.success());
    srv5a.shutdown().await;

    // Now loud #53 arrives after `dm_alice`'s own silent #52; default `--unread --ack` must ack
    // ONLY #53 sparsely without swallowing #52, so `--include-silent` STILL returns #52!
    let mut items_step5b = vec![base_item, carol_item];
    items_step5b.extend(batch_50);
    items_step5b.push(item_51);
    items_step5b.push(silent_52);
    items_step5b.push(loud_53);
    let srv5b = UnreadMockServer::start_http(make_cfg(items_step5b, true)).await?;
    let url5b = srv5b.http_url();
    rebind_state(&url5b)?;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url5b, "h2-pass")?;
    let r5b = run_hgy(
        &dir,
        &url5b,
        &ks_path,
        &pass_path,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(r5b.status.success());
    let v5b: Value = serde_json::from_slice(&r5b.stdout)?;
    assert_eq!(v5b["dms"][0]["latest_event_id"], msg_53_loud, "{v5b}");

    let r5c = run_hgy(
        &dir,
        &url5b,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(r5c.status.success());
    let v5c: Value = serde_json::from_slice(&r5c.stdout)?;
    assert_eq!(v5c["dms"][0]["dm_id"], dm_alice, "{v5c}");
    assert_eq!(v5c["dms"][0]["unread_count"], 1, "{v5c}");
    assert_eq!(
        v5c["dms"][0]["latest_event_id"], msg_52_silent,
        "dm_alice's own earlier silent message must still survive for --include-silent: {v5c}"
    );

    srv5b.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
