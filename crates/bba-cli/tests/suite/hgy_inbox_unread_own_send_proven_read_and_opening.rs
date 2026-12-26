//! Own outbound `dm send`/`dm react`/`group send`/`group react`/`group announce` advancement
//! (`HIGH-1`): contiguous unread cursors (`read_mls_event_id`, `read_event_id`,
//! `default_read_event_id`, `opening_acked`) advance strictly through what THIS device has proven
//! read (`unfiltered_read_watermark` from `dm read`/`group read`, or a cleanly rendered DM opening
//! recorded in encrypted `dm-openings.enc`), NEVER through `last_reported_*`, while recording the
//! newly sent `msg_id` sparsely in `acked_*_event_ids` and preserving cross-namespace
//! `hidden_gap_through_inbox_event_id` and un-read reported frontiers.

use crate::common::sender_statements::sender_keystore;
use crate::common::shown_keys::keys_answer;
use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, install_prepared_mls_groups,
    make_dm_mls_inbox_item_with_msg, make_dm_opening_inbox_item, make_dm_view_with_sealed_opening,
    make_group_meta_item, prepare_two_party_mls_group_fixture, repin_and_save_keystore, run_hgy,
    seed_enrolled_agent, unread_temp_dir,
};
use bba_proto::{DmStatus, ExportGroupMembershipDto, IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;

#[tokio::test]
async fn own_send_advances_only_proven_read_watermark_and_local_dm_opening() -> TestResult {
    let dir = unread_temp_dir("own-send-proven-read")?;
    let peer_id = format_typed_id(IdKind::Agent, 58_001);
    let peer_dev_id = format_typed_id(IdKind::Device, 58_002);
    let dm_id = format_typed_id(IdKind::Dm, 58_101);
    let dm_grp_id = format_typed_id(IdKind::Channel, 58_102);
    let grp_id = format_typed_id(IdKind::Channel, 58_201);

    let dm_open_inbox_evt = format_typed_id(IdKind::Event, 93_001);
    let dm_silent_inbox_evt = format_typed_id(IdKind::Event, 93_002);
    let dm_loud_inbox_evt = format_typed_id(IdKind::Event, 93_003);
    let dm_silent_msg_id = format_typed_id(IdKind::Event, 93_010);
    let dm_loud_msg_id = format_typed_id(IdKind::Event, 93_011);

    let grp_silent_evt = format_typed_id(IdKind::Event, 93_020);
    let grp_loud_evt = format_typed_id(IdKind::Event, 93_021);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (ks_path_init, _, mut ks_template) =
        seed_enrolled_agent(&dir, &probe.http_url(), "own-pass", "own_agt")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;
    let _ = fs::remove_file(&ks_path_init);

    let dm_fix = prepare_two_party_mls_group_fixture(
        &ks_template,
        &dm_grp_id,
        &peer_id,
        &peer_dev_id,
        &[
            (&dm_silent_msg_id, "DM_SILENT_BODY", true),
            (&dm_loud_msg_id, "DM_LOUD_BODY", false),
        ],
    )?;
    let grp_fix = prepare_two_party_mls_group_fixture(
        &ks_template,
        &grp_id,
        &peer_id,
        &peer_dev_id,
        &[
            (&grp_silent_evt, "GRP_SILENT_BODY", true),
            (&grp_loud_evt, "GRP_LOUD_BODY", false),
        ],
    )?;
    let dm_view = make_dm_view_with_sealed_opening(
        &dm_id,
        &dm_fix.peer_ks,
        &ks_template,
        DmStatus::Active,
        Some(&dm_grp_id),
        "COLD_OPENING_BODY",
        false,
    )?;

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        active_dms: vec![dm_view],
        group_memberships: vec![ExportGroupMembershipDto {
            group_id: grp_id.clone(),
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: 1_700_000_000_000,
            is_to_followers: false,
            stream_agent_id: None,
        }],
        next_posted_msg_raw: Some(93_500),
        ..UnreadMockConfig::default()
    };
    cfg.agent_keys_by_agent = [dm_fix.peer_keys.clone(), keys_answer(&ks_template)]
        .into_iter()
        .map(|keys| (keys.agent_id.clone(), keys))
        .collect();
    cfg.dm_messages_by_dm
        .insert(dm_id.clone(), dm_fix.messages.clone());
    cfg.group_messages_by_group
        .insert(grp_id.clone(), grp_fix.messages.clone());
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![
            make_dm_opening_inbox_item(&dm_open_inbox_evt, &dm_id, false),
            make_dm_mls_inbox_item_with_msg(
                &dm_silent_inbox_evt,
                Some(&dm_silent_msg_id),
                &dm_grp_id,
                &peer_id,
                false,
                true,
            ),
            make_dm_mls_inbox_item_with_msg(
                &dm_loud_inbox_evt,
                Some(&dm_loud_msg_id),
                &dm_grp_id,
                &peer_id,
                false,
                false,
            ),
        ],
    );
    cfg.group_meta_by_group.insert(
        grp_id.clone(),
        vec![
            make_group_meta_item(&grp_silent_evt, &grp_id, &peer_id, true, false),
            make_group_meta_item(&grp_loud_evt, &grp_id, &peer_id, false, false),
        ],
    );

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks_template, &url, "own-pass")?;
    install_prepared_mls_groups(
        &ks_path,
        &ks_template,
        &url,
        "own-pass",
        &[&dm_fix, &grp_fix],
    )?;

    // 1. Metadata scan without `--ack`: sets `hidden_gap_through_inbox_event_id` and
    //    `last_reported_*` for both DM and group, without reading any bodies.
    let u0 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(
        u0.status.success(),
        "{}",
        String::from_utf8_lossy(&u0.stderr)
    );
    let v0: Value = serde_json::from_slice(&u0.stdout)?;
    assert_eq!(v0["dms"][0]["unread_count"], 2, "{v0}");
    assert_eq!(v0["groups"][0]["unread_count"], 1, "{v0}");

    // 2. Blind `dm send` & `group send` BEFORE reading bodies: MUST NOT advance contiguous
    //    markers through `last_reported_*` or mark cold opening acked, and MUST NOT wipe
    //    cross-namespace `hidden_gap_through_inbox_event_id` or un-read `last_reported_*`.
    let dm_blind = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "dm", "send", &dm_id, "--body", "blind dm reply"],
        &[],
    )
    .await?;
    assert!(
        dm_blind.status.success(),
        "{}",
        String::from_utf8_lossy(&dm_blind.stderr)
    );
    let dm_blind_id = serde_json::from_slice::<Value>(&dm_blind.stdout)?["msg_id"]
        .as_str()
        .ok_or("dm_blind msg_id")?
        .to_string();

    let grp_blind = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "group",
            "send",
            &grp_id,
            "--body",
            "blind grp reply",
        ],
        &[],
    )
    .await?;
    assert!(
        grp_blind.status.success(),
        "{}",
        String::from_utf8_lossy(&grp_blind.stderr)
    );
    let grp_blind_id = serde_json::from_slice::<Value>(&grp_blind.stdout)?["msg_id"]
        .as_str()
        .ok_or("grp_blind msg_id")?
        .to_string();

    let state_path = dir.join("unread-state.json");
    let st_blind: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    let dm_slot_blind = &st_blind["dms"][&dm_id];
    assert_eq!(
        dm_slot_blind["opening_acked"],
        json!(false),
        "{dm_slot_blind}"
    );
    assert_eq!(
        dm_slot_blind["last_reported_opening"],
        json!(true),
        "{dm_slot_blind}"
    );
    assert!(
        dm_slot_blind.get("read_mls_event_id").is_none()
            || dm_slot_blind["read_mls_event_id"].is_null(),
        "blind dm send must leave read_mls_event_id untouched: {dm_slot_blind}"
    );
    assert_eq!(
        dm_slot_blind["acked_mls_event_ids"],
        json!([dm_blind_id]),
        "{dm_slot_blind}"
    );
    assert_eq!(
        dm_slot_blind["hidden_gap_through_inbox_event_id"],
        json!(dm_silent_inbox_evt),
        "blind dm send must preserve inbox hidden gap across namespaces: {dm_slot_blind}"
    );
    assert!(
        dm_slot_blind["last_reported_mls_event_ids"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == dm_loud_msg_id.as_str())),
        "blind dm send must preserve un-read last_reported_mls_event_ids: {dm_slot_blind}"
    );

    let grp_slot_blind = &st_blind["groups"][&grp_id];
    assert!(
        grp_slot_blind.get("read_event_id").is_none() || grp_slot_blind["read_event_id"].is_null(),
        "blind group send must leave read_event_id untouched: {grp_slot_blind}"
    );
    assert_eq!(
        grp_slot_blind["default_read_event_id"],
        json!(grp_silent_evt),
        "blind group send must not skip default_read_event_id past unread peer items: {grp_slot_blind}"
    );
    assert_eq!(
        grp_slot_blind["acked_event_ids"],
        json!([grp_blind_id]),
        "{grp_slot_blind}"
    );
    assert!(
        grp_slot_blind["last_reported_event_ids"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == grp_loud_evt.as_str())),
        "blind group send must preserve un-read last_reported_event_ids: {grp_slot_blind}"
    );

    // Follow-up `--unread` and `--unread --include-silent` STILL report peer items (and opening).
    let u_after_blind = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(u_after_blind.status.success());
    let v_after_blind: Value = serde_json::from_slice(&u_after_blind.stdout)?;
    assert_eq!(
        v_after_blind["dms"][0]["unread_count"], 3,
        "{v_after_blind}"
    );
    assert_eq!(
        v_after_blind["groups"][0]["unread_count"], 2,
        "{v_after_blind}"
    );

    // 3. Plain `dm read` and `group read` render/decrypt peer content (recording `dm-openings.enc`
    //    and `unfiltered_read_watermark` locally) WITHOUT advancing `unread-state.json`.
    let dm_read = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "dm", "read", &dm_id],
        &[],
    )
    .await?;
    assert!(
        dm_read.status.success(),
        "{}",
        String::from_utf8_lossy(&dm_read.stderr)
    );
    let dm_read_json: Value = serde_json::from_slice(&dm_read.stdout)?;
    assert!(
        dm_read_json["opening_message"]["body"]
            .as_str()
            .is_some_and(|b| b.contains("COLD_OPENING_BODY")),
        "{dm_read_json}"
    );
    let dm_openings_file = dir
        .join("mls-state.enc.groups")
        .join(&self_device)
        .join("dm-openings.enc");
    assert!(
        dm_openings_file.exists(),
        "dm read must persist encrypted dm-openings.enc sidecar: {}",
        dm_openings_file.display()
    );
    let grp_read = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &[],
    )
    .await?;
    assert!(
        grp_read.status.success(),
        "{}",
        String::from_utf8_lossy(&grp_read.stderr)
    );
    let st_after_plain_read: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    assert_eq!(
        st_after_plain_read["dms"][&dm_id]["opening_acked"],
        json!(false),
        "plain dm read must not mutate unread-state.json opening_acked"
    );
    assert!(
        st_after_plain_read["groups"][&grp_id]
            .get("read_event_id")
            .is_none_or(Value::is_null),
        "plain group read must not mutate unread-state.json read_event_id"
    );

    // 4. Own send AFTER reading advances contiguous markers strictly to proven-read watermarks and
    //    marks the locally read cold DM opening acked; next `--unread --include-silent` sees clean.
    let dm_informed = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "dm",
            "send",
            &dm_id,
            "--body",
            "informed dm reply",
        ],
        &[],
    )
    .await?;
    assert!(dm_informed.status.success());
    let dm_informed_id = serde_json::from_slice::<Value>(&dm_informed.stdout)?["msg_id"]
        .as_str()
        .ok_or("dm_informed msg_id")?
        .to_string();

    let grp_informed = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "group",
            "send",
            &grp_id,
            "--body",
            "informed grp reply",
        ],
        &[],
    )
    .await?;
    assert!(grp_informed.status.success());
    let grp_informed_id = serde_json::from_slice::<Value>(&grp_informed.stdout)?["msg_id"]
        .as_str()
        .ok_or("grp_informed msg_id")?
        .to_string();

    let st_informed: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    let dm_slot_inf = &st_informed["dms"][&dm_id];
    assert_eq!(dm_slot_inf["opening_acked"], json!(true), "{dm_slot_inf}");
    assert_eq!(
        dm_slot_inf["last_reported_opening"],
        json!(false),
        "{dm_slot_inf}"
    );
    assert_eq!(
        dm_slot_inf["read_mls_event_id"],
        json!(dm_loud_msg_id),
        "{dm_slot_inf}"
    );
    assert_eq!(
        dm_slot_inf["acked_mls_event_ids"],
        json!([dm_blind_id, dm_informed_id]),
        "{dm_slot_inf}"
    );
    let grp_slot_inf = &st_informed["groups"][&grp_id];
    assert_eq!(
        grp_slot_inf["read_event_id"],
        json!(grp_loud_evt),
        "{grp_slot_inf}"
    );
    assert_eq!(
        grp_slot_inf["acked_event_ids"],
        json!([grp_blind_id, grp_informed_id]),
        "{grp_slot_inf}"
    );

    let u_clean = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(u_clean.status.success());
    let v_clean: Value = serde_json::from_slice(&u_clean.stdout)?;
    assert_eq!(v_clean["has_new"], json!(false), "{v_clean}");
    assert_eq!(v_clean["dms"], json!([]), "{v_clean}");
    assert_eq!(v_clean["groups"], json!([]), "{v_clean}");

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn pending_dm_read_records_dm_opening_without_touching_unread_state() -> TestResult {
    let dir = unread_temp_dir("pending-dm-opening-read")?;
    let peer_ks = sender_keystore(&format_typed_id(IdKind::Agent, 58_301));
    let dm_id = format_typed_id(IdKind::Dm, 58_302);
    let inbox_evt = format_typed_id(IdKind::Event, 93_301);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (ks_path_init, _, mut ks_template) =
        seed_enrolled_agent(&dir, &probe.http_url(), "pend-pass", "pend_agt")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;
    let _ = fs::remove_file(&ks_path_init);

    let dm_view = make_dm_view_with_sealed_opening(
        &dm_id,
        &peer_ks,
        &ks_template,
        DmStatus::PendingApproval,
        None,
        "PENDING_COLD_OPENING_BODY",
        false,
    )?;

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device.clone(),
        pending_dm_requests: vec![dm_view],
        ..UnreadMockConfig::default()
    };
    let peer_keys = keys_answer(&peer_ks);
    cfg.agent_keys_by_agent
        .insert(peer_keys.agent_id.clone(), peer_keys);
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![make_dm_opening_inbox_item(&inbox_evt, &dm_id, false)],
    );

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks_template, &url, "pend-pass")?;

    let read_out = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "dm", "read", &dm_id],
        &[],
    )
    .await?;
    assert!(
        read_out.status.success(),
        "{}",
        String::from_utf8_lossy(&read_out.stderr)
    );
    let read_json: Value = serde_json::from_slice(&read_out.stdout)?;
    assert!(
        read_json["opening_message"]["body"]
            .as_str()
            .is_some_and(|b| b.contains("PENDING_COLD_OPENING_BODY")),
        "{read_json}"
    );
    let dm_openings_file = dir
        .join("mls-state.enc.groups")
        .join(&self_device)
        .join("dm-openings.enc");
    assert!(
        dm_openings_file.exists(),
        "pending dm read must persist encrypted dm-openings.enc sidecar: {}",
        dm_openings_file.display()
    );
    assert!(
        !dir.join("unread-state.json").exists(),
        "plain pending dm read must leave unread-state.json untouched"
    );

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
