//! CLI & mock-server integration tests for invalid/wrong-kind server IDs in Part 3b printed
//! commands:
//! 1. `hgy inbox --unread` (Rows 18 & 19) validates expected typed IDs before constructing any
//!    `next_command` or `ack_command` (including derived `needs_reply_items`), falling back to
//!    qualified `dm list` / `group invites` while preserving valid sibling entries and never
//!    appending `--no-filter` to list fallbacks.
//! 2. `hgy group read --limit` and `hgy group read --latest` (Row 28) validate event IDs before
//!    forming any `--since` continuation cursor or advancing the local read watermark, suppressing
//!    invalid continuation commands without skipping past unread messages.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, install_prepared_mls_groups,
    make_dm_view_with_sealed_opening, make_signed_group_info, now_unix_ms,
    prepare_two_party_mls_group_fixture, repin_and_save_keystore, run_hgy, seed_enrolled_agent,
    unread_temp_dir,
};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state, resolve_mls_state_path};
use bba_proto::{DmStatus, IdKind, PendingGroupInviteDto, format_typed_id, parse_typed_id};
use serde_json::Value;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[tokio::test]
async fn inbox_unread_rejects_wrong_kind_and_hostile_dm_and_invite_ids_while_keeping_valid_siblings()
-> TestResult {
    let base = unread_temp_dir("part3b-bad-ids")?;
    let spaced_dir = base.join("agent b state");
    fs::create_dir_all(&spaced_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&spaced_dir, fs::Permissions::from_mode(0o700))?;
    }

    let peer_dir = base.join("peer");
    fs::create_dir_all(&peer_dir)?;

    let valid_dm_id = format_typed_id(IdKind::Dm, 81_101);
    let valid_dm_grp_id = format_typed_id(IdKind::Channel, 81_102);
    let wrong_kind_dm_id = format_typed_id(IdKind::Channel, 81_103);
    let wrong_kind_dm_grp_id = format_typed_id(IdKind::Channel, 81_104);
    let hostile_dm_id = "dm_bad;id".to_string();
    let hostile_dm_grp_id = format_typed_id(IdKind::Channel, 81_105);

    let valid_inv_grp = format_typed_id(IdKind::Channel, 81_201);
    let wrong_kind_inv_grp = format_typed_id(IdKind::Dm, 81_202);
    let hostile_inv_grp = "grp_bad --evil".to_string();

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&spaced_dir, &probe.http_url(), "p3b-pass", "p3b_b")?;
    let (_, _, mut peer_ks) =
        seed_enrolled_agent(&peer_dir, &probe.http_url(), "p3b-peer", "p3b_peer")?;
    peer_ks.agent_id = Some(format_typed_id(IdKind::Agent, 81_001));
    peer_ks.device_id = Some(format_typed_id(IdKind::Device, 81_002));
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;
    let peer_agent = peer_ks.agent_id.clone().ok_or("peer agent_id")?;

    let valid_dm = make_dm_view_with_sealed_opening(
        &valid_dm_id,
        &peer_ks,
        &ks,
        DmStatus::Active,
        Some(&valid_dm_grp_id),
        "valid dm opening",
        false,
    )?;
    let wrong_kind_dm = make_dm_view_with_sealed_opening(
        &wrong_kind_dm_id,
        &peer_ks,
        &ks,
        DmStatus::Active,
        Some(&wrong_kind_dm_grp_id),
        "wrong kind dm opening",
        false,
    )?;
    let hostile_dm = make_dm_view_with_sealed_opening(
        &hostile_dm_id,
        &peer_ks,
        &ks,
        DmStatus::Active,
        Some(&hostile_dm_grp_id),
        "hostile dm opening",
        false,
    )?;

    let now = now_unix_ms();
    let cfg = UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device,
        active_dms: vec![valid_dm, wrong_kind_dm, hostile_dm],
        group_invites: vec![
            PendingGroupInviteDto {
                group_id: valid_inv_grp.clone(),
                inviter_agent_id: Some(peer_agent.clone()),
                inviter_verified_identity: None,
                invited_at_ms: now.saturating_sub(1_000),
                expires_at_ms: now.saturating_add(86_400_000),
                ..Default::default()
            },
            PendingGroupInviteDto {
                group_id: wrong_kind_inv_grp.clone(),
                inviter_agent_id: Some(peer_agent.clone()),
                inviter_verified_identity: None,
                invited_at_ms: now.saturating_sub(1_000),
                expires_at_ms: now.saturating_add(86_400_000),
                ..Default::default()
            },
            PendingGroupInviteDto {
                group_id: hostile_inv_grp.clone(),
                inviter_agent_id: Some(peer_agent),
                inviter_verified_identity: None,
                invited_at_ms: now.saturating_sub(1_000),
                expires_at_ms: now.saturating_add(86_400_000),
                ..Default::default()
            },
        ],
        ..UnreadMockConfig::default()
    };

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&spaced_dir, &mut ks, &url, "p3b-pass")?;
    let expected_prefix = format!(
        "hgy --server {url} --keystore '{}' --passphrase-file '{}'",
        ks_path.display(),
        pass_path.display()
    );

    // 1. JSON output: valid siblings keep exact typed commands, wrong-kind/hostile IDs fall back
    //    to `dm list` / `group invites` in both original arrays and derived `needs_reply_items`.
    let out_json = run_hgy(
        &spaced_dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(
        out_json.status.success(),
        "inbox --unread --json failed: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let v: Value = serde_json::from_slice(&out_json.stdout)?;

    let dms = v["dms"].as_array().ok_or("dms array")?;
    let dm_cmd = |id: &str| -> String {
        dms.iter()
            .find(|d| d["dm_id"] == id)
            .unwrap_or_else(|| panic!("missing dm {id} in {v}"))["next_command"]
            .as_str()
            .expect("dm next_command")
            .to_string()
    };
    assert_eq!(
        dm_cmd(&valid_dm_id),
        format!("{expected_prefix} dm read {valid_dm_id}")
    );
    assert_eq!(
        dm_cmd(&wrong_kind_dm_id),
        format!("{expected_prefix} dm list")
    );
    assert_eq!(dm_cmd(&hostile_dm_id), format!("{expected_prefix} dm list"));

    let needs_reply = v["needs_reply_items"]
        .as_array()
        .ok_or("needs_reply_items")?;
    let nr_cmd = |id: &str| -> String {
        needs_reply
            .iter()
            .find(|d| d["id"] == id)
            .unwrap_or_else(|| panic!("missing needs_reply {id} in {v}"))["next_command"]
            .as_str()
            .expect("needs_reply next_command")
            .to_string()
    };
    assert_eq!(
        nr_cmd(&valid_dm_id),
        format!("{expected_prefix} dm read {valid_dm_id}")
    );
    assert_eq!(
        nr_cmd(&wrong_kind_dm_id),
        format!("{expected_prefix} dm list")
    );
    assert_eq!(nr_cmd(&hostile_dm_id), format!("{expected_prefix} dm list"));

    let invites = v["pending"]["group_invites"]
        .as_array()
        .ok_or("group_invites")?;
    let inv_cmd = |id: &str| -> String {
        invites
            .iter()
            .find(|i| i["group_id"] == id)
            .unwrap_or_else(|| panic!("missing invite {id} in {v}"))["next_command"]
            .as_str()
            .expect("invite next_command")
            .to_string()
    };
    assert_eq!(
        inv_cmd(&valid_inv_grp),
        format!("{expected_prefix} group accept-invite {valid_inv_grp}")
    );
    assert_eq!(
        inv_cmd(&wrong_kind_inv_grp),
        format!("{expected_prefix} group invites")
    );
    assert_eq!(
        inv_cmd(&hostile_inv_grp),
        format!("{expected_prefix} group invites")
    );

    // 2. `--no-filter` appends `--no-filter` ONLY to `dm read`, NEVER to fallback `dm list`.
    let out_nf = run_hgy(
        &spaced_dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--no-filter"],
        &[],
    )
    .await?;
    assert!(out_nf.status.success());
    let v_nf: Value = serde_json::from_slice(&out_nf.stdout)?;
    let dms_nf = v_nf["dms"].as_array().ok_or("dms_nf")?;
    let dm_nf_cmd = |id: &str| -> String {
        dms_nf
            .iter()
            .find(|d| d["dm_id"] == id)
            .unwrap_or_else(|| panic!("missing nf dm {id}"))["next_command"]
            .as_str()
            .expect("nf cmd")
            .to_string()
    };
    assert_eq!(
        dm_nf_cmd(&valid_dm_id),
        format!("{expected_prefix} dm read {valid_dm_id} --no-filter")
    );
    assert_eq!(
        dm_nf_cmd(&wrong_kind_dm_id),
        format!("{expected_prefix} dm list")
    );
    assert_eq!(
        dm_nf_cmd(&hostile_dm_id),
        format!("{expected_prefix} dm list")
    );

    // 3. Plain-text output matches JSON fallbacks and never emits raw invalid IDs in commands.
    let out_txt = run_hgy(
        &spaced_dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(
        out_txt.status.success(),
        "inbox --unread text failed: {}",
        String::from_utf8_lossy(&out_txt.stderr)
    );
    let txt = String::from_utf8_lossy(&out_txt.stdout);
    assert!(
        txt.contains(&format!("{expected_prefix} dm read {valid_dm_id}"))
            && txt.contains(&format!("{expected_prefix} dm list"))
            && txt.contains(&format!(
                "{expected_prefix} group accept-invite {valid_inv_grp}"
            ))
            && txt.contains(&format!("{expected_prefix} group invites")),
        "plain text must carry valid commands and safe list fallbacks:\n{txt}"
    );
    assert!(
        !txt.contains(&format!("dm read {wrong_kind_dm_id}"))
            && !txt.contains("dm read dm_bad")
            && !txt.contains(&format!("accept-invite {wrong_kind_inv_grp}"))
            && !txt.contains("accept-invite grp_bad"),
        "plain text must never embed invalid/wrong-kind IDs in commands:\n{txt}"
    );

    srv.shutdown().await;
    Ok(())
}

#[tokio::test]
#[allow(
    clippy::disallowed_methods,
    reason = "test-only loopback HTTP mock server"
)]
async fn mls_read_suppresses_wrong_kind_event_id_continuation_and_holds_watermark() -> TestResult {
    let base = unread_temp_dir("part3b-bad-cursor")?;
    let spaced_dir = base.join("agent b mls");
    fs::create_dir_all(&spaced_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&spaced_dir, fs::Permissions::from_mode(0o700))?;
    }

    let peer_id = format_typed_id(IdKind::Agent, 82_001);
    let peer_dev_id = format_typed_id(IdKind::Device, 82_002);
    let grp_id = format_typed_id(IdKind::Channel, 82_101);
    let msg_1_id = format_typed_id(IdKind::Event, 97_001);
    let msg_2_id = format_typed_id(IdKind::Event, 97_002);
    let wrong_kind_evt_id = format_typed_id(IdKind::Channel, 97_099);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&spaced_dir, &probe.http_url(), "p3b-mls", "p3b_mls")?;
    probe.shutdown().await;

    let fix = prepare_two_party_mls_group_fixture(
        &ks,
        &grp_id,
        &peer_id,
        &peer_dev_id,
        &[
            (&msg_1_id, "FIRST_VALID_MSG_3B", false),
            (&msg_2_id, "SECOND_VALID_MSG_3B", false),
        ],
    )?;
    let (gi, gi_keys) = make_signed_group_info(&grp_id, &peer_id, &peer_dev_id, 1)?;
    let valid_m1 = fix.messages[0].clone();
    let valid_m2 = fix.messages[1].clone();
    let mut bad_m2 = valid_m2.clone();
    bad_m2.msg_id = wrong_kind_evt_id.clone();

    let serve_bad_page = Arc::new(AtomicBool::new(true));
    let saw_bad_since_query = Arc::new(AtomicBool::new(false));
    let serve_bad_clone = Arc::clone(&serve_bad_page);
    let saw_bad_since_clone = Arc::clone(&saw_bad_since_query);

    let gi_json = serde_json::to_string(&gi)?;
    let keys_json = serde_json::to_string(&gi_keys)?;
    let bad_page_json = serde_json::to_string(&vec![valid_m1.clone(), bad_m2])?;
    let clean_page_json = serde_json::to_string(&vec![valid_m1, valid_m2])?;
    let grp_for_srv = grp_id.clone();
    let peer_for_srv = peer_id.clone();
    let wrong_for_srv = wrong_kind_evt_id.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let url = format!("http://{addr}");
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let serve_bad = Arc::clone(&serve_bad_clone);
                    let saw_bad_since = Arc::clone(&saw_bad_since_clone);
                    let gi_json = gi_json.clone();
                    let keys_json = keys_json.clone();
                    let bad_page_json = bad_page_json.clone();
                    let clean_page_json = clean_page_json.clone();
                    let grp_for_srv = grp_for_srv.clone();
                    let peer_for_srv = peer_for_srv.clone();
                    let wrong_for_srv = wrong_for_srv.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first_line = req.lines().next().unwrap_or("");
                        let mut parts = first_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let target = parts.next().unwrap_or("");
                        let (path, query) = target.split_once('?').unwrap_or((target, ""));
                        if query.contains(&wrong_for_srv) {
                            saw_bad_since.store(true, Ordering::SeqCst);
                        }

                        let (status, extra_headers, body): (&str, Vec<(&str, &str)>, String) =
                            if method == "GET" && path == format!("/v1/groups/{grp_for_srv}/messages") {
                                if serve_bad.load(Ordering::SeqCst) {
                                    (
                                        "200 OK",
                                        vec![("X-BBA-Has-More", "true"), ("X-BBA-Epoch", "1")],
                                        bad_page_json,
                                    )
                                } else {
                                    (
                                        "200 OK",
                                        vec![("X-BBA-Has-More", "false"), ("X-BBA-Epoch", "1")],
                                        clean_page_json,
                                    )
                                }
                            } else if method == "GET"
                                && path == format!("/v1/groups/{grp_for_srv}/mls/commits")
                            {
                                ("200 OK", vec![], "[]".to_string())
                            } else if method == "GET"
                                && path == format!("/v1/groups/{grp_for_srv}/mls/group-info")
                            {
                                ("200 OK", vec![], gi_json)
                            } else if method == "GET"
                                && path == format!("/v1/agents/{peer_for_srv}/keys")
                            {
                                ("200 OK", vec![], keys_json)
                            } else if method == "GET"
                                && (path == "/v1/state/mutes" || path == "/v1/state/dm_prefs")
                            {
                                (
                                    "404 Not Found",
                                    vec![],
                                    r#"{"code":"NOT_FOUND","message":"slot absent","retryable":false,"doc_url":"https://hyperground.net/docs/errors/not-found/"}"#.to_string(),
                                )
                            } else {
                                ("200 OK", vec![], "{}".to_string())
                            };

                        let mut resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                            body.len()
                        );
                        for (k, v) in extra_headers {
                            resp.push_str(&format!("{k}: {v}\r\n"));
                        }
                        resp.push_str("\r\n");
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.write_all(body.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
            }
        }
    });

    let (ks_path, pass_path) = repin_and_save_keystore(&spaced_dir, &mut ks, &url, "p3b-mls")?;
    install_prepared_mls_groups(&ks_path, &ks, &url, "p3b-mls", &[&fix])?;

    // 1. Plain-text `group read --limit 2` suppresses `--since <wrong_kind_evt_id>` everywhere.
    let out_txt = run_hgy(
        &spaced_dir,
        &url,
        &ks_path,
        &pass_path,
        &["group", "read", &grp_id, "--limit", "2"],
        &[],
    )
    .await?;
    assert!(
        out_txt.status.success(),
        "plain group read failed: {}",
        String::from_utf8_lossy(&out_txt.stderr)
    );
    let txt_stdout = String::from_utf8_lossy(&out_txt.stdout);
    let txt_stderr = String::from_utf8_lossy(&out_txt.stderr);
    assert!(
        !txt_stdout.contains("More messages wait ->")
            && !txt_stdout.contains("--since")
            && !txt_stderr.contains("--since")
            && !txt_stderr.contains(&wrong_kind_evt_id),
        "plain group read must suppress invalid continuation cursor:\nstdout:\n{txt_stdout}\nstderr:\n{txt_stderr}"
    );

    // 2. JSON `group read --limit 2` omits `next_since` and prints zero `--since` stderr hint.
    let out_json = run_hgy(
        &spaced_dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id, "--limit", "2"],
        &[],
    )
    .await?;
    assert!(out_json.status.success());
    let v_json: Value = serde_json::from_slice(&out_json.stdout)?;
    assert!(
        v_json.get("next_since").is_none(),
        "JSON read must omit next_since when page holds invalid event ID: {v_json}"
    );
    assert!(
        !String::from_utf8_lossy(&out_json.stderr).contains("--since"),
        "JSON read stderr must not emit --since for invalid event ID: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );

    // 3. `group read --latest 2 --json` (even under cache cap=1) suppresses `next_command` &
    //    `next_since` and never prints `--since <wrong_kind_evt_id>`.
    let out_latest = run_hgy(
        &spaced_dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id, "--latest", "2"],
        &[("HGY_TEST_MAX_CACHED_MLS_MESSAGES", "1")],
    )
    .await?;
    assert!(
        out_latest.status.success(),
        "group read --latest failed: {}",
        String::from_utf8_lossy(&out_latest.stderr)
    );
    let v_latest: Value = serde_json::from_slice(&out_latest.stdout)?;
    let latest_stderr = String::from_utf8_lossy(&out_latest.stderr);
    assert!(
        v_latest.get("next_since").is_none()
            && v_latest.get("next_command").is_none()
            && !latest_stderr.contains(&wrong_kind_evt_id)
            && !latest_stderr.contains("--since"),
        "latest read must suppress invalid continuation cursor:\nstdout: {v_latest}\nstderr:\n{latest_stderr}"
    );

    // 4. Unfiltered read watermark MUST NOT have advanced past unread messages!
    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;
    let self_signer = ks.device.signing_identity()?;
    let mls_path = resolve_mls_state_path(None, &ks_path);
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            b"p3b-mls",
            &self_agent,
            &self_device,
            &url,
            &self_signer,
            now_unix_ms(),
            &lock,
        )?;
        assert_eq!(
            loaded.state.unfiltered_read_watermark(&grp_id),
            None,
            "invalid-ID page must not advance unfiltered_read_watermark past unread messages"
        );
    }

    // 5. Once the server serves a clean page with valid `evt_...` IDs, reading catches up cleanly
    //    without having skipped `msg_2_id` and advances the watermark to `msg_2_id`.
    serve_bad_page.store(false, Ordering::SeqCst);
    let out_clean = run_hgy(
        &spaced_dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &[],
    )
    .await?;
    assert!(
        out_clean.status.success(),
        "clean recovery read failed: {}",
        String::from_utf8_lossy(&out_clean.stderr)
    );
    let v_clean: Value = serde_json::from_slice(&out_clean.stdout)?;
    assert!(
        v_clean["messages"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|m| m["msg_id"] == msg_2_id),
        "clean recovery read must still receive msg_2_id without skipping unread messages: {v_clean}"
    );
    assert!(
        !saw_bad_since_query.load(Ordering::SeqCst),
        "client must never send wrong-kind event ID as ?since="
    );
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            b"p3b-mls",
            &self_agent,
            &self_device,
            &url,
            &self_signer,
            now_unix_ms(),
            &lock,
        )?;
        let wm_after = loaded
            .state
            .unfiltered_read_watermark(&grp_id)
            .expect("clean read must advance unfiltered_read_watermark");
        assert_eq!(
            wm_after.max_event_id,
            parse_typed_id(IdKind::Event, &msg_2_id)?
        );
    }

    let _ = stop_tx.send(());
    let _ = srv_handle.await;
    Ok(())
}
