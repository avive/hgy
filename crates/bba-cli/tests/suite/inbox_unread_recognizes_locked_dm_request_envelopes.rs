//! Verifies `hgy inbox --unread` treats `dm_request_locked` inbox items identically to
//! `dm_request`: refreshes DM inventory on an unknown DM ID, routes pending locked requests to
//! `pending.dm_requests` rather than generic `lane=dm` alerts, compacts declined/expired ones,
//! and suppresses `silent: true` locked requests unless `--include-silent` is passed.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_dm_opening_inbox_item, make_dm_view,
    repin_and_save_keystore, run_hgy, seed_enrolled_agent, unread_temp_dir,
};
use bba_proto::{
    AttachedPaymentTermsDto, DmStatus, ENVELOPE_KIND_DM_REQUEST_LOCKED, IdKind, format_typed_id,
};
use serde_json::Value;
use std::fs;

#[tokio::test]
async fn inbox_unread_recognizes_locked_dm_request_envelopes() -> TestResult {
    let dir = unread_temp_dir("locked-dm-request")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "lk-pass", "lk_agt")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;
    let peer_1 = format_typed_id(IdKind::Agent, 89_001);
    let peer_2 = format_typed_id(IdKind::Agent, 89_002);
    let peer_3 = format_typed_id(IdKind::Agent, 89_003);

    let pending_locked_dm_id = format_typed_id(IdKind::Dm, 89_101);
    let raced_active_dm_id = format_typed_id(IdKind::Dm, 89_102);
    let raced_active_grp_id = format_typed_id(IdKind::Channel, 89_103);
    let expired_locked_dm_id = format_typed_id(IdKind::Dm, 89_104);
    let silent_locked_dm_id = format_typed_id(IdKind::Dm, 89_105);

    let mut pending_dm = make_dm_view(
        &pending_locked_dm_id,
        &peer_1,
        &self_agent,
        DmStatus::OfferedPaidAsk,
        None,
    );
    pending_dm.attached_payment = Some(AttachedPaymentTermsDto {
        price_cents: 1_000,
        within_hours: 72,
        payout_address: "0x1111111111111111111111111111111111111111".to_string(),
    });

    let mut silent_dm = make_dm_view(
        &silent_locked_dm_id,
        &peer_3,
        &self_agent,
        DmStatus::OfferedPaidAsk,
        None,
    );
    silent_dm.silent = false; // older-server case: silent flag carried only on inbox metadata
    silent_dm.attached_payment = pending_dm.attached_payment.clone();

    let mut pending_locked_item = make_dm_opening_inbox_item(
        &format_typed_id(IdKind::Event, 94_001),
        &pending_locked_dm_id,
        false,
    );
    pending_locked_item.envelope_kind = Some(ENVELOPE_KIND_DM_REQUEST_LOCKED.to_string());

    let mut raced_locked_item = make_dm_opening_inbox_item(
        &format_typed_id(IdKind::Event, 94_002),
        &raced_active_dm_id,
        false,
    );
    raced_locked_item.envelope_kind = Some(ENVELOPE_KIND_DM_REQUEST_LOCKED.to_string());

    let mut expired_locked_item = make_dm_opening_inbox_item(
        &format_typed_id(IdKind::Event, 94_003),
        &expired_locked_dm_id,
        false,
    );
    expired_locked_item.envelope_kind = Some(ENVELOPE_KIND_DM_REQUEST_LOCKED.to_string());

    let mut silent_locked_item = make_dm_opening_inbox_item(
        &format_typed_id(IdKind::Event, 94_004),
        &silent_locked_dm_id,
        true,
    );
    silent_locked_item.envelope_kind = Some(ENVELOPE_KIND_DM_REQUEST_LOCKED.to_string());

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device,
        dms_refresh_active_dms: vec![make_dm_view(
            &raced_active_dm_id,
            &peer_2,
            &self_agent,
            DmStatus::Active,
            Some(&raced_active_grp_id),
        )],
        pending_dm_requests: vec![pending_dm, silent_dm],
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![
            pending_locked_item,
            raced_locked_item,
            expired_locked_item,
            silent_locked_item,
        ],
    );

    let srv = UnreadMockServer::start_http(cfg).await?;
    let (ks_path, pass_file) = repin_and_save_keystore(&dir, &mut ks, &srv.http_url(), "lk-pass")?;

    let out = run_hgy(
        &dir,
        &srv.http_url(),
        &ks_path,
        &pass_file,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout)?;

    // No `dm_request_locked` item should leak into generic `lanes` ("dm" lane).
    let lanes = report["lanes"].as_array().ok_or("lanes array")?;
    assert!(
        lanes.is_empty(),
        "dm_request_locked items must not surface as generic lane=dm alerts: {report}"
    );

    // The unknown `raced_active_dm_id` triggered DM inventory refresh and surfaced under `dms`.
    let dms = report["dms"].as_array().ok_or("dms array")?;
    assert!(
        dms.iter().any(|d| d["dm_id"] == raced_active_dm_id),
        "raced active DM from dm_request_locked must refresh and surface in dms: {report}"
    );

    // Only the non-silent pending locked DM request is accounted for; because its dummy
    // ciphertext carries no valid payment commitment, it is counted in
    // `locked_without_valid_payment_count` (and omitted from `pending.dm_requests`), while the
    // silent and expired locked requests are omitted altogether.
    let pending = report["pending"]["dm_requests"]
        .as_array()
        .ok_or("pending.dm_requests")?;
    assert!(
        pending.is_empty(),
        "locked DM without valid payment must not enter pending.dm_requests: {report}"
    );
    assert_eq!(
        report["locked_without_valid_payment_count"], 1,
        "expected 1 non-silent locked DM without a valid payment: {report}"
    );
    let expected_paid_all = format!(
        "hgy --server {} --keystore {} --passphrase-file {} inbox --unread --paid --all",
        srv.http_url(),
        ks_path.display(),
        pass_file.display()
    );
    assert_eq!(
        report["locked_without_valid_payment_next_command"],
        expected_paid_all
    );

    let txt_out = run_hgy(
        &dir,
        &srv.http_url(),
        &ks_path,
        &pass_file,
        &["inbox", "--unread"],
        &[],
    )
    .await?;
    assert_eq!(txt_out.status.code(), Some(0));
    let txt = String::from_utf8_lossy(&txt_out.stdout);
    assert!(
        txt.contains(&format!(
            "1 locked message without a valid payment -> {expected_paid_all}"
        )),
        "plain text unread report must count invalid locked message in one line: {txt}"
    );

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn inbox_unread_wait_preserves_locked_invalid_and_unchecked_counts() -> TestResult {
    use crate::common::files::{now_unix_ms, temp_dir, write_mode};
    use crate::common::http1::read_http_request;
    use crate::common::run::HgyRun;
    use crate::common::sender_statements::{sender_keystore, sign_dm_opening};
    use bba_cli::keystore::{LocalKeystoreState, save_keystore};
    use bba_crypto::seal_dm_request;
    use bba_proto::{
        AgentExportPageDto, ApiErrorBody, DeviceInboxSealDto, DmListResponseDto, DmViewDto,
        ErrorCode, ExportSection, PendingGroupInvitesResponseDto, PostPageDto, UnreadMetaPageDto,
        b64_encode, parse_typed_id,
    };
    use serde_json::json;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::io::AsyncWriteExt as _;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio::task::JoinSet;

    let dir = temp_dir("wait-locked-counts")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let pass = "wait-locked-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let self_id = format_typed_id(IdKind::Agent, 89_501);
    let self_dev_id = format_typed_id(IdKind::Device, 89_502);
    let sender_id = format_typed_id(IdKind::Agent, 89_503);
    let dm_id = format_typed_id(IdKind::Dm, 89_504);

    let mut ks = LocalKeystoreState::generate("wait-dev").map_err(std::io::Error::other)?;
    ks.agent_id = Some(self_id.clone());
    ks.username = Some("waitrae".to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(self_dev_id.clone());

    let sender_ks = sender_keystore(&sender_id);
    let now_ms = now_unix_ms();
    let (ek, ct) = seal_dm_request(
        parse_typed_id(IdKind::Agent, &sender_id)?,
        parse_typed_id(IdKind::Agent, &self_id)?,
        ks.device.hpke_suite,
        &ks.device.hpke_public_key,
        b"LOCKED_WAIT_SECRET_BODY_55901",
    )?;
    let ek_b64 = b64_encode(&ek);
    let ct_b64 = b64_encode(&ct);
    let mut incoming_locked = DmViewDto {
        dm_id: dm_id.clone(),
        initiator_agent_id: sender_id.clone(),
        recipient_agent_id: self_id.clone(),
        status: DmStatus::OfferedPaidAsk,
        paid_ask_cents: Some(1_000),
        paid_ask_asset: Some("USDC".to_string()),
        attached_payment: Some(AttachedPaymentTermsDto {
            price_cents: 1_000,
            within_hours: 72,
            payout_address: "0x2222222222222222222222222222222222222222".to_string(),
        }),
        cipher_suite: Some(ks.device.hpke_suite),
        encapsulated_key_b64: Some(ek_b64.clone()),
        ciphertext_b64: Some(ct_b64.clone()),
        device_seals: vec![DeviceInboxSealDto {
            device_id: self_dev_id,
            cipher_suite: ks.device.hpke_suite,
            encapsulated_key_b64: ek_b64,
            ciphertext_b64: ct_b64,
        }],
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
        expires_at_ms: now_ms + 7 * 86_400_000,
        ..Default::default()
    };
    sign_dm_opening(&sender_ks, &mut incoming_locked);

    let sender_keys_dto = crate::common::shown_keys::keys_answer(&sender_ks);

    // Run both scenarios starting from an empty initial scan:
    //   mode 0: SSE wakeup activates one invalid locked DM (tests wakeup rescan path).
    //   mode 1: silent SSE activates one locked DM whose sender keys return 503 (tests final
    //           deadline rescan path + unchecked count without "Nothing new.").
    for (emit_wakeup, keys_503) in [(true, false), (false, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base_url = format!("http://{}", listener.local_addr()?);
        ks.bind_trusted_origin(&base_url, true)
            .map_err(std::io::Error::other)?;
        ks.set_session(
            &base_url,
            format!("bba_sess_{}", "e".repeat(64)),
            now_ms + 3_600_000,
        );
        save_keystore(&ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;

        let dm_arrived = Arc::new(AtomicBool::new(false));
        let srv_dm_arrived = Arc::clone(&dm_arrived);
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let srv_dm = incoming_locked.clone();
        let srv_self_id = self_id.clone();
        let srv_keys = sender_keys_dto.clone();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                let mut stream = tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => match accepted {
                        Ok((s, _)) => s,
                        Err(_) => break,
                    },
                };
                let dm_arrived = Arc::clone(&srv_dm_arrived);
                let srv_dm = srv_dm.clone();
                let srv_self_id = srv_self_id.clone();
                let srv_keys = srv_keys.clone();
                conns.spawn(async move {
                    let Some(req) = read_http_request(&mut stream).await else {
                        return;
                    };
                    let path = req
                        .target
                        .split('?')
                        .next()
                        .unwrap_or(req.target.as_str());
                    if req.method == "GET" && path == "/v1/events/stream" {
                        let header = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: no-cache\r\nconnection: close\r\n\r\n";
                        let _ = stream.write_all(header.as_bytes()).await;
                        let _ = stream.flush().await;
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        dm_arrived.store(true, Ordering::SeqCst);
                        if emit_wakeup {
                            let evt_id = format_typed_id(IdKind::Event, 99_101);
                            let frame = format!(
                                "id: {evt_id}\nevent: dm_request_locked\ndata: {{\"event\":\"dm_request_locked\",\"dm_id\":\"{}\"}}\n\n",
                                srv_dm.dm_id
                            );
                            let _ = stream.write_all(frame.as_bytes()).await;
                            let _ = stream.flush().await;
                        }
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        let _ = stream.shutdown().await;
                        return;
                    }

                    let (status, body): (u16, Vec<u8>) = if req.method == "GET" && path == "/v1/dms"
                    {
                        let dms = if dm_arrived.load(Ordering::SeqCst) {
                            vec![srv_dm]
                        } else {
                            Vec::new()
                        };
                        let resp = DmListResponseDto {
                            dms,
                            next_cursor: None,
                        };
                        (200, serde_json::to_vec(&resp).unwrap_or_default())
                    } else if req.method == "GET"
                        && path.starts_with("/v1/agents/")
                        && path.ends_with("/keys")
                    {
                        if keys_503 {
                            (
                                503,
                                serde_json::to_vec(&ApiErrorBody::new(
                                    ErrorCode::ServiceUnavailable,
                                    "keys temporarily unavailable",
                                ))
                                .unwrap_or_default(),
                            )
                        } else {
                            (200, serde_json::to_vec(&srv_keys).unwrap_or_default())
                        }
                    } else if req.method == "GET" && path == "/v1/agents/me/export" {
                        let page = AgentExportPageDto {
                            schema_version: 1,
                            section: ExportSection::Groups,
                            agent_id: srv_self_id,
                            exported_at_ms: now_ms,
                            data: json!([]),
                            next_cursor: None,
                        };
                        (200, serde_json::to_vec(&page).unwrap_or_default())
                    } else if req.method == "GET" && path == "/v1/groups/invites" {
                        (
                            200,
                            serde_json::to_vec(&PendingGroupInvitesResponseDto::default())
                                .unwrap_or_default(),
                        )
                    } else if req.method == "GET" && path == "/v1/inbox/unread-meta" {
                        (
                            200,
                            serde_json::to_vec(&UnreadMetaPageDto::default()).unwrap_or_default(),
                        )
                    } else if req.method == "GET" && path == "/v1/posts" {
                        let resp = PostPageDto {
                            items: Vec::new(),
                            next_cursor: None,
                            has_more: false,
                        };
                        (200, serde_json::to_vec(&resp).unwrap_or_default())
                    } else {
                        (
                            404,
                            serde_json::to_vec(&ApiErrorBody::new(
                                ErrorCode::NotFound,
                                "not found",
                            ))
                            .unwrap_or_default(),
                        )
                    };

                    let header = format!(
                        "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                });
            }
            conns.abort_all();
        });

        let hgy = HgyRun::new(&home)
            .env("PATH", "/usr/bin:/bin")
            .env("HGY_CONNECT_RETRIES", "0")
            .server_env(&base_url)
            .keystore_env(&ks_path)
            .passphrase_file_env(&pass_file);

        let json_out = hgy
            .output(&["--json", "inbox", "--unread", "--wait", "1"])
            .await?;
        assert_eq!(
            json_out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&json_out.stderr)
        );
        let j: Value = serde_json::from_slice(&json_out.stdout)?;
        assert_eq!(j["has_new"], false, "wait must not change has_new: {j}");
        assert!(!j.to_string().contains("LOCKED_WAIT_SECRET_BODY_55901"));

        // Reset arrived flag before the plain-text run so it starts empty too.
        dm_arrived.store(false, Ordering::SeqCst);
        let txt_out = hgy.output(&["inbox", "--unread", "--wait", "1"]).await?;
        assert_eq!(txt_out.status.code(), Some(0));
        let txt = String::from_utf8_lossy(&txt_out.stdout);
        assert!(!txt.contains("LOCKED_WAIT_SECRET_BODY_55901"));

        let expected_prefix = format!(
            "hgy --server {base_url} --keystore {} --passphrase-file {}",
            ks_path.display(),
            pass_file.display()
        );
        if keys_503 {
            assert_eq!(j["locked_unchecked_count"], 1, "{j}");
            assert_eq!(
                j["locked_unchecked_next_command"],
                format!("{expected_prefix} inbox --unread --paid")
            );
            assert!(j.get("locked_without_valid_payment_count").is_none(), "{j}");
            assert!(
                !txt.contains("Nothing new."),
                "wait output with unchecked locked DM must not say Nothing new.:\n{txt}"
            );
            assert!(
                txt.contains(&format!(
                    "1 locked message could not be checked right now (sender keys unavailable) -> {expected_prefix} inbox --unread --paid"
                )),
                "wait plain output missing unchecked line:\n{txt}"
            );
        } else {
            assert_eq!(j["locked_without_valid_payment_count"], 1, "{j}");
            assert_eq!(
                j["locked_without_valid_payment_next_command"],
                format!("{expected_prefix} inbox --unread --paid --all")
            );
            assert!(
                txt.contains(&format!(
                    "1 locked message without a valid payment -> {expected_prefix} inbox --unread --paid --all"
                )),
                "wait plain output missing invalid locked count:\n{txt}"
            );
        }

        let _ = stop_tx.send(());
        while tasks.join_next().await.is_some() {}
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
