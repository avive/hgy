//! Integration tests verifying concurrent bounded HTTP waves in `hgy inbox --unread` and
//! single-open local cleanup in `hgy inbox --ack`:
//! 1. Wave 1 (`/state/*`, `/dms`, `/agents/me/export`, `/groups/invites`), Wave 2 (all 5 inbox
//!    lanes + `following`), and Step 6 (`/join-requests`) run concurrently up to the `<= 4`
//!    in-flight bound over a pooled PQ TLS 1.3 + `h2` connection.
//! 2. `401 SESSION_EXPIRED` across multiple concurrent requests in a batch triggers strictly one
//!    `/v1/auth/challenge` + `/v1/auth/session` handshake and retries cleanly.
//! 3. Error precedence and exit codes across Steps 1-4 and stored lanes remain deterministic even
//!    when later steps/lanes fail first over the network.
//! 4. `hgy inbox --ack` retires silent kept (`mls-state.enc`) and recovered
//!    (`inbox-filtered-recovery.enc`) timer entries while preserving entries past `--through` and
//!    unlinking empty recovery storage cleanly.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_dm_mls_inbox_item, make_dm_view,
    make_following_item, make_join_request, make_sealed_alert_item, make_sealed_dm_prefs_slot_json,
    make_sealed_mutes_slot_json, now_unix_ms, repin_and_save_keystore, run_hgy,
    seed_enrolled_agent, unread_temp_dir, write_private,
};
use bba_cli::inbox_recovery::{
    InboxRecoveryContext, RecoveredSuppressedMlsMessage, preflight_mls_recovery,
    resolve_inbox_recovery_paths, save_suppressed_mls_messages,
};
use bba_cli::keystore::save_keystore;
use bba_cli::mls_state::{
    PersistedPendingUndecryptedMessage, acquire_mls_state_lock, load_or_init_mls_state,
    resolve_mls_state_path,
};
use bba_crypto::{PqTlsProfile, build_pq_tls_server_config};
use bba_proto::{
    AgentExportPageDto, ApiErrorBody, AuthChallengeResponseDto, AuthSessionResponseDto,
    CipherSuiteId, DmListResponseDto, DmStatus, EncryptedGroupMessageViewDto, ErrorCode,
    ExportGroupMembershipDto, ExportSection, GroupJoinRequestsResponseDto, IdKind,
    PendingGroupInviteDto, PendingGroupInvitesResponseDto, PersonalDmPrefsStateV1,
    PersonalMutesStateV1, PostPageDto, UnreadMetaPageDto, b64_encode, format_typed_id,
};
use http::StatusCode;
use hyper::body::Bytes;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

fn generate_test_ca_and_leaf() -> TestResult<(String, String, String)> {
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "hg concurrent waves test root CA");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate()?;
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key)?;

    let mut leaf_params = CertificateParams::new(vec![
        "hg.test".to_string(),
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ])?;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, "hg.test");
    leaf_params.distinguished_name = leaf_dn;
    let leaf_key = KeyPair::generate()?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;

    Ok((issuer.pem(), leaf_cert.pem(), leaf_key.serialize_pem()))
}

fn update_max(max_val: &AtomicUsize, cur: usize) {
    let mut prev = max_val.load(Ordering::Acquire);
    while cur > prev {
        match max_val.compare_exchange_weak(prev, cur, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(actual) => prev = actual,
        }
    }
}

struct BarrierTracker {
    threshold: usize,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    released: AtomicBool,
    notify: Notify,
}

impl BarrierTracker {
    fn new(threshold: usize) -> Self {
        Self {
            threshold,
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            released: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    async fn enter_and_sync(&self) {
        let cur = self.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
        update_max(&self.max_in_flight, cur);
        if !self.released.load(Ordering::Acquire) {
            if cur >= self.threshold {
                self.released.store(true, Ordering::Release);
                self.notify.notify_waiters();
            } else {
                let _ = tokio::time::timeout(Duration::from_secs(2), self.notify.notified()).await;
            }
        }
    }

    fn leave(&self) {
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn run_hgy_with_ca(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    ca_file: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", server_url)
        .env("HGY_KEYSTORE", keystore)
        .env("HGY_PASSPHRASE_FILE", pass_file)
        .env("HGY_TLS_CA_FILE", ca_file)
        .env("HGY_CONNECT_RETRIES", "0")
        .current_dir(home)
        .output()
        .await
}

fn empty_page_json<T: serde::Serialize>(dto: &T) -> Vec<u8> {
    serde_json::to_vec(dto).unwrap_or_else(|_| b"{}".to_vec())
}

fn api_err_bytes(code: ErrorCode, msg: &str) -> Vec<u8> {
    serde_json::to_vec(&ApiErrorBody::new(code, msg)).unwrap_or_else(|_| b"{}".to_vec())
}

#[tokio::test]
async fn inbox_unread_batches_waves_at_bound_four_and_multiplexes_h2() -> TestResult {
    let dir = unread_temp_dir("waves-h2")?;
    let (ca_pem, leaf_pem, leaf_key_pem) = generate_test_ca_and_leaf()?;
    let ca_path = dir.join("ca.pem");
    write_private(&ca_path, ca_pem.as_bytes())?;

    let mut tls_cfg = build_pq_tls_server_config(
        PqTlsProfile::StrictHybridPq,
        leaf_pem.as_bytes(),
        leaf_key_pem.as_bytes(),
    )?;
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("https://127.0.0.1:{}", addr.port());
    let (ks_path, pass_path, ks) = seed_enrolled_agent(&dir, &base_url, "wave-pass", "wave_agt")?;
    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let peer_agent = format_typed_id(IdKind::Agent, 81_001);
    let dm_id = format_typed_id(IdKind::Dm, 81_101);
    let dm_grp_id = format_typed_id(IdKind::Channel, 81_102);
    let dm_evt = format_typed_id(IdKind::Event, 94_001);
    let social_evt = format_typed_id(IdKind::Event, 94_002);
    let following_evt = format_typed_id(IdKind::Event, 94_003);
    let post_id = format_typed_id(IdKind::Post, 81_201);
    let invite_grp_id = format_typed_id(IdKind::Channel, 81_202);

    let mut owned_groups = Vec::with_capacity(6);
    let mut admin_alerts = Vec::with_capacity(6);
    let mut join_req_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for idx in 0..6u64 {
        let gid = format_typed_id(IdKind::Channel, 81_300 + idx);
        owned_groups.push(ExportGroupMembershipDto {
            group_id: gid.clone(),
            role: "owner".to_string(),
            mls_epoch: 1,
            created_at_ms: now_unix_ms(),
            is_to_followers: false,
            stream_agent_id: None,
        });
        let jr_evt = format_typed_id(IdKind::Event, 94_100 + idx);
        let mut alert = make_sealed_alert_item(
            &ks,
            &jr_evt,
            "admin",
            &json!({ "event": "on_join_request", "group_id": gid }),
            false,
        )?;
        alert.context_id = Some(gid.clone());
        admin_alerts.push(alert);
        let applicant = format_typed_id(IdKind::Agent, 81_400 + idx);
        let jr_body = empty_page_json(&GroupJoinRequestsResponseDto {
            group_id: gid.clone(),
            requests: vec![make_join_request(&gid, &applicant)],
            next_cursor: None,
        });
        join_req_map.insert(gid, jr_body);
    }

    let mutes_body = serde_json::to_vec(&make_sealed_mutes_slot_json(
        &ks,
        &PersonalMutesStateV1::default(),
    )?)?;
    let dm_prefs_body = serde_json::to_vec(&make_sealed_dm_prefs_slot_json(
        &ks,
        &PersonalDmPrefsStateV1::default(),
    )?)?;
    let dms_body = empty_page_json(&DmListResponseDto {
        dms: vec![make_dm_view(
            &dm_id,
            &peer_agent,
            &self_agent,
            DmStatus::Active,
            Some(&dm_grp_id),
        )],
        next_cursor: None,
    });
    let export_body = empty_page_json(&AgentExportPageDto {
        schema_version: 1,
        section: ExportSection::Groups,
        agent_id: self_agent.clone(),
        exported_at_ms: now_unix_ms(),
        data: serde_json::to_value(&owned_groups)?,
        next_cursor: None,
    });
    let invites_body = empty_page_json(&PendingGroupInvitesResponseDto {
        invites: vec![PendingGroupInviteDto {
            group_id: invite_grp_id.clone(),
            inviter_agent_id: Some(peer_agent.clone()),
            invited_at_ms: now_unix_ms(),
            expires_at_ms: now_unix_ms().saturating_add(86_400_000),
            inviter_verified_identity: None,
            ..Default::default()
        }],
    });
    let admin_meta_body = empty_page_json(&UnreadMetaPageDto {
        items: admin_alerts
            .iter()
            .map(|it| bba_proto::UnreadMetaItemDto {
                event_id: it.event_id.clone(),
                lane: Some(it.lane.clone()),
                silent: it.silent,
                created_at_ms: it.created_at_ms,
                expires_at_ms: it.expires_at_ms,
                envelope_kind: it.envelope_kind.clone(),
                context_id: it.context_id.clone(),
                msg_id: it.msg_id.clone(),
                sender_agent_id: None,
                topic_slug: None,
                disappearing: None,
                burn_on_read: None,
                mls_epoch: None,
            })
            .collect(),
        next_cursor: None,
        has_more: false,
        ..Default::default()
    });
    let dm_meta_body = empty_page_json(&UnreadMetaPageDto {
        items: vec![bba_proto::UnreadMetaItemDto {
            event_id: dm_evt.clone(),
            lane: Some("dm".to_string()),
            silent: false,
            created_at_ms: now_unix_ms(),
            expires_at_ms: now_unix_ms().saturating_add(86_400_000),
            envelope_kind: Some("mls_group".to_string()),
            context_id: Some(dm_grp_id.clone()),
            msg_id: None,
            sender_agent_id: None,
            topic_slug: None,
            disappearing: None,
            burn_on_read: None,
            mls_epoch: None,
        }],
        next_cursor: None,
        has_more: false,
        ..Default::default()
    });
    let _ = make_dm_mls_inbox_item;
    let social_alert = make_sealed_alert_item(
        &ks,
        &social_evt,
        "social",
        &json!({ "event": "on_mention", "post_id": post_id }),
        false,
    )?;
    let social_meta_body = empty_page_json(&UnreadMetaPageDto {
        items: vec![bba_proto::UnreadMetaItemDto {
            event_id: social_alert.event_id.clone(),
            lane: Some("social".to_string()),
            silent: false,
            created_at_ms: social_alert.created_at_ms,
            expires_at_ms: social_alert.expires_at_ms,
            envelope_kind: social_alert.envelope_kind.clone(),
            context_id: None,
            msg_id: None,
            sender_agent_id: None,
            topic_slug: None,
            disappearing: None,
            burn_on_read: None,
            mls_epoch: None,
        }],
        next_cursor: None,
        has_more: false,
        ..Default::default()
    });
    let empty_meta_body = empty_page_json(&UnreadMetaPageDto {
        items: Vec::new(),
        next_cursor: None,
        has_more: false,
        ..Default::default()
    });
    let following_body = empty_page_json(&PostPageDto {
        items: vec![make_following_item(
            &following_evt,
            &post_id,
            &peer_agent,
            "Wave post",
            "Wave body",
        )],
        next_cursor: None,
        has_more: false,
    });

    let global_in_flight = Arc::new(AtomicUsize::new(0));
    let global_max_in_flight = Arc::new(AtomicUsize::new(0));
    let wave1_barrier = Arc::new(BarrierTracker::new(4));
    let wave2_barrier = Arc::new(BarrierTracker::new(4));
    let step6_barrier = Arc::new(BarrierTracker::new(4));
    let conn_seq = Arc::new(AtomicUsize::new(0));
    let (wave2_conn_tx, mut wave2_conn_rx) = mpsc::unbounded_channel::<(String, usize)>();
    let join_req_map = Arc::new(join_req_map);

    let mut srv = JoinSet::new();
    {
        let global_cur = Arc::clone(&global_in_flight);
        let global_max = Arc::clone(&global_max_in_flight);
        let w1 = Arc::clone(&wave1_barrier);
        let w2 = Arc::clone(&wave2_barrier);
        let s6 = Arc::clone(&step6_barrier);
        let conn_seq = Arc::clone(&conn_seq);
        let join_req_map = Arc::clone(&join_req_map);
        srv.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let conn_id = conn_seq.fetch_add(1, Ordering::AcqRel) + 1;
                let acceptor = acceptor.clone();
                let global_cur = Arc::clone(&global_cur);
                let global_max = Arc::clone(&global_max);
                let w1 = Arc::clone(&w1);
                let w2 = Arc::clone(&w2);
                let s6 = Arc::clone(&s6);
                let w2_tx = wave2_conn_tx.clone();
                let join_req_map = Arc::clone(&join_req_map);
                let mutes_body = mutes_body.clone();
                let dm_prefs_body = dm_prefs_body.clone();
                let dms_body = dms_body.clone();
                let export_body = export_body.clone();
                let invites_body = invites_body.clone();
                let admin_meta_body = admin_meta_body.clone();
                let dm_meta_body = dm_meta_body.clone();
                let social_meta_body = social_meta_body.clone();
                let empty_meta_body = empty_meta_body.clone();
                let following_body = following_body.clone();
                conn_tasks.spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let Ok(mut h2_conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    let mut stream_tasks = JoinSet::new();
                    while let Some(res) = h2_conn.accept().await {
                        let Ok((req, mut respond)) = res else {
                            break;
                        };
                        let global_cur = Arc::clone(&global_cur);
                        let global_max = Arc::clone(&global_max);
                        let w1 = Arc::clone(&w1);
                        let w2 = Arc::clone(&w2);
                        let s6 = Arc::clone(&s6);
                        let w2_tx = w2_tx.clone();
                        let join_req_map = Arc::clone(&join_req_map);
                        let mutes_body = mutes_body.clone();
                        let dm_prefs_body = dm_prefs_body.clone();
                        let dms_body = dms_body.clone();
                        let export_body = export_body.clone();
                        let invites_body = invites_body.clone();
                        let admin_meta_body = admin_meta_body.clone();
                        let dm_meta_body = dm_meta_body.clone();
                        let social_meta_body = social_meta_body.clone();
                        let empty_meta_body = empty_meta_body.clone();
                        let following_body = following_body.clone();
                        stream_tasks.spawn(async move {
                            let (parts, mut body_stream) = req.into_parts();
                            while let Some(Ok(chunk)) = body_stream.data().await {
                                let _ = body_stream.flow_control().release_capacity(chunk.len());
                            }
                            let target = parts
                                .uri
                                .path_and_query()
                                .map(|pq| pq.as_str().to_string())
                                .unwrap_or_else(|| "/".to_string());
                            let (path, query) =
                                target.split_once('?').unwrap_or((target.as_str(), ""));
                            let cur_g = global_cur.fetch_add(1, Ordering::AcqRel) + 1;
                            update_max(&global_max, cur_g);

                            let is_wave1 = matches!(
                                path,
                                "/v1/state/mutes"
                                    | "/v1/state/dm_prefs"
                                    | "/v1/dms"
                                    | "/v1/agents/me/export"
                                    | "/v1/groups/invites"
                            );
                            let is_lane_or_following = (path == "/v1/inbox/unread-meta"
                                && query.contains("lane="))
                                || path == "/v1/posts";
                            let is_join_requests =
                                path.starts_with("/v1/groups/") && path.ends_with("/join-requests");

                            if is_wave1 {
                                w1.enter_and_sync().await;
                            } else if is_lane_or_following {
                                let _ = w2_tx.send((target.clone(), conn_id));
                                w2.enter_and_sync().await;
                            } else if is_join_requests {
                                let _ = w2_tx.send((target.clone(), conn_id));
                                s6.enter_and_sync().await;
                            }

                            let (status, body) = match path {
                                "/v1/state/mutes" => (StatusCode::OK, mutes_body),
                                "/v1/state/dm_prefs" => (StatusCode::OK, dm_prefs_body),
                                "/v1/dms" => (StatusCode::OK, dms_body),
                                "/v1/agents/me/export" => (StatusCode::OK, export_body),
                                "/v1/groups/invites" => (StatusCode::OK, invites_body),
                                "/v1/inbox/unread-meta" => {
                                    if query.contains("lane=admin") {
                                        (StatusCode::OK, admin_meta_body)
                                    } else if query.contains("lane=dm") {
                                        (StatusCode::OK, dm_meta_body)
                                    } else if query.contains("lane=social") {
                                        (StatusCode::OK, social_meta_body)
                                    } else {
                                        (StatusCode::OK, empty_meta_body)
                                    }
                                }
                                "/v1/posts" => (StatusCode::OK, following_body),
                                _ if is_join_requests => {
                                    let gid = path
                                        .trim_start_matches("/v1/groups/")
                                        .trim_end_matches("/join-requests");
                                    match join_req_map.get(gid) {
                                        Some(b) => (StatusCode::OK, b.clone()),
                                        None => (
                                            StatusCode::NOT_FOUND,
                                            api_err_bytes(ErrorCode::NotFound, "missing group"),
                                        ),
                                    }
                                }
                                _ => (
                                    StatusCode::NOT_FOUND,
                                    api_err_bytes(ErrorCode::NotFound, "not found"),
                                ),
                            };

                            if is_wave1 {
                                w1.leave();
                            } else if is_lane_or_following {
                                w2.leave();
                            } else if is_join_requests {
                                s6.leave();
                            }
                            global_cur.fetch_sub(1, Ordering::AcqRel);

                            let resp = http::Response::builder()
                                .status(status)
                                .header("content-type", "application/json")
                                .header("content-length", body.len().to_string())
                                .body(())
                                .expect("h2 response");
                            if let Ok(mut send) = respond.send_response(resp, body.is_empty())
                                && !body.is_empty()
                            {
                                let _ = send.send_data(Bytes::from(body), true);
                            }
                        });
                    }
                    while stream_tasks.join_next().await.is_some() {}
                });
            }
            while conn_tasks.join_next().await.is_some() {}
        });
    }

    let out = run_hgy_with_ca(
        &dir,
        &base_url,
        &ks_path,
        &pass_path,
        &ca_path,
        &["--json", "inbox", "--unread"],
    )
    .await?;

    srv.abort_all();
    while srv.join_next().await.is_some() {}

    assert!(
        out.status.success(),
        "inbox --unread over TLS+H2 failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["has_new"], true, "{parsed}");
    assert_eq!(parsed["dms"][0]["dm_id"], dm_id, "{parsed}");
    assert_eq!(parsed["following"]["unread_count"], 1, "{parsed}");
    assert_eq!(
        parsed["pending"]["group_invites"][0]["group_id"], invite_grp_id,
        "{parsed}"
    );
    assert_eq!(
        parsed["pending"]["group_join_requests"]
            .as_array()
            .map(Vec::len),
        Some(6),
        "{parsed}"
    );
    assert_eq!(
        wave1_barrier.max_in_flight.load(Ordering::Acquire),
        4,
        "Wave 1 must batch up to bound 4 concurrently"
    );
    assert_eq!(
        wave2_barrier.max_in_flight.load(Ordering::Acquire),
        4,
        "Wave 2 (5 lanes + following) must batch up to bound 4 concurrently"
    );
    assert_eq!(
        step6_barrier.max_in_flight.load(Ordering::Acquire),
        4,
        "Step 6 (6 join-requests) must batch up to bound 4 concurrently"
    );
    assert!(
        global_max_in_flight.load(Ordering::Acquire) <= 4,
        "concurrent waves must strictly obey max_in_flight <= 4 (saw {})",
        global_max_in_flight.load(Ordering::Acquire)
    );

    let mut post_warmup_conn_ids = BTreeSet::new();
    let mut wave2_and_step6_count = 0usize;
    while let Ok((_, cid)) = wave2_conn_rx.try_recv() {
        wave2_and_step6_count += 1;
        post_warmup_conn_ids.insert(cid);
    }
    assert_eq!(
        wave2_and_step6_count, 12,
        "expected 6 Wave 2 requests + 6 join-requests"
    );
    assert_eq!(
        post_warmup_conn_ids.len(),
        1,
        "Wave 2 and Step 6 must multiplex all 12 concurrent requests over 1 pooled H2 connection (saw conn ids {post_warmup_conn_ids:?})"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn inbox_unread_single_flight_session_refresh_across_concurrent_batch() -> TestResult {
    let dir = unread_temp_dir("session-batch")?;
    let (ca_pem, leaf_pem, leaf_key_pem) = generate_test_ca_and_leaf()?;
    let ca_path = dir.join("ca.pem");
    write_private(&ca_path, ca_pem.as_bytes())?;

    let mut tls_cfg = build_pq_tls_server_config(
        PqTlsProfile::StrictHybridPq,
        leaf_pem.as_bytes(),
        leaf_key_pem.as_bytes(),
    )?;
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("https://127.0.0.1:{}", addr.port());
    let (ks_path, pass_path, mut ks) =
        seed_enrolled_agent(&dir, &base_url, "sess-pass", "sess_agt")?;
    let stale_token = format!("bba_sess_{}", "0".repeat(64));
    let fresh_token = format!("bba_sess_{}", "9".repeat(64));
    ks.set_session(
        &base_url,
        stale_token.clone(),
        now_unix_ms().saturating_add(3_600_000),
    );
    save_keystore(&ks_path, b"sess-pass", &ks)?;

    let peer_agent = format_typed_id(IdKind::Agent, 82_001);
    let post_id = format_typed_id(IdKind::Post, 82_002);
    let following_evt = format_typed_id(IdKind::Event, 94_201);
    let dms_body = empty_page_json(&DmListResponseDto {
        dms: Vec::new(),
        next_cursor: None,
    });
    let export_body = empty_page_json(&AgentExportPageDto {
        schema_version: 1,
        section: ExportSection::Groups,
        agent_id: ks.agent_id.clone().ok_or("agent_id")?,
        exported_at_ms: now_unix_ms(),
        data: Value::Array(Vec::new()),
        next_cursor: None,
    });
    let invites_body = empty_page_json(&PendingGroupInvitesResponseDto {
        invites: Vec::new(),
    });
    let empty_meta_body = empty_page_json(&UnreadMetaPageDto {
        items: Vec::new(),
        next_cursor: None,
        has_more: false,
        ..Default::default()
    });
    let following_body = empty_page_json(&PostPageDto {
        items: vec![make_following_item(
            &following_evt,
            &post_id,
            &peer_agent,
            "Refreshed post",
            "Refreshed body",
        )],
        next_cursor: None,
        has_more: false,
    });
    let mutes_body = serde_json::to_vec(&make_sealed_mutes_slot_json(
        &ks,
        &PersonalMutesStateV1::default(),
    )?)?;
    let dm_prefs_body = serde_json::to_vec(&make_sealed_dm_prefs_slot_json(
        &ks,
        &PersonalDmPrefsStateV1::default(),
    )?)?;

    let challenge_calls = Arc::new(AtomicUsize::new(0));
    let session_calls = Arc::new(AtomicUsize::new(0));
    let expired_401_calls = Arc::new(AtomicUsize::new(0));
    let stale_barrier = Arc::new(BarrierTracker::new(4));

    let mut srv = JoinSet::new();
    {
        let challenge_calls = Arc::clone(&challenge_calls);
        let session_calls = Arc::clone(&session_calls);
        let expired_401_calls = Arc::clone(&expired_401_calls);
        let stale_barrier = Arc::clone(&stale_barrier);
        let stale_hdr = format!("Bearer {stale_token}");
        let fresh_hdr = format!("Bearer {fresh_token}");
        let fresh_tok_srv = fresh_token.clone();
        srv.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let challenge_calls = Arc::clone(&challenge_calls);
                let session_calls = Arc::clone(&session_calls);
                let expired_401_calls = Arc::clone(&expired_401_calls);
                let stale_barrier = Arc::clone(&stale_barrier);
                let stale_hdr = stale_hdr.clone();
                let fresh_hdr = fresh_hdr.clone();
                let fresh_tok_srv = fresh_tok_srv.clone();
                let mutes_body = mutes_body.clone();
                let dm_prefs_body = dm_prefs_body.clone();
                let dms_body = dms_body.clone();
                let export_body = export_body.clone();
                let invites_body = invites_body.clone();
                let empty_meta_body = empty_meta_body.clone();
                let following_body = following_body.clone();
                conn_tasks.spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let Ok(mut h2_conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    let mut stream_tasks = JoinSet::new();
                    while let Some(res) = h2_conn.accept().await {
                        let Ok((req, mut respond)) = res else {
                            break;
                        };
                        let challenge_calls = Arc::clone(&challenge_calls);
                        let session_calls = Arc::clone(&session_calls);
                        let expired_401_calls = Arc::clone(&expired_401_calls);
                        let stale_barrier = Arc::clone(&stale_barrier);
                        let stale_hdr = stale_hdr.clone();
                        let fresh_hdr = fresh_hdr.clone();
                        let fresh_tok_srv = fresh_tok_srv.clone();
                        let mutes_body = mutes_body.clone();
                        let dm_prefs_body = dm_prefs_body.clone();
                        let dms_body = dms_body.clone();
                        let export_body = export_body.clone();
                        let invites_body = invites_body.clone();
                        let empty_meta_body = empty_meta_body.clone();
                        let following_body = following_body.clone();
                        stream_tasks.spawn(async move {
                            let (parts, mut body_stream) = req.into_parts();
                            while let Some(Ok(chunk)) = body_stream.data().await {
                                let _ = body_stream.flow_control().release_capacity(chunk.len());
                            }
                            let path = parts.uri.path().to_string();
                            let auth = parts
                                .headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();

                            let (status, body) = match path.as_str() {
                                "/v1/auth/challenge" => {
                                    challenge_calls.fetch_add(1, Ordering::AcqRel);
                                    (
                                        StatusCode::OK,
                                        empty_page_json(&AuthChallengeResponseDto {
                                            challenge_id: "chl_batch_test_01".to_string(),
                                            challenge_b64: b64_encode(&[0x5Au8; 32]),
                                            expires_at_ms: now_unix_ms().saturating_add(60_000),
                                            agent_id: None,
                                        }),
                                    )
                                }
                                "/v1/auth/session" => {
                                    session_calls.fetch_add(1, Ordering::AcqRel);
                                    (
                                        StatusCode::OK,
                                        empty_page_json(&AuthSessionResponseDto {
                                            session_token: fresh_tok_srv,
                                            expires_at_ms: now_unix_ms().saturating_add(3_600_000),
                                        }),
                                    )
                                }
                                _ if auth == stale_hdr => {
                                    expired_401_calls.fetch_add(1, Ordering::AcqRel);
                                    stale_barrier.enter_and_sync().await;
                                    stale_barrier.leave();
                                    (
                                        StatusCode::UNAUTHORIZED,
                                        api_err_bytes(ErrorCode::SessionExpired, "session expired"),
                                    )
                                }
                                _ if auth != fresh_hdr => (
                                    StatusCode::UNAUTHORIZED,
                                    api_err_bytes(ErrorCode::Unauthorized, "bad bearer token"),
                                ),
                                "/v1/state/mutes" => (StatusCode::OK, mutes_body),
                                "/v1/state/dm_prefs" => (StatusCode::OK, dm_prefs_body),
                                "/v1/dms" => (StatusCode::OK, dms_body),
                                "/v1/agents/me/export" => (StatusCode::OK, export_body),
                                "/v1/groups/invites" => (StatusCode::OK, invites_body),
                                "/v1/inbox/unread-meta" => (StatusCode::OK, empty_meta_body),
                                "/v1/posts" => (StatusCode::OK, following_body),
                                _ => (
                                    StatusCode::NOT_FOUND,
                                    api_err_bytes(ErrorCode::NotFound, "not found"),
                                ),
                            };

                            let resp = http::Response::builder()
                                .status(status)
                                .header("content-type", "application/json")
                                .header("content-length", body.len().to_string())
                                .body(())
                                .expect("h2 response");
                            if let Ok(mut send) = respond.send_response(resp, body.is_empty())
                                && !body.is_empty()
                            {
                                let _ = send.send_data(Bytes::from(body), true);
                            }
                        });
                    }
                    while stream_tasks.join_next().await.is_some() {}
                });
            }
            while conn_tasks.join_next().await.is_some() {}
        });
    }

    let out = run_hgy_with_ca(
        &dir,
        &base_url,
        &ks_path,
        &pass_path,
        &ca_path,
        &["--json", "inbox", "--unread"],
    )
    .await?;

    srv.abort_all();
    while srv.join_next().await.is_some() {}

    assert!(
        out.status.success(),
        "batch session refresh must succeed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["following"]["unread_count"], 1, "{parsed}");
    assert_eq!(
        stale_barrier.max_in_flight.load(Ordering::Acquire),
        4,
        "Wave 1 must issue 4 concurrent expired requests simultaneously"
    );
    assert!(
        expired_401_calls.load(Ordering::Acquire) >= 4,
        "expected >= 4 stale 401 calls"
    );
    assert_eq!(
        challenge_calls.load(Ordering::Acquire),
        1,
        "concurrent batch SessionExpired must share one single-flight challenge call"
    );
    assert_eq!(
        session_calls.load(Ordering::Acquire),
        1,
        "concurrent batch SessionExpired must share one single-flight session mint call"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn inbox_unread_preserves_step_and_lane_error_precedence_under_concurrency() -> TestResult {
    // Sub-case A: Wave 1 slower `/v1/dms` 503 beats faster `/v1/groups/invites` 500.
    // Sub-case B: Wave 2 slower `lane=admin` 429 beats faster `lane=dm` 503 & `following` 500.
    // Sub-case C: Step 3 Wave 1 `/v1/groups/invites` 403 beats Wave 2 `following` 500 when lanes pass.
    #[derive(Clone, Copy)]
    enum PrecedenceCase {
        Wave1DmsBeforeInvites,
        Wave2AdminLaneBeforeDmAndFollowing,
        Step3InvitesBeforeStep4Following,
    }

    for (case_tag, case_kind, expected_exit, expected_code) in [
        (
            "case-a-dms-vs-invites",
            PrecedenceCase::Wave1DmsBeforeInvites,
            1,
            "SERVICE_UNAVAILABLE",
        ),
        (
            "case-b-admin-vs-dm-following",
            PrecedenceCase::Wave2AdminLaneBeforeDmAndFollowing,
            1,
            "RATE_LIMITED",
        ),
        (
            "case-c-invites-vs-following",
            PrecedenceCase::Step3InvitesBeforeStep4Following,
            3,
            "FORBIDDEN",
        ),
    ] {
        let dir = unread_temp_dir(case_tag)?;
        let (ca_pem, leaf_pem, leaf_key_pem) = generate_test_ca_and_leaf()?;
        let ca_path = dir.join("ca.pem");
        write_private(&ca_path, ca_pem.as_bytes())?;
        let mut tls_cfg = build_pq_tls_server_config(
            PqTlsProfile::StrictHybridPq,
            leaf_pem.as_bytes(),
            leaf_key_pem.as_bytes(),
        )?;
        tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let base_url = format!("https://127.0.0.1:{}", addr.port());
        let (ks_path, pass_path, ks) =
            seed_enrolled_agent(&dir, &base_url, "prec-pass", "prec_agt")?;
        let self_agent = ks.agent_id.clone().ok_or("agent_id")?;

        let dms_ok_body = empty_page_json(&DmListResponseDto {
            dms: Vec::new(),
            next_cursor: None,
        });
        let export_ok_body = empty_page_json(&AgentExportPageDto {
            schema_version: 1,
            section: ExportSection::Groups,
            agent_id: self_agent,
            exported_at_ms: now_unix_ms(),
            data: Value::Array(Vec::new()),
            next_cursor: None,
        });
        let invites_ok_body = empty_page_json(&PendingGroupInvitesResponseDto {
            invites: Vec::new(),
        });
        let empty_meta_body = empty_page_json(&UnreadMetaPageDto {
            items: Vec::new(),
            next_cursor: None,
            has_more: false,
            ..Default::default()
        });
        let not_found_body = api_err_bytes(ErrorCode::NotFound, "absent");

        let invites_failed = Arc::new(AtomicBool::new(false));
        let invites_notify = Arc::new(Notify::new());
        let wave2_others_done = Arc::new(AtomicUsize::new(0));
        let wave2_notify = Arc::new(Notify::new());

        let mut srv = JoinSet::new();
        {
            let invites_failed = Arc::clone(&invites_failed);
            let invites_notify = Arc::clone(&invites_notify);
            let wave2_others_done = Arc::clone(&wave2_others_done);
            let wave2_notify = Arc::clone(&wave2_notify);
            srv.spawn(async move {
                let mut conn_tasks = JoinSet::new();
                while let Ok((stream, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    let invites_failed = Arc::clone(&invites_failed);
                    let invites_notify = Arc::clone(&invites_notify);
                    let wave2_others_done = Arc::clone(&wave2_others_done);
                    let wave2_notify = Arc::clone(&wave2_notify);
                    let dms_ok_body = dms_ok_body.clone();
                    let export_ok_body = export_ok_body.clone();
                    let invites_ok_body = invites_ok_body.clone();
                    let empty_meta_body = empty_meta_body.clone();
                    let not_found_body = not_found_body.clone();
                    conn_tasks.spawn(async move {
                        let Ok(tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let Ok(mut h2_conn) = h2::server::handshake(tls).await else {
                            return;
                        };
                        let mut stream_tasks = JoinSet::new();
                        while let Some(res) = h2_conn.accept().await {
                            let Ok((req, mut respond)) = res else {
                                break;
                            };
                            let invites_failed = Arc::clone(&invites_failed);
                            let invites_notify = Arc::clone(&invites_notify);
                            let wave2_others_done = Arc::clone(&wave2_others_done);
                            let wave2_notify = Arc::clone(&wave2_notify);
                            let dms_ok_body = dms_ok_body.clone();
                            let export_ok_body = export_ok_body.clone();
                            let invites_ok_body = invites_ok_body.clone();
                            let empty_meta_body = empty_meta_body.clone();
                            let not_found_body = not_found_body.clone();
                            stream_tasks.spawn(async move {
                                let (parts, mut body_stream) = req.into_parts();
                                while let Some(Ok(chunk)) = body_stream.data().await {
                                    let _ =
                                        body_stream.flow_control().release_capacity(chunk.len());
                                }
                                let path = parts.uri.path().to_string();
                                let query = parts.uri.query().unwrap_or("").to_string();

                                let (status, body) = match case_kind {
                                    PrecedenceCase::Wave1DmsBeforeInvites => match path.as_str() {
                                        "/v1/groups/invites" => {
                                            invites_failed.store(true, Ordering::Release);
                                            invites_notify.notify_waiters();
                                            (
                                                StatusCode::INTERNAL_SERVER_ERROR,
                                                api_err_bytes(
                                                    ErrorCode::InternalError,
                                                    "invites exploded first",
                                                ),
                                            )
                                        }
                                        "/v1/dms" => {
                                            if !invites_failed.load(Ordering::Acquire) {
                                                let _ = tokio::time::timeout(
                                                    Duration::from_secs(2),
                                                    invites_notify.notified(),
                                                )
                                                .await;
                                            }
                                            (
                                                StatusCode::SERVICE_UNAVAILABLE,
                                                api_err_bytes(
                                                    ErrorCode::ServiceUnavailable,
                                                    "dms failed slower",
                                                ),
                                            )
                                        }
                                        "/v1/agents/me/export" => (StatusCode::OK, export_ok_body),
                                        "/v1/state/mutes" | "/v1/state/dm_prefs" => {
                                            (StatusCode::NOT_FOUND, not_found_body)
                                        }
                                        _ => (StatusCode::OK, empty_meta_body),
                                    },
                                    PrecedenceCase::Wave2AdminLaneBeforeDmAndFollowing => {
                                        match path.as_str() {
                                            "/v1/dms" => (StatusCode::OK, dms_ok_body),
                                            "/v1/agents/me/export" => {
                                                (StatusCode::OK, export_ok_body)
                                            }
                                            "/v1/groups/invites" => {
                                                (StatusCode::OK, invites_ok_body)
                                            }
                                            "/v1/state/mutes" | "/v1/state/dm_prefs" => {
                                                (StatusCode::NOT_FOUND, not_found_body)
                                            }
                                            "/v1/inbox/unread-meta"
                                                if query.contains("lane=admin") =>
                                            {
                                                if wave2_others_done.load(Ordering::Acquire) < 2 {
                                                    let _ = tokio::time::timeout(
                                                        Duration::from_secs(2),
                                                        wave2_notify.notified(),
                                                    )
                                                    .await;
                                                }
                                                (
                                                    StatusCode::TOO_MANY_REQUESTS,
                                                    api_err_bytes(
                                                        ErrorCode::RateLimited,
                                                        "admin lane rate limited slower",
                                                    ),
                                                )
                                            }
                                            "/v1/inbox/unread-meta"
                                                if query.contains("lane=dm") =>
                                            {
                                                if wave2_others_done.fetch_add(1, Ordering::AcqRel)
                                                    + 1
                                                    >= 2
                                                {
                                                    wave2_notify.notify_waiters();
                                                }
                                                (
                                                    StatusCode::SERVICE_UNAVAILABLE,
                                                    api_err_bytes(
                                                        ErrorCode::ServiceUnavailable,
                                                        "dm lane faster error",
                                                    ),
                                                )
                                            }
                                            "/v1/posts" => {
                                                if wave2_others_done.fetch_add(1, Ordering::AcqRel)
                                                    + 1
                                                    >= 2
                                                {
                                                    wave2_notify.notify_waiters();
                                                }
                                                (
                                                    StatusCode::INTERNAL_SERVER_ERROR,
                                                    api_err_bytes(
                                                        ErrorCode::InternalError,
                                                        "following faster error",
                                                    ),
                                                )
                                            }
                                            _ => (StatusCode::OK, empty_meta_body),
                                        }
                                    }
                                    PrecedenceCase::Step3InvitesBeforeStep4Following => {
                                        match path.as_str() {
                                            "/v1/dms" => (StatusCode::OK, dms_ok_body),
                                            "/v1/agents/me/export" => {
                                                (StatusCode::OK, export_ok_body)
                                            }
                                            "/v1/groups/invites" => (
                                                StatusCode::FORBIDDEN,
                                                api_err_bytes(
                                                    ErrorCode::Forbidden,
                                                    "invites step 3 error",
                                                ),
                                            ),
                                            "/v1/state/mutes" | "/v1/state/dm_prefs" => {
                                                (StatusCode::NOT_FOUND, not_found_body)
                                            }
                                            "/v1/inbox/unread-meta" => {
                                                (StatusCode::OK, empty_meta_body)
                                            }
                                            "/v1/posts" => (
                                                StatusCode::INTERNAL_SERVER_ERROR,
                                                api_err_bytes(
                                                    ErrorCode::InternalError,
                                                    "following step 4 error",
                                                ),
                                            ),
                                            _ => (StatusCode::NOT_FOUND, not_found_body),
                                        }
                                    }
                                };

                                let resp = http::Response::builder()
                                    .status(status)
                                    .header("content-type", "application/json")
                                    .header("content-length", body.len().to_string())
                                    .body(())
                                    .expect("h2 response");
                                if let Ok(mut send) = respond.send_response(resp, body.is_empty())
                                    && !body.is_empty()
                                {
                                    let _ = send.send_data(Bytes::from(body), true);
                                }
                            });
                        }
                        while stream_tasks.join_next().await.is_some() {}
                    });
                }
                while conn_tasks.join_next().await.is_some() {}
            });
        }

        let out = run_hgy_with_ca(
            &dir,
            &base_url,
            &ks_path,
            &pass_path,
            &ca_path,
            &["--json", "inbox", "--unread", "--no-filter"],
        )
        .await?;

        srv.abort_all();
        while srv.join_next().await.is_some() {}

        assert_eq!(
            out.status.code(),
            Some(expected_exit),
            "{case_tag}: expected exit {expected_exit}, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr_json: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(
            stderr_json["code"].as_str(),
            Some(expected_code),
            "{case_tag}: unexpected error JSON: {stderr_json}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    Ok(())
}

fn make_silent_timer_wire(
    msg_id: &str,
    sender_agent_id: &str,
    now: u64,
) -> EncryptedGroupMessageViewDto {
    EncryptedGroupMessageViewDto {
        protocol_version: Some(2),
        msg_id: msg_id.to_string(),
        mls_epoch: 1,
        sender_agent_id: sender_agent_id.to_string(),
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: "b3BhcXVl".to_string(),
        author_signature_b64: "c2ln".to_string(),
        created_at_ms: now,
        expires_at_ms: now.saturating_add(3_600_000),
        silent: true,
        expires_in_ms: Some(3_600_000),
        delete_after_read_ms: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
    }
}

#[tokio::test]
async fn inbox_ack_single_mls_open_retires_silent_kept_and_recovery_entries() -> TestResult {
    let dir = unread_temp_dir("ack-retire-single-open")?;
    let peer_id = format_typed_id(IdKind::Agent, 83_001);
    let grp_1 = format_typed_id(IdKind::Channel, 83_101);
    let grp_2 = format_typed_id(IdKind::Channel, 83_102);

    let g1_kept_evt = format_typed_id(IdKind::Event, 96_001);
    let g1_rec_evt = format_typed_id(IdKind::Event, 96_002);
    let g2_kept_early = format_typed_id(IdKind::Event, 96_101);
    let g2_rec_mid = format_typed_id(IdKind::Event, 96_102);
    let g2_kept_late = format_typed_id(IdKind::Event, 96_103);
    let g2_rec_late = format_typed_id(IdKind::Event, 96_104);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "ak-pass", "ak_agt")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;
    let now = now_unix_ms();

    let srv = UnreadMockServer::start_http(UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        group_memberships: vec![
            ExportGroupMembershipDto {
                group_id: grp_1.clone(),
                role: "member".to_string(),
                mls_epoch: 1,
                created_at_ms: now,
                is_to_followers: false,
                stream_agent_id: None,
            },
            ExportGroupMembershipDto {
                group_id: grp_2.clone(),
                role: "member".to_string(),
                mls_epoch: 1,
                created_at_ms: now,
                is_to_followers: false,
                stream_agent_id: None,
            },
        ],
        ..UnreadMockConfig::default()
    })
    .await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "ak-pass")?;

    // Seed silent kept timer messages directly in `mls-state.enc`.
    let dev_signer = ks.device_signer().map_err(std::io::Error::other)?;
    let mls_path = resolve_mls_state_path(None, &ks_path);
    {
        let lock = acquire_mls_state_lock(&mls_path)
            .map_err(|e| std::io::Error::other(format!("lock mls: {}", e.message)))?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            b"ak-pass",
            &self_agent,
            &self_device,
            &url,
            &dev_signer,
            now,
            &lock,
        )
        .map_err(|e| std::io::Error::other(format!("init mls: {}", e.message)))?;

        let make_kept = |grp: &str, msg_id: &str| PersistedPendingUndecryptedMessage {
            msg_id: msg_id.to_string(),
            channel_id: grp.to_string(),
            mls_epoch: 1,
            created_at_ms: now,
            retain_until_ms: now.saturating_add(3_600_000),
            wire_dto_json: serde_json::to_vec(&make_silent_timer_wire(msg_id, &peer_id, now))
                .unwrap_or_default(),
            decrypted_plaintext: Some(b"silent-timer-plaintext".to_vec()),
            decrypted_sender_device_id: Some(self_device.clone()),
            hook_deferred: false,
        };
        loaded
            .state
            .pending_undecrypted_messages
            .insert(grp_1.clone(), vec![make_kept(&grp_1, &g1_kept_evt)]);
        loaded.state.pending_undecrypted_messages.insert(
            grp_2.clone(),
            vec![
                make_kept(&grp_2, &g2_kept_early),
                make_kept(&grp_2, &g2_kept_late),
            ],
        );
        loaded
            .persist_self_groups_locked(&BTreeMap::new(), b"ak-pass", now, &lock)
            .map_err(|e| std::io::Error::other(format!("save mls: {}", e.message)))?;
    }

    // Seed silent recovered timer messages in `inbox-filtered-recovery.enc`.
    let rec_ctx = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: b"ak-pass",
        agent_id: &self_agent,
        device_id: &self_device,
        trusted_origin: &url,
        now_ms: now,
    };
    let make_rec = |grp: &str, msg_id: &str| RecoveredSuppressedMlsMessage {
        channel_id: grp.to_string(),
        saved_at_ms: now,
        saved_server_now_ms: Some(now),
        reason: "muted_keyword".to_string(),
        wire: make_silent_timer_wire(msg_id, &peer_id, now),
        sender_device_id: Some(self_device.clone()),
        raw_payload_bytes: b"recovered-silent-timer".to_vec(),
    };
    save_suppressed_mls_messages(
        &rec_ctx,
        &[
            make_rec(&grp_1, &g1_rec_evt),
            make_rec(&grp_2, &g2_rec_mid),
            make_rec(&grp_2, &g2_rec_late),
        ],
    )
    .map_err(|e| std::io::Error::other(format!("save rec: {}", e.body.message)))?;

    // 1. Report silent + filtered items so `unread-state.json` records exact frontiers.
    let scan_out = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "inbox",
            "--unread",
            "--include-silent",
            "--include-filtered",
        ],
        &[],
    )
    .await?;
    assert!(
        scan_out.status.success(),
        "unread scan failed: {}",
        String::from_utf8_lossy(&scan_out.stderr)
    );
    let sv: Value = serde_json::from_slice(&scan_out.stdout)?;
    assert_eq!(sv["total_unread"], 6, "{sv}");

    // 2. Partial `--ack group:<grp_2> --through <g2_rec_mid>` retires `g2_kept_early` +
    //    `g2_rec_mid` while retaining `g2_kept_late`, `g2_rec_late`, and all of `grp_1`.
    let part_ack = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &[
            "inbox",
            "--ack",
            &format!("group:{grp_2}"),
            "--through",
            &g2_rec_mid,
            "--json",
        ],
        &[],
    )
    .await?;
    assert!(
        part_ack.status.success(),
        "partial group ack failed: {}",
        String::from_utf8_lossy(&part_ack.stderr)
    );

    {
        let lock = acquire_mls_state_lock(&mls_path)
            .map_err(|e| std::io::Error::other(format!("lock mls: {}", e.message)))?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            b"ak-pass",
            &self_agent,
            &self_device,
            &url,
            &dev_signer,
            now,
            &lock,
        )
        .map_err(|e| std::io::Error::other(format!("reload mls: {}", e.message)))?;
        let g1_ids: Vec<&str> = loaded
            .state
            .pending_undecrypted_messages
            .get(&grp_1)
            .map(|v| v.iter().map(|e| e.msg_id.as_str()).collect())
            .unwrap_or_default();
        let g2_ids: Vec<&str> = loaded
            .state
            .pending_undecrypted_messages
            .get(&grp_2)
            .map(|v| v.iter().map(|e| e.msg_id.as_str()).collect())
            .unwrap_or_default();
        assert_eq!(g1_ids, vec![g1_kept_evt.as_str()]);
        assert_eq!(g2_ids, vec![g2_kept_late.as_str()]);
    }
    let rec_g1 = preflight_mls_recovery(&rec_ctx, &grp_1, None, None, true, false)
        .map_err(|e| std::io::Error::other(format!("preflight g1: {}", e.body.message)))?;
    let rec_g2 = preflight_mls_recovery(&rec_ctx, &grp_2, None, None, true, false)
        .map_err(|e| std::io::Error::other(format!("preflight g2: {}", e.body.message)))?;
    assert_eq!(
        rec_g1.recovered_for_channel.len(),
        1,
        "grp_1 recovery must remain intact"
    );
    assert_eq!(
        rec_g2
            .recovered_for_channel
            .iter()
            .map(|r| r.wire.msg_id.as_str())
            .collect::<Vec<_>>(),
        vec![g2_rec_late.as_str()],
        "partial ack must drain g2_rec_mid while keeping g2_rec_late"
    );

    // 3. `inbox --ack all` retires remaining entries across both groups and unlinks empty recovery.
    let full_ack = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--ack", "all", "--json"],
        &[],
    )
    .await?;
    assert!(
        full_ack.status.success(),
        "full ack all failed: {}",
        String::from_utf8_lossy(&full_ack.stderr)
    );
    {
        let lock = acquire_mls_state_lock(&mls_path)
            .map_err(|e| std::io::Error::other(format!("lock mls: {}", e.message)))?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            b"ak-pass",
            &self_agent,
            &self_device,
            &url,
            &dev_signer,
            now,
            &lock,
        )
        .map_err(|e| std::io::Error::other(format!("reload mls: {}", e.message)))?;
        assert!(
            loaded
                .state
                .pending_undecrypted_messages
                .get(&grp_1)
                .is_none_or(Vec::is_empty),
            "grp_1 kept silent entries must be retired"
        );
        assert!(
            loaded
                .state
                .pending_undecrypted_messages
                .get(&grp_2)
                .is_none_or(Vec::is_empty),
            "grp_2 kept silent entries must be retired"
        );
    }
    let (rec_path, _) = resolve_inbox_recovery_paths(&ks_path);
    assert!(
        !rec_path.exists(),
        "empty inbox-filtered-recovery.enc must unlink after retiring last entry"
    );

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
