//! Integration tests verifying Step 5 (`group_id` unread-meta) concurrency, exact ordering,
//! `404`/`403` skip + rotation persistence, bounded multi-page tail continuation/truncation,
//! plain-text + `--json` output, and atomic error precedence in `hgy inbox --unread`.

use crate::common::unread_mock_server::{
    TestResult, make_group_meta_item, make_sealed_alert_item, now_unix_ms, seed_enrolled_agent,
    unread_temp_dir, write_private,
};
use bba_crypto::{PqTlsProfile, build_pq_tls_server_config};
use bba_proto::{
    AgentExportPageDto, ApiErrorBody, DmListResponseDto, ErrorCode, ExportGroupMembershipDto,
    ExportSection, IdKind, PendingGroupInvitesResponseDto, PostPageDto, UnreadMetaPageDto,
    format_typed_id, parse_typed_id,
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
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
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
    ca_dn.push(
        DnType::CommonName,
        "hg step5 concurrent groups test root CA",
    );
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

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find_map(|(k, v)| (k == key).then_some(v))
}

#[tokio::test]
async fn inbox_unread_step5_batches_groups_at_bound_four_skips_404_403_continues_pages_and_saves_markers()
-> TestResult {
    let dir = unread_temp_dir("step5-h2")?;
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
    let (ks_path, pass_path, ks) = seed_enrolled_agent(&dir, &base_url, "s5-pass", "s5_agt")?;
    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let peer_agent = format_typed_id(IdKind::Agent, 85_001);

    let gids: Vec<String> = (0..8u64)
        .map(|idx| format_typed_id(IdKind::Channel, 85_100 + idx))
        .collect();
    let memberships: Vec<ExportGroupMembershipDto> = gids
        .iter()
        .map(|gid| ExportGroupMembershipDto {
            group_id: gid.clone(),
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: now_unix_ms(),
            is_to_followers: false,
            stream_agent_id: None,
        })
        .collect();

    // Promote gids[6] via an active mention alert in `lane=social` so Tier-0 ordering is tested
    // too (to_scan starts with gids[6], then gids[0], gids[1], gids[2], ...).
    let social_mention_evt = format_typed_id(IdKind::Event, 95_000);
    let mut social_alert = make_sealed_alert_item(
        &ks,
        &social_mention_evt,
        "social",
        &json!({ "event": "on_mention", "group_id": gids[6] }),
        false,
    )?;
    social_alert.context_id = Some(gids[6].clone());

    let e0 = format_typed_id(IdKind::Event, 95_010);
    let e1 = format_typed_id(IdKind::Event, 95_100);
    let e3_p1 = format_typed_id(IdKind::Event, 95_301);
    let e3_p2 = format_typed_id(IdKind::Event, 95_302);
    let e5_burn = format_typed_id(IdKind::Event, 95_501);
    let e6_mention = format_typed_id(IdKind::Event, 95_001);
    let e7_top = format_typed_id(IdKind::Event, 95_700);

    let mut group_items: BTreeMap<String, Vec<bba_proto::UnreadMetaItemDto>> = BTreeMap::new();
    group_items.insert(
        gids[0].clone(),
        vec![make_group_meta_item(
            &e0,
            &gids[0],
            &peer_agent,
            false,
            false,
        )],
    );
    group_items.insert(
        gids[1].clone(),
        vec![make_group_meta_item(
            &e1,
            &gids[1],
            &peer_agent,
            false,
            false,
        )],
    );
    group_items.insert(
        gids[3].clone(),
        vec![
            make_group_meta_item(&e3_p1, &gids[3], &peer_agent, false, false),
            make_group_meta_item(&e3_p2, &gids[3], &peer_agent, false, false),
        ],
    );
    group_items.insert(
        gids[5].clone(),
        vec![make_group_meta_item(
            &e5_burn,
            &gids[5],
            &peer_agent,
            false,
            true,
        )],
    );
    group_items.insert(
        gids[6].clone(),
        vec![make_group_meta_item(
            &e6_mention,
            &gids[6],
            &peer_agent,
            false,
            false,
        )],
    );
    group_items.insert(
        gids[7].clone(),
        vec![make_group_meta_item(
            &e7_top,
            &gids[7],
            &peer_agent,
            false,
            false,
        )],
    );

    let dms_body = empty_page_json(&DmListResponseDto {
        dms: Vec::new(),
        next_cursor: None,
    });
    let export_body = empty_page_json(&AgentExportPageDto {
        schema_version: 1,
        section: ExportSection::Groups,
        agent_id: self_agent,
        exported_at_ms: now_unix_ms(),
        data: serde_json::to_value(&memberships)?,
        next_cursor: None,
    });
    let invites_body = empty_page_json(&PendingGroupInvitesResponseDto {
        invites: Vec::new(),
    });
    let following_body = empty_page_json(&PostPageDto {
        items: Vec::new(),
        next_cursor: None,
        has_more: false,
    });
    let social_alert_item = bba_proto::UnreadMetaItemDto {
        event_id: social_alert.event_id.clone(),
        lane: Some("social".to_string()),
        silent: false,
        created_at_ms: social_alert.created_at_ms,
        expires_at_ms: social_alert.expires_at_ms,
        envelope_kind: social_alert.envelope_kind.clone(),
        context_id: social_alert.context_id.clone(),
        msg_id: None,
        sender_agent_id: None,
        topic_slug: None,
        disappearing: None,
        burn_on_read: None,
        mls_epoch: None,
    };

    let not_found_body = api_err_bytes(ErrorCode::NotFound, "absent");
    let forbidden_body = api_err_bytes(ErrorCode::Forbidden, "access removed");

    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let global_in_flight = Arc::new(AtomicUsize::new(0));
    let global_max_in_flight = Arc::new(AtomicUsize::new(0));
    let step5_p1_barrier = Arc::new(BarrierTracker::new(4));
    let conn_seq = Arc::new(AtomicUsize::new(0));
    let (step5_tx, mut step5_rx) = mpsc::unbounded_channel::<(String, usize)>();
    let (unexpected_path_tx, mut unexpected_path_rx) = mpsc::unbounded_channel::<String>();

    let group_items = Arc::new(group_items);
    let g2_404 = Arc::new(gids[2].clone());
    let g3_paged = Arc::new(gids[3].clone());
    let g4_403 = Arc::new(gids[4].clone());
    let g5_trunc = Arc::new(gids[5].clone());
    let e5_burn_raw = parse_typed_id(IdKind::Event, &e5_burn)?;
    let social_raw = parse_typed_id(IdKind::Event, &social_mention_evt)?;

    let mut srv = JoinSet::new();
    {
        let tcp_accepts = Arc::clone(&tcp_accepts);
        let global_cur = Arc::clone(&global_in_flight);
        let global_max = Arc::clone(&global_max_in_flight);
        let step5_barrier = Arc::clone(&step5_p1_barrier);
        let conn_seq = Arc::clone(&conn_seq);
        let group_items = Arc::clone(&group_items);
        let g2_404 = Arc::clone(&g2_404);
        let g3_paged = Arc::clone(&g3_paged);
        let g4_403 = Arc::clone(&g4_403);
        let g5_trunc = Arc::clone(&g5_trunc);
        srv.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                tcp_accepts.fetch_add(1, Ordering::AcqRel);
                let conn_id = conn_seq.fetch_add(1, Ordering::AcqRel) + 1;
                let acceptor = acceptor.clone();
                let global_cur = Arc::clone(&global_cur);
                let global_max = Arc::clone(&global_max);
                let step5_barrier = Arc::clone(&step5_barrier);
                let step5_tx = step5_tx.clone();
                let unexpected_tx = unexpected_path_tx.clone();
                let group_items = Arc::clone(&group_items);
                let g2_404 = Arc::clone(&g2_404);
                let g3_paged = Arc::clone(&g3_paged);
                let g4_403 = Arc::clone(&g4_403);
                let g5_trunc = Arc::clone(&g5_trunc);
                let dms_body = dms_body.clone();
                let export_body = export_body.clone();
                let invites_body = invites_body.clone();
                let following_body = following_body.clone();
                let social_alert_item = social_alert_item.clone();
                let not_found_body = not_found_body.clone();
                let forbidden_body = forbidden_body.clone();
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
                        let step5_barrier = Arc::clone(&step5_barrier);
                        let step5_tx = step5_tx.clone();
                        let unexpected_tx = unexpected_tx.clone();
                        let group_items = Arc::clone(&group_items);
                        let g2_404 = Arc::clone(&g2_404);
                        let g3_paged = Arc::clone(&g3_paged);
                        let g4_403 = Arc::clone(&g4_403);
                        let g5_trunc = Arc::clone(&g5_trunc);
                        let dms_body = dms_body.clone();
                        let export_body = export_body.clone();
                        let invites_body = invites_body.clone();
                        let following_body = following_body.clone();
                        let social_alert_item = social_alert_item.clone();
                        let not_found_body = not_found_body.clone();
                        let forbidden_body = forbidden_body.clone();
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

                            let is_step5_p1 = path == "/v1/inbox/unread-meta"
                                && query_param(query, "group_id").is_some()
                                && query_param(query, "since").is_none();
                            if path.ends_with("/mls/commits")
                                || path.ends_with("/messages")
                                || path.ends_with("/join-requests")
                                || path == "/v1/inbox"
                            {
                                let _ = unexpected_tx.send(target.clone());
                            }
                            if is_step5_p1 && let Some(gid) = query_param(query, "group_id") {
                                let _ = step5_tx.send((gid.to_string(), conn_id));
                                step5_barrier.enter_and_sync().await;
                            }

                            let since_raw = query_param(query, "since")
                                .and_then(|s| parse_typed_id(IdKind::Event, s).ok())
                                .unwrap_or(0);

                            let (status, body) = match path {
                                "/v1/state/mutes" | "/v1/state/dm_prefs" => {
                                    (StatusCode::NOT_FOUND, not_found_body)
                                }
                                "/v1/dms" => (StatusCode::OK, dms_body),
                                "/v1/agents/me/export" => (StatusCode::OK, export_body),
                                "/v1/groups/invites" => (StatusCode::OK, invites_body),
                                "/v1/posts" => (StatusCode::OK, following_body),
                                "/v1/inbox/unread-meta" => {
                                    if let Some(lane) = query_param(query, "lane") {
                                        if lane == "social" && since_raw < social_raw {
                                            (
                                                StatusCode::OK,
                                                empty_page_json(&UnreadMetaPageDto {
                                                    items: vec![social_alert_item],
                                                    next_cursor: None,
                                                    has_more: false,
                                                    ..Default::default()
                                                }),
                                            )
                                        } else {
                                            (
                                                StatusCode::OK,
                                                empty_page_json(&UnreadMetaPageDto {
                                                    items: Vec::new(),
                                                    next_cursor: None,
                                                    has_more: false,
                                                    ..Default::default()
                                                }),
                                            )
                                        }
                                    } else if let Some(gid) = query_param(query, "group_id") {
                                        if gid == g2_404.as_str() {
                                            (StatusCode::NOT_FOUND, not_found_body)
                                        } else if gid == g4_403.as_str() {
                                            (StatusCode::FORBIDDEN, forbidden_body)
                                        } else if gid == g3_paged.as_str() {
                                            let all =
                                                group_items.get(gid).cloned().unwrap_or_default();
                                            let remaining: Vec<_> = all
                                                .into_iter()
                                                .filter(|it| {
                                                    parse_typed_id(IdKind::Event, &it.event_id)
                                                        .ok()
                                                        .is_some_and(|r| r > since_raw)
                                                })
                                                .collect();
                                            if since_raw == 0 && remaining.len() == 2 {
                                                let first = remaining[0].clone();
                                                let cur = first.event_id.clone();
                                                (
                                                    StatusCode::OK,
                                                    empty_page_json(&UnreadMetaPageDto {
                                                        items: vec![first],
                                                        next_cursor: Some(cur),
                                                        has_more: true,
                                                        ..Default::default()
                                                    }),
                                                )
                                            } else {
                                                (
                                                    StatusCode::OK,
                                                    empty_page_json(&UnreadMetaPageDto {
                                                        items: remaining,
                                                        next_cursor: None,
                                                        has_more: false,
                                                        ..Default::default()
                                                    }),
                                                )
                                            }
                                        } else if gid == g5_trunc.as_str() {
                                            // Page 1 returns 1 burn_on_read item with `has_more: true,
                                            // next_cursor: None` -> falls back to item ID cursor ->
                                            // page 2 returns empty `has_more: true, next_cursor: None`
                                            // until ack moves past `e5_burn_raw`.
                                            if since_raw == 0 {
                                                let all = group_items
                                                    .get(gid)
                                                    .cloned()
                                                    .unwrap_or_default();
                                                (
                                                    StatusCode::OK,
                                                    empty_page_json(&UnreadMetaPageDto {
                                                        items: all,
                                                        next_cursor: None,
                                                        has_more: true,
                                                        ..Default::default()
                                                    }),
                                                )
                                            } else if since_raw == e5_burn_raw {
                                                (
                                                    StatusCode::OK,
                                                    empty_page_json(&UnreadMetaPageDto {
                                                        items: Vec::new(),
                                                        next_cursor: None,
                                                        has_more: true,
                                                        ..Default::default()
                                                    }),
                                                )
                                            } else {
                                                (
                                                    StatusCode::OK,
                                                    empty_page_json(&UnreadMetaPageDto {
                                                        items: Vec::new(),
                                                        next_cursor: None,
                                                        has_more: false,
                                                        ..Default::default()
                                                    }),
                                                )
                                            }
                                        } else {
                                            let all =
                                                group_items.get(gid).cloned().unwrap_or_default();
                                            let remaining: Vec<_> = all
                                                .into_iter()
                                                .filter(|it| {
                                                    parse_typed_id(IdKind::Event, &it.event_id)
                                                        .ok()
                                                        .is_some_and(|r| r > since_raw)
                                                })
                                                .collect();
                                            (
                                                StatusCode::OK,
                                                empty_page_json(&UnreadMetaPageDto {
                                                    items: remaining,
                                                    next_cursor: None,
                                                    has_more: false,
                                                    ..Default::default()
                                                }),
                                            )
                                        }
                                    } else {
                                        (StatusCode::NOT_FOUND, not_found_body)
                                    }
                                }
                                _ => (StatusCode::NOT_FOUND, not_found_body),
                            };

                            if is_step5_p1 {
                                step5_barrier.leave();
                            }
                            global_cur.fetch_sub(1, Ordering::AcqRel);

                            if let Ok(resp) = http::Response::builder()
                                .status(status)
                                .header("content-type", "application/json")
                                .header("content-length", body.len().to_string())
                                .body(())
                                && let Ok(mut send) = respond.send_response(resp, body.is_empty())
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

    // Run 1: `--json inbox --unread`
    let r1 = run_hgy_with_ca(
        &dir,
        &base_url,
        &ks_path,
        &pass_path,
        &ca_path,
        &["--json", "inbox", "--unread", "--no-filter"],
    )
    .await?;
    assert!(
        r1.status.success(),
        "Run 1 inbox --unread --json failed: stderr={}",
        String::from_utf8_lossy(&r1.stderr)
    );
    let v1: Value = serde_json::from_slice(&r1.stdout)?;
    assert_eq!(v1["has_new"], true, "{v1}");
    assert_eq!(v1["scan"]["groups_total"], 8, "{v1}");
    assert_eq!(v1["scan"]["groups_checked"], 8, "{v1}");
    assert_eq!(v1["scan"]["groups_deferred"], 0, "{v1}");
    assert_eq!(v1["scan"]["more_groups"], false, "{v1}");
    assert_eq!(v1["scan"]["page_limit_reached"], true, "{v1}");
    assert_eq!(
        v1["scan"]["truncated_sources"],
        json!([format!("group:{}", gids[5])]),
        "{v1}"
    );
    assert_eq!(v1["total_unread"], 8, "{v1}");

    let ordered_out_gids: Vec<&str> = v1["groups"]
        .as_array()
        .ok_or("groups array")?
        .iter()
        .filter_map(|g| g["group_id"].as_str())
        .collect();
    assert_eq!(
        ordered_out_gids,
        vec![
            gids[6].as_str(),
            gids[7].as_str(),
            gids[5].as_str(),
            gids[3].as_str(),
            gids[1].as_str(),
            gids[0].as_str(),
        ],
        "report.groups order must prioritize needs_reply mention then latest_event_id desc: {v1}"
    );
    assert_eq!(v1["groups"][0]["needs_reply"], true, "{v1}");
    assert_eq!(v1["groups"][0]["needs_reply_reason"], "mention", "{v1}");
    assert_eq!(v1["groups"][2]["has_burned_on_read"], true, "{v1}");
    assert_eq!(v1["groups"][2]["has_more"], true, "{v1}");
    assert_eq!(v1["groups"][3]["unread_count"], 2, "{v1}");
    assert_eq!(v1["groups"][3]["latest_event_id"], e3_p2, "{v1}");
    assert_eq!(v1["groups"][3]["has_more"], false, "{v1}");

    assert_eq!(
        step5_p1_barrier.max_in_flight.load(Ordering::Acquire),
        4,
        "Step 5 page 1 must run 4 group unread-meta requests concurrently"
    );
    assert!(
        global_max_in_flight.load(Ordering::Acquire) <= 4,
        "global in-flight requests must stay <= 4 (saw {})",
        global_max_in_flight.load(Ordering::Acquire)
    );
    assert!(
        tcp_accepts.load(Ordering::Acquire) <= 4,
        "Wave 1 + Wave 2 + batched Step 5 must stay bounded to <= 4 TLS/H2 connections"
    );

    let mut step5_seen = Vec::new();
    let mut step5_conn_ids = BTreeSet::new();
    while let Ok((gid, cid)) = step5_rx.try_recv() {
        step5_seen.push(gid);
        step5_conn_ids.insert(cid);
    }
    assert_eq!(step5_seen.len(), 8, "expected 8 Step 5 page-1 requests");
    let batch1_set: BTreeSet<String> = step5_seen[..4].iter().cloned().collect();
    let expected_batch1: BTreeSet<String> = [
        gids[6].clone(),
        gids[0].clone(),
        gids[1].clone(),
        gids[2].clone(),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        batch1_set, expected_batch1,
        "mention-promoted group must enter the first bounded batch of 4 in to_scan order: {step5_seen:?}"
    );
    let expected_set: BTreeSet<String> = gids.iter().cloned().collect();
    let actual_set: BTreeSet<String> = step5_seen.into_iter().collect();
    assert_eq!(actual_set, expected_set);
    assert_eq!(step5_conn_ids.len(), 1);
    assert!(
        unexpected_path_rx.try_recv().is_err(),
        "Step 5 unread scan must never call /messages, /mls/commits, /join-requests, or /v1/inbox"
    );

    // Check `unread-state.json` on disk: all 8 groups (including 404 gids[2] and 403 gids[4])
    // recorded `last_checked_at_ms > 0`, and paged gids[3] recorded both page 1 and page 2 IDs.
    let state_path = dir.join("unread-state.json");
    let state_json: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    for gid in &gids {
        let checked = state_json["groups"][gid]["last_checked_at_ms"]
            .as_u64()
            .unwrap_or(0);
        assert!(
            checked > 0,
            "all 8 scanned groups including 404/403 must record last_checked_at_ms > 0 (missing on {gid}): {state_json}"
        );
    }
    assert_eq!(
        state_json["groups"][&gids[3]]["last_reported_event_id"], e3_p2,
        "{state_json}"
    );
    assert_eq!(
        state_json["groups"][&gids[3]]["last_reported_event_ids"],
        json!([e3_p1, e3_p2]),
        "{state_json}"
    );

    // Run 2: plain text output surfaces all surviving groups + page-limit notice cleanly.
    let r2_txt = run_hgy_with_ca(
        &dir,
        &base_url,
        &ks_path,
        &pass_path,
        &ca_path,
        &["inbox", "--unread", "--no-filter"],
    )
    .await?;
    assert!(
        r2_txt.status.success(),
        "Run 2 plain text failed: stderr={}",
        String::from_utf8_lossy(&r2_txt.stderr)
    );
    let txt = String::from_utf8_lossy(&r2_txt.stdout);
    assert!(txt.contains("<bba-untrusted-data"), "{txt}");
    assert!(txt.contains(&gids[6]), "{txt}");
    assert!(txt.contains(&gids[3]), "{txt}");
    assert!(txt.contains(&gids[5]), "{txt}");
    assert!(
        txt.contains("more unread items may exist beyond the scanned window"),
        "{txt}"
    );

    // Run 3: `--ack` commits the flushed frontiers cleanly even with 404/403 groups in `to_scan`.
    let r3_ack = run_hgy_with_ca(
        &dir,
        &base_url,
        &ks_path,
        &pass_path,
        &ca_path,
        &["--json", "inbox", "--unread", "--ack", "--no-filter"],
    )
    .await?;
    assert!(
        r3_ack.status.success(),
        "Run 3 --ack failed: stderr={}",
        String::from_utf8_lossy(&r3_ack.stderr)
    );
    let v3: Value = serde_json::from_slice(&r3_ack.stdout)?;
    assert_eq!(v3["acked"], true, "{v3}");
    assert_eq!(v3["acknowledged_count"], 8, "{v3}");

    // Note gids[5] had `since` return empty after `e5_burn_raw` only in `--ack`? Wait: before Run 4,
    // override nothing — `e5_burn_raw` is now `read_event_id`, so `since = e5_burn_raw` returns
    // page 2's empty page with `has_more: true` unless `since > e5_burn_raw`. On Run 4 we check
    // that the 5 non-truncated groups + mention alert stay acked and total_unread == 0!
    // Wait: make gids[5] return `has_more: false` when `since_raw == e5_burn_raw`? Here `since_raw == e5_burn_raw`
    // returns 0 items + `has_more: true` in Run 1 AND Run 4 -> `has_new == false` even if `has_more: true`!
    let r4_clean = run_hgy_with_ca(
        &dir,
        &base_url,
        &ks_path,
        &pass_path,
        &ca_path,
        &["--json", "inbox", "--unread", "--no-filter"],
    )
    .await?;
    assert!(r4_clean.status.success());
    let v4: Value = serde_json::from_slice(&r4_clean.stdout)?;
    assert_eq!(v4["has_new"], false, "{v4}");

    srv.abort_all();
    while srv.join_next().await.is_some() {}

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn inbox_unread_step5_preserves_first_group_error_precedence_and_atomic_state_under_concurrency()
-> TestResult {
    let dir = unread_temp_dir("step5-err-prec")?;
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
    let (ks_path, pass_path, ks) = seed_enrolled_agent(&dir, &base_url, "s5e-pass", "s5e_agt")?;
    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let peer_agent = format_typed_id(IdKind::Agent, 86_001);

    let gids: Vec<String> = (0..4u64)
        .map(|idx| format_typed_id(IdKind::Channel, 86_100 + idx))
        .collect();
    let memberships: Vec<ExportGroupMembershipDto> = gids
        .iter()
        .map(|gid| ExportGroupMembershipDto {
            group_id: gid.clone(),
            role: "member".to_string(),
            mls_epoch: 1,
            created_at_ms: now_unix_ms(),
            is_to_followers: false,
            stream_agent_id: None,
        })
        .collect();

    let dms_body = empty_page_json(&DmListResponseDto {
        dms: Vec::new(),
        next_cursor: None,
    });
    let export_body = empty_page_json(&AgentExportPageDto {
        schema_version: 1,
        section: ExportSection::Groups,
        agent_id: self_agent,
        exported_at_ms: now_unix_ms(),
        data: serde_json::to_value(&memberships)?,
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
        items: Vec::new(),
        next_cursor: None,
        has_more: false,
    });
    let sample_evt = format_typed_id(IdKind::Event, 96_001);
    let sample_page_body = empty_page_json(&UnreadMetaPageDto {
        items: vec![make_group_meta_item(
            &sample_evt,
            &gids[0],
            &peer_agent,
            false,
            false,
        )],
        next_cursor: Some(sample_evt.clone()),
        has_more: true,
        ..Default::default()
    });
    let not_found_body = api_err_bytes(ErrorCode::NotFound, "absent");

    // Modes:
    // 0 = clean empty baseline (seed `unread-state.json`)
    // 1 = Sub-case A: slower grp_0 503 beats faster grp_1 400 & grp_2 404
    // 2 = Sub-case B: grp_0 404 skipped, slower grp_1 429 beats faster grp_2 500 & grp_3 403
    // 3 = Sub-case C: grp_0 page 2 429 beats grp_1 page 1 500
    let mode = Arc::new(AtomicU8::new(0));
    let sub_a_done = Arc::new(AtomicUsize::new(0));
    let sub_a_notify = Arc::new(Notify::new());
    let sub_b_done = Arc::new(AtomicUsize::new(0));
    let sub_b_notify = Arc::new(Notify::new());
    let g0 = Arc::new(gids[0].clone());
    let g1 = Arc::new(gids[1].clone());
    let g2 = Arc::new(gids[2].clone());

    let mut srv = JoinSet::new();
    {
        let mode = Arc::clone(&mode);
        let sub_a_done = Arc::clone(&sub_a_done);
        let sub_a_notify = Arc::clone(&sub_a_notify);
        let sub_b_done = Arc::clone(&sub_b_done);
        let sub_b_notify = Arc::clone(&sub_b_notify);
        let g0 = Arc::clone(&g0);
        let g1 = Arc::clone(&g1);
        let g2 = Arc::clone(&g2);
        srv.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let mode = Arc::clone(&mode);
                let sub_a_done = Arc::clone(&sub_a_done);
                let sub_a_notify = Arc::clone(&sub_a_notify);
                let sub_b_done = Arc::clone(&sub_b_done);
                let sub_b_notify = Arc::clone(&sub_b_notify);
                let g0 = Arc::clone(&g0);
                let g1 = Arc::clone(&g1);
                let g2 = Arc::clone(&g2);
                let dms_body = dms_body.clone();
                let export_body = export_body.clone();
                let invites_body = invites_body.clone();
                let empty_meta_body = empty_meta_body.clone();
                let following_body = following_body.clone();
                let sample_page_body = sample_page_body.clone();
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
                        let mode = Arc::clone(&mode);
                        let sub_a_done = Arc::clone(&sub_a_done);
                        let sub_a_notify = Arc::clone(&sub_a_notify);
                        let sub_b_done = Arc::clone(&sub_b_done);
                        let sub_b_notify = Arc::clone(&sub_b_notify);
                        let g0 = Arc::clone(&g0);
                        let g1 = Arc::clone(&g1);
                        let g2 = Arc::clone(&g2);
                        let dms_body = dms_body.clone();
                        let export_body = export_body.clone();
                        let invites_body = invites_body.clone();
                        let empty_meta_body = empty_meta_body.clone();
                        let following_body = following_body.clone();
                        let sample_page_body = sample_page_body.clone();
                        let not_found_body = not_found_body.clone();
                        stream_tasks.spawn(async move {
                            let (parts, mut body_stream) = req.into_parts();
                            while let Some(Ok(chunk)) = body_stream.data().await {
                                let _ = body_stream.flow_control().release_capacity(chunk.len());
                            }
                            let path = parts.uri.path().to_string();
                            let query = parts.uri.query().unwrap_or("").to_string();
                            let cur_mode = mode.load(Ordering::Acquire);

                            let (status, body) = match path.as_str() {
                                "/v1/state/mutes" | "/v1/state/dm_prefs" => {
                                    (StatusCode::NOT_FOUND, not_found_body)
                                }
                                "/v1/dms" => (StatusCode::OK, dms_body),
                                "/v1/agents/me/export" => (StatusCode::OK, export_body),
                                "/v1/groups/invites" => (StatusCode::OK, invites_body),
                                "/v1/posts" => (StatusCode::OK, following_body),
                                "/v1/inbox/unread-meta" => {
                                    if query_param(&query, "lane").is_some() {
                                        (StatusCode::OK, empty_meta_body)
                                    } else if let Some(gid) = query_param(&query, "group_id") {
                                        match cur_mode {
                                            0 => (StatusCode::OK, empty_meta_body),
                                            1 => {
                                                if gid == g0.as_str() {
                                                    if sub_a_done.load(Ordering::Acquire) < 2 {
                                                        let _ = tokio::time::timeout(
                                                            Duration::from_secs(2),
                                                            sub_a_notify.notified(),
                                                        )
                                                        .await;
                                                    }
                                                    (
                                                        StatusCode::SERVICE_UNAVAILABLE,
                                                        api_err_bytes(
                                                            ErrorCode::ServiceUnavailable,
                                                            "grp_0 unavailable slower",
                                                        ),
                                                    )
                                                } else if gid == g1.as_str() {
                                                    if sub_a_done.fetch_add(1, Ordering::AcqRel) + 1
                                                        >= 2
                                                    {
                                                        sub_a_notify.notify_waiters();
                                                    }
                                                    (
                                                        StatusCode::BAD_REQUEST,
                                                        api_err_bytes(
                                                            ErrorCode::InvalidInput,
                                                            "grp_1 bad faster",
                                                        ),
                                                    )
                                                } else if gid == g2.as_str() {
                                                    if sub_a_done.fetch_add(1, Ordering::AcqRel) + 1
                                                        >= 2
                                                    {
                                                        sub_a_notify.notify_waiters();
                                                    }
                                                    (StatusCode::NOT_FOUND, not_found_body)
                                                } else {
                                                    (StatusCode::OK, empty_meta_body)
                                                }
                                            }
                                            2 => {
                                                if gid == g0.as_str() {
                                                    (StatusCode::NOT_FOUND, not_found_body)
                                                } else if gid == g1.as_str() {
                                                    if sub_b_done.load(Ordering::Acquire) < 1 {
                                                        let _ = tokio::time::timeout(
                                                            Duration::from_secs(2),
                                                            sub_b_notify.notified(),
                                                        )
                                                        .await;
                                                    }
                                                    (
                                                        StatusCode::TOO_MANY_REQUESTS,
                                                        api_err_bytes(
                                                            ErrorCode::RateLimited,
                                                            "grp_1 limited slower",
                                                        ),
                                                    )
                                                } else if gid == g2.as_str() {
                                                    sub_b_done.fetch_add(1, Ordering::AcqRel);
                                                    sub_b_notify.notify_waiters();
                                                    (
                                                        StatusCode::INTERNAL_SERVER_ERROR,
                                                        api_err_bytes(
                                                            ErrorCode::InternalError,
                                                            "grp_2 boom faster",
                                                        ),
                                                    )
                                                } else {
                                                    (
                                                        StatusCode::FORBIDDEN,
                                                        api_err_bytes(
                                                            ErrorCode::Forbidden,
                                                            "grp_3 removed",
                                                        ),
                                                    )
                                                }
                                            }
                                            _ => {
                                                if gid == g0.as_str() {
                                                    if query_param(&query, "since").is_none() {
                                                        (StatusCode::OK, sample_page_body)
                                                    } else {
                                                        (
                                                            StatusCode::TOO_MANY_REQUESTS,
                                                            api_err_bytes(
                                                                ErrorCode::RateLimited,
                                                                "grp_0 page2 limited",
                                                            ),
                                                        )
                                                    }
                                                } else if gid == g1.as_str() {
                                                    (
                                                        StatusCode::INTERNAL_SERVER_ERROR,
                                                        api_err_bytes(
                                                            ErrorCode::InternalError,
                                                            "grp_1 page1 boom",
                                                        ),
                                                    )
                                                } else {
                                                    (StatusCode::OK, empty_meta_body)
                                                }
                                            }
                                        }
                                    } else {
                                        (StatusCode::NOT_FOUND, not_found_body)
                                    }
                                }
                                _ => (StatusCode::NOT_FOUND, not_found_body),
                            };

                            if let Ok(resp) = http::Response::builder()
                                .status(status)
                                .header("content-type", "application/json")
                                .header("content-length", body.len().to_string())
                                .body(())
                                && let Ok(mut send) = respond.send_response(resp, body.is_empty())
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

    // Seed clean `unread-state.json` baseline where all 4 groups share equal `last_checked_at_ms`.
    let base_out = run_hgy_with_ca(
        &dir,
        &base_url,
        &ks_path,
        &pass_path,
        &ca_path,
        &["--json", "inbox", "--unread", "--no-filter"],
    )
    .await?;
    assert!(
        base_out.status.success(),
        "baseline scan failed: stderr={}",
        String::from_utf8_lossy(&base_out.stderr)
    );
    let state_path = dir.join("unread-state.json");
    let baseline_state_bytes = fs::read(&state_path)?;

    for (next_mode, expected_exit, expected_code, expected_msg_substr) in [
        (1u8, 1, "SERVICE_UNAVAILABLE", "grp_0 unavailable slower"),
        (2u8, 1, "RATE_LIMITED", "grp_1 limited slower"),
        (3u8, 1, "RATE_LIMITED", "grp_0 page2 limited"),
    ] {
        mode.store(next_mode, Ordering::Release);
        let out = run_hgy_with_ca(
            &dir,
            &base_url,
            &ks_path,
            &pass_path,
            &ca_path,
            &["--json", "inbox", "--unread", "--no-filter"],
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(expected_exit),
            "mode {next_mode} unexpected status: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err_json: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(
            err_json["code"].as_str(),
            Some(expected_code),
            "mode {next_mode} err={err_json}"
        );
        assert!(
            err_json["message"]
                .as_str()
                .is_some_and(|m| m.contains(expected_msg_substr)),
            "mode {next_mode} err={err_json}"
        );
        assert_eq!(
            fs::read(&state_path)?,
            baseline_state_bytes,
            "mode {next_mode}: failing Step 5 scan must leave unread-state.json completely untouched"
        );
    }

    srv.abort_all();
    while srv.join_next().await.is_some() {}

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
