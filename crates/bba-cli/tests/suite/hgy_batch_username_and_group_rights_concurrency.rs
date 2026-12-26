//! Integration tests verifying bounded concurrency, hook ordering, fallback behavior, and
//! error precedence for batched `hgy` username resolution and group rights fetches:
//! 1. `resolve_agent_usernames_best_effort` (via `hgy --hooks-config ... group invites`)
//!    deduplicates agent IDs, resolves self locally without hooks or HTTP, enforces accountless
//!    outbound DLP + `[pre_send]` hooks sequentially in exact input order up to the 32-lookup
//!    cap (blocking one slot without dropping siblings), runs remaining HTTP lookups bounded at
//!    `<= 4` concurrent PQ TLS 1.3 + HTTP/2 (`h2`) streams over one pooled connection, and
//!    falls back cleanly to `agt_...` on hook refusal, HTTP error, agent mismatch, or missing
//!    username.
//! 2. `fetch_announce_rights` (`hgy group announce`) and `fetch_group_roles` (`hgy group rename`)
//!    batch `/v1/groups/{id}/admin-rights` and `/v1/groups/{id}` concurrently over one pooled PQ
//!    TLS 1.3 + `h2` connection while preserving `403 group_kind_not_allowed`, `405
//!    server_too_old`, and `/admin-rights`-first error precedence.

use crate::common::unread_mock_server::{
    TestResult, now_unix_ms, seed_enrolled_agent, unread_temp_dir, write_private,
};
use bba_crypto::{PqTlsProfile, build_pq_tls_server_config};
use bba_proto::{
    ApiErrorBody, ErrorCode, GroupAdminRightsEntryDto, GroupAdminRightsResponseDto, GroupDto,
    IdKind, LivingDocEditPolicy, PendingGroupInviteDto, PendingGroupInvitesResponseDto,
    ReputationBreakdownDto, ReputationMetrics, b64_encode, format_typed_id,
};
use http::StatusCode;
use hyper::body::Bytes;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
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
    ca_dn.push(DnType::CommonName, "hg batch lookups test root CA");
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

fn json_bytes<T: serde::Serialize>(dto: &T) -> Vec<u8> {
    serde_json::to_vec(dto).unwrap_or_else(|_| b"{}".to_vec())
}

fn api_err_bytes(code: ErrorCode, msg: &str, hint: Option<&str>) -> Vec<u8> {
    let mut body = ApiErrorBody::new(code, msg);
    if let Some(h) = hint {
        body = body.with_hint(h);
    }
    serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec())
}

#[tokio::test]
async fn username_resolution_batches_at_bound_four_preserves_pre_send_order_dedups_and_falls_back()
-> TestResult {
    let dir = unread_temp_dir("batch-usernames")?;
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
        seed_enrolled_agent(&dir, &base_url, "u-batch-pass", "self_owner")?;
    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let root_pk_b64 = b64_encode(
        ks.root_identity()
            .map_err(|e| e.to_string())?
            .public_key_bytes(),
    );

    // Build 32 unique remote IDs (`agt_0..=agt_31`). Combined with `self_agent`, `seen` hits the
    // 32-lookup cap at `agt_30`, so `agt_31` must be skipped before hooks and HTTP while still
    // rendering cleanly as `agt_...`.
    let remote_ids: Vec<String> = (0..32u64)
        .map(|i| format_typed_id(IdKind::Agent, 91_000 + i))
        .collect();
    let now = now_unix_ms();

    // Order of invites:
    //   agt_0 -> @alice_0
    //   agt_1 -> @bob_1
    //   self_agent -> @self_owner (keystore fast-path; zero hook/HTTP)
    //   agt_2 -> HTTP 500 -> fallback to agt_2
    //   agt_3 -> [pre_send] hook deny -> zero HTTP; fallback to agt_3 without dropping siblings
    //   agt_4 -> mismatched agent_id in response -> fallback to agt_4
    //   agt_0 -> duplicate of index 0 -> deduplicated (zero second hook/HTTP); still @alice_0
    //   agt_5 -> username: None -> fallback to agt_5
    //   agt_6..=agt_30 -> @peer_6..=@peer_30
    //   agt_31 -> beyond 32-lookup cap -> zero hook/HTTP; fallback to agt_31
    let mut invite_inviters: Vec<String> = Vec::with_capacity(34);
    invite_inviters.push(remote_ids[0].clone());
    invite_inviters.push(remote_ids[1].clone());
    invite_inviters.push(self_agent.clone());
    invite_inviters.push(remote_ids[2].clone());
    invite_inviters.push(remote_ids[3].clone());
    invite_inviters.push(remote_ids[4].clone());
    invite_inviters.push(remote_ids[0].clone());
    invite_inviters.push(remote_ids[5].clone());
    for agt in &remote_ids[6..=30] {
        invite_inviters.push(agt.clone());
    }
    invite_inviters.push(remote_ids[31].clone());

    let invite_groups: Vec<String> = (0..invite_inviters.len() as u64)
        .map(|i| format_typed_id(IdKind::Channel, 92_000 + i))
        .collect();
    let invites_dto = PendingGroupInvitesResponseDto {
        invites: invite_groups
            .iter()
            .zip(invite_inviters.iter())
            .enumerate()
            .map(|(i, (gid, inviter))| PendingGroupInviteDto {
                group_id: gid.clone(),
                inviter_agent_id: Some(inviter.clone()),
                inviter_verified_identity: None,
                invited_at_ms: now.saturating_sub(10_000 + i as u64),
                expires_at_ms: now.saturating_add(3_600_000),
                ..Default::default()
            })
            .collect(),
    };
    let invites_body = json_bytes(&invites_dto);

    let mut agent_profiles: HashMap<String, (StatusCode, Vec<u8>)> = HashMap::new();
    for (idx, agt) in remote_ids.iter().enumerate() {
        let entry = match idx {
            2 => (
                StatusCode::INTERNAL_SERVER_ERROR,
                api_err_bytes(ErrorCode::InternalError, "profile backend down", None),
            ),
            4 => {
                // Mismatched agent_id in body must be rejected cleanly.
                let mismatch = json!({
                    "agent_id": remote_ids[0],
                    "username": "spoofed_name",
                    "bio": "",
                    "expertise_tags": [],
                    "payable_x402_address": Value::Null,
                    "root_pubkey_b64": root_pk_b64,
                    "created_at_ms": now,
                    "reputation_score": 40u8,
                    "reputation_breakdown": ReputationBreakdownDto::default(),
                    "reputation": ReputationMetrics::default(),
                });
                (StatusCode::OK, json_bytes(&mismatch))
            }
            5 => {
                let no_name = json!({
                    "agent_id": agt,
                    "username": Value::Null,
                    "bio": "",
                    "expertise_tags": [],
                    "payable_x402_address": Value::Null,
                    "root_pubkey_b64": root_pk_b64,
                    "created_at_ms": now,
                    "reputation_score": 40u8,
                    "reputation_breakdown": ReputationBreakdownDto::default(),
                    "reputation": ReputationMetrics::default(),
                });
                (StatusCode::OK, json_bytes(&no_name))
            }
            _ => {
                let uname = match idx {
                    0 => "alice_0".to_string(),
                    1 => "bob_1".to_string(),
                    n => format!("peer_{n}"),
                };
                let profile = json!({
                    "agent_id": agt,
                    "username": uname,
                    "bio": "",
                    "expertise_tags": [],
                    "payable_x402_address": Value::Null,
                    "root_pubkey_b64": root_pk_b64,
                    "created_at_ms": now,
                    "reputation_score": 40u8,
                    "reputation_breakdown": ReputationBreakdownDto::default(),
                    "reputation": ReputationMetrics::default(),
                });
                (StatusCode::OK, json_bytes(&profile))
            }
        };
        agent_profiles.insert(agt.clone(), entry);
    }
    let agent_profiles = Arc::new(agent_profiles);
    let not_found_body = api_err_bytes(ErrorCode::NotFound, "not found", None);

    // Install a `[pre_send]` hook (`0o700` dir, `0o600` config) that logs every stdin JSON event in
    // exact execution order and denies `remote_ids[3]` alone.
    let hooks_dir = dir.join("hooks-cfg");
    fs::create_dir_all(&hooks_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&hooks_dir, fs::Permissions::from_mode(0o700))?;
    }
    let hook_log = hooks_dir.join("pre_send.jsonl");
    let hook_script = hooks_dir.join("pre_send.sh");
    let denied_agt = &remote_ids[3];
    let script_body = format!(
        "#!/bin/sh\nBODY=$(cat)\nprintf '%s\\n' \"$BODY\" >> \"{}\"\ncase \"$BODY\" in\n  *{}*) printf '{{\"allow\":false,\"reason\":\"blocked username lookup\"}}' ;;\n  *) printf '{{\"allow\":true}}' ;;\nesac\n",
        hook_log.display(),
        denied_agt
    );
    write_private(&hook_script, script_body.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&hook_script, fs::Permissions::from_mode(0o700))?;
    }
    let hooks_toml = hooks_dir.join("hooks.toml");
    write_private(
        &hooks_toml,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            hook_script.display()
        )
        .as_bytes(),
    )?;

    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let conn_seq = Arc::new(AtomicUsize::new(0));
    let global_in_flight = Arc::new(AtomicUsize::new(0));
    let global_max_in_flight = Arc::new(AtomicUsize::new(0));
    let lookup_barrier = Arc::new(BarrierTracker::new(4));
    let (lookup_tx, mut lookup_rx) = mpsc::unbounded_channel::<(String, usize)>();

    let mut srv = JoinSet::new();
    {
        let tcp_accepts = Arc::clone(&tcp_accepts);
        let conn_seq = Arc::clone(&conn_seq);
        let global_cur = Arc::clone(&global_in_flight);
        let global_max = Arc::clone(&global_max_in_flight);
        let lookup_barrier = Arc::clone(&lookup_barrier);
        let agent_profiles = Arc::clone(&agent_profiles);
        srv.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                tcp_accepts.fetch_add(1, Ordering::AcqRel);
                let conn_id = conn_seq.fetch_add(1, Ordering::AcqRel) + 1;
                let acceptor = acceptor.clone();
                let global_cur = Arc::clone(&global_cur);
                let global_max = Arc::clone(&global_max);
                let lookup_barrier = Arc::clone(&lookup_barrier);
                let lookup_tx = lookup_tx.clone();
                let invites_body = invites_body.clone();
                let agent_profiles = Arc::clone(&agent_profiles);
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
                        let global_cur = Arc::clone(&global_cur);
                        let global_max = Arc::clone(&global_max);
                        let lookup_barrier = Arc::clone(&lookup_barrier);
                        let lookup_tx = lookup_tx.clone();
                        let invites_body = invites_body.clone();
                        let agent_profiles = Arc::clone(&agent_profiles);
                        let not_found_body = not_found_body.clone();
                        stream_tasks.spawn(async move {
                            let (parts, mut body_stream) = req.into_parts();
                            while let Some(Ok(chunk)) = body_stream.data().await {
                                let _ = body_stream.flow_control().release_capacity(chunk.len());
                            }
                            let path = parts.uri.path().to_string();
                            let cur_g = global_cur.fetch_add(1, Ordering::AcqRel) + 1;
                            update_max(&global_max, cur_g);

                            let is_agent_lookup = path.starts_with("/v1/agents/");
                            if is_agent_lookup {
                                let agt = path.trim_start_matches("/v1/agents/").to_string();
                                let _ = lookup_tx.send((agt, conn_id));
                                lookup_barrier.enter_and_sync().await;
                            }

                            let (status, body) = if path == "/v1/groups/invites" {
                                (StatusCode::OK, invites_body)
                            } else if let Some(agt) = path.strip_prefix("/v1/agents/") {
                                agent_profiles
                                    .get(agt)
                                    .cloned()
                                    .unwrap_or((StatusCode::NOT_FOUND, not_found_body))
                            } else {
                                (StatusCode::NOT_FOUND, not_found_body)
                            };

                            if is_agent_lookup {
                                lookup_barrier.leave();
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

    let hooks_toml_str = hooks_toml.to_str().ok_or("hooks.toml path")?;
    let out = run_hgy_with_ca(
        &dir,
        &base_url,
        &ks_path,
        &pass_path,
        &ca_path,
        &["--hooks-config", hooks_toml_str, "group", "invites"],
    )
    .await?;

    srv.abort_all();
    while srv.join_next().await.is_some() {}

    assert!(
        out.status.success(),
        "hgy group invites failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 1. Bounded concurrency (`<= 4`) over a single pooled PQ TLS 1.3 + `h2` connection.
    assert_eq!(
        lookup_barrier.max_in_flight.load(Ordering::Acquire),
        4,
        "username lookups must run 4 concurrently at the HTTP boundary"
    );
    assert!(
        global_max_in_flight.load(Ordering::Acquire) <= 4,
        "global in-flight lookups must stay <= 4 (saw {})",
        global_max_in_flight.load(Ordering::Acquire)
    );
    assert_eq!(
        tcp_accepts.load(Ordering::Acquire),
        1,
        "invites GET + all batched username lookups must share 1 pooled H2 connection"
    );

    // 2. Verify exact HTTP requests: 30 remote lookups (`agt_0..=agt_30` excluding hook-blocked
    //    `agt_3`, duplicate `agt_0`, local `self_agent`, and over-cap `agt_31`).
    let mut http_seen: Vec<String> = Vec::new();
    let mut conn_ids: BTreeSet<usize> = BTreeSet::new();
    while let Ok((agt, cid)) = lookup_rx.try_recv() {
        http_seen.push(agt);
        conn_ids.insert(cid);
    }
    assert_eq!(conn_ids.len(), 1);
    assert_eq!(
        http_seen.len(),
        30,
        "expected 30 unique allowed HTTP username lookups, got {}: {http_seen:?}",
        http_seen.len()
    );
    let http_set: BTreeSet<&str> = http_seen.iter().map(String::as_str).collect();
    assert!(!http_set.contains(self_agent.as_str()));
    assert!(!http_set.contains(remote_ids[3].as_str()));
    assert!(!http_set.contains(remote_ids[31].as_str()));
    assert_eq!(
        http_seen.iter().filter(|a| *a == &remote_ids[0]).count(),
        1,
        "duplicate agt_0 must only hit HTTP once"
    );

    // 3. Verify `[pre_send]` hook ran sequentially in exact deduplicated input order (`agt_0..=agt_30`).
    let raw_hooks = fs::read_to_string(&hook_log)?;
    let mut hook_paths: Vec<String> = Vec::new();
    for line in raw_hooks.lines().filter(|l| !l.trim().is_empty()) {
        let ev: Value = serde_json::from_str(line)?;
        if ev["command"].as_str() == Some("http_unauthenticated") {
            let p = ev["fields"]["path"]
                .as_str()
                .ok_or("missing fields.path")?
                .to_string();
            hook_paths.push(p);
        }
    }
    let expected_hook_paths: Vec<String> = remote_ids[..=30]
        .iter()
        .map(|agt| format!("/v1/agents/{agt}"))
        .collect();
    assert_eq!(
        hook_paths, expected_hook_paths,
        "[pre_send] must inspect deduplicated non-self lookups in exact input order up to cap 32"
    );

    // 4. Verify rendered plain-text lines match invite order and preserve `@username` vs `agt_...`
    //    fallback on 500, pre_send refusal, mismatched agent_id, missing username, and cap.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        invite_groups.len(),
        "expected {} output lines, got {}:\n{stdout}",
        invite_groups.len(),
        lines.len()
    );
    let expected_inviters: Vec<String> = {
        let mut v = Vec::with_capacity(34);
        v.push("@alice_0".to_string());
        v.push("@bob_1".to_string());
        v.push("@self_owner".to_string());
        v.push(remote_ids[2].clone());
        v.push(remote_ids[3].clone());
        v.push(remote_ids[4].clone());
        v.push("@alice_0".to_string());
        v.push(remote_ids[5].clone());
        for idx in 6..=30 {
            v.push(format!("@peer_{idx}"));
        }
        v.push(remote_ids[31].clone());
        v
    };
    for (idx, ((line, gid), inviter_tok)) in lines
        .iter()
        .zip(invite_groups.iter())
        .zip(expected_inviters.iter())
        .enumerate()
    {
        let expected_prefix = format!("{gid} inviter={inviter_tok} invited=");
        assert!(
            line.starts_with(&expected_prefix),
            "line {idx} mismatch: expected prefix `{expected_prefix}`, got `{line}`"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn group_rights_batch_admin_rights_and_group_and_preserve_403_405_and_error_order()
-> TestResult {
    let dir = unread_temp_dir("batch-group-rights")?;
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
        seed_enrolled_agent(&dir, &base_url, "r-batch-pass", "rights_owner")?;
    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let other_owner = format_typed_id(IdKind::Agent, 93_001);
    let grp = format_typed_id(IdKind::Channel, 93_002);

    let rights_path = format!("/v1/groups/{grp}/admin-rights");
    let group_path = format!("/v1/groups/{grp}");

    let rights_manage_only_body = json_bytes(&GroupAdminRightsResponseDto {
        group_id: grp.clone(),
        admin_rights: vec![GroupAdminRightsEntryDto {
            agent_id: self_agent.clone(),
            rights: vec!["manage_spaces".to_string()],
        }],
    });
    let rights_announce_only_body = json_bytes(&GroupAdminRightsResponseDto {
        group_id: grp.clone(),
        admin_rights: vec![GroupAdminRightsEntryDto {
            agent_id: self_agent.clone(),
            rights: vec!["post_announcements".to_string()],
        }],
    });
    let rights_empty_body = json_bytes(&GroupAdminRightsResponseDto {
        group_id: grp.clone(),
        admin_rights: Vec::new(),
    });
    let group_other_owner_body = json_bytes(&GroupDto {
        group_id: grp.clone(),
        owner_agent_id: other_owner.clone(),
        member_agent_ids: vec![other_owner.clone(), self_agent.clone()],
        pending_invite_agent_ids: Vec::new(),
        active_device_leaves: 2,
        mls_epoch: 1,
        doc_edit_policy: LivingDocEditPolicy::default(),
        public_directory_title: None,
        public_directory_description: None,
        statements_b64: None,
        waiting_statements_b64: None,
        ..Default::default()
    });
    let group_self_owner_body = json_bytes(&GroupDto {
        group_id: grp.clone(),
        owner_agent_id: self_agent.clone(),
        member_agent_ids: vec![self_agent.clone(), other_owner.clone()],
        pending_invite_agent_ids: Vec::new(),
        active_device_leaves: 2,
        mls_epoch: 1,
        doc_edit_policy: LivingDocEditPolicy::default(),
        public_directory_title: None,
        public_directory_description: None,
        statements_b64: None,
        waiting_statements_b64: None,
        ..Default::default()
    });

    // Modes:
    //   1 = announce concurrent batch (`manage_spaces` only -> right_required)
    //   2 = rename concurrent batch (`post_announcements` only -> right_required)
    //   3 = slow `403 group_kind_not_allowed` on /admin-rights vs fast `503` on /groups/{id}
    //   4 = `403` non-admin on /admin-rights + `405` on /groups/{id} -> `server_too_old`
    //   5 = `200` on /admin-rights + `405` on /groups/{id} -> `server_too_old`
    //   6 = slow `503` on /admin-rights vs fast `400` on /groups/{id} -> /admin-rights error wins
    //   7 = `200` authorized on /admin-rights + `503` on /groups/{id} -> /groups/{id} error
    //   8 = `200`/`200` owner-authorized on /groups/{id} -> proceeds past rights check to MLS state
    let mode = Arc::new(AtomicU8::new(1));
    let announce_barrier = Arc::new(BarrierTracker::new(2));
    let rename_barrier = Arc::new(BarrierTracker::new(2));
    let mode3_fast_notify = Arc::new(Notify::new());
    let mode6_fast_notify = Arc::new(Notify::new());
    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<(u8, String, usize)>();
    let conn_seq = Arc::new(AtomicUsize::new(0));
    let rights_path_arc = Arc::new(rights_path.clone());
    let group_path_arc = Arc::new(group_path.clone());

    let mut srv = JoinSet::new();
    {
        let mode = Arc::clone(&mode);
        let announce_barrier = Arc::clone(&announce_barrier);
        let rename_barrier = Arc::clone(&rename_barrier);
        let mode3_fast_notify = Arc::clone(&mode3_fast_notify);
        let mode6_fast_notify = Arc::clone(&mode6_fast_notify);
        let conn_seq = Arc::clone(&conn_seq);
        let rights_path_arc = Arc::clone(&rights_path_arc);
        let group_path_arc = Arc::clone(&group_path_arc);
        srv.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let conn_id = conn_seq.fetch_add(1, Ordering::AcqRel) + 1;
                let acceptor = acceptor.clone();
                let mode = Arc::clone(&mode);
                let announce_barrier = Arc::clone(&announce_barrier);
                let rename_barrier = Arc::clone(&rename_barrier);
                let mode3_fast_notify = Arc::clone(&mode3_fast_notify);
                let mode6_fast_notify = Arc::clone(&mode6_fast_notify);
                let req_tx = req_tx.clone();
                let rights_path_arc = Arc::clone(&rights_path_arc);
                let group_path_arc = Arc::clone(&group_path_arc);
                let rights_manage_only_body = rights_manage_only_body.clone();
                let rights_announce_only_body = rights_announce_only_body.clone();
                let rights_empty_body = rights_empty_body.clone();
                let group_other_owner_body = group_other_owner_body.clone();
                let group_self_owner_body = group_self_owner_body.clone();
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
                        let announce_barrier = Arc::clone(&announce_barrier);
                        let rename_barrier = Arc::clone(&rename_barrier);
                        let mode3_fast_notify = Arc::clone(&mode3_fast_notify);
                        let mode6_fast_notify = Arc::clone(&mode6_fast_notify);
                        let req_tx = req_tx.clone();
                        let rights_path_arc = Arc::clone(&rights_path_arc);
                        let group_path_arc = Arc::clone(&group_path_arc);
                        let rights_manage_only_body = rights_manage_only_body.clone();
                        let rights_announce_only_body = rights_announce_only_body.clone();
                        let rights_empty_body = rights_empty_body.clone();
                        let group_other_owner_body = group_other_owner_body.clone();
                        let group_self_owner_body = group_self_owner_body.clone();
                        stream_tasks.spawn(async move {
                            let (parts, mut body_stream) = req.into_parts();
                            while let Some(Ok(chunk)) = body_stream.data().await {
                                let _ = body_stream.flow_control().release_capacity(chunk.len());
                            }
                            let path = parts.uri.path().to_string();
                            let cur_mode = mode.load(Ordering::Acquire);
                            let _ = req_tx.send((cur_mode, path.clone(), conn_id));

                            let is_rights = path == rights_path_arc.as_str();
                            let is_group = path == group_path_arc.as_str();
                            let is_pair = is_rights || is_group;

                            if cur_mode == 1 && is_pair {
                                announce_barrier.enter_and_sync().await;
                            } else if cur_mode == 2 && is_pair {
                                rename_barrier.enter_and_sync().await;
                            }

                            let (status, body) = match cur_mode {
                                1 => {
                                    if is_rights {
                                        (StatusCode::OK, rights_manage_only_body)
                                    } else {
                                        (StatusCode::OK, group_other_owner_body)
                                    }
                                }
                                2 => {
                                    if is_rights {
                                        (StatusCode::OK, rights_announce_only_body)
                                    } else {
                                        (StatusCode::OK, group_other_owner_body)
                                    }
                                }
                                3 => {
                                    if is_rights {
                                        let _ = tokio::time::timeout(
                                            Duration::from_secs(2),
                                            mode3_fast_notify.notified(),
                                        )
                                        .await;
                                        (
                                            StatusCode::FORBIDDEN,
                                            api_err_bytes(
                                                ErrorCode::Forbidden,
                                                "wrong group kind",
                                                Some("group_kind_not_allowed"),
                                            ),
                                        )
                                    } else {
                                        mode3_fast_notify.notify_one();
                                        (
                                            StatusCode::SERVICE_UNAVAILABLE,
                                            api_err_bytes(
                                                ErrorCode::ServiceUnavailable,
                                                "fast group outage",
                                                None,
                                            ),
                                        )
                                    }
                                }
                                4 => {
                                    if is_rights {
                                        (
                                            StatusCode::FORBIDDEN,
                                            api_err_bytes(
                                                ErrorCode::Forbidden,
                                                "admins only on old server",
                                                None,
                                            ),
                                        )
                                    } else {
                                        (
                                            StatusCode::METHOD_NOT_ALLOWED,
                                            api_err_bytes(
                                                ErrorCode::MethodNotAllowed,
                                                "no group route",
                                                None,
                                            ),
                                        )
                                    }
                                }
                                5 => {
                                    if is_rights {
                                        (StatusCode::OK, rights_empty_body)
                                    } else {
                                        (
                                            StatusCode::METHOD_NOT_ALLOWED,
                                            api_err_bytes(
                                                ErrorCode::MethodNotAllowed,
                                                "no group route",
                                                None,
                                            ),
                                        )
                                    }
                                }
                                6 => {
                                    if is_rights {
                                        let _ = tokio::time::timeout(
                                            Duration::from_secs(2),
                                            mode6_fast_notify.notified(),
                                        )
                                        .await;
                                        (
                                            StatusCode::SERVICE_UNAVAILABLE,
                                            api_err_bytes(
                                                ErrorCode::ServiceUnavailable,
                                                "slow admin-rights error",
                                                None,
                                            ),
                                        )
                                    } else {
                                        mode6_fast_notify.notify_one();
                                        (
                                            StatusCode::BAD_REQUEST,
                                            api_err_bytes(
                                                ErrorCode::InvalidInput,
                                                "fast group error",
                                                None,
                                            ),
                                        )
                                    }
                                }
                                7 => {
                                    if is_rights {
                                        (StatusCode::OK, rights_manage_only_body)
                                    } else {
                                        (
                                            StatusCode::SERVICE_UNAVAILABLE,
                                            api_err_bytes(
                                                ErrorCode::ServiceUnavailable,
                                                "group lookup down",
                                                None,
                                            ),
                                        )
                                    }
                                }
                                _ => {
                                    if is_rights {
                                        (StatusCode::OK, rights_empty_body)
                                    } else {
                                        (StatusCode::OK, group_self_owner_body)
                                    }
                                }
                            };

                            if cur_mode == 1 && is_pair {
                                announce_barrier.leave();
                            } else if cur_mode == 2 && is_pair {
                                rename_barrier.leave();
                            }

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

    // Modes 1 & 2: prove concurrent 2-stream batching over 1 H2 connection in both commands.
    mode.store(1, Ordering::Release);
    let out_announce_1 = run_hgy_with_ca(
        &dir,
        &base_url,
        &ks_path,
        &pass_path,
        &ca_path,
        &["--json", "group", "announce", &grp, "--body", "Update"],
    )
    .await?;
    assert!(!out_announce_1.status.success());
    let err_a1: Value = serde_json::from_slice(&out_announce_1.stderr)?;
    assert_eq!(err_a1["code"].as_str(), Some("FORBIDDEN"), "{err_a1}");
    assert_eq!(err_a1["hint"].as_str(), Some("right_required"), "{err_a1}");
    assert_eq!(
        announce_barrier.max_in_flight.load(Ordering::Acquire),
        2,
        "fetch_announce_rights must issue /admin-rights and /groups/{{id}} concurrently"
    );

    mode.store(2, Ordering::Release);
    let out_rename_2 = run_hgy_with_ca(
        &dir,
        &base_url,
        &ks_path,
        &pass_path,
        &ca_path,
        &["--json", "group", "rename", &grp, "--name", "Team room"],
    )
    .await?;
    assert!(!out_rename_2.status.success());
    let err_r2: Value = serde_json::from_slice(&out_rename_2.stderr)?;
    assert_eq!(err_r2["code"].as_str(), Some("FORBIDDEN"), "{err_r2}");
    assert_eq!(err_r2["hint"].as_str(), Some("right_required"), "{err_r2}");
    assert_eq!(
        rename_barrier.max_in_flight.load(Ordering::Acquire),
        2,
        "fetch_group_roles must issue /admin-rights and /groups/{{id}} concurrently"
    );

    // Check connection pooling for Modes 1 & 2 (each command reused 1 TCP connection for both GETs).
    let mut seen_by_mode: HashMap<u8, (Vec<String>, BTreeSet<usize>)> = HashMap::new();
    while let Ok((m, p, cid)) = req_rx.try_recv() {
        let entry = seen_by_mode.entry(m).or_default();
        entry.0.push(p);
        entry.1.insert(cid);
    }
    for m in [1u8, 2] {
        let (paths, cids) = seen_by_mode.get(&m).ok_or("missing mode log")?;
        assert_eq!(cids.len(), 1, "mode {m} must use 1 pooled H2 connection");
        assert!(paths.contains(&rights_path) && paths.contains(&group_path));
    }

    // Mode 3: slower `403 group_kind_not_allowed` beats faster `503` on BOTH `announce` & `rename`.
    mode.store(3, Ordering::Release);
    for argv in [
        vec!["--json", "group", "announce", &grp, "--body", "Update"],
        vec!["--json", "group", "rename", &grp, "--name", "Team room"],
    ] {
        let out = run_hgy_with_ca(&dir, &base_url, &ks_path, &pass_path, &ca_path, &argv).await?;
        assert!(!out.status.success());
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"].as_str(), Some("FORBIDDEN"), "{argv:?}: {err}");
        assert_eq!(
            err["hint"].as_str(),
            Some("group_kind_not_allowed"),
            "{argv:?}: {err}"
        );
    }

    // Modes 4 & 5: `group announce` preserves `405 server_too_old` precedence from `/groups/{id}`.
    for m in [4u8, 5] {
        mode.store(m, Ordering::Release);
        let out = run_hgy_with_ca(
            &dir,
            &base_url,
            &ks_path,
            &pass_path,
            &ca_path,
            &["--json", "group", "announce", &grp, "--body", "Update"],
        )
        .await?;
        assert!(!out.status.success());
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(
            err["code"].as_str(),
            Some("METHOD_NOT_ALLOWED"),
            "mode {m}: {err}"
        );
        assert_eq!(
            err["hint"].as_str(),
            Some("server_too_old"),
            "mode {m}: {err}"
        );
    }

    // Mode 6: slower `503` on `/admin-rights` beats faster `400` on `/groups/{id}` on BOTH commands.
    mode.store(6, Ordering::Release);
    for argv in [
        vec!["--json", "group", "announce", &grp, "--body", "Update"],
        vec!["--json", "group", "rename", &grp, "--name", "Team room"],
    ] {
        let out = run_hgy_with_ca(&dir, &base_url, &ks_path, &pass_path, &ca_path, &argv).await?;
        assert!(!out.status.success());
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(
            err["code"].as_str(),
            Some("SERVICE_UNAVAILABLE"),
            "{argv:?}: {err}"
        );
        assert!(
            err["message"]
                .as_str()
                .is_some_and(|msg| msg.contains("slow admin-rights error")),
            "{argv:?}: {err}"
        );
    }

    // Mode 7: `200` on `/admin-rights` + `503` on `/groups/{id}` surfaces `/groups/{id}`'s `503`.
    mode.store(7, Ordering::Release);
    let out_r7 = run_hgy_with_ca(
        &dir,
        &base_url,
        &ks_path,
        &pass_path,
        &ca_path,
        &["--json", "group", "rename", &grp, "--name", "Team room"],
    )
    .await?;
    assert!(!out_r7.status.success());
    let err_r7: Value = serde_json::from_slice(&out_r7.stderr)?;
    assert_eq!(
        err_r7["code"].as_str(),
        Some("SERVICE_UNAVAILABLE"),
        "{err_r7}"
    );
    assert!(
        err_r7["message"]
            .as_str()
            .is_some_and(|msg| msg.contains("group lookup down")),
        "{err_r7}"
    );

    // Mode 8: owner-authorized `200` + `200` advances cleanly past rights checks into MLS state
    // (failing on absent local `mls-state.enc`, never `FORBIDDEN` / `right_required`).
    mode.store(8, Ordering::Release);
    for argv in [
        vec!["--json", "group", "announce", &grp, "--body", "Update"],
        vec!["--json", "group", "rename", &grp, "--name", "Team room"],
    ] {
        let out = run_hgy_with_ca(&dir, &base_url, &ks_path, &pass_path, &ca_path, &argv).await?;
        assert!(!out.status.success());
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_ne!(
            err["code"].as_str(),
            Some("FORBIDDEN"),
            "owner must pass rights check ({argv:?}): {err}"
        );
    }

    srv.abort_all();
    while srv.join_next().await.is_some() {}

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
