//! Regression test for 0111-S1 M3: an undecodable `201 Created` response with a valid
//! `X-Request-Id` keeps pre-F14 `server_http_status = None` / `delivery_uncertain = true`
//! semantics while surfacing `X-Request-Id`, so:
//! 1. `hgy dm schedule --idempotency-key` retains its saved signed request and replays the EXACT
//!    same signed bytes on retry instead of regenerating a conflicting request.
//! 2. `hgy accept` still enters ambiguous-write recovery (readback) instead of skipping recovery.

use crate::common::https_test_server::{
    proxy_temp_dir, seed_enrolled_keystore_with_session, write_private_file,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::{ExpectedMlsDeviceIdentity, MlsAgentClient, RootIdentity};
use bba_proto::{
    AgentDeviceKeysDto, ApiErrorBody, DmListResponseDto, DmStatus, DmViewDto, ErrorCode, IdKind,
    PublicDeviceKeyDto, ScheduledDmViewDto, b64_encode, format_typed_id,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SCHEDULE_REQ_ID: &str = "req_01hq3k5m7n9m3";
const ACCEPT_REQ_ID: &str = "req_01hq3k5m7n9m4";

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[tokio::test]
async fn unreadable_201_retains_scheduled_dm_replay_and_ambiguous_write_readback_with_request_id()
-> TestResult {
    let dir = proxy_temp_dir("m3-unreadable-201")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let mls_path = home.join("mls-state.enc");
    let pass = "m3-unreadable-201-pass";
    let pass_file = dir.join("pass.txt");
    write_private_file(&pass_file, pass.as_bytes())?;

    let alice_raw = 91_001u64;
    let alice_dev_raw = 91_101u64;
    let bob_raw = 91_002u64;
    let bob_dev_raw = 91_102u64;
    let dm_raw = 91_201u64;
    let chn_raw = 91_301u64;
    let evt_sched_raw = 91_401u64;

    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_dev_id = format_typed_id(IdKind::Device, alice_dev_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let dm_id = format_typed_id(IdKind::Dm, dm_raw);
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);
    let evt_sched_id = format_typed_id(IdKind::Event, evt_sched_raw);

    let mut alice_ks = LocalKeystoreState::generate("alice-m3-dev")?;
    alice_ks.agent_id = Some(alice_id.clone());
    alice_ks.device_id = Some(alice_dev_id.clone());
    let alice_signer = alice_ks.device_signer()?;

    let bob_ks = LocalKeystoreState::generate("bob-m3-dev")?;
    let bob_root_pk = bob_ks.root_identity()?.public_key_bytes().to_vec();
    let bob_dev_pk = bob_ks.device_signer()?.public_key_bytes().to_vec();
    let bob_keys = AgentDeviceKeysDto {
        agent_id: bob_id.clone(),
        root_pubkey_b64: b64_encode(&bob_root_pk),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: bob_dev_id.clone(),
            signing_pubkey_b64: b64_encode(&bob_dev_pk),
            hpke_suite: bob_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&bob_ks.device.hpke_public_key),
        }],
        revoked_devices: Vec::new(),
    };

    let bob_mls_signer = RootIdentity::generate()?;
    let bob_mls_pk = bob_mls_signer.public_key_bytes().to_vec();
    let mut alice_mls = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
    let bob_mls = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_mls_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_grp = alice_mls.create_group_for_ds()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_mls_pk,
    };
    let _ = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_grp,
        &[(bob_kp.as_slice(), &bob_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let cur_epoch = alice_grp.epoch().as_u64();
    let gid = alice_grp.group_id().as_slice().to_vec();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let now_ms = now_unix_ms();
    alice_ks.bind_trusted_origin(&base_url, true)?;
    alice_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "b".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &alice_ks)?;

    let lock = acquire_mls_state_lock(&mls_path)?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        pass.as_bytes(),
        &alice_id,
        &alice_dev_id,
        &base_url,
        &alice_signer,
        now_ms,
        &lock,
    )?;
    loaded.state.key_packages_uploaded = true;
    let mut gmap = BTreeMap::new();
    gmap.insert(chn_id.clone(), gid);
    loaded.persist_groups_with_client_locked(&alice_mls, &gmap, pass.as_bytes(), now_ms, &lock)?;
    drop(lock);

    let deliver_at_ms = ((now_ms / 1_000) * 1_000) + 180_000;
    let (bodies_tx, mut bodies_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let accept_readback_hits = Arc::new(AtomicUsize::new(0));

    let post_id = format_typed_id(IdKind::Post, 91_501);
    let reply_id = format_typed_id(IdKind::Reply, 91_502);

    let dm_list_body = serde_json::to_vec(&DmListResponseDto {
        dms: vec![DmViewDto {
            dm_id: dm_id.clone(),
            initiator_agent_id: alice_id.clone(),
            recipient_agent_id: bob_id.clone(),
            status: DmStatus::Active,
            group_id: Some(chn_id.clone()),
            paid_ask_cents: None,
            paid_ask_asset: None,
            accepted_pay_to: None,
            payment_deadline_ms: None,
            payment_tx_hash: None,
            refund_tx_hash: None,
            auto_delete_ttl_ms: None,
            cipher_suite: None,
            encapsulated_key_b64: None,
            ciphertext_b64: None,
            device_seals: Vec::new(),
            created_at_ms: now_ms.saturating_sub(10_000),
            updated_at_ms: now_ms,
            expires_at_ms: now_ms + 86_400_000,
            receipt_only: false,
            terminal_receipt_reason: None,
            receipt_sha384_hex: None,
            reply_by_ms: None,
            reply_state: None,
            reply_price_cents: None,
            silent: false,
            initiator_verified_identity: None,
        }],
        next_cursor: None,
    })?;
    let sched_ok_body = serde_json::to_vec(&ScheduledDmViewDto {
        scheduled_id: evt_sched_id.clone(),
        dm_id: dm_id.clone(),
        mls_epoch: cur_epoch,
        silent: false,
        expires_in_ms: None,
        effective_expires_in_ms: None,
        delete_after_read_ms: None,
        deliver_at_ms,
        created_at_ms: now_ms,
    })?;
    let bob_keys_body = serde_json::to_vec(&bob_keys)?;

    let mut tasks = JoinSet::new();
    let srv_dm_id = dm_id.clone();
    let srv_chn_id = chn_id.clone();
    let srv_bob_id = bob_id.clone();
    let srv_post_id = post_id.clone();
    let srv_readbacks = Arc::clone(&accept_readback_hits);
    tasks.spawn(async move {
        let sched_hits = Arc::new(AtomicUsize::new(0));
        let mut conn_tasks = JoinSet::new();
        while let Ok((mut sock, _)) = listener.accept().await {
            let dm_id = srv_dm_id.clone();
            let chn_id = srv_chn_id.clone();
            let bob_id = srv_bob_id.clone();
            let post_id = srv_post_id.clone();
            let dm_list_body = dm_list_body.clone();
            let sched_ok_body = sched_ok_body.clone();
            let bob_keys_body = bob_keys_body.clone();
            let bodies_tx = bodies_tx.clone();
            let hits = Arc::clone(&sched_hits);
            let readbacks = Arc::clone(&srv_readbacks);
            conn_tasks.spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut chunk = [0u8; 4096];
                let head_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let Ok(n) = sock.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                };
                let (method, path, cl) = {
                    let head_str = String::from_utf8_lossy(&buf[..head_end]);
                    let first = head_str.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let target = parts.next().unwrap_or("");
                    let path = target.split('?').next().unwrap_or(target).to_string();

                    let mut cl = 0usize;
                    for line in head_str.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            cl = v.trim().parse().unwrap_or(0);
                        }
                    }
                    (method, path, cl)
                };
                while buf.len() < head_end + cl {
                    let Ok(n) = sock.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let req_body = buf[head_end..buf.len().min(head_end + cl)].to_vec();

                let (status, ct, body, rid) = if method == "GET" && path == "/v1/dms" {
                    ("200 OK", "application/json", dm_list_body, None)
                } else if method == "GET" && path == format!("/v1/agents/{bob_id}/keys") {
                    ("200 OK", "application/json", bob_keys_body, None)
                } else if method == "GET"
                    && (path == "/v1/mls/welcomes"
                        || path == format!("/v1/groups/{chn_id}/mls/commits"))
                {
                    ("200 OK", "application/json", b"[]".to_vec(), None)
                } else if method == "POST" && path == format!("/v1/dms/{dm_id}/scheduled") {
                    let _ = bodies_tx.send(req_body);
                    let n = hits.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        // First call: server commits (201 Created) but response body is truncated/unreadable.
                        (
                            "201 Created",
                            "application/json",
                            b"{\"scheduled_id\":\"truncated".to_vec(),
                            Some(SCHEDULE_REQ_ID),
                        )
                    } else {
                        // Retry: server returns clean idempotent replay of the committed 201.
                        (
                            "201 Created",
                            "application/json",
                            sched_ok_body,
                            Some(SCHEDULE_REQ_ID),
                        )
                    }
                } else if method == "POST" && path == format!("/v1/posts/{post_id}/accept") {
                    (
                        "200 OK",
                        "application/json",
                        b"{\"post_id\":\"truncated".to_vec(),
                        Some(ACCEPT_REQ_ID),
                    )
                } else if method == "GET" && path == format!("/v1/posts/{post_id}") {
                    readbacks.fetch_add(1, Ordering::SeqCst);
                    let err = ApiErrorBody::new(ErrorCode::ServiceUnavailable, "readback down");
                    (
                        "503 Service Unavailable",
                        "application/json",
                        serde_json::to_vec(&err).unwrap_or_default(),
                        None,
                    )
                } else {
                    let err = ApiErrorBody::new(ErrorCode::NotFound, "unexpected path");
                    (
                        "404 Not Found",
                        "application/json",
                        serde_json::to_vec(&err).unwrap_or_default(),
                        None,
                    )
                };

                let mut resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                if let Some(id) = rid {
                    resp.push_str(&format!("X-Request-Id: {id}\r\n"));
                }
                resp.push_str("\r\n");
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.flush().await;
            });
        }
        conn_tasks.abort_all();
        while conn_tasks.join_next().await.is_some() {}
    });

    // 1. First `hgy dm schedule` receives unreadable `201 Created` with valid `X-Request-Id`.
    //    It MUST fail with `request_id` surfaced AND retain the saved signed request in MLS state.
    let deliver_str = deliver_at_ms.to_string();
    let run_sched = || async {
        Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("PATH", "/usr/bin:/bin")
            .env("HGY_SERVER", &base_url)
            .env("HGY_KEYSTORE", &ks_path)
            .env("HGY_MLS_STATE", &mls_path)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .args([
                "--json",
                "dm",
                "schedule",
                &dm_id,
                "--deliver-at",
                &deliver_str,
                "--body",
                "exact replay body",
                "--idempotency-key",
                "m3-idem-key-1",
            ])
            .output()
            .await
    };

    let first = run_sched().await?;
    assert_eq!(
        first.status.code(),
        Some(1),
        "unreadable 201 must exit 1; stderr={}",
        String::from_utf8_lossy(&first.stderr)
    );
    let first_json: Value = serde_json::from_str(String::from_utf8_lossy(&first.stderr).trim())?;
    assert_eq!(
        first_json["request_id"].as_str(),
        Some(SCHEDULE_REQ_ID),
        "unreadable 201 must still attach X-Request-Id: {first_json}"
    );

    // 2. Retrying the exact same `hgy dm schedule --idempotency-key` MUST replay byte-for-byte
    //    identical signed request bytes (same nonce/signature/ciphertext) and succeed.
    let retry = run_sched().await?;
    assert!(
        retry.status.success(),
        "idempotent replay after unreadable 201 must succeed: {}",
        String::from_utf8_lossy(&retry.stderr)
    );
    let mut recorded = Vec::new();
    while let Ok(b) = bodies_rx.try_recv() {
        recorded.push(b);
    }
    assert_eq!(recorded.len(), 2, "expected initial POST + exact replay");
    assert_eq!(
        recorded[0], recorded[1],
        "retry after unreadable 201 MUST replay byte-for-byte identical signed request bytes"
    );

    // 3. `hgy accept` receiving an unreadable 200 MUST still treat it as an ambiguous write
    //    (issuing the readback GET) AND preserve `X-Request-Id` on the uncertain error.
    let (acc_ks, acc_pass, _) = seed_enrolled_keystore_with_session(
        &dir.join("accept"),
        &base_url,
        "accept-m3-pass",
        &format!("bba_sess_{}", "c".repeat(64)),
    )?;
    let acc_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .env("HGY_SERVER", &base_url)
        .env("HGY_KEYSTORE", &acc_ks)
        .env("HGY_PASSPHRASE_FILE", &acc_pass)
        .args(["--json", "accept", "--post", &post_id, "--reply", &reply_id])
        .output()
        .await?;
    assert_eq!(
        acc_out.status.code(),
        Some(1),
        "unreadable 200 accept must exit 1; stderr={}",
        String::from_utf8_lossy(&acc_out.stderr)
    );
    assert_eq!(
        accept_readback_hits.load(Ordering::SeqCst),
        1,
        "unreadable 200 on accept must still perform ambiguous-write readback"
    );
    let acc_json: Value = serde_json::from_str(String::from_utf8_lossy(&acc_out.stderr).trim())?;
    assert_eq!(
        acc_json["request_id"].as_str(),
        Some(ACCEPT_REQ_ID),
        "ambiguous write error must preserve X-Request-Id: {acc_json}"
    );
    assert!(
        acc_json["hint"]
            .as_str()
            .unwrap_or("")
            .contains("Accept outcome is uncertain"),
        "expected uncertain-write hint after failed readback: {acc_json}"
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
