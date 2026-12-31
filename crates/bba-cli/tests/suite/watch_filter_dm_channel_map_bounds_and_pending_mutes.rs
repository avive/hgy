//! Real `hgy watch --once --lane dm --stdout` tests proving `InboxFilterEngine`'s
//! `dm_channel_to_dm_id` map replaces stale non-muted entries on each successful refresh while
//! retaining currently muted DMs (including resolved pending mutes and verified `dm_prefs`
//! `group_id`s), keeps the previous map intact on failed refreshes, and fails closed
//! (`muted_dm_unresolved`) while a pending mute waits for lookup.

#![cfg(feature = "test-doubles")]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "CLI E2E test assertions"
)]

use crate::common::files::{now_unix_ms, write_mode};
use crate::common::settings_slots::sealed_slot;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
use bba_proto::{
    CipherSuiteId, DmListResponseDto, DmMuteEntry, DmStatus, DmViewDto, IdKind,
    PersonalDmPrefsStateV1, SealedInboxItemDto, b64_encode, format_typed_id,
};
use serde_json::Value;
use std::collections::VecDeque;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hgy-watch-dm-map-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self(fs::canonicalize(&dir)?))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
enum DmsReply {
    Ok(Vec<(String, String)>),
    ServiceUnavailable,
}

fn dm_view(
    self_agent_id: &str,
    peer_id: &str,
    dm_id: &str,
    group_id: &str,
    now_ms: u64,
) -> DmViewDto {
    DmViewDto {
        dm_id: dm_id.to_string(),
        initiator_agent_id: peer_id.to_string(),
        recipient_agent_id: self_agent_id.to_string(),
        status: DmStatus::Active,
        group_id: Some(group_id.to_string()),
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
        expires_at_ms: now_ms + 86_400_000,
        ..DmViewDto::default()
    }
}

fn mls_dm_sse_frame(
    evt_raw: u64,
    msg_raw: u64,
    group_id: &str,
    peer_id: &str,
    self_agent_id: &str,
    now_ms: u64,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let eid = format_typed_id(IdKind::Event, evt_raw);
    let mid = format_typed_id(IdKind::Event, msg_raw);
    let dto = SealedInboxItemDto {
        event_id: eid.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(b"opaque-mls-dm-ciphertext"),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(group_id.to_string()),
        dm_initiator_agent_id: Some(peer_id.to_string()),
        dm_recipient_agent_id: Some(self_agent_id.to_string()),
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: Some(mid),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let json = serde_json::to_string(&dto)?;
    Ok((
        eid.clone(),
        format!("id: {eid}\nevent: inbox\ndata: {json}\n\n"),
    ))
}

fn http_json_response(status: u16, reason: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Hgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\n\
         Hgy-Latest-Version: {HGY_LATEST}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
}

async fn run_watch_scenario(
    label: &str,
    dm_prefs: PersonalDmPrefsStateV1,
    sse_frames: Vec<String>,
    dms_replies: Vec<DmsReply>,
    self_agent_id: &str,
    peer_id: &str,
    now_ms: u64,
) -> Result<(Vec<String>, usize), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new(label)?;
    let home = tmp.path().join("home");
    let hgy_home = tmp.path().join("hgy");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    }
    let pass_file = tmp.path().join("passphrase");
    let pass = b"watch-dm-map-passphrase";
    write_mode(&pass_file, pass, 0o600)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server_url = format!("http://127.0.0.1:{port}");

    let device_id = format_typed_id(IdKind::Device, 55_002);
    let mut ks = LocalKeystoreState::generate("watch-dm-map-dev")?;
    ks.agent_id = Some(self_agent_id.to_string());
    ks.device_id = Some(device_id.clone());
    ks.username = Some("watch_dm_map".to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.bind_trusted_origin(&server_url, true)?;
    ks.set_session(
        &server_url,
        "bba_sess_watch_dm_map".to_string(),
        now_ms + 86_400_000,
    );
    let ks_path = hgy_home.join("keystore.json");
    save_keystore(&ks_path, pass, &ks)?;

    let dm_prefs_plain = serde_json::to_vec(&dm_prefs)?;
    let dm_prefs_view = sealed_slot(
        &ks,
        (self_agent_id, &device_id),
        "dm_prefs",
        1,
        &dm_prefs_plain,
    );
    let dm_prefs_body = Arc::new(serde_json::to_string(&dm_prefs_view)?);
    let sse_body = Arc::new(sse_frames.concat());

    // Single-owner channel actor serving scripted `/v1/dms?view=active&limit=50` responses in
    // exact request order without locks (Rule 21).
    let (dms_req_tx, mut dms_req_rx) = mpsc::channel::<oneshot::Sender<DmsReply>>(64);
    let dms_limit50_count = Arc::new(AtomicUsize::new(0));
    let dms_count_actor = Arc::clone(&dms_limit50_count);
    let mut queue: VecDeque<DmsReply> = dms_replies.into();

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Some(reply_tx) = dms_req_rx.recv().await {
            dms_count_actor.fetch_add(1, Ordering::SeqCst);
            let next = queue.pop_front().unwrap_or(DmsReply::ServiceUnavailable);
            let _ = reply_tx.send(next);
        }
    });

    let self_id_srv = self_agent_id.to_string();
    let peer_id_srv = peer_id.to_string();
    tasks.spawn(async move {
        let mut conn_tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let dm_prefs_conn = Arc::clone(&dm_prefs_body);
                    let sse_conn = Arc::clone(&sse_body);
                    let dms_tx = dms_req_tx.clone();
                    let self_id_conn = self_id_srv.clone();
                    let peer_id_conn = peer_id_srv.clone();
                    conn_tasks.spawn(async move {
                        let mut buf = [0u8; 8192];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first_line = req.lines().next().unwrap_or("");
                        let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                        let resp = if path.starts_with("/v1/events/stream") {
                            format!(
                                "HTTP/1.1 200 OK\r\n\
                                 Content-Type: text/event-stream\r\n\
                                 Hgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\n\
                                 Hgy-Latest-Version: {HGY_LATEST}\r\n\
                                 Content-Length: {}\r\n\
                                 Connection: close\r\n\r\n{sse_conn}",
                                sse_conn.len()
                            )
                        } else if path == "/v1/state/dm_prefs" {
                            http_json_response(200, "OK", &dm_prefs_conn)
                        } else if path == "/v1/state/mutes" {
                            let body = serde_json::json!({
                                "code": "NOT_FOUND",
                                "message": "not found",
                                "retryable": false,
                                "doc_url": "https://hyperground.net/errors/not-found/"
                            })
                            .to_string();
                            http_json_response(404, "Not Found", &body)
                        } else if path.starts_with("/v1/dms?view=active&limit=50") {
                            let (tx, rx) = oneshot::channel();
                            let reply = if dms_tx.send(tx).await.is_ok() {
                                rx.await.unwrap_or(DmsReply::ServiceUnavailable)
                            } else {
                                DmsReply::ServiceUnavailable
                            };
                            match reply {
                                DmsReply::Ok(pairs) => {
                                    let dms: Vec<DmViewDto> = pairs
                                        .into_iter()
                                        .map(|(dm_id, grp_id)| {
                                            dm_view(
                                                &self_id_conn,
                                                &peer_id_conn,
                                                &dm_id,
                                                &grp_id,
                                                now_ms,
                                            )
                                        })
                                        .collect();
                                    let body = serde_json::to_string(&DmListResponseDto {
                                        dms,
                                        next_cursor: None,
                                    })
                                    .unwrap_or_default();
                                    http_json_response(200, "OK", &body)
                                }
                                DmsReply::ServiceUnavailable => {
                                    let body = serde_json::json!({
                                        "code": "SERVICE_UNAVAILABLE",
                                        "message": "temporary outage",
                                        "retryable": true,
                                        "doc_url": "https://hyperground.net/errors/service-unavailable/"
                                    })
                                    .to_string();
                                    http_json_response(503, "Service Unavailable", &body)
                                }
                            }
                        } else if path.starts_with("/v1/dms?view=active&limit=200") {
                            let body = serde_json::to_string(&DmListResponseDto {
                                dms: Vec::new(),
                                next_cursor: None,
                            })
                            .unwrap_or_default();
                            http_json_response(200, "OK", &body)
                        } else if path.starts_with("/v1/agents/me/export") {
                            http_json_response(200, "OK", r#"{"groups":[]}"#)
                        } else {
                            let body = serde_json::json!({
                                "code": "NOT_FOUND",
                                "message": "not found",
                                "retryable": false,
                                "doc_url": "https://hyperground.net/errors/not-found/"
                            })
                            .to_string();
                            http_json_response(404, "Not Found", &body)
                        };
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                    });
                }
            }
        }
        conn_tasks.abort_all();
        while conn_tasks.join_next().await.is_some() {}
    });

    let bin = env!("CARGO_BIN_EXE_hgy");
    let out = tokio::process::Command::new(bin)
        .env_clear()
        .env("HOME", &home)
        .env("HGY_HOME", &hgy_home)
        .env("BBA_TEST_PASSWD_HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--server",
            &server_url,
            "--passphrase-file",
            pass_file.to_str().expect("pass file UTF-8"),
            "watch",
            "--once",
            "--lane",
            "dm",
            "--stdout",
        ])
        .output()
        .await?;

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}

    assert_eq!(
        out.status.code(),
        Some(0),
        "hgy watch --once failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let mut emitted_ids = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed)?;
        if let Some(eid) = val["event_id"].as_str() {
            emitted_ids.push(eid.to_string());
        }
    }
    Ok((emitted_ids, dms_limit50_count.load(Ordering::SeqCst)))
}

#[tokio::test]
async fn watch_filter_replaces_non_muted_dm_channels_on_refresh_and_keeps_map_on_failure()
-> TestResult {
    let now_ms = now_unix_ms();
    let self_id = format_typed_id(IdKind::Agent, 55_001);
    let peer_id = format_typed_id(IdKind::Agent, 55_003);

    let dm_pending = format_typed_id(IdKind::Dm, 55_100);
    let dm_a = format_typed_id(IdKind::Dm, 55_101);
    let grp_a = format_typed_id(IdKind::Channel, 55_201);
    let dm_b = format_typed_id(IdKind::Dm, 55_102);
    let grp_b = format_typed_id(IdKind::Channel, 55_202);
    let dm_c = format_typed_id(IdKind::Dm, 55_103);
    let grp_c = format_typed_id(IdKind::Channel, 55_203);

    let mut dm_prefs = PersonalDmPrefsStateV1::default();
    dm_prefs.muted_dms.insert(
        dm_pending,
        DmMuteEntry {
            muted_at_ms: now_ms,
            expires_at_ms: None,
            group_id: None,
        },
    );

    let (e1, f1) = mls_dm_sse_frame(80_001, 90_001, &grp_a, &peer_id, &self_id, now_ms)?;
    let (e2, f2) = mls_dm_sse_frame(80_002, 90_002, &grp_b, &peer_id, &self_id, now_ms + 1)?;
    let (e3, f3) = mls_dm_sse_frame(80_003, 90_003, &grp_c, &peer_id, &self_id, now_ms + 2)?;
    let (e4, f4) = mls_dm_sse_frame(80_004, 90_004, &grp_a, &peer_id, &self_id, now_ms + 3)?;
    let (e5, f5) = mls_dm_sse_frame(80_005, 90_005, &grp_a, &peer_id, &self_id, now_ms + 4)?;

    // 1. e1 (grp_a): refresh -> [A, B]; dm_thread_mute hits A -> emitted (1 lookup).
    // 2. e2 (grp_b): refresh -> 503 (keeps [A, B]); dm_thread_mute hits cached B -> emitted (1 lookup).
    // 3. e3 (grp_c): refresh -> [C] (evicts A and B); dm_thread_mute hits C -> emitted (1 lookup).
    // 4. e4 (grp_a): refresh -> 503 (keeps [C]); dm_thread_mute misses evicted A, starts a second
    //    lookup -> 503 -> fails closed (`muted_dm_unresolved`), suppressed (2 lookups).
    // 5. e5 (grp_a): refresh -> [A]; dm_thread_mute hits A -> emitted (1 lookup).
    let (emitted, dms_calls) = run_watch_scenario(
        "evict-old-dms",
        dm_prefs,
        vec![f1, f2, f3, f4, f5],
        vec![
            DmsReply::Ok(vec![(dm_a.clone(), grp_a.clone()), (dm_b, grp_b)]),
            DmsReply::ServiceUnavailable,
            DmsReply::Ok(vec![(dm_c, grp_c)]),
            DmsReply::ServiceUnavailable,
            DmsReply::ServiceUnavailable,
            DmsReply::Ok(vec![(dm_a, grp_a)]),
        ],
        &self_id,
        &peer_id,
        now_ms,
    )
    .await?;

    assert_eq!(
        emitted,
        vec![e1, e2, e3, e5],
        "e4 (grp_a after [C] refresh + 503) must fail closed because A was evicted, while e2 (cached B after 503) and e5 must pass; e4={e4}"
    );
    assert_eq!(
        dms_calls, 6,
        "expected 6 /v1/dms lookups (including the extra fail-closed dm_thread_mute lookup after A was evicted)"
    );
    Ok(())
}

#[tokio::test]
async fn watch_filter_pending_mute_fails_closed_activates_and_stays_silent_on_later_503()
-> TestResult {
    let now_ms = now_unix_ms();
    let self_id = format_typed_id(IdKind::Agent, 56_001);
    let peer_id = format_typed_id(IdKind::Agent, 56_003);

    let dm_pending = format_typed_id(IdKind::Dm, 56_100);
    let grp_pending = format_typed_id(IdKind::Channel, 56_200);
    let grp_unmuted = format_typed_id(IdKind::Channel, 56_201);

    let mut dm_prefs = PersonalDmPrefsStateV1::default();
    dm_prefs.muted_dms.insert(
        dm_pending.clone(),
        DmMuteEntry {
            muted_at_ms: now_ms,
            expires_at_ms: None,
            group_id: None,
        },
    );

    let (_e1, f1) = mls_dm_sse_frame(81_001, 91_001, &grp_pending, &peer_id, &self_id, now_ms)?;
    let (_e2, f2) = mls_dm_sse_frame(81_002, 91_002, &grp_pending, &peer_id, &self_id, now_ms + 1)?;
    let (_e3, f3) = mls_dm_sse_frame(81_003, 91_003, &grp_pending, &peer_id, &self_id, now_ms + 2)?;
    let (e4, f4) = mls_dm_sse_frame(81_004, 91_004, &grp_unmuted, &peer_id, &self_id, now_ms + 3)?;

    // 1. e1 (grp_pending): 503 on both refresh and dm_thread_mute -> fails closed (2 lookups).
    // 2. e2 (grp_pending): refresh returns [dm_pending -> grp_pending] -> resolved and muted (1 lookup).
    // 3. e3 (grp_pending): /v1/dms would return 503, but dm_pending is cached -> muted with 0 lookups.
    // 4. e4 (grp_unmuted): /v1/dms would return 503, but no unresolved mutes remain -> emitted with 0 lookups.
    let (emitted, dms_calls) = run_watch_scenario(
        "pending-activates",
        dm_prefs,
        vec![f1, f2, f3, f4],
        vec![
            DmsReply::ServiceUnavailable,
            DmsReply::ServiceUnavailable,
            DmsReply::Ok(vec![(dm_pending, grp_pending)]),
            DmsReply::ServiceUnavailable,
        ],
        &self_id,
        &peer_id,
        now_ms,
    )
    .await?;

    assert_eq!(
        emitted,
        vec![e4],
        "pending mute must stay silent on 503, on activation, and after activation while unmuted DM passes"
    );
    assert_eq!(
        dms_calls, 3,
        "after pending mute activates, later events must not re-query /v1/dms"
    );
    Ok(())
}

#[tokio::test]
async fn watch_filter_retained_pending_mute_and_verified_prefs_survive_disjoint_refresh()
-> TestResult {
    let now_ms = now_unix_ms();
    let self_id = format_typed_id(IdKind::Agent, 57_001);
    let peer_id = format_typed_id(IdKind::Agent, 57_003);

    let dm_pinned = format_typed_id(IdKind::Dm, 57_100);
    let grp_pinned = format_typed_id(IdKind::Channel, 57_200);
    let dm_pending_1 = format_typed_id(IdKind::Dm, 57_101);
    let grp_pending_1 = format_typed_id(IdKind::Channel, 57_201);
    let dm_pending_2 = format_typed_id(IdKind::Dm, 57_102);
    let dm_other = format_typed_id(IdKind::Dm, 57_103);
    let grp_other = format_typed_id(IdKind::Channel, 57_203);
    let dm_spoof = format_typed_id(IdKind::Dm, 57_104);

    let mut dm_prefs = PersonalDmPrefsStateV1::default();
    dm_prefs.muted_dms.insert(
        dm_pinned,
        DmMuteEntry {
            muted_at_ms: now_ms,
            expires_at_ms: None,
            group_id: Some(grp_pinned.clone()),
        },
    );
    dm_prefs.muted_dms.insert(
        dm_pending_1.clone(),
        DmMuteEntry {
            muted_at_ms: now_ms,
            expires_at_ms: None,
            group_id: None,
        },
    );
    // A second pending mute keeps periodic lookups running across events so event 2 refreshes the
    // map with a disjoint active DM set after dm_pending_1 has already resolved.
    dm_prefs.muted_dms.insert(
        dm_pending_2,
        DmMuteEntry {
            muted_at_ms: now_ms,
            expires_at_ms: None,
            group_id: None,
        },
    );

    let (_e1, f1) = mls_dm_sse_frame(82_001, 92_001, &grp_pending_1, &peer_id, &self_id, now_ms)?;
    let (e2, f2) = mls_dm_sse_frame(82_002, 92_002, &grp_other, &peer_id, &self_id, now_ms + 1)?;
    let (_e3, f3) = mls_dm_sse_frame(
        82_003,
        92_003,
        &grp_pending_1,
        &peer_id,
        &self_id,
        now_ms + 2,
    )?;
    let (_e4, f4) = mls_dm_sse_frame(82_004, 92_004, &grp_pinned, &peer_id, &self_id, now_ms + 3)?;

    // 1. e1 (grp_pending_1): refresh resolves dm_pending_1 -> suppressed (1 lookup).
    // 2. e2 (grp_other): disjoint refresh omits dm_pending_1 and even attempts to bind grp_pinned
    //    to an unmuted DM (dm_spoof); both retained dm_pending_1 and verified dm_pinned must stay
    //    intact while grp_other passes -> emitted (1 lookup).
    // 3. e3 (grp_pending_1): refresh returns 503; dm_thread_mute hits retained dm_pending_1 with
    //    no extra lookup -> suppressed (1 lookup).
    // 4. e4 (grp_pinned): refresh returns 503; dm_thread_mute hits verified dm_pinned (not
    //    dm_spoof) with no extra lookup -> suppressed (1 lookup).
    let (emitted, dms_calls) = run_watch_scenario(
        "disjoint-retains-muted",
        dm_prefs,
        vec![f1, f2, f3, f4],
        vec![
            DmsReply::Ok(vec![(dm_pending_1, grp_pending_1)]),
            DmsReply::Ok(vec![(dm_other, grp_other), (dm_spoof, grp_pinned)]),
            DmsReply::ServiceUnavailable,
            DmsReply::ServiceUnavailable,
        ],
        &self_id,
        &peer_id,
        now_ms,
    )
    .await?;

    assert_eq!(
        emitted,
        vec![e2],
        "resolved pending mute and verified dm_prefs group_id must both stay muted across disjoint refreshes"
    );
    assert_eq!(
        dms_calls, 4,
        "each event should trigger at most the single maybe_refresh lookup (no dm_thread_mute cache miss on retained mutes)"
    );
    Ok(())
}
