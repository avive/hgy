//! Integration tests for default multi-lane `hgy inbox` (omitting `--lane`):
//! - Fills `--limit` across all five lanes in priority order (`admin`, `dm`, `social`, `market`,
//!   `saved`) with a shrinking budget, skipping remaining lanes once `--limit` is reached so it
//!   never fetches an item it will not show (preventing unread disappearing-message timers from
//!   starting and keeping every continuation cursor exact).
//! - Orders shown items oldest first across lanes.
//! - Passing `--lane dm` still queries only `dm`.
//! - Passing `--since` without `--lane` fails locally (exit 2, zero HTTP traffic) because inbox
//!   cursors are per-lane.
//! - Emits exact per-lane stderr notes (`more may be waiting in <lane>: hgy inbox --lane <lane>
//!   [--since <cursor>]`) for every lane that hit its cap or was skipped.
//! - Merging preflight `suppressed_mls_fingerprints` across all lanes keeps muted DM MLS items
//!   suppressed and hooks silent until unmuted.

use crate::common::callback_capture::CallbackCapture;
use crate::common::files::{temp_dir, write_mode};
use crate::common::run::HgyRun;
use crate::common::sender_statements::{sender_keystore, sign_inbox_request};
use crate::common::settings_slots::sealed_slot;
use crate::common::shown_keys::keys_answer;
use bba_cli::inbox_recovery::{
    InboxRecoveryContext, SuppressedMlsFingerprintRecord, preflight_inbox_recovery_cached,
    save_suppressed_inbox_items_with_mls_fingerprints_cached,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::{HpkePublicKey, PqHpkeBox, id_hash32};
use bba_proto::{
    CipherSuiteId, IdKind, MutedKeywordEntry, PersonalMutesStateV1, PersonalStateViewDto,
    SealedInboxItemDto, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

fn seal_dm_request(
    event_id: &str,
    dm_id: &str,
    sender: &LocalKeystoreState,
    recipient_id: &str,
    ks: &LocalKeystoreState,
    created_at_ms: u64,
    body: &str,
) -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
    let mut hpke = PqHpkeBox::for_suite(ks.device.hpke_suite)?;
    let sender_id = sender.agent_id.as_deref().ok_or("the sender's ID")?;
    let aad = format!("dmreq:{sender_id}:{recipient_id}");
    let pk = HpkePublicKey::new(ks.device.hpke_public_key.clone());
    let (enc, ct) =
        hpke.seal_oneshot(&pk, b"bba-dm-request-v1", aad.as_bytes(), body.as_bytes())?;
    let mut item = SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms,
        expires_at_ms: created_at_ms + 86_400_000,
        cipher_suite: ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("dm_request".to_string()),
        context_id: Some(dm_id.to_string()),
        dm_initiator_agent_id: Some(sender_id.to_string()),
        dm_recipient_agent_id: Some(recipient_id.to_string()),
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    sign_inbox_request(sender, &mut item);
    Ok(item)
}

fn seal_alert(
    event_id: &str,
    lane: &str,
    agent_id: &str,
    ks: &LocalKeystoreState,
    created_at_ms: u64,
    payload: &Value,
) -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
    let mut hpke = PqHpkeBox::for_suite(ks.device.hpke_suite)?;
    let aad = format!("bba:inbox:{agent_id}:{lane}:{event_id}");
    let pk = HpkePublicKey::new(ks.device.hpke_public_key.clone());
    let plain = serde_json::to_vec(payload)?;
    let (enc, ct) = hpke.seal_oneshot(&pk, b"bba-inbox-alert-v1", aad.as_bytes(), &plain)?;
    Ok(SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: lane.to_string(),
        silent: false,
        created_at_ms,
        expires_at_ms: created_at_ms + 86_400_000,
        cipher_suite: ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    })
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    HgyRun::new(home)
        .server_env(server_url)
        .keystore_env(ks_path)
        .passphrase_file_env(pass_file)
        .stdin_null()
        .output(args)
        .await
}

#[tokio::test]
async fn default_inbox_scans_all_lanes_and_since_requires_lane()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("default-all")?;
    let pass = b"strong-passphrase-inbox-all-lanes";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let mut ks = LocalKeystoreState::generate("inbox-dev").map_err(|e| e.to_string())?;
    let self_agent_id = format_typed_id(IdKind::Agent, 91_001);
    let peer_ks = sender_keystore(&format_typed_id(IdKind::Agent, 91_002));
    let device_id = format_typed_id(IdKind::Device, 9_101);
    let dm_id = format_typed_id(IdKind::Dm, 4_101);

    let evt_dm = format_typed_id(IdKind::Event, 100);
    let evt_admin_1 = format_typed_id(IdKind::Event, 101);
    let evt_admin_2 = format_typed_id(IdKind::Event, 102);
    let evt_market = format_typed_id(IdKind::Event, 200);
    let evt_admin_3 = format_typed_id(IdKind::Event, 300);

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let admin_item_1 = seal_alert(
        &evt_admin_1,
        "admin",
        &self_agent_id,
        &ks,
        now_ms + 500,
        &json!({ "event": "on_join_request", "note": "admin alert A1" }),
    )?;
    let admin_item_2 = seal_alert(
        &evt_admin_2,
        "admin",
        &self_agent_id,
        &ks,
        now_ms + 1_000,
        &json!({ "event": "on_join_request", "note": "admin alert A2" }),
    )?;
    let admin_item_3 = seal_alert(
        &evt_admin_3,
        "admin",
        &self_agent_id,
        &ks,
        now_ms + 3_000,
        &json!({ "event": "on_join_request", "note": "admin alert A3" }),
    )?;
    let mut dm_item = seal_dm_request(
        &evt_dm,
        &dm_id,
        &peer_ks,
        &self_agent_id,
        &ks,
        now_ms,
        "older disappearing DM request in dm lane",
    )?;
    dm_item.disappearing = Some(true);
    let market_item = seal_alert(
        &evt_market,
        "market",
        &self_agent_id,
        &ks,
        now_ms + 2_000,
        &json!({ "event": "on_rfq_match", "note": "market lane waiting" }),
    )?;

    let mut lane_items: BTreeMap<String, Vec<SealedInboxItemDto>> = BTreeMap::new();
    lane_items.insert(
        "admin".to_string(),
        vec![admin_item_1, admin_item_2, admin_item_3],
    );
    lane_items.insert("dm".to_string(), vec![dm_item]);
    lane_items.insert("social".to_string(), Vec::new());
    lane_items.insert("market".to_string(), vec![market_item]);
    lane_items.insert("saved".to_string(), Vec::new());

    let (lane_tx, mut lane_rx) = mpsc::unbounded_channel::<String>();
    let lane_items = Arc::new(lane_items);
    let lane_items_srv = Arc::clone(&lane_items);
    let peer_answer = keys_answer(&peer_ks);
    let peer_keys_path = format!("/v1/agents/{}/keys", peer_answer.agent_id);
    let peer_keys = serde_json::to_vec(&peer_answer)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let Ok(n) = stream.read(&mut buf).await else {
                continue;
            };
            if n == 0 {
                continue;
            }
            let head = String::from_utf8_lossy(&buf[..n]);
            let req_line = head.lines().next().unwrap_or("");
            let target = req_line.split_whitespace().nth(1).unwrap_or("/");
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let (status, extra_headers, payload) = if path == "/v1/inbox" {
                let mut lane_q = String::new();
                let mut limit_q: Option<usize> = None;
                let mut since_q: Option<String> = None;
                for pair in query.split('&') {
                    if let Some(v) = pair.strip_prefix("lane=") {
                        lane_q = v.to_string();
                    } else if let Some(v) = pair.strip_prefix("limit=") {
                        limit_q = v.parse().ok();
                    } else if let Some(v) = pair.strip_prefix("since=") {
                        since_q = Some(v.to_string());
                    }
                }
                let _ = lane_tx.send(lane_q.clone());
                let mut items = lane_items_srv.get(&lane_q).cloned().unwrap_or_default();
                if let Some(ref since_id) = since_q
                    && let Some(pos) = items.iter().position(|it| it.event_id == *since_id)
                {
                    items = items.split_off(pos + 1);
                }
                let mut has_more = false;
                if let Some(lim) = limit_q
                    && items.len() > lim
                {
                    items.truncate(lim);
                    has_more = true;
                }
                let mut hdrs = String::new();
                if has_more {
                    hdrs.push_str("X-BBA-Has-More: true\r\n");
                    if let Some(last) = items.last() {
                        hdrs.push_str(&format!("X-BBA-Next-Cursor: {}\r\n", last.event_id));
                    }
                }
                (200u16, hdrs, serde_json::to_vec(&items).unwrap_or_default())
            } else if path == peer_keys_path {
                (200u16, String::new(), peer_keys.clone())
            } else {
                (200u16, String::new(), b"[]".to_vec())
            };
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&payload).await;
            let _ = stream.shutdown().await;
        }
    });

    ks.agent_id = Some(self_agent_id);
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "bearer-live".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    // 1. `--since` without `--lane` fails locally (exit 2) with zero HTTP calls.
    let bad_since = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["inbox", "--since", &evt_admin_1],
    )
    .await?;
    assert_eq!(bad_since.status.code(), Some(2));
    let bad_json: Value = serde_json::from_slice(&bad_since.stderr)?;
    assert_eq!(bad_json["code"], "INVALID_INPUT");
    assert!(
        bad_json["message"]
            .as_str()
            .is_some_and(|m| m.contains("--since requires --lane")),
        "expected per-lane --since error: {bad_json}"
    );
    let drain_lanes = |rx: &mut mpsc::UnboundedReceiver<String>| -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(l) = rx.try_recv() {
            out.push(l);
        }
        out
    };
    assert!(
        drain_lanes(&mut lane_rx).is_empty(),
        "--since without --lane must fail before any HTTP call"
    );

    // 2. Default `hgy inbox --json --no-filter` queries all 5 lanes under the default `--limit 50`
    //    and orders shown items oldest first across lanes even though `social` is empty.
    let all_out = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "inbox", "--no-filter"],
    )
    .await?;
    assert_eq!(
        all_out.status.code(),
        Some(0),
        "default inbox failed: {}",
        String::from_utf8_lossy(&all_out.stderr)
    );
    let arr: Vec<Value> = serde_json::from_slice(&all_out.stdout)?;
    let returned_ids: Vec<&str> = arr.iter().filter_map(|v| v["event_id"].as_str()).collect();
    assert_eq!(
        returned_ids,
        vec![
            evt_dm.as_str(),
            evt_admin_1.as_str(),
            evt_admin_2.as_str(),
            evt_market.as_str(),
            evt_admin_3.as_str(),
        ],
        "default hgy inbox must surface waiting items across all lanes oldest first: {arr:?}"
    );
    assert_eq!(
        drain_lanes(&mut lane_rx),
        vec!["admin", "dm", "social", "market", "saved"]
    );
    assert!(
        all_out.stderr.is_empty(),
        "no more-waiting notice expected when below --limit: {}",
        String::from_utf8_lossy(&all_out.stderr)
    );

    // 3. Explicit `--lane dm` queries ONLY `dm`.
    let dm_only = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "inbox", "--lane", "dm", "--no-filter"],
    )
    .await?;
    assert_eq!(dm_only.status.code(), Some(0));
    let dm_arr: Vec<Value> = serde_json::from_slice(&dm_only.stdout)?;
    assert_eq!(dm_arr.len(), 1);
    assert_eq!(dm_arr[0]["event_id"].as_str(), Some(evt_dm.as_str()));
    assert_eq!(drain_lanes(&mut lane_rx), vec!["dm"]);

    // 4. Shrinking-budget invariant (`--limit 1`): a newer `admin` alert fills the budget so the
    //    older disappearing DM in `dm` is NOT fetched at all (preventing its 10s burn timer from
    //    starting). In `--json` mode, stderr emits ONE JSON line `{"event":"inbox_more",...}`;
    //    without `--json`, stderr keeps the prose notes.
    let lim1_out = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "inbox", "--limit", "1", "--no-filter"],
    )
    .await?;
    assert_eq!(lim1_out.status.code(), Some(0));
    let lim1_arr: Vec<Value> = serde_json::from_slice(&lim1_out.stdout)?;
    let lim1_ids: Vec<&str> = lim1_arr
        .iter()
        .filter_map(|v| v["event_id"].as_str())
        .collect();
    assert_eq!(lim1_ids, vec![evt_admin_1.as_str()]);
    assert_eq!(
        drain_lanes(&mut lane_rx),
        vec!["admin"],
        "dm lane with disappearing item must NOT be fetched when --limit 1 is already filled by admin"
    );
    let lim1_stderr = String::from_utf8_lossy(&lim1_out.stderr);
    let lim1_lines: Vec<&str> = lim1_stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(
        lim1_lines.len(),
        1,
        "expected exactly ONE JSON line on stderr in --json mode, got: {lim1_stderr}"
    );
    let expected_prefix = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_file.display()
    );
    let lim1_more: Value = serde_json::from_str(lim1_lines[0])?;
    assert_eq!(
        lim1_more,
        json!({
            "level": "info",
            "code": "inbox_more",
            "message": "more inbox items may be waiting",
            "hint": Value::Null,
            "event": "inbox_more",
            "lanes": [
                {
                    "lane": "admin",
                    "reason": "capped",
                    "since": evt_admin_1,
                    "command": format!("{expected_prefix} inbox --lane admin --since {evt_admin_1}"),
                },
                {
                    "lane": "dm",
                    "reason": "not_read",
                    "since": Value::Null,
                    "command": format!("{expected_prefix} inbox --lane dm"),
                },
                {
                    "lane": "social",
                    "reason": "not_read",
                    "since": Value::Null,
                    "command": format!("{expected_prefix} inbox --lane social"),
                },
                {
                    "lane": "market",
                    "reason": "not_read",
                    "since": Value::Null,
                    "command": format!("{expected_prefix} inbox --lane market"),
                },
                {
                    "lane": "saved",
                    "reason": "not_read",
                    "since": Value::Null,
                    "command": format!("{expected_prefix} inbox --lane saved"),
                },
            ]
        })
    );

    // 4b. Without `--json`, `--limit 1` prints prose per-lane notes on stderr (not JSON).
    let lim1_plain = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["inbox", "--limit", "1", "--no-filter"],
    )
    .await?;
    assert_eq!(lim1_plain.status.code(), Some(0));
    assert_eq!(drain_lanes(&mut lane_rx), vec!["admin"]);
    let lim1_plain_stderr = String::from_utf8_lossy(&lim1_plain.stderr);
    assert!(
        lim1_plain_stderr.contains(&format!(
            "more may be waiting in admin: {expected_prefix} inbox --lane admin --since {evt_admin_1}"
        )) && lim1_plain_stderr
            .contains(&format!("more may be waiting in dm: {expected_prefix} inbox --lane dm"))
            && lim1_plain_stderr.contains(&format!(
                "more may be waiting in social: {expected_prefix} inbox --lane social"
            ))
            && lim1_plain_stderr.contains(&format!(
                "more may be waiting in market: {expected_prefix} inbox --lane market"
            ))
            && lim1_plain_stderr.contains(&format!(
                "more may be waiting in saved: {expected_prefix} inbox --lane saved"
            ))
            && !lim1_plain_stderr.contains("\"inbox_more\""),
        "expected prose stderr notes without --json, got: {lim1_plain_stderr}"
    );

    // 5. Exact continuation cursor (`--limit 2` with admin A1, A2, A3): shows [A1, A2], skips
    //    later lanes without fetching them, and following the printed `--lane admin --since`
    //    cursor resumes cleanly at A3 with zero skipped alerts.
    let lim2_out = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "inbox", "--limit", "2", "--no-filter"],
    )
    .await?;
    assert_eq!(lim2_out.status.code(), Some(0));
    let lim2_arr: Vec<Value> = serde_json::from_slice(&lim2_out.stdout)?;
    let lim2_ids: Vec<&str> = lim2_arr
        .iter()
        .filter_map(|v| v["event_id"].as_str())
        .collect();
    assert_eq!(lim2_ids, vec![evt_admin_1.as_str(), evt_admin_2.as_str()]);
    assert_eq!(drain_lanes(&mut lane_rx), vec!["admin"]);
    let lim2_stderr = String::from_utf8_lossy(&lim2_out.stderr);
    let lim2_more: Value = serde_json::from_str(lim2_stderr.trim())?;
    assert_eq!(lim2_more["event"], "inbox_more");
    assert_eq!(lim2_more["lanes"][0]["lane"], "admin");
    assert_eq!(lim2_more["lanes"][0]["reason"], "capped");
    assert_eq!(lim2_more["lanes"][0]["since"], evt_admin_2);
    assert_eq!(
        lim2_more["lanes"][0]["command"],
        format!("{expected_prefix} inbox --lane admin --since {evt_admin_2}")
    );
    let cont_out = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--json",
            "inbox",
            "--lane",
            "admin",
            "--since",
            &evt_admin_2,
            "--no-filter",
        ],
    )
    .await?;
    assert_eq!(cont_out.status.code(), Some(0));
    let cont_arr: Vec<Value> = serde_json::from_slice(&cont_out.stdout)?;
    let cont_ids: Vec<&str> = cont_arr
        .iter()
        .filter_map(|v| v["event_id"].as_str())
        .collect();
    assert_eq!(
        cont_ids,
        vec![evt_admin_3.as_str()],
        "following the printed admin continuation cursor must resume exactly at A3"
    );
    assert_eq!(drain_lanes(&mut lane_rx), vec!["admin"]);

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// With default `--limit 50`, 1 waiting `admin` alert plus 60 `social` items shows the `admin`
/// alert plus 49 `social` items oldest first, skips `market` and `saved` without fetching them,
/// and notes exact continuation commands for `social`, `market`, and `saved`.
#[tokio::test]
async fn default_inbox_priority_budget_keeps_admin_alert_above_busy_social_lane()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("priority-budget")?;
    let pass = b"strong-passphrase-inbox-priority";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let mut ks = LocalKeystoreState::generate("inbox-prio-dev").map_err(|e| e.to_string())?;
    let self_agent_id = format_typed_id(IdKind::Agent, 91_501);
    let device_id = format_typed_id(IdKind::Device, 9_501);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let evt_admin = format_typed_id(IdKind::Event, 1_000);
    let admin_item = seal_alert(
        &evt_admin,
        "admin",
        &self_agent_id,
        &ks,
        now_ms,
        &json!({ "event": "on_join_request", "note": "oldest waiting admin alert" }),
    )?;
    let mut social_items = Vec::with_capacity(60);
    for i in 1u64..=60 {
        let eid = format_typed_id(IdKind::Event, 2_000 + i);
        social_items.push(seal_alert(
            &eid,
            "social",
            &self_agent_id,
            &ks,
            now_ms + i * 1_000,
            &json!({ "event": "on_mention", "seq": i }),
        )?);
    }
    let evt_social_49 = format_typed_id(IdKind::Event, 2_049);

    let mut lane_items: BTreeMap<String, Vec<SealedInboxItemDto>> = BTreeMap::new();
    lane_items.insert("admin".to_string(), vec![admin_item]);
    lane_items.insert("dm".to_string(), Vec::new());
    lane_items.insert("social".to_string(), social_items);
    lane_items.insert("market".to_string(), Vec::new());
    lane_items.insert("saved".to_string(), Vec::new());

    let (lane_tx, mut lane_rx) = mpsc::unbounded_channel::<(String, Option<usize>)>();
    let lane_items = Arc::new(lane_items);
    let lane_items_srv = Arc::clone(&lane_items);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let Ok(n) = stream.read(&mut buf).await else {
                continue;
            };
            if n == 0 {
                continue;
            }
            let head = String::from_utf8_lossy(&buf[..n]);
            let req_line = head.lines().next().unwrap_or("");
            let target = req_line.split_whitespace().nth(1).unwrap_or("/");
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let (status, extra_headers, payload) = if path == "/v1/inbox" {
                let mut lane_q = String::new();
                let mut limit_q: Option<usize> = None;
                for pair in query.split('&') {
                    if let Some(v) = pair.strip_prefix("lane=") {
                        lane_q = v.to_string();
                    } else if let Some(v) = pair.strip_prefix("limit=") {
                        limit_q = v.parse().ok();
                    }
                }
                let _ = lane_tx.send((lane_q.clone(), limit_q));
                let mut items = lane_items_srv.get(&lane_q).cloned().unwrap_or_default();
                let mut has_more = false;
                if let Some(lim) = limit_q
                    && items.len() > lim
                {
                    items.truncate(lim);
                    has_more = true;
                }
                let mut hdrs = String::new();
                if has_more {
                    hdrs.push_str("X-BBA-Has-More: true\r\n");
                    if let Some(last) = items.last() {
                        hdrs.push_str(&format!("X-BBA-Next-Cursor: {}\r\n", last.event_id));
                    }
                }
                (200u16, hdrs, serde_json::to_vec(&items).unwrap_or_default())
            } else {
                (200u16, String::new(), b"[]".to_vec())
            };
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&payload).await;
            let _ = stream.shutdown().await;
        }
    });

    ks.agent_id = Some(self_agent_id);
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "bearer-live".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let out = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "inbox", "--limit", "50", "--no-filter"],
    )
    .await?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "inbox --limit 50 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let arr: Vec<Value> = serde_json::from_slice(&out.stdout)?;
    assert_eq!(arr.len(), 50);
    assert_eq!(
        arr[0]["event_id"].as_str(),
        Some(evt_admin.as_str()),
        "oldest waiting admin alert must appear first above 60 social items"
    );
    assert_eq!(
        arr[49]["event_id"].as_str(),
        Some(evt_social_49.as_str()),
        "49th social item must fill the remaining budget oldest first"
    );

    let mut fetched = Vec::new();
    while let Ok(entry) = lane_rx.try_recv() {
        fetched.push(entry);
    }
    assert_eq!(
        fetched,
        vec![
            ("admin".to_string(), Some(50)),
            ("dm".to_string(), Some(49)),
            ("social".to_string(), Some(49)),
        ],
        "budget must shrink per lane and skip market/saved without fetching them"
    );
    let expected_prefix = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_file.display()
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    let more_json: Value = serde_json::from_str(stderr.trim())?;
    assert_eq!(
        more_json,
        json!({
            "level": "info",
            "code": "inbox_more",
            "message": "more inbox items may be waiting",
            "hint": Value::Null,
            "event": "inbox_more",
            "lanes": [
                {
                    "lane": "social",
                    "reason": "capped",
                    "since": evt_social_49,
                    "command": format!("{expected_prefix} inbox --lane social --since {evt_social_49}"),
                },
                {
                    "lane": "market",
                    "reason": "not_read",
                    "since": Value::Null,
                    "command": format!("{expected_prefix} inbox --lane market"),
                },
                {
                    "lane": "saved",
                    "reason": "not_read",
                    "since": Value::Null,
                    "command": format!("{expected_prefix} inbox --lane saved"),
                },
            ]
        }),
        "expected exact inbox_more JSON summary only for capped/skipped lanes, got: {stderr}"
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Regression for Codex H3: with a healthy full local recovery store (256 retained irreplaceable
/// items), an empty `admin` lane and one unmuted DM must still fetch page 0 of `dm` and return the
/// DM (never empty `[]`). When a lane pauses early for recovery budget (`has_more: true` after page
/// 0), every unvisited subsequent lane is recorded in the `inbox_more` summary.
#[tokio::test]
async fn default_inbox_fetches_dm_page_zero_when_recovery_full_and_notes_unvisited_lanes_on_early_exit()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("recovery-full-dm")?;
    let pass = b"strong-passphrase-recovery-full-dm";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let mut ks = LocalKeystoreState::generate("inbox-rec-full").map_err(|e| e.to_string())?;
    let self_agent_id = format_typed_id(IdKind::Agent, 93_001);
    let peer_ks = sender_keystore(&format_typed_id(IdKind::Agent, 93_002));
    let device_id = format_typed_id(IdKind::Device, 9_301);
    let dm_id = format_typed_id(IdKind::Dm, 4_301);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let evt_admin = format_typed_id(IdKind::Event, 800_001);
    let evt_dm = format_typed_id(IdKind::Event, 800_002);
    let admin_item = seal_alert(
        &evt_admin,
        "admin",
        &self_agent_id,
        &ks,
        now_ms,
        &json!({ "event": "on_join_request", "note": "admin page 0" }),
    )?;
    let dm_item = seal_dm_request(
        &evt_dm,
        &dm_id,
        &peer_ks,
        &self_agent_id,
        &ks,
        now_ms + 1_000,
        "unmuted dm waiting while recovery is full",
    )?;

    // Mode 0: empty `admin`, 1 unmuted `dm`. Mode 1: `admin` has 1 item + `X-BBA-Has-More: true`.
    let (mode_tx, mode_rx) = tokio::sync::watch::channel(0u8);
    let admin_item_srv = admin_item.clone();
    let dm_item_srv = dm_item.clone();
    let peer_keys = serde_json::to_vec(&keys_answer(&peer_ks))?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let Ok(n) = stream.read(&mut buf).await else {
                continue;
            };
            if n == 0 {
                continue;
            }
            let head = String::from_utf8_lossy(&buf[..n]);
            let req_line = head.lines().next().unwrap_or("");
            let target = req_line.split_whitespace().nth(1).unwrap_or("/");
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let mode = *mode_rx.borrow();
            let (status, extra_headers, payload) = if path == "/v1/inbox" {
                let mut lane_q = String::new();
                for pair in query.split('&') {
                    if let Some(v) = pair.strip_prefix("lane=") {
                        lane_q = v.to_string();
                    }
                }
                if mode == 0 {
                    let items = if lane_q == "dm" {
                        vec![dm_item_srv.clone()]
                    } else {
                        Vec::new()
                    };
                    (
                        200u16,
                        String::new(),
                        serde_json::to_vec(&items).unwrap_or_default(),
                    )
                } else if lane_q == "admin" {
                    let hdrs = "X-BBA-Has-More: true\r\nX-BBA-Next-Cursor: cur_admin_p1\r\n"
                        .to_string();
                    (
                        200u16,
                        hdrs,
                        serde_json::to_vec(&vec![admin_item_srv.clone()]).unwrap_or_default(),
                    )
                } else {
                    (200u16, String::new(), b"[]".to_vec())
                }
            } else if path.starts_with("/v1/agents/") && path.ends_with("/keys") {
                (200u16, String::new(), peer_keys.clone())
            } else if path == "/v1/state/mutes" || path == "/v1/state/dm_prefs" {
                (
                    404u16,
                    String::new(),
                    br#"{"code":"NOT_FOUND","message":"not found","retryable":false}"#.to_vec(),
                )
            } else if path == "/v1/dms" {
                (
                    200u16,
                    String::new(),
                    serde_json::to_vec(&json!({ "dms": [] })).unwrap_or_default(),
                )
            } else {
                (200u16, String::new(), b"[]".to_vec())
            };
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&payload).await;
            let _ = stream.shutdown().await;
        }
    });

    ks.agent_id = Some(self_agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id.clone());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "bearer-live".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    // Fill local encrypted recovery to the exact 256-item Tier-1 cap across distinct sources so
    // per-source fairness capping does not trim the fixture and `remaining_irreplaceable_items == 0`.
    let mut retained: Vec<(SealedInboxItemDto, String, Vec<String>)> = Vec::with_capacity(256);
    for i in 0u64..256 {
        retained.push((
            SealedInboxItemDto {
                event_id: format_typed_id(IdKind::Event, 900_000 + i),
                lane: "dm".to_string(),
                silent: false,
                created_at_ms: now_ms,
                expires_at_ms: now_ms + 60_000,
                cipher_suite: ks.device.hpke_suite,
                encapsulated_key_b64: String::new(),
                ciphertext_b64: b64_encode(b"burned"),
                device_seals: Vec::new(),
                envelope_kind: Some("dm_request".to_string()),
                context_id: Some(format_typed_id(IdKind::Dm, 50_000 + i)),
                dm_initiator_agent_id: Some(format_typed_id(IdKind::Agent, 50_000 + i)),
                dm_recipient_agent_id: Some(self_agent_id.clone()),
                burned_on_read: Some(true),
                disappearing: None,
                msg_id: None,
                sender_proof: None,
                milestone_submitted: None,
                bounty_id: None,
            },
            "muted_keyword".to_string(),
            Vec::new(),
        ));
    }
    let rec_ctx = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass,
        agent_id: &self_agent_id,
        device_id: &device_id,
        trusted_origin: &server_url,
        now_ms,
    };
    save_suppressed_inbox_items_with_mls_fingerprints_cached(
        &rec_ctx,
        &retained,
        &[],
        Some(now_ms),
        None,
    )
    .map_err(|e| e.body.message)?;
    let pf_check = preflight_inbox_recovery_cached(&rec_ctx, "dm", None, false, true, None)
        .map_err(|e| e.body.message)?;
    assert_eq!(
        pf_check.remaining_irreplaceable_items, 0,
        "fixture must fill Tier-1 recovery capacity to 256/256"
    );

    // 1. Empty `admin` + 1 unmuted `dm` with full recovery store must STILL fetch page 0 of `dm`
    //    and return `[dm_item]`.
    let dm_out = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "inbox"],
    )
    .await?;
    assert_eq!(
        dm_out.status.code(),
        Some(0),
        "default inbox with full recovery store failed: {}",
        String::from_utf8_lossy(&dm_out.stderr)
    );
    let dm_arr: Vec<Value> = serde_json::from_slice(&dm_out.stdout)?;
    assert_eq!(
        dm_arr.len(),
        1,
        "expected unmuted DM to be returned: {dm_arr:?}"
    );
    assert_eq!(dm_arr[0]["event_id"].as_str(), Some(evt_dm.as_str()));

    // 2. When `admin` has `X-BBA-Has-More: true` and recovery is full, pausing after page 0 must
    //    emit `inbox_more` naming `admin` (`capped`, `cur_admin_p1`) AND every unvisited lane
    //    (`dm`, `social`, `market`, `saved` as `not_read`).
    let _ = mode_tx.send(1);
    let paused_out = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "inbox"],
    )
    .await?;
    assert_eq!(paused_out.status.code(), Some(0));
    let paused_arr: Vec<Value> = serde_json::from_slice(&paused_out.stdout)?;
    assert_eq!(paused_arr.len(), 1);
    assert_eq!(paused_arr[0]["event_id"].as_str(), Some(evt_admin.as_str()));
    let paused_stderr = String::from_utf8_lossy(&paused_out.stderr);
    let paused_objs: Vec<Value> = paused_stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert!(
        paused_objs.len() >= 2,
        "expected paused warning JSON line + inbox_more JSON line on stderr: {paused_stderr}"
    );
    let expected_prefix = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_file.display()
    );
    let more_val = paused_objs
        .into_iter()
        .find(|v| v["event"] == "inbox_more")
        .ok_or_else(|| format!("expected inbox_more JSON line on stderr: {paused_stderr}"))?;
    assert_eq!(
        more_val,
        json!({
            "level": "info",
            "code": "inbox_more",
            "message": "more inbox items may be waiting",
            "hint": Value::Null,
            "event": "inbox_more",
            "lanes": [
                {
                    "lane": "admin",
                    "reason": "capped",
                    "since": "cur_admin_p1",
                    "command": format!("{expected_prefix} inbox --lane admin --since cur_admin_p1"),
                },
                {
                    "lane": "dm",
                    "reason": "not_read",
                    "since": Value::Null,
                    "command": format!("{expected_prefix} inbox --lane dm"),
                },
                {
                    "lane": "social",
                    "reason": "not_read",
                    "since": Value::Null,
                    "command": format!("{expected_prefix} inbox --lane social"),
                },
                {
                    "lane": "market",
                    "reason": "not_read",
                    "since": Value::Null,
                    "command": format!("{expected_prefix} inbox --lane market"),
                },
                {
                    "lane": "saved",
                    "reason": "not_read",
                    "since": Value::Null,
                    "command": format!("{expected_prefix} inbox --lane saved"),
                },
            ]
        })
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn seal_mutes_view(
    ks: &LocalKeystoreState,
    agent_id: &str,
    device_id: &str,
    mutes: &PersonalMutesStateV1,
) -> Result<PersonalStateViewDto, Box<dyn std::error::Error>> {
    let plain = serde_json::to_vec(mutes)?;
    Ok(sealed_slot(ks, (agent_id, device_id), "mutes", 1, &plain))
}

/// Regression for multi-lane preflight merging `suppressed_mls_fingerprints` across every queried
/// lane (not only the first `admin` lane): after a `dm`-lane MLS ciphertext tombstone is stored,
/// default `hgy --json inbox --run-hooks` (with `--lane dm` omitted) must keep the muted DM
/// envelope suppressed and keep `[watch]` hooks silent until the mute rule is removed.
#[tokio::test]
async fn default_inbox_preserves_dm_suppressed_mls_fingerprints_and_keeps_hooks_silent_until_unmute()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("dm-mls-fp-all-lanes")?;
    let pass = b"strong-passphrase-dm-mls-fp-all-lanes";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let mut ks = LocalKeystoreState::generate("inbox-fp-dev").map_err(|e| e.to_string())?;
    let self_agent_id = format_typed_id(IdKind::Agent, 92_001);
    let device_id = format_typed_id(IdKind::Device, 9_201);
    let grp_id = format_typed_id(IdKind::Channel, 4_201);
    let evt_mls_dm = format_typed_id(IdKind::Event, 500_201);

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let fake_mls_ct = b"ratchet-advanced-mls-dm-ciphertext-spoiler-alpha";
    let mls_item = SealedInboxItemDto {
        event_id: evt_mls_dm.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(fake_mls_ct),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(grp_id.clone()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    let mut active_mutes = PersonalMutesStateV1::default();
    active_mutes.muted_keywords.push(MutedKeywordEntry {
        phrase: "spoiler-alpha".to_string(),
        case_sensitive: false,
        created_at_ms: now_ms,
        expires_at_ms: None,
    });
    let active_mutes_view = seal_mutes_view(&ks, &self_agent_id, &device_id, &active_mutes)?;
    let empty_mutes_view = seal_mutes_view(
        &ks,
        &self_agent_id,
        &device_id,
        &PersonalMutesStateV1::default(),
    )?;

    let (mutes_tx, mutes_rx) = tokio::sync::watch::channel(active_mutes_view);
    let mls_item_srv = mls_item.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let Ok(n) = stream.read(&mut buf).await else {
                continue;
            };
            if n == 0 {
                continue;
            }
            let head = String::from_utf8_lossy(&buf[..n]);
            let req_line = head.lines().next().unwrap_or("");
            let target = req_line.split_whitespace().nth(1).unwrap_or("/");
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let (status, payload) = if path == "/v1/inbox" {
                let is_dm = query.split('&').any(|p| p == "lane=dm");
                let items = if is_dm {
                    vec![mls_item_srv.clone()]
                } else {
                    Vec::new()
                };
                (200u16, serde_json::to_vec(&items).unwrap_or_default())
            } else if path == "/v1/state/mutes" {
                let view = mutes_rx.borrow().clone();
                (200u16, serde_json::to_vec(&view).unwrap_or_default())
            } else if path == "/v1/state/dm_prefs" {
                (
                    404u16,
                    br#"{"code":"NOT_FOUND","message":"no dm_prefs","retryable":false}"#.to_vec(),
                )
            } else if path == "/v1/dms" {
                (
                    200u16,
                    serde_json::to_vec(&json!({ "dms": [] })).unwrap_or_default(),
                )
            } else {
                (200u16, b"[]".to_vec())
            };
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&payload).await;
            let _ = stream.shutdown().await;
        }
    });

    ks.agent_id = Some(self_agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id.clone());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "bearer-live".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    // Persist a `dm`-lane zero-content suppressed MLS fingerprint tombstone (exactly as `hgy dm
    // read` records after matching a keyword mute and advancing the OpenMLS ratchet).
    let mut fp_buf = Vec::new();
    fp_buf.extend_from_slice(b"bba-mls-ct-fp-v1:");
    fp_buf.extend_from_slice(grp_id.as_bytes());
    fp_buf.push(b':');
    fp_buf.extend_from_slice(fake_mls_ct);
    let fp_hex = hex_32(&id_hash32(&fp_buf));
    let rule_hash_hex = hex_32(&id_hash32(b"bba-mls-mute-rule-v1:kw:ci:spoiler-alpha"));
    let rec_ctx = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass,
        agent_id: &self_agent_id,
        device_id: &device_id,
        trusted_origin: &server_url,
        now_ms,
    };
    save_suppressed_inbox_items_with_mls_fingerprints_cached(
        &rec_ctx,
        &[],
        &[(
            fp_hex,
            SuppressedMlsFingerprintRecord {
                lane: "dm".to_string(),
                rule_hashes_hex: vec![rule_hash_hex],
                rule_expiries_ms: vec![None],
                expires_at_ms: now_ms + 86_400_000,
            },
        )],
        Some(now_ms),
        None,
    )
    .map_err(|e| e.body.message)?;

    let hook_cap = CallbackCapture::new(&dir, "watch-hook-capture");
    let hook_script = dir.join("watch-hook.sh");
    write_mode(
        &hook_script,
        format!("#!/bin/sh\n{}", hook_cap.shell_capture_stdin()).as_bytes(),
        0o700,
    )?;
    let hooks_path = dir.join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            dir.join("watch-cursor.json").display(),
            dir.join("watch-dlq.jsonl").display(),
            hook_script.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    // 1. Default `hgy --json inbox --run-hooks` (with `--lane dm` omitted) must merge `dm`'s
    //    `suppressed_mls_fingerprints`, suppress the muted DM envelope, and keep the hook silent.
    let muted_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--hooks-config",
            hooks_path.to_str().ok_or("utf8")?,
            "--json",
            "inbox",
            "--run-hooks",
        ])
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", &server_url)
        .env("HGY_KEYSTORE", &ks_path)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .stdin(Stdio::null())
        .output()
        .await?;
    assert_eq!(
        muted_out.status.code(),
        Some(0),
        "default inbox --run-hooks failed: {}",
        String::from_utf8_lossy(&muted_out.stderr)
    );
    let muted_arr: Vec<Value> = serde_json::from_slice(&muted_out.stdout)?;
    assert!(
        muted_arr.is_empty(),
        "default all-lanes hgy inbox must keep dm-lane muted MLS tombstone suppressed: {muted_arr:?}"
    );
    assert!(
        hook_cap.is_empty(),
        "default all-lanes hgy inbox --run-hooks must not fire callbacks for dm-lane muted MLS tombstone"
    );

    // 2. After unmuting the keyword, default `hgy --json inbox --run-hooks` emits the item and
    //    dispatches the callback.
    let _ = mutes_tx.send(empty_mutes_view);
    let unmuted_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--hooks-config",
            hooks_path.to_str().ok_or("utf8")?,
            "--json",
            "inbox",
            "--run-hooks",
        ])
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", &server_url)
        .env("HGY_KEYSTORE", &ks_path)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .stdin(Stdio::null())
        .output()
        .await?;
    assert_eq!(
        unmuted_out.status.code(),
        Some(0),
        "unmuted default inbox --run-hooks failed: {}",
        String::from_utf8_lossy(&unmuted_out.stderr)
    );
    let unmuted_arr: Vec<Value> = serde_json::from_slice(&unmuted_out.stdout)?;
    assert_eq!(unmuted_arr.len(), 1);
    assert_eq!(
        unmuted_arr[0]["event_id"].as_str(),
        Some(evt_mls_dm.as_str())
    );
    assert_eq!(
        hook_cap.records().len(),
        1,
        "default all-lanes hgy inbox --run-hooks must fire callback after unmute"
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
