//! End-to-end CLI tests for private channel creation auto-setup, best-effort recovery, and
//! join-side missing-`group_info` guidance:
//! - `hgy group create --help` documents automatic epoch-0 PQ-MLS setup and `channel sync-mls`
//!   recovery.
//! - On happy-path `hgy group create`, the CLI automatically uploads epoch-0 `GroupInfo` +
//!   `RatchetTree`, saves `mls-state.enc`, does NOT Welcome-add `--member`s, and emits zero
//!   `next:` / `warning:` lines on stderr (both plain and `--json`).
//! - When `PUT /v1/groups/{id}/mls/group-info` fails (`503 SERVICE_UNAVAILABLE`), `hgy channel
//!   create` still exits `0`, prints the created channel ID on stdout, and warns on stderr with
//!   `next: run \`hgy group sync-mls --group <grp_id>\``; a subsequent `hgy group sync-mls
//!   --group <grp_id>` recovers cleanly (`bootstrapped: true`).
//! - `hgy group join <grp_id>` marks `retryable: true` and attaches an actionable
//!   retry/owner-bootstrap `hint` strictly when the server returns `404 NOT_FOUND` with the hint
//!   `group_info_unattested`, and keeps `retryable: false` with no `hint` on `"group not found"`.
//!
//! Test-doubles builds only: the mock serves no Living Document routes, so its groups are created
//! without the private-name doc (design doc 16) through `HGY_TEST_SKIP_GROUP_NAME_SETUP`, a switch
//! only those builds read. Group creation with the name doc runs against the real server in the
//! root `cli_group_name_*` suites.
#![cfg(feature = "test-doubles")]

use bba_cli::keystore::update_keystore;
use bba_proto::{
    ApiErrorBody, ErrorCode, GroupDto, GroupInfoViewDto, IdKind, LivingDocEditPolicy,
    PutGroupInfoRequestDto, UploadKeyPackagesResponseDto, format_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "bba-channel-bootstrap-test-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    fs::canonicalize(&dir)
}

fn write_mode(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

async fn run_bba(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    extra_args: &[&str],
) -> std::io::Result<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.args(extra_args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", server_url)
        .env("HGY_KEYSTORE", keystore)
        .env("HGY_PASSPHRASE_FILE", pass_file)
        // This mock serves no Living Document routes: create groups without the private-name
        // doc (design doc 16), as `hgy` 0.1.9 did; the suite tests the MLS setup steps.
        .env("HGY_TEST_SKIP_GROUP_NAME_SETUP", "1");
    cmd.output().await
}

fn parse_err_body(out: &Output) -> Result<ApiErrorBody, Box<dyn std::error::Error>> {
    serde_json::from_slice(&out.stderr).map_err(|e| {
        format!(
            "expected structured ApiErrorBody on stderr ({e}), got: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into()
    })
}

struct MockChannelBootstrapConfig {
    owner_agent_id: String,
    member_agent_id: String,
    device_id: String,
    create_channel_ids: Vec<String>,
    unbootstrapped_join_channel_id: String,
    missing_channel_id: String,
}

#[derive(Default, Clone)]
struct MockChannelStats {
    put_group_info_channels: Vec<String>,
    unexpected_commit_or_claim_calls: usize,
}

enum MockControl {
    SetFailPutGroupInfo(bool, oneshot::Sender<()>),
    Stats(oneshot::Sender<MockChannelStats>),
    Stop,
}

async fn mock_set_fail_put_group_info(
    tx: &mpsc::Sender<MockControl>,
    fail: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let (ack_tx, ack_rx) = oneshot::channel();
    tx.send(MockControl::SetFailPutGroupInfo(fail, ack_tx))
        .await
        .map_err(|_| "send fail_put_group_info control")?;
    ack_rx
        .await
        .map_err(|_| "receive fail_put_group_info ack".into())
}

async fn mock_stats(
    tx: &mpsc::Sender<MockControl>,
) -> Result<MockChannelStats, Box<dyn std::error::Error>> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(MockControl::Stats(reply_tx))
        .await
        .map_err(|_| "send stats control")?;
    reply_rx.await.map_err(|_| "receive stats".into())
}

async fn spawn_channel_mock(
    cfg: MockChannelBootstrapConfig,
) -> std::io::Result<(String, mpsc::Sender<MockControl>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<MockControl>(16);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut create_idx = 0usize;
        let mut fail_put_group_info = false;
        let mut stored_group_info: HashMap<String, GroupInfoViewDto> = HashMap::new();
        let mut stats = MockChannelStats::default();
        loop {
            let mut stream = tokio::select! {
                ctrl = ctrl_rx.recv() => match ctrl {
                    Some(MockControl::SetFailPutGroupInfo(flag, ack)) => {
                        fail_put_group_info = flag;
                        let _ = ack.send(());
                        continue;
                    }
                    Some(MockControl::Stats(reply)) => {
                        let _ = reply.send(stats.clone());
                        continue;
                    }
                    Some(MockControl::Stop) | None => break,
                },
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut buf = Vec::with_capacity(16384);
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos);
                }
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            };
            let Some(header_end) = header_end else {
                continue;
            };
            let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let mut lines = header_str.lines();
            let first = lines.next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let raw_target = parts.next().unwrap_or("/").to_string();
            let path = raw_target
                .split_once('?')
                .map_or(raw_target.as_str(), |(p, _)| p);
            let mut content_len = 0usize;
            for line in lines {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let body_start = header_end + 4;
            let mut body_ok = true;
            while buf.len() < body_start + content_len {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => {
                        body_ok = false;
                        break;
                    }
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            if !body_ok {
                continue;
            }
            let body_slice = &buf[body_start..body_start + content_len];

            let (status, resp_body) = match (method.as_str(), path) {
                ("POST", "/v1/groups") => {
                    let chn_id = cfg
                        .create_channel_ids
                        .get(create_idx)
                        .or_else(|| cfg.create_channel_ids.last())
                        .cloned()
                        .unwrap_or_default();
                    create_idx += 1;
                    (
                        StatusCode::CREATED,
                        serde_json::to_vec(&GroupDto {
                            group_id: chn_id,
                            owner_agent_id: cfg.owner_agent_id.clone(),
                            member_agent_ids: vec![cfg.owner_agent_id.clone()],
                            pending_invite_agent_ids: vec![cfg.member_agent_id.clone()],
                            active_device_leaves: 1,
                            mls_epoch: 0,
                            doc_edit_policy: LivingDocEditPolicy::AllMembers,
                            public_directory_title: None,
                            public_directory_description: None,
                        })
                        .unwrap_or_default(),
                    )
                }
                ("POST", "/v1/mls/key-packages") => (
                    StatusCode::OK,
                    serde_json::to_vec(&UploadKeyPackagesResponseDto {
                        device_id: cfg.device_id.clone(),
                        uploaded_ids: vec!["kp_mock_1".to_string()],
                        single_use_available: 16,
                        has_last_resort: true,
                    })
                    .unwrap_or_default(),
                ),
                ("GET", "/v1/mls/welcomes") => (StatusCode::OK, b"[]".to_vec()),
                ("POST", "/v1/mls/key-packages/claim") => {
                    stats.unexpected_commit_or_claim_calls += 1;
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::to_vec(&json!({
                            "code": "INTERNAL_ERROR",
                            "message": "channel create must not Welcome-add invitees",
                            "retryable": false,
                        }))
                        .unwrap_or_default(),
                    )
                }
                ("POST", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/commit") => {
                    stats.unexpected_commit_or_claim_calls += 1;
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::to_vec(&json!({
                            "code": "INTERNAL_ERROR",
                            "message": "channel create must not submit Add commit",
                            "retryable": false,
                        }))
                        .unwrap_or_default(),
                    )
                }
                ("GET", p)
                    if p.starts_with("/v1/groups/") && !p["/v1/groups/".len()..].contains('/') =>
                {
                    let chn_id = p.trim_start_matches("/v1/groups/");
                    if cfg.create_channel_ids.iter().any(|id| id == chn_id) {
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&GroupDto {
                                group_id: chn_id.to_string(),
                                owner_agent_id: cfg.owner_agent_id.clone(),
                                member_agent_ids: vec![cfg.owner_agent_id.clone()],
                                pending_invite_agent_ids: vec![cfg.member_agent_id.clone()],
                                active_device_leaves: 1,
                                mls_epoch: 0,
                                doc_edit_policy: LivingDocEditPolicy::AllMembers,
                                public_directory_title: None,
                                public_directory_description: None,
                            })
                            .unwrap_or_default(),
                        )
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "group not found",
                                "retryable": false,
                            }))
                            .unwrap_or_default(),
                        )
                    }
                }
                ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/group-info") => {
                    let chn_id = p
                        .trim_start_matches("/v1/groups/")
                        .trim_end_matches("/mls/group-info");
                    if chn_id == cfg.missing_channel_id {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "group not found",
                                "retryable": false,
                            }))
                            .unwrap_or_default(),
                        )
                    } else if chn_id == cfg.unbootstrapped_join_channel_id {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "group_info not found",
                                "hint": "group_info_unattested",
                                "retryable": false,
                            }))
                            .unwrap_or_default(),
                        )
                    } else if let Some(view) = stored_group_info.get(chn_id) {
                        (StatusCode::OK, serde_json::to_vec(view).unwrap_or_default())
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "group_info not found",
                                "hint": "group_info_unattested",
                                "retryable": false,
                            }))
                            .unwrap_or_default(),
                        )
                    }
                }
                ("PUT", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/group-info") => {
                    let chn_id = p
                        .trim_start_matches("/v1/groups/")
                        .trim_end_matches("/mls/group-info")
                        .to_string();
                    if fail_put_group_info {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            serde_json::to_vec(&json!({
                                "code": "SERVICE_UNAVAILABLE",
                                "message": "temporary group_info store outage",
                                "retryable": true,
                            }))
                            .unwrap_or_default(),
                        )
                    } else {
                        match serde_json::from_slice::<PutGroupInfoRequestDto>(body_slice) {
                            Ok(dto)
                                if dto.expected_epoch == 0
                                    && !dto.group_info_b64.is_empty()
                                    && dto
                                        .ratchet_tree_b64
                                        .as_deref()
                                        .is_some_and(|t| !t.is_empty()) =>
                            {
                                let view = GroupInfoViewDto {
                                    group_id: chn_id.clone(),
                                    epoch: 0,
                                    publisher_agent_id: cfg.owner_agent_id.clone(),
                                    publisher_device_id: cfg.device_id.clone(),
                                    cipher_suite: dto.cipher_suite,
                                    group_info_b64: dto.group_info_b64,
                                    ratchet_tree_b64: dto.ratchet_tree_b64,
                                    signature_suite: dto.signature_suite,
                                    signed_at_ms: dto.signed_at_ms,
                                    client_nonce_b64: dto.client_nonce_b64,
                                    updated_at_ms: dto.signed_at_ms,
                                    publisher_signature_b64: dto.signature_b64,
                                };
                                stored_group_info.insert(chn_id.clone(), view.clone());
                                stats.put_group_info_channels.push(chn_id);
                                (
                                    StatusCode::OK,
                                    serde_json::to_vec(&view).unwrap_or_default(),
                                )
                            }
                            Ok(_) => (
                                StatusCode::BAD_REQUEST,
                                serde_json::to_vec(&json!({
                                    "code": "INVALID_INPUT",
                                    "message": "expected epoch-0 group_info and ratchet_tree",
                                    "retryable": false,
                                }))
                                .unwrap_or_default(),
                            ),
                            Err(e) => (
                                StatusCode::BAD_REQUEST,
                                serde_json::to_vec(&json!({
                                    "code": "INVALID_INPUT",
                                    "message": e.to_string(),
                                    "retryable": false,
                                }))
                                .unwrap_or_default(),
                            ),
                        }
                    }
                }
                _ => (
                    StatusCode::NOT_FOUND,
                    serde_json::to_vec(&json!({
                        "code": "NOT_FOUND",
                        "message": "unexpected mock route",
                        "retryable": false,
                    }))
                    .unwrap_or_default(),
                ),
            };

            let head = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                resp_body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });
    Ok((format!("http://{addr}"), ctrl_tx, tasks))
}

#[tokio::test]
async fn channel_create_prints_sync_next_step_and_join_hints_missing_group_info()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("flow")?;
    let pass_str = "test-strong-channel-bootstrap-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass_str}\n").as_bytes(), 0o600)?;
    let ks_path = dir.join("ks.json");

    let owner_agent_id = format_typed_id(IdKind::Agent, 740_001);
    let member_agent_id = format_typed_id(IdKind::Agent, 740_002);
    let device_id = format_typed_id(IdKind::Device, 840_001);
    let chn_auto_plain = format_typed_id(IdKind::Channel, 940_001);
    let chn_auto_json = format_typed_id(IdKind::Channel, 940_002);
    let chn_fail_gi = format_typed_id(IdKind::Channel, 940_003);
    let chn_unbootstrapped_join = format_typed_id(IdKind::Channel, 940_004);
    let missing_channel_id = format_typed_id(IdKind::Channel, 940_005);

    let (server_url, ctrl_tx, mut srv_tasks) = spawn_channel_mock(MockChannelBootstrapConfig {
        owner_agent_id: owner_agent_id.clone(),
        member_agent_id: member_agent_id.clone(),
        device_id: device_id.clone(),
        create_channel_ids: vec![
            chn_auto_plain.clone(),
            chn_auto_json.clone(),
            chn_fail_gi.clone(),
        ],
        unbootstrapped_join_channel_id: chn_unbootstrapped_join.clone(),
        missing_channel_id: missing_channel_id.clone(),
    })
    .await?;

    // 1. `hgy group create --help` documents automatic epoch-0 PQ-MLS setup and sync-mls recovery.
    let help_out = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "create", "--help"],
    )
    .await?;
    assert_eq!(help_out.status.code(), Some(0));
    let help_stdout = String::from_utf8_lossy(&help_out.stdout);
    assert!(
        help_stdout.contains("epoch-0 PQ-MLS")
            && help_stdout.contains("hgy group sync-mls --group <grp_id>"),
        "channel create --help must describe epoch-0 auto-setup and sync-mls recovery:\n{help_stdout}"
    );

    // Initialize enrolled keystore with a live mock session.
    let init_out = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["init", "--label", "chn-dev"],
    )
    .await?;
    assert_eq!(init_out.status.code(), Some(0));
    let _ = update_keystore(&ks_path, pass_str.as_bytes(), |ks| {
        ks.bind_trusted_origin(&server_url, true)?;
        ks.agent_id = Some(owner_agent_id.clone());
        ks.device_id = Some(device_id.clone());
        ks.set_session(
            &server_url,
            "mock_channel_bootstrap_session".to_string(),
            9_999_999_999_999,
        );
        Ok(())
    })
    .map_err(|e| format!("prepare keystore session: {e}"))?;

    // 2. Happy-path `hgy group create` (plain): auto-uploads epoch-0 GroupInfo + RatchetTree,
    //    saves mls-state.enc, does not Welcome-add invitees, and emits no `next:` / `warning:`.
    let create_plain = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "group",
            "create",
            "--all-members-edit",
            "--member",
            &member_agent_id,
        ],
    )
    .await?;
    assert_eq!(create_plain.status.code(), Some(0));
    let create_stdout = String::from_utf8_lossy(&create_plain.stdout);
    assert!(
        create_stdout.contains(&chn_auto_plain),
        "expected channel create stdout naming {chn_auto_plain}, got: {create_stdout}"
    );
    let create_stderr = String::from_utf8_lossy(&create_plain.stderr);
    assert!(
        !create_stderr.contains("next: run") && !create_stderr.contains("warning: group"),
        "happy-path channel create must not emit a sync-mls warning/next note: {create_stderr}"
    );
    assert!(
        dir.join("mls-state.enc").is_file() && !dir.join(".bba/mls-state.enc").exists(),
        "happy-path channel create must persist sibling mls-state.enc beside HGY_KEYSTORE (never .bba/mls-state.enc)"
    );

    // 3. Happy-path `hgy group create --json`: emits valid GroupDto JSON and no warning.
    let create_json = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "create", "--member", &member_agent_id, "--json"],
    )
    .await?;
    assert_eq!(create_json.status.code(), Some(0));
    let dto_json: GroupDto = serde_json::from_slice(&create_json.stdout)?;
    assert_eq!(dto_json.group_id, chn_auto_json);
    let create_json_stderr = String::from_utf8_lossy(&create_json.stderr);
    assert!(
        !create_json_stderr.contains("next: run") && !create_json_stderr.contains("warning: group"),
        "happy-path channel create --json must not emit sync-mls warning: {create_json_stderr}"
    );

    let stats_after_happy = mock_stats(&ctrl_tx).await?;
    assert_eq!(
        stats_after_happy.put_group_info_channels,
        vec![chn_auto_plain.clone(), chn_auto_json.clone()],
        "both happy-path creates must upload epoch-0 GroupInfo"
    );
    assert_eq!(
        stats_after_happy.unexpected_commit_or_claim_calls, 0,
        "channel create must not claim KeyPackages or Welcome-add invitees"
    );

    // 4. Best-effort failure when `PUT /mls/group-info` returns 503: `channel create` STILL exits
    //    0, prints the channel ID on stdout, and warns on stderr naming `hgy group sync-mls
    //    --group <chn_id>`. Then once the outage clears, `hgy group sync-mls --group <chn>`
    //    recovers cleanly (`bootstrapped: true`).
    mock_set_fail_put_group_info(&ctrl_tx, true).await?;
    let create_fail_gi = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "create", "--member", &member_agent_id, "--json"],
    )
    .await?;
    assert_eq!(
        create_fail_gi.status.code(),
        Some(0),
        "GroupInfo upload failure during channel create must still exit 0; stderr={}",
        String::from_utf8_lossy(&create_fail_gi.stderr)
    );
    let dto_fail_gi: GroupDto = serde_json::from_slice(&create_fail_gi.stdout)?;
    assert_eq!(dto_fail_gi.group_id, chn_fail_gi);
    let fail_gi_stderr = String::from_utf8_lossy(&create_fail_gi.stderr);
    assert!(
        fail_gi_stderr.contains(&format!("warning: group {chn_fail_gi} created"))
            && fail_gi_stderr.contains("SERVICE_UNAVAILABLE")
            && fail_gi_stderr.contains(&format!(
                "next: run `hgy group sync-mls --group {chn_fail_gi}`"
            )),
        "expected best-effort warning with sync-mls recovery on stderr, got: {fail_gi_stderr}"
    );

    mock_set_fail_put_group_info(&ctrl_tx, false).await?;
    let recover_sync = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "sync-mls", "--group", &chn_fail_gi, "--json"],
    )
    .await?;
    assert_eq!(
        recover_sync.status.code(),
        Some(0),
        "sync-mls recovery failed: {}",
        String::from_utf8_lossy(&recover_sync.stderr)
    );
    let sync_json: Value = serde_json::from_slice(&recover_sync.stdout)?;
    assert_eq!(sync_json["group_id"], chn_fail_gi);
    assert_eq!(sync_json["mls_epoch"], 0);
    assert_eq!(sync_json["bootstrapped"], true);
    let stats_after_recover = mock_stats(&ctrl_tx).await?;
    assert_eq!(
        stats_after_recover.put_group_info_channels,
        vec![chn_auto_plain, chn_auto_json, chn_fail_gi],
        "sync-mls recovery must upload epoch-0 GroupInfo for the failed channel"
    );

    // 5. `hgy group join` hitting `404 NOT_FOUND` "group_info not found" marks retryable=true
    //    and attaches the retry/owner-bootstrap hint.
    let join_unbootstrapped = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "join", &chn_unbootstrapped_join],
    )
    .await?;
    assert_eq!(join_unbootstrapped.status.code(), Some(5));
    let err_gi = parse_err_body(&join_unbootstrapped)?;
    assert_eq!(err_gi.code, ErrorCode::NotFound);
    assert_eq!(err_gi.message, "group_info not found");
    assert!(
        err_gi.retryable,
        "missing group_info on channel join should mark retryable=true"
    );
    assert_eq!(
        err_gi.hint.as_deref(),
        Some(
            format!(
                "if the group was created moments ago, retry shortly; otherwise the group owner must run `hgy group sync-mls --group {chn_unbootstrapped_join}`"
            )
            .as_str()
        )
    );

    // 6. Control: `hgy group join` hitting `404 NOT_FOUND` "group not found" keeps
    //    retryable=false and omits that hint.
    let join_missing = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "join", &missing_channel_id],
    )
    .await?;
    assert_eq!(join_missing.status.code(), Some(5));
    let err_missing = parse_err_body(&join_missing)?;
    assert_eq!(err_missing.code, ErrorCode::NotFound);
    assert_eq!(err_missing.message, "group not found");
    assert!(!err_missing.retryable);
    assert_eq!(err_missing.hint, None);

    let _ = ctrl_tx.send(MockControl::Stop).await;
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
