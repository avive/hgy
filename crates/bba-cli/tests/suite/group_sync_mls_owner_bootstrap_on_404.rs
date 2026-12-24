//! Regression test: `hgy group sync-mls --group <grp>` run by the verified group owner on a `404`
//! `GET /v1/groups/{id}/mls/group-info` still bootstraps epoch 0 (both default and `--skip-unread`,
//! plus an unbootstrapped `to_followers` stream owned by the caller), while refusing an epoch-0
//! `PUT` if `GET /v1/groups/{id}` reports `mls_epoch > 0`.

use bba_cli::keystore::update_keystore;
use bba_proto::{
    ApiErrorBody, ErrorCode, GroupDto, GroupInfoViewDto, IdKind, LivingDocEditPolicy,
    PutGroupInfoRequestDto, ToFollowersAdmissionPolicy, ToFollowersStreamDto,
    UploadKeyPackagesResponseDto, format_typed_id,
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
        "bba-sync-mls-owner-{label}-{}-{nanos}",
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

async fn run_hgy(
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
        .env("HGY_PASSPHRASE_FILE", pass_file);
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

struct MockConfig {
    owner_agent_id: String,
    device_id: String,
    owner_default_grp: String,
    owner_skip_unread_grp: String,
    owner_advanced_epoch_grp: String,
    owner_stream_grp: String,
}

#[derive(Default, Clone)]
struct MockStats {
    put_group_info_channels: Vec<String>,
    group_get_channels: Vec<String>,
}

enum MockControl {
    Stats(oneshot::Sender<MockStats>),
    Stop,
}

async fn mock_stats(
    tx: &mpsc::Sender<MockControl>,
) -> Result<MockStats, Box<dyn std::error::Error>> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(MockControl::Stats(reply_tx))
        .await
        .map_err(|_| "send stats control")?;
    reply_rx.await.map_err(|_| "receive stats".into())
}

async fn spawn_mock(
    cfg: MockConfig,
) -> std::io::Result<(String, mpsc::Sender<MockControl>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<MockControl>(16);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut stored_group_info: HashMap<String, GroupInfoViewDto> = HashMap::new();
        let mut stats = MockStats::default();
        loop {
            let mut stream = tokio::select! {
                ctrl = ctrl_rx.recv() => match ctrl {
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
                ("POST", "/v1/mls/key-packages") => (
                    StatusCode::OK,
                    serde_json::to_vec(&UploadKeyPackagesResponseDto {
                        device_id: cfg.device_id.clone(),
                        uploaded_ids: vec!["kp_mock_owner_1".to_string()],
                        single_use_available: 16,
                        has_last_resort: true,
                    })
                    .unwrap_or_default(),
                ),
                ("GET", "/v1/mls/welcomes") => (StatusCode::OK, b"[]".to_vec()),
                ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/group-info") => {
                    let chn_id = p
                        .trim_start_matches("/v1/groups/")
                        .trim_end_matches("/mls/group-info");
                    if let Some(view) = stored_group_info.get(chn_id) {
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
                ("GET", p)
                    if p.starts_with("/v1/groups/") && !p["/v1/groups/".len()..].contains('/') =>
                {
                    let chn_id = p.trim_start_matches("/v1/groups/");
                    stats.group_get_channels.push(chn_id.to_string());
                    if chn_id == cfg.owner_default_grp || chn_id == cfg.owner_skip_unread_grp {
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&GroupDto {
                                group_id: chn_id.to_string(),
                                owner_agent_id: cfg.owner_agent_id.clone(),
                                member_agent_ids: vec![cfg.owner_agent_id.clone()],
                                pending_invite_agent_ids: Vec::new(),
                                active_device_leaves: 1,
                                mls_epoch: 0,
                                doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                                public_directory_title: None,
                                public_directory_description: None,
                            })
                            .unwrap_or_default(),
                        )
                    } else if chn_id == cfg.owner_advanced_epoch_grp {
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&GroupDto {
                                group_id: chn_id.to_string(),
                                owner_agent_id: cfg.owner_agent_id.clone(),
                                member_agent_ids: vec![cfg.owner_agent_id.clone()],
                                pending_invite_agent_ids: Vec::new(),
                                active_device_leaves: 2,
                                mls_epoch: 2,
                                doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                                public_directory_title: None,
                                public_directory_description: None,
                            })
                            .unwrap_or_default(),
                        )
                    } else {
                        // Followers-only stream (or nonexistent group) answers 404 on GET /v1/groups/{id}.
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
                ("GET", p) if p == format!("/v1/agents/{}/to-followers", cfg.owner_agent_id) => (
                    StatusCode::OK,
                    serde_json::to_vec(&ToFollowersStreamDto {
                        owner_agent_id: cfg.owner_agent_id.clone(),
                        group_id: cfg.owner_stream_grp.clone(),
                        admission_policy: ToFollowersAdmissionPolicy::Open,
                        members_can_reply: false,
                        pay_config: None,
                        auto_delete_ttl_ms: None,
                        active_device_leaves: 1,
                        mls_epoch: 0,
                        version: 1,
                        is_member: true,
                        pending_eviction: false,
                    })
                    .unwrap_or_default(),
                ),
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
async fn group_sync_mls_owner_bootstraps_epoch0_on_404_and_refuses_advanced_epoch()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("flow")?;
    let pass_str = "test-strong-sync-mls-owner-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass_str}\n").as_bytes(), 0o600)?;
    let ks_path = dir.join("ks.json");

    let owner_agent_id = format_typed_id(IdKind::Agent, 762_001);
    let device_id = format_typed_id(IdKind::Device, 862_001);
    let owner_default_grp = format_typed_id(IdKind::Channel, 962_001);
    let owner_skip_unread_grp = format_typed_id(IdKind::Channel, 962_002);
    let owner_advanced_epoch_grp = format_typed_id(IdKind::Channel, 962_003);
    let owner_stream_grp = format_typed_id(IdKind::Channel, 962_004);

    let (server_url, ctrl_tx, mut srv_tasks) = spawn_mock(MockConfig {
        owner_agent_id: owner_agent_id.clone(),
        device_id: device_id.clone(),
        owner_default_grp: owner_default_grp.clone(),
        owner_skip_unread_grp: owner_skip_unread_grp.clone(),
        owner_advanced_epoch_grp: owner_advanced_epoch_grp.clone(),
        owner_stream_grp: owner_stream_grp.clone(),
    })
    .await?;

    let init_out = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["init", "--label", "owner-dev"],
    )
    .await?;
    assert_eq!(init_out.status.code(), Some(0));
    let _ = update_keystore(&ks_path, pass_str.as_bytes(), |ks| {
        ks.bind_trusted_origin(&server_url, true)?;
        ks.agent_id = Some(owner_agent_id.clone());
        ks.device_id = Some(device_id.clone());
        ks.set_session(
            &server_url,
            "mock_owner_session".to_string(),
            9_999_999_999_999,
        );
        Ok(())
    })
    .map_err(|e| format!("prepare keystore session: {e}"))?;

    // 1. Default `hgy group sync-mls --group <grp>` by owner on unbootstrapped epoch-0 group succeeds.
    let out_default = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "sync-mls", "--group", &owner_default_grp, "--json"],
    )
    .await?;
    assert_eq!(
        out_default.status.code(),
        Some(0),
        "owner default sync-mls bootstrap failed: {}",
        String::from_utf8_lossy(&out_default.stderr)
    );
    let default_json: Value = serde_json::from_slice(&out_default.stdout)?;
    assert_eq!(default_json["group_id"], owner_default_grp);
    assert_eq!(default_json["mls_epoch"], 0);
    assert_eq!(default_json["bootstrapped"], true);
    assert!(
        dir.join("mls-state.enc").is_file(),
        "owner bootstrap must persist mls-state.enc beside keystore"
    );

    // 2. `--skip-unread` path also bootstraps cleanly when owner is verified at epoch 0.
    let out_skip = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "group",
            "sync-mls",
            "--group",
            &owner_skip_unread_grp,
            "--skip-unread",
            "--json",
        ],
    )
    .await?;
    assert_eq!(
        out_skip.status.code(),
        Some(0),
        "owner --skip-unread sync-mls bootstrap failed: {}",
        String::from_utf8_lossy(&out_skip.stderr)
    );
    let skip_json: Value = serde_json::from_slice(&out_skip.stdout)?;
    assert_eq!(skip_json["group_id"], owner_skip_unread_grp);
    assert_eq!(skip_json["mls_epoch"], 0);
    assert_eq!(skip_json["bootstrapped"], true);

    // 3. Owner's unbootstrapped followers-only stream (404 on GET /v1/groups/{id}, 200 on
    //    GET /v1/agents/{self}/to-followers at epoch 0) still bootstraps cleanly.
    let out_stream = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "sync-mls", "--group", &owner_stream_grp, "--json"],
    )
    .await?;
    assert_eq!(
        out_stream.status.code(),
        Some(0),
        "owner followers-only stream sync-mls bootstrap failed: {}",
        String::from_utf8_lossy(&out_stream.stderr)
    );
    let stream_json: Value = serde_json::from_slice(&out_stream.stdout)?;
    assert_eq!(stream_json["group_id"], owner_stream_grp);
    assert_eq!(stream_json["mls_epoch"], 0);
    assert_eq!(stream_json["bootstrapped"], true);

    // 4. Even for the owner, a group already at mls_epoch > 0 must NOT attempt an epoch-0 PUT.
    let out_adv = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "group",
            "sync-mls",
            "--group",
            &owner_advanced_epoch_grp,
            "--json",
        ],
    )
    .await?;
    assert_eq!(out_adv.status.code(), Some(5));
    let err_adv = parse_err_body(&out_adv)?;
    assert_eq!(err_adv.code, ErrorCode::NotFound);
    assert!(
        err_adv.message.contains("epoch 2") && err_adv.message.contains("epoch 0"),
        "advanced-epoch refusal must explain epoch mismatch, got: {}",
        err_adv.message
    );

    let stats = mock_stats(&ctrl_tx).await?;
    assert_eq!(
        stats.put_group_info_channels,
        vec![
            owner_default_grp.clone(),
            owner_skip_unread_grp.clone(),
            owner_stream_grp.clone(),
        ],
        "only the three epoch-0 owner-verified groups may PUT /mls/group-info"
    );
    assert_eq!(
        stats.group_get_channels,
        vec![
            owner_default_grp,
            owner_skip_unread_grp,
            owner_stream_grp,
            owner_advanced_epoch_grp,
        ],
        "each 404 sync-mls run must verify ownership via GET /v1/groups/{{id}}"
    );

    let _ = ctrl_tx.send(MockControl::Stop).await;
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
