//! Regression test: `hgy group sync-mls --group <grp>` run by a non-owner (applicant waiting for
//! join approval, non-member, post-approval race, or non-owner member of an unbootstrapped group)
//! MUST NOT send `PUT /v1/groups/{id}/mls/group-info` on `404 NOT_FOUND`, and MUST exit non-zero
//! with an existing `ErrorCode` and actionable next-step guidance naming `hgy group join --group`.

use bba_cli::keystore::update_keystore;
use bba_proto::{
    ApiErrorBody, ErrorCode, GroupDto, IdKind, LivingDocEditPolicy, UploadKeyPackagesResponseDto,
    format_typed_id,
};
use http::StatusCode;
use serde_json::json;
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
        "bba-sync-mls-non-owner-{label}-{}-{nanos}",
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
    applicant_agent_id: String,
    owner_agent_id: String,
    device_id: String,
    pending_applicant_grp: String,
    non_owner_unbootstrapped_grp: String,
    raced_approval_grp: String,
    forbidden_probe_grp: String,
}

#[derive(Default, Clone)]
struct MockStats {
    put_group_info_channels: Vec<String>,
    group_get_channels: Vec<String>,
    to_followers_get_hits: usize,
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
            let mut buf = Vec::with_capacity(8192);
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

            let (status, resp_body) = match (method.as_str(), path) {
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
                ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/group-info") => {
                    let chn_id = p
                        .trim_start_matches("/v1/groups/")
                        .trim_end_matches("/mls/group-info");
                    // The real server marks a group that has no `GroupInfo` yet with a hint.
                    let body = if chn_id == cfg.non_owner_unbootstrapped_grp {
                        json!({
                            "code": "NOT_FOUND",
                            "message": "group_info not found",
                            "hint": "group_info_unattested",
                            "retryable": false,
                        })
                    } else {
                        json!({
                            "code": "NOT_FOUND",
                            "message": "group not found",
                            "retryable": false,
                        })
                    };
                    (
                        StatusCode::NOT_FOUND,
                        serde_json::to_vec(&body).unwrap_or_default(),
                    )
                }
                ("PUT", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/group-info") => {
                    let chn_id = p
                        .trim_start_matches("/v1/groups/")
                        .trim_end_matches("/mls/group-info")
                        .to_string();
                    stats.put_group_info_channels.push(chn_id);
                    (
                        StatusCode::BAD_REQUEST,
                        serde_json::to_vec(&json!({
                            "code": "INVALID_INPUT",
                            "message": "GroupInfo MLS group_id does not match group's pinned group_id",
                            "retryable": false,
                        }))
                        .unwrap_or_default(),
                    )
                }
                ("GET", p)
                    if p.starts_with("/v1/groups/") && !p["/v1/groups/".len()..].contains('/') =>
                {
                    let chn_id = p.trim_start_matches("/v1/groups/");
                    stats.group_get_channels.push(chn_id.to_string());
                    if chn_id == cfg.non_owner_unbootstrapped_grp {
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&GroupDto {
                                group_id: chn_id.to_string(),
                                owner_agent_id: cfg.owner_agent_id.clone(),
                                member_agent_ids: vec![
                                    cfg.owner_agent_id.clone(),
                                    cfg.applicant_agent_id.clone(),
                                ],
                                pending_invite_agent_ids: Vec::new(),
                                active_device_leaves: 1,
                                mls_epoch: 0,
                                doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                                public_directory_title: None,
                                public_directory_description: None,
                            })
                            .unwrap_or_default(),
                        )
                    } else if chn_id == cfg.raced_approval_grp {
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&GroupDto {
                                group_id: chn_id.to_string(),
                                owner_agent_id: cfg.owner_agent_id.clone(),
                                member_agent_ids: vec![
                                    cfg.owner_agent_id.clone(),
                                    cfg.applicant_agent_id.clone(),
                                ],
                                pending_invite_agent_ids: Vec::new(),
                                active_device_leaves: 2,
                                mls_epoch: 1,
                                doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                                public_directory_title: None,
                                public_directory_description: None,
                            })
                            .unwrap_or_default(),
                        )
                    } else if chn_id == cfg.forbidden_probe_grp {
                        (
                            StatusCode::FORBIDDEN,
                            serde_json::to_vec(&json!({
                                "code": "FORBIDDEN",
                                "message": "device has been removed from this group",
                                "retryable": false,
                            }))
                            .unwrap_or_default(),
                        )
                    } else if chn_id == cfg.pending_applicant_grp {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "group not found",
                                "retryable": false,
                            }))
                            .unwrap_or_default(),
                        )
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "unexpected mock group",
                                "retryable": false,
                            }))
                            .unwrap_or_default(),
                        )
                    }
                }
                ("GET", p) if p.starts_with("/v1/agents/") && p.ends_with("/to-followers") => {
                    stats.to_followers_get_hits += 1;
                    (
                        StatusCode::NOT_FOUND,
                        serde_json::to_vec(&json!({
                            "code": "NOT_FOUND",
                            "message": "to-followers stream not found",
                            "retryable": false,
                        }))
                        .unwrap_or_default(),
                    )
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
async fn group_sync_mls_non_owner_404_never_puts_and_hints_group_join()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("flow")?;
    let pass_str = "test-strong-sync-mls-non-owner-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass_str}\n").as_bytes(), 0o600)?;
    let ks_path = dir.join("ks.json");

    let applicant_agent_id = format_typed_id(IdKind::Agent, 761_001);
    let owner_agent_id = format_typed_id(IdKind::Agent, 761_002);
    let device_id = format_typed_id(IdKind::Device, 861_001);
    let pending_applicant_grp = format_typed_id(IdKind::Channel, 961_001);
    let non_owner_unbootstrapped_grp = format_typed_id(IdKind::Channel, 961_002);
    let raced_approval_grp = format_typed_id(IdKind::Channel, 961_003);
    let forbidden_probe_grp = format_typed_id(IdKind::Channel, 961_004);

    let (server_url, ctrl_tx, mut srv_tasks) = spawn_mock(MockConfig {
        applicant_agent_id: applicant_agent_id.clone(),
        owner_agent_id: owner_agent_id.clone(),
        device_id: device_id.clone(),
        pending_applicant_grp: pending_applicant_grp.clone(),
        non_owner_unbootstrapped_grp: non_owner_unbootstrapped_grp.clone(),
        raced_approval_grp: raced_approval_grp.clone(),
        forbidden_probe_grp: forbidden_probe_grp.clone(),
    })
    .await?;

    let init_out = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["init", "--label", "applicant-dev"],
    )
    .await?;
    assert_eq!(init_out.status.code(), Some(0));
    let _ = update_keystore(&ks_path, pass_str.as_bytes(), |ks| {
        ks.bind_trusted_origin(&server_url, true)?;
        ks.agent_id = Some(applicant_agent_id.clone());
        ks.device_id = Some(device_id.clone());
        ks.set_session(
            &server_url,
            "mock_applicant_session".to_string(),
            9_999_999_999_999,
        );
        Ok(())
    })
    .map_err(|e| format!("prepare keystore session: {e}"))?;

    // 1. Applicant waiting for approval: 404 on GroupInfo + 404 on GET /v1/groups/{id}
    //    must exit 5 (NOT_FOUND), issue ZERO PUT /mls/group-info, and name `hgy group join --group`.
    let expected_join_cmd = format!("hgy group join --group {pending_applicant_grp}");
    for args in [
        vec!["group", "sync-mls", "--group", &pending_applicant_grp],
        vec![
            "group",
            "sync-mls",
            "--group",
            &pending_applicant_grp,
            "--json",
        ],
        vec![
            "group",
            "sync-mls",
            "--group",
            &pending_applicant_grp,
            "--skip-unread",
            "--json",
        ],
    ] {
        let out = run_hgy(&dir, &server_url, &ks_path, &pass_file, &args).await?;
        assert_eq!(
            out.status.code(),
            Some(5),
            "applicant sync-mls ({args:?}) must exit 5; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_err_body(&out)?;
        assert_eq!(err.code, ErrorCode::NotFound);
        assert!(!err.retryable);
        assert!(
            err.message.contains("not a member yet")
                && err.message.contains("waiting for approval")
                && err.message.contains(&expected_join_cmd),
            "applicant error message must explain pending approval and next step, got: {}",
            err.message
        );
        assert!(
            err.hint
                .as_deref()
                .is_some_and(|h| h.contains(&expected_join_cmd)),
            "applicant error hint must name `{expected_join_cmd}`, got: {:?}",
            err.hint
        );
    }

    // 2. Non-owner member of an unbootstrapped group: 404 "group_info not found" + 200 GroupDto
    //    owned by another agent must NOT PUT and must tell the caller only the owner can bootstrap.
    let out_member = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "group",
            "sync-mls",
            "--group",
            &non_owner_unbootstrapped_grp,
            "--json",
        ],
    )
    .await?;
    assert_eq!(out_member.status.code(), Some(5));
    let err_member = parse_err_body(&out_member)?;
    assert_eq!(err_member.code, ErrorCode::NotFound);
    assert!(err_member.retryable);
    assert!(
        err_member
            .message
            .contains("only the group owner can bootstrap"),
        "non-owner member message must state owner-only bootstrap, got: {}",
        err_member.message
    );
    assert!(
        err_member.hint.as_deref().is_some_and(|h| {
            h.contains(&format!(
                "hgy group join --group {non_owner_unbootstrapped_grp}"
            ))
        }),
        "non-owner member hint must name `hgy group join --group`, got: {:?}",
        err_member.hint
    );

    // 3. Approval race: 404 "group not found" on GroupInfo followed by 200 GroupDto owned by
    //    another agent (approval landed between calls) must still refuse PUT and hint `group join`.
    let out_race = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "group",
            "sync-mls",
            "--group",
            &raced_approval_grp,
            "--json",
        ],
    )
    .await?;
    assert_eq!(out_race.status.code(), Some(5));
    let err_race = parse_err_body(&out_race)?;
    assert_eq!(err_race.code, ErrorCode::NotFound);
    assert!(
        err_race
            .hint
            .as_deref()
            .is_some_and(|h| h.contains(&format!("hgy group join --group {raced_approval_grp}"))),
        "raced approval hint must name `hgy group join --group`, got: {:?}",
        err_race.hint
    );

    // 4. Non-404 error from GET /v1/groups/{id} (403 FORBIDDEN) fails closed without PUT and
    //    propagates the server error.
    let out_forbidden = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "group",
            "sync-mls",
            "--group",
            &forbidden_probe_grp,
            "--json",
        ],
    )
    .await?;
    assert_eq!(out_forbidden.status.code(), Some(3));
    let err_forbidden = parse_err_body(&out_forbidden)?;
    assert_eq!(err_forbidden.code, ErrorCode::Forbidden);

    let stats = mock_stats(&ctrl_tx).await?;
    assert!(
        stats.put_group_info_channels.is_empty(),
        "non-owner sync-mls must NEVER send PUT /mls/group-info, got: {:?}",
        stats.put_group_info_channels
    );
    assert_eq!(
        stats.to_followers_get_hits, 0,
        "applicant 404 'group not found' must not probe /to-followers"
    );
    assert_eq!(
        stats.group_get_channels.len(),
        6,
        "every 404 sync-mls run must verify ownership via GET /v1/groups/{{id}}"
    );

    let _ = ctrl_tx.send(MockControl::Stop).await;
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
