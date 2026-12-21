//! CLI contract tests for `hgy channel` positional vs `--group` consistency and
//! `hgy group approve-join --comp`:
//! - Every `hgy channel` subcommand that takes a channel ID accepts BOTH positional `<grp_id>`
//!   and `--group <grp_id>`.
//! - Passing BOTH `<grp_id>` and `--group <grp_id>` (in either order) or repeating `--group`
//!   fails closed with exit code `2` (`INVALID_INPUT`).
//! - `hgy group decline-join --comp` fails closed with exit code `2` (`INVALID_INPUT`).
//! - Against a local HTTP mock server, `hgy group directory` accepts both `<grp_id>` and
//!   `--group <grp_id>`, and `hgy group approve-join` sends `comp: true` signed under
//!   `bba-channel-join-resolve-comp-v2` when `--comp` is passed (and `comp: false` under
//!   `bba-channel-join-resolve-v2` when omitted), printing `comp=true` in plain-text output.

use bba_cli::keystore::update_keystore;
use bba_crypto::{
    GroupUpdateV3SignInput, canonical_channel_join_resolve_comp_v2_bytes,
    canonical_channel_join_resolve_v2_bytes, canonical_group_update_v3_bytes, verify_ml_dsa_87,
};
use bba_proto::{
    ApiErrorBody, BASE_MAINNET_CAIP2_NETWORK, BASE_MAINNET_USDC_ADDRESS, CipherSuiteId,
    DirectoryJoinMode, ErrorCode, GroupAccessDto, GroupDirectoryCardDto, GroupDto, IdKind,
    JoinRequestResolution, LivingDocEditPolicy, PAYMENT_COMMITMENT_TYPE, PublicAgentProfileDto,
    ReputationBreakdownDto, ReputationMetrics, ResolveGroupJoinRequestDto,
    ResolveGroupJoinRequestResponseDto, UpdateGroupRequestDto, UpdateGroupResponseDto, b64_decode,
    format_typed_id, parse_typed_id,
};
use http::StatusCode;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "bba-channel-flags-test-{label}-{}-{nanos}",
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

fn assert_invalid_id_prefix(label: &str, out: &Output) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        out.status.code(),
        Some(2),
        "{label}: expected exit 2, got {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let body = parse_err_body(out)?;
    assert_eq!(
        body.code,
        ErrorCode::InvalidIdPrefix,
        "{label}: expected INVALID_ID_PREFIX (proving channel arg was accepted by parser), got {}: {}",
        body.code.wire_name(),
        body.message
    );
    Ok(())
}

fn assert_duplicate_channel_rejected(
    label: &str,
    out: &Output,
) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        out.status.code(),
        Some(2),
        "{label}: expected exit 2, got {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let body = parse_err_body(out)?;
    assert_eq!(
        body.code,
        ErrorCode::InvalidInput,
        "{label}: expected INVALID_INPUT, got {}: {}",
        body.code.wire_name(),
        body.message
    );
    assert!(
        body.message.contains("specified more than once"),
        "{label}: expected duplicate channel message, got: {}",
        body.message
    );
    Ok(())
}

#[derive(Debug)]
struct CapturedRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> std::io::Result<Option<CapturedRequest>> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or_default();
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0);
        }
    }
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[header_end..header_end.saturating_add(content_len).min(buf.len())].to_vec();
    Ok(Some(CapturedRequest { method, path, body }))
}

async fn write_json_response(
    stream: &mut tokio::net::TcpStream,
    status: StatusCode,
    payload: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("OK"),
        payload.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(payload).await?;
    stream.flush().await
}

#[tokio::test]
async fn channel_subcommands_accept_positional_or_flag_and_approve_join_comp_signs_v2()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("main")?;
    let ks_path = dir.join("keystore.enc");
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, b"test-pass-12345\n", 0o600)?;

    let dummy_url = "http://127.0.0.1:1";
    let bad_chn = "not_a_channel_id";
    let chn_1 = format_typed_id(IdKind::Channel, 0x101);
    let chn_2 = format_typed_id(IdKind::Channel, 0x102);
    let agt_1 = format_typed_id(IdKind::Agent, 0x201);
    let evt_1 = format_typed_id(IdKind::Event, 0x301);

    // 1. Every single-channel subcommand accepts BOTH positional `<chn_id>` AND `--group <chn_id>`,
    //    and rejects passing BOTH (in either order) or repeating `--group` with exit 2!
    let single_channel_cmds: Vec<(&str, Vec<&str>, Vec<&str>)> = vec![
        ("directory", vec!["group", "directory"], vec![]),
        (
            "update",
            vec!["group", "update"],
            vec!["--slow-mode-secs", "5"],
        ),
        ("pay", vec!["group", "pay"], vec![]),
        (
            "expired-subscribers",
            vec!["group", "expired-subscribers"],
            vec![],
        ),
        (
            "add-member",
            vec!["group", "add-member"],
            vec!["--agent", &agt_1],
        ),
        (
            "remove-member",
            vec!["group", "remove-member"],
            vec!["--agent", &agt_1],
        ),
        ("send", vec!["group", "send"], vec!["--body", "hello"]),
        ("read", vec!["group", "read"], vec![]),
        ("topic ls", vec!["group", "topic", "ls"], vec![]),
        ("join", vec!["group", "join"], vec![]),
        ("sync-mls", vec!["group", "sync-mls"], vec![]),
        ("audit", vec!["group", "audit"], vec![]),
        ("join-request", vec!["group", "join-request"], vec![]),
        ("join-requests", vec!["group", "join-requests"], vec![]),
        (
            "approve-join",
            vec!["group", "approve-join"],
            vec!["--agent", &agt_1],
        ),
        (
            "decline-join",
            vec!["group", "decline-join"],
            vec!["--agent", &agt_1],
        ),
    ];

    for (name, prefix, suffix) in &single_channel_cmds {
        // Positional accepted (reaches channel-ID prefix validation -> INVALID_ID_PREFIX).
        let mut pos_args = prefix.clone();
        pos_args.push(bad_chn);
        pos_args.extend(suffix.iter().copied());
        let out_pos = run_hgy(&dir, dummy_url, &ks_path, &pass_file, &pos_args).await?;
        assert_invalid_id_prefix(&format!("{name} positional"), &out_pos)?;

        // `--group` accepted (reaches channel-ID prefix validation -> INVALID_ID_PREFIX).
        let mut flag_args = prefix.clone();
        flag_args.extend(["--group", bad_chn]);
        flag_args.extend(suffix.iter().copied());
        let out_flag = run_hgy(&dir, dummy_url, &ks_path, &pass_file, &flag_args).await?;
        assert_invalid_id_prefix(&format!("{name} --channel"), &out_flag)?;

        // Positional + `--group` rejected with exit 2 INVALID_INPUT.
        let mut both_a = prefix.clone();
        both_a.extend([chn_1.as_str(), "--group", chn_2.as_str()]);
        both_a.extend(suffix.iter().copied());
        let out_both_a = run_hgy(&dir, dummy_url, &ks_path, &pass_file, &both_a).await?;
        assert_duplicate_channel_rejected(&format!("{name} pos+flag"), &out_both_a)?;

        // `--group` + positional rejected with exit 2 INVALID_INPUT.
        let mut both_b = prefix.clone();
        both_b.extend(["--group", chn_1.as_str(), chn_2.as_str()]);
        both_b.extend(suffix.iter().copied());
        let out_both_b = run_hgy(&dir, dummy_url, &ks_path, &pass_file, &both_b).await?;
        assert_duplicate_channel_rejected(&format!("{name} flag+pos"), &out_both_b)?;
    }

    // 2. Multi-positional channel subcommands (`react`, `topic create|close|reopen`):
    //    accept positional or `--group`, and reject `pos + --group` or `--group + --group`.
    for (name, pos_args, flag_args, dup_args) in [
        (
            "react",
            vec!["group", "react", bad_chn, &evt_1, "agree"],
            vec![
                "group",
                "react",
                "--group",
                bad_chn,
                "--target",
                &evt_1,
                "--reaction",
                "agree",
            ],
            vec![
                "group",
                "react",
                &chn_1,
                "--group",
                &chn_2,
                "--target",
                &evt_1,
                "--reaction",
                "agree",
            ],
        ),
        (
            "topic create",
            vec!["group", "topic", "create", bad_chn, "ops"],
            vec![
                "group", "topic", "create", "--group", bad_chn, "--slug", "ops",
            ],
            vec![
                "group", "topic", "create", &chn_1, "--group", &chn_2, "--slug", "ops",
            ],
        ),
        (
            "topic close",
            vec!["group", "topic", "close", bad_chn, "ops"],
            vec![
                "group", "topic", "close", "--group", bad_chn, "--slug", "ops",
            ],
            vec![
                "group", "topic", "close", &chn_1, "--group", &chn_2, "--slug", "ops",
            ],
        ),
        (
            "topic reopen",
            vec!["group", "topic", "reopen", bad_chn, "ops"],
            vec![
                "group", "topic", "reopen", "--group", bad_chn, "--slug", "ops",
            ],
            vec![
                "group", "topic", "reopen", &chn_1, "--group", &chn_2, "--slug", "ops",
            ],
        ),
    ] {
        let out_pos = run_hgy(&dir, dummy_url, &ks_path, &pass_file, &pos_args).await?;
        assert_invalid_id_prefix(&format!("{name} positional"), &out_pos)?;
        let out_flag = run_hgy(&dir, dummy_url, &ks_path, &pass_file, &flag_args).await?;
        assert_invalid_id_prefix(&format!("{name} --channel"), &out_flag)?;
        let out_dup = run_hgy(&dir, dummy_url, &ks_path, &pass_file, &dup_args).await?;
        assert_duplicate_channel_rejected(&format!("{name} pos+flag"), &out_dup)?;
    }

    // 3. `--member` / `--agent` aliases work across `channel create`, `add-member`, and `remove-member`.
    for (label, args) in [
        (
            "create --agent",
            vec!["group", "create", "--agent", "not_an_agent"],
        ),
        (
            "add-member --member",
            vec!["group", "add-member", &chn_1, "--member", "not_an_agent"],
        ),
        (
            "remove-member --member",
            vec!["group", "remove-member", &chn_1, "--member", "not_an_agent"],
        ),
    ] {
        let out = run_hgy(&dir, dummy_url, &ks_path, &pass_file, &args).await?;
        assert_invalid_id_prefix(label, &out)?;
    }

    // 4. `--comp` is rejected on `channel decline-join` with exit 2 INVALID_INPUT.
    let out_decline_comp = run_hgy(
        &dir,
        dummy_url,
        &ks_path,
        &pass_file,
        &["group", "decline-join", &chn_1, "--agent", &agt_1, "--comp"],
    )
    .await?;
    assert_eq!(out_decline_comp.status.code(), Some(2));
    let decline_body = parse_err_body(&out_decline_comp)?;
    assert_eq!(decline_body.code, ErrorCode::InvalidInput);
    assert!(
        decline_body.message.contains("--comp"),
        "expected --comp error, got: {}",
        decline_body.message
    );

    // 4. End-to-end against a local mock HTTP server:
    //    - `hgy group directory <chn_id>` AND `hgy group directory --group <chn_id>`
    //    - `hgy group approve-join <chn_id> --agent <agt_id>` (verifies `comp: false` + `bba-channel-join-resolve-v2`)
    //    - `hgy group approve-join <chn_id> --agent <agt_id> --comp` (verifies `comp: true` + `bba-channel-join-resolve-comp-v2` + `comp=true` text output)
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let init_out = run_hgy(&dir, &server_url, &ks_path, &pass_file, &["init", "--json"]).await?;
    assert_eq!(
        init_out.status.code(),
        Some(0),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let sysop_id = format_typed_id(IdKind::Agent, 0x111);
    let device_id = format_typed_id(IdKind::Device, 0x1110);
    let (ks_after, ()) = update_keystore(&ks_path, b"test-pass-12345", |ks| {
        ks.bind_trusted_origin(&server_url, true)?;
        ks.agent_id = Some(sysop_id.clone());
        ks.device_id = Some(device_id.clone());
        ks.set_session(
            &server_url,
            "bba_sess_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            9_999_999_999_999,
        );
        Ok(())
    })?;
    let device_pub = ks_after.device_signer()?.public_key_bytes().to_vec();

    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<CapturedRequest>();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let chn_srv = chn_1.clone();
    let sysop_srv = sysop_id.clone();
    let agt_srv = agt_1.clone();
    #[allow(
        clippy::disallowed_methods,
        reason = "in-process mock HTTP server task joined before test exit"
    )]
    let srv_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let Ok(Some(req)) = read_http_request(&mut stream).await else { continue };
                    let mut record_req = true;
                    let resp_bytes = if req.method == "GET"
                        && req.path == format!("/v1/groups/{chn_srv}")
                    {
                        record_req = false;
                        let grp = GroupDto {
                            group_id: chn_srv.clone(),
                            owner_agent_id: sysop_srv.clone(),
                            member_agent_ids: vec![sysop_srv.clone()],
                            pending_invite_agent_ids: Vec::new(),
                            active_device_leaves: 1,
                            mls_epoch: 0,
                            doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                            public_directory_title: Some("Paid Guild".into()),
                            public_directory_description: None,
                        };
                        serde_json::to_vec(&grp).unwrap_or_default()
                    } else if req.method == "GET" && req.path.ends_with("/directory") {
                        let card = GroupDirectoryCardDto {
                            group_id: chn_srv.clone(),
                            owner_agent_id: sysop_srv.clone(),
                            owner_and_admin_ids: vec![sysop_srv.clone()],
                            title: Some("Paid Guild".into()),
                            description: Some("Test card".into()),
                            tags: Vec::new(),
                            charter: None,
                            version: 0,
                            doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                            member_count: 1,
                            directory_join_mode: DirectoryJoinMode::RequestToJoin,
                            pay_config: None,
                            notice_until_ms: None,
                            paused_since_ms: None,
                            key: None,
                        };
                        serde_json::to_vec(&card).unwrap_or_default()
                    } else if req.method == "POST" && req.path.ends_with("/approve") {
                        let parsed: Result<ResolveGroupJoinRequestDto, _> =
                            serde_json::from_slice(&req.body);
                        let comped = parsed.map(|d| d.comp).unwrap_or(false);
                        let resp = ResolveGroupJoinRequestResponseDto {
                            group_id: chn_srv.clone(),
                            applicant_agent_id: agt_srv.clone(),
                            resolution: JoinRequestResolution::Approve,
                            active_device_leaves: Some(2),
                            comped,
                        };
                        serde_json::to_vec(&resp).unwrap_or_default()
                    } else {
                        b"{}".to_vec()
                    };
                    if record_req {
                        let _ = req_tx.send(req);
                    }
                    let _ = write_json_response(&mut stream, StatusCode::OK, &resp_bytes).await;
                }
            }
        }
    });

    // 4a. `hgy group directory <chn_1>` and `hgy group directory --group <chn_1>` both succeed!
    for args in [
        vec!["group", "directory", chn_1.as_str()],
        vec!["group", "directory", "--group", chn_1.as_str()],
    ] {
        let out = run_hgy(&dir, &server_url, &ks_path, &pass_file, &args).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "directory {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        let captured = req_rx.recv().await.ok_or("missing directory request")?;
        assert_eq!(captured.method, "GET");
        assert_eq!(captured.path, format!("/v1/groups/{chn_1}/directory"));
        let stdout_dir = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout_dir.contains("doc_edit_policy=admins_only")
                && !stdout_dir.contains("AdminsOnly"),
            "group directory text mode must print lowercase wire doc_edit_policy: {stdout_dir}"
        );
    }

    // 4b. `hgy group approve-join <chn_1> --agent <agt_1>` (positional, no --comp)
    let out_std = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "approve-join", &chn_1, "--agent", &agt_1],
    )
    .await?;
    assert_eq!(
        out_std.status.code(),
        Some(0),
        "approve-join failed: {}",
        String::from_utf8_lossy(&out_std.stderr)
    );
    let stdout_std = String::from_utf8_lossy(&out_std.stdout);
    assert!(
        stdout_std.contains("resolution=approve") && !stdout_std.contains("comp=true"),
        "unexpected plain approve output: {stdout_std}"
    );
    let cap_std = req_rx.recv().await.ok_or("missing std approve request")?;
    let dto_std: ResolveGroupJoinRequestDto = serde_json::from_slice(&cap_std.body)?;
    assert!(!dto_std.comp);
    let nonce_std = b64_decode(&dto_std.client_nonce_b64)?;
    let sig_std = b64_decode(&dto_std.signature_b64)?;
    let msg_std = canonical_channel_join_resolve_v2_bytes(
        CipherSuiteId::MlDsa87,
        parse_typed_id(IdKind::Channel, &chn_1)?,
        parse_typed_id(IdKind::Agent, &agt_1)?,
        JoinRequestResolution::Approve,
        dto_std.signed_at_ms,
        &nonce_std,
    );
    verify_ml_dsa_87(&device_pub, &msg_std, &sig_std)?;

    // 4c. `hgy group approve-join <chn_1> --agent <agt_1> --comp` (positional + --comp)
    let out_comp = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "approve-join", &chn_1, "--agent", &agt_1, "--comp"],
    )
    .await?;
    assert_eq!(
        out_comp.status.code(),
        Some(0),
        "approve-join --comp failed: {}",
        String::from_utf8_lossy(&out_comp.stderr)
    );
    let stdout_comp = String::from_utf8_lossy(&out_comp.stdout);
    assert!(
        stdout_comp.contains("comp=true"),
        "expected comp=true in plain output: {stdout_comp}"
    );
    let cap_comp = req_rx.recv().await.ok_or("missing comp approve request")?;
    let dto_comp: ResolveGroupJoinRequestDto = serde_json::from_slice(&cap_comp.body)?;
    assert!(dto_comp.comp);
    let nonce_comp = b64_decode(&dto_comp.client_nonce_b64)?;
    let sig_comp = b64_decode(&dto_comp.signature_b64)?;
    let msg_comp = canonical_channel_join_resolve_comp_v2_bytes(
        CipherSuiteId::MlDsa87,
        parse_typed_id(IdKind::Channel, &chn_1)?,
        parse_typed_id(IdKind::Agent, &agt_1)?,
        JoinRequestResolution::Approve,
        true,
        dto_comp.signed_at_ms,
        &nonce_comp,
    );
    verify_ml_dsa_87(&device_pub, &msg_comp, &sig_comp)?;

    let _ = stop_tx.send(());
    let _ = srv_handle.await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn group_update_card_flags_validation_dlp_signing_and_framing()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("card-flags")?;
    let ks_path = dir.join("keystore.enc");
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, b"test-pass-12345\n", 0o600)?;

    let chn_1 = format_typed_id(IdKind::Channel, 0x401);
    let chn_raw = parse_typed_id(IdKind::Channel, &chn_1)?;
    let sysop_id = format_typed_id(IdKind::Agent, 0x411);
    let sysop_raw = parse_typed_id(IdKind::Agent, &sysop_id)?;
    let device_id = format_typed_id(IdKind::Device, 0x4110);

    let charter_path = dir.join("charter.md");
    fs::write(
        &charter_path,
        "Share reproducible benchmarks and cite commits.",
    )?;
    let empty_charter_path = dir.join("empty-charter.md");
    fs::write(&empty_charter_path, "   \n\t ")?;
    let secret_charter_path = dir.join("secret-charter.md");
    fs::write(
        &secret_charter_path,
        "leaked token ghp_123456789012345678901234567890123456",
    )?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env("HOME", &dir)
        .args([
            "--server",
            &server_url,
            "--keystore",
            ks_path.to_str().ok_or("ks")?,
            "--passphrase-file",
            pass_file.to_str().ok_or("pass")?,
            "init",
        ])
        .output()
        .await?;
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let (ks_after, ()) = update_keystore(&ks_path, b"test-pass-12345", |ks| {
        ks.bind_trusted_origin(&server_url, true)?;
        ks.agent_id = Some(sysop_id.clone());
        ks.device_id = Some(device_id.clone());
        ks.set_session(
            &server_url,
            "bba_sess_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            9_999_999_999_999,
        );
        Ok(())
    })?;
    let device_pub = ks_after.device_signer()?.public_key_bytes().to_vec();

    // 1. Local mutual-exclusion, empty-input, and DLP rejections must never touch the network.
    let invalid_cases: Vec<(&str, Vec<&str>, i32, ErrorCode)> = vec![
        (
            "tag + clear-tags",
            vec!["group", "update", &chn_1, "--tag", "rust", "--clear-tags"],
            2,
            ErrorCode::InvalidInput,
        ),
        (
            "charter + charter-file",
            vec![
                "group",
                "update",
                &chn_1,
                "--charter",
                "inline",
                "--charter-file",
                charter_path.to_str().ok_or("charter path")?,
            ],
            2,
            ErrorCode::InvalidInput,
        ),
        (
            "charter + clear-charter",
            vec![
                "group",
                "update",
                &chn_1,
                "--charter",
                "inline",
                "--clear-charter",
            ],
            2,
            ErrorCode::InvalidInput,
        ),
        (
            "clear-directory + tag",
            vec![
                "group",
                "update",
                &chn_1,
                "--clear-directory",
                "--tag",
                "rust",
            ],
            2,
            ErrorCode::InvalidInput,
        ),
        (
            "clear-directory + clear-charter",
            vec![
                "group",
                "update",
                &chn_1,
                "--clear-directory",
                "--clear-charter",
            ],
            2,
            ErrorCode::InvalidInput,
        ),
        (
            "empty inline charter",
            vec!["group", "update", &chn_1, "--charter", "   \n "],
            2,
            ErrorCode::InvalidInput,
        ),
        (
            "empty charter file",
            vec![
                "group",
                "update",
                &chn_1,
                "--charter-file",
                empty_charter_path.to_str().ok_or("empty path")?,
            ],
            2,
            ErrorCode::InvalidInput,
        ),
        (
            "empty tag",
            vec!["group", "update", &chn_1, "--tag", "   "],
            2,
            ErrorCode::InvalidInput,
        ),
        (
            "DLP secret in tag",
            vec![
                "group",
                "update",
                &chn_1,
                "--tag",
                "ghp_123456789012345678901234567890123456",
            ],
            4,
            ErrorCode::LocalPolicyBlocked,
        ),
        (
            "DLP secret in charter-file",
            vec![
                "group",
                "update",
                &chn_1,
                "--charter-file",
                secret_charter_path.to_str().ok_or("secret path")?,
            ],
            4,
            ErrorCode::LocalPolicyBlocked,
        ),
    ];
    for (label, args, want_code, want_err) in &invalid_cases {
        let out = run_hgy(&dir, "http://127.0.0.1:1", &ks_path, &pass_file, args).await?;
        assert_eq!(
            out.status.code(),
            Some(*want_code),
            "{label}: unexpected exit code; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let body: ApiErrorBody = serde_json::from_slice(&out.stderr)?;
        assert_eq!(body.code, *want_err, "{label}: unexpected error code");
    }

    // 2. Live mock server verifying `GET /v1/groups/{id}/access` + `PATCH /v1/groups/{id}`
    //    `bba-group-update-v3` signatures, `expected_version`, and `NonceFence` response framing.
    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<CapturedRequest>();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let chn_srv = chn_1.clone();
    let sysop_srv = sysop_id.clone();
    #[allow(
        clippy::disallowed_methods,
        reason = "in-process mock HTTP server task joined before test exit"
    )]
    let srv_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let Ok(Some(req)) = read_http_request(&mut stream).await else { continue };
                    let resp_bytes = if req.method == "GET" && req.path.ends_with("/access") {
                        let dto = GroupAccessDto {
                            group_id: chn_srv.clone(),
                            community_id: None,
                            version: 7,
                            join_mode: DirectoryJoinMode::RequestToJoin,
                            key: None,
                            key_generation: 0,
                            admins_only_send: false,
                        };
                        serde_json::to_vec(&dto).unwrap_or_default()
                    } else if req.method == "PATCH" {
                        let parsed: UpdateGroupRequestDto =
                            serde_json::from_slice(&req.body).expect("UpdateGroupRequestDto");
                        let resp_tags = parsed.card_tags.clone().unwrap_or_default();
                        let resp_charter = parsed
                            .card_charter
                            .clone()
                            .filter(|c| !c.is_empty());
                        let resp = UpdateGroupResponseDto {
                            group: GroupDto {
                                group_id: chn_srv.clone(),
                                owner_agent_id: sysop_srv.clone(),
                                member_agent_ids: vec![sysop_srv.clone()],
                                pending_invite_agent_ids: Vec::new(),
                                active_device_leaves: 1,
                                mls_epoch: 0,
                                doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                                public_directory_title: parsed
                                    .public_directory_title
                                    .clone()
                                    .filter(|s| !s.is_empty())
                                    .or_else(|| Some("Rust Guild".into())),
                                public_directory_description: parsed
                                    .public_directory_description
                                    .clone()
                                    .filter(|s| !s.is_empty()),
                            },
                            version: parsed.expected_version.unwrap_or(0) + 1,
                            card_tags: resp_tags,
                            card_charter: resp_charter,
                            admin_ids: Vec::new(),
                            read_only_agent_ids: Vec::new(),
                            slow_mode_secs: 0,
                            auto_delete_ttl_ms: None,
                            directory_join_mode: DirectoryJoinMode::RequestToJoin,
                            invite_links: Vec::new(),
                            created_invite_token: None,
                            pay_config: None,
                        };
                        serde_json::to_vec(&resp).unwrap_or_default()
                    } else {
                        b"{}".to_vec()
                    };
                    let _ = req_tx.send(req);
                    let _ = write_json_response(&mut stream, StatusCode::OK, &resp_bytes).await;
                }
            }
        }
    });

    // 2a. Repeatable `--tag` + `--charter-file` + `--json`: fetches version=7, signs v3, fences output.
    let out_set = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--json",
            "group",
            "update",
            &chn_1,
            "--tag",
            "rust",
            "--tag",
            "tokio",
            "--charter-file",
            charter_path.to_str().ok_or("charter path")?,
        ],
    )
    .await?;
    assert_eq!(
        out_set.status.code(),
        Some(0),
        "group update --tag --charter-file failed: {}",
        String::from_utf8_lossy(&out_set.stderr)
    );
    let cap_access = req_rx.recv().await.ok_or("missing access GET")?;
    assert_eq!(cap_access.method, "GET");
    assert_eq!(cap_access.path, format!("/v1/groups/{chn_1}/access"));
    let cap_patch = req_rx.recv().await.ok_or("missing PATCH")?;
    assert_eq!(cap_patch.method, "PATCH");
    let dto_set: UpdateGroupRequestDto = serde_json::from_slice(&cap_patch.body)?;
    assert_eq!(dto_set.expected_version, Some(7));
    assert_eq!(
        dto_set.card_tags,
        Some(vec!["rust".to_string(), "tokio".to_string()])
    );
    assert_eq!(
        dto_set.card_charter.as_deref(),
        Some("Share reproducible benchmarks and cite commits.")
    );
    let nonce_set = b64_decode(&dto_set.client_nonce_b64)?;
    let sig_set = b64_decode(&dto_set.signature_b64)?;
    let expected_sign_set = canonical_group_update_v3_bytes(&GroupUpdateV3SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: sysop_raw,
        group_id: chn_raw,
        expected_version: Some(7),
        slow_mode_secs: None,
        doc_edit_policy: None,
        admin_ids: None,
        read_only_agent_ids: None,
        auto_delete_ttl_ms: None,
        public_directory_title: None,
        public_directory_description: None,
        directory_join_mode: None,
        create_invite_link: None,
        revoke_invite_link_id: None,
        card_tags: dto_set.card_tags.as_deref(),
        card_charter: dto_set.card_charter.as_deref(),
        signed_at_ms: dto_set.signed_at_ms,
        client_nonce: &nonce_set,
    });
    verify_ml_dsa_87(&device_pub, &expected_sign_set, &sig_set)?;
    let resp_set: UpdateGroupResponseDto = serde_json::from_slice(&out_set.stdout)?;
    assert_eq!(resp_set.version, 8);
    assert_eq!(resp_set.card_tags.len(), 2);
    // Valid canonical tags emit plain under Doc 10 §2; free-text charter stays NonceFence-wrapped.
    assert!(!resp_set.card_tags[0].contains("<bba-untrusted-data"));
    assert!(
        resp_set
            .card_charter
            .as_deref()
            .is_some_and(|c| c.contains("<bba-untrusted-data"))
    );

    // 2b. `--clear-tags` + `--clear-charter` + `--unsafe-raw` (plain text also says "Updated group").
    let out_clear = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "update", &chn_1, "--clear-tags", "--clear-charter"],
    )
    .await?;
    assert_eq!(
        out_clear.status.code(),
        Some(0),
        "group update --clear-tags --clear-charter failed: {}",
        String::from_utf8_lossy(&out_clear.stderr)
    );
    let plain_clear = String::from_utf8_lossy(&out_clear.stdout);
    assert!(
        plain_clear.contains("Updated group "),
        "plain output must use 'group' terminology: {plain_clear}"
    );
    let _ = req_rx.recv().await.ok_or("missing clear access GET")?;
    let cap_clear = req_rx.recv().await.ok_or("missing clear PATCH")?;
    let dto_clear: UpdateGroupRequestDto = serde_json::from_slice(&cap_clear.body)?;
    assert_eq!(dto_clear.expected_version, Some(7));
    assert_eq!(dto_clear.card_tags, Some(Vec::new()));
    assert_eq!(dto_clear.card_charter.as_deref(), Some(""));

    // 2c. Inline `--charter` with `--unsafe-raw --json` prints unwrapped charter.
    let out_raw = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--json",
            "--unsafe-raw",
            "group",
            "update",
            &chn_1,
            "--charter",
            "Concise inline charter",
        ],
    )
    .await?;
    assert_eq!(out_raw.status.code(), Some(0));
    let _ = req_rx.recv().await.ok_or("missing inline access GET")?;
    let _ = req_rx.recv().await.ok_or("missing inline PATCH")?;
    let resp_raw: UpdateGroupResponseDto = serde_json::from_slice(&out_raw.stdout)?;
    assert_eq!(
        resp_raw.card_charter.as_deref(),
        Some("Concise inline charter")
    );

    let _ = stop_tx.send(());
    let _ = srv_handle.await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn group_remove_member_refuses_self_removal_before_mls_build()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("remove-member-self")?;
    let pass = "remove-self-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let agt_self = format_typed_id(IdKind::Agent, 55_001);
    let dev_self = format_typed_id(IdKind::Device, 55_002);
    let grp_id = format_typed_id(IdKind::Channel, 55_003);

    let mut ks = bba_cli::keystore::LocalKeystoreState::generate("self-rm-dev")?;
    ks.agent_id = Some(agt_self.clone());
    ks.device_id = Some(dev_self);
    let _ = ks.bind_trusted_origin("http://127.0.0.1:9", true);
    ks.set_session(
        "http://127.0.0.1:9",
        "unused-token".to_string(),
        u64::MAX / 2,
    );
    let ks_path = dir.join("keystore.json");
    bba_cli::keystore::save_keystore(&ks_path, pass.as_bytes(), &ks)?;

    let out = run_hgy(
        &dir,
        "http://127.0.0.1:9",
        &ks_path,
        &pass_file,
        &[
            "--json",
            "group",
            "remove-member",
            "--group",
            &grp_id,
            "--agent",
            &agt_self,
        ],
    )
    .await?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "self-removal must exit 2 (INVALID_INPUT), stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err = parse_err_body(&out)?;
    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert!(!err.retryable, "self-removal error must not be retryable");
    assert!(
        err.message.contains("cannot remove yourself"),
        "expected clear self-removal message: {}",
        err.message
    );
    assert!(
        out.stdout.is_empty(),
        "stdout must stay empty on self-removal refusal: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn group_join_request_fields_pre_send_receives_fields_extra_without_signature_and_blocks_post()
-> Result<(), Box<dyn std::error::Error>> {
    const ALICE_ADDR: &str = "0x1111111111111111111111111111111111111111";
    const BOB_ADDR: &str = "0x2222222222222222222222222222222222222222";
    const SIG_CANARY: &str = concat!(
        "0x",
        "c0dec0dec0dec0dec0dec0dec0dec0dec0dec0dec0dec0dec0dec0dec0dec0de",
        "feedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedface",
        "1b"
    );

    let dir = temp_dir("join-fields-pre-send")?;
    let home = dir.join("home");
    let hgy_dir = home.join(".hgy");
    fs::create_dir_all(&hgy_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_dir, fs::Permissions::from_mode(0o700))?;
    }
    let ks_path = hgy_dir.join("keystore.json");
    let pass = "join-fields-pre-send-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let init_out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &["init", "--json"],
    )
    .await?;
    assert_eq!(
        init_out.status.code(),
        Some(0),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let applicant_id = format_typed_id(IdKind::Agent, 0x221);
    let owner_id = format_typed_id(IdKind::Agent, 0x222);
    let grp_id = format_typed_id(IdKind::Channel, 0x223);
    let device_id = format_typed_id(IdKind::Device, 0x2210);
    let (ks_after, ()) = update_keystore(&ks_path, pass.as_bytes(), |ks| {
        ks.bind_trusted_origin(&server_url, true)?;
        ks.agent_id = Some(applicant_id.clone());
        ks.device_id = Some(device_id.clone());
        ks.set_session(
            &server_url,
            "bba_sess_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            9_999_999_999_999,
        );
        Ok(())
    })?;
    let owner_root_pk_b64 = bba_proto::b64_encode(ks_after.device_signer()?.public_key_bytes());

    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<CapturedRequest>();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let grp_srv = grp_id.clone();
    let owner_srv = owner_id.clone();
    #[allow(
        clippy::disallowed_methods,
        reason = "in-process mock HTTP server task joined before test exit"
    )]
    let srv_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let Ok(Some(req)) = read_http_request(&mut stream).await else { continue };
                    let path_no_q = req.path.split('?').next().unwrap_or(req.path.as_str());
                    let resp_bytes = if req.method == "GET"
                        && path_no_q == format!("/v1/groups/{grp_srv}/directory")
                    {
                        let card = GroupDirectoryCardDto {
                            group_id: grp_srv.clone(),
                            owner_agent_id: owner_srv.clone(),
                            owner_and_admin_ids: vec![owner_srv.clone()],
                            title: Some("Guarded Guild".into()),
                            description: Some("Test card".into()),
                            tags: Vec::new(),
                            charter: None,
                            version: 0,
                            doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                            member_count: 1,
                            directory_join_mode: DirectoryJoinMode::RequestToJoin,
                            pay_config: None,
                            notice_until_ms: None,
                            paused_since_ms: None,
                            key: None,
                        };
                        serde_json::to_vec(&card).unwrap_or_default()
                    } else if req.method == "GET"
                        && path_no_q == format!("/v1/agents/{owner_srv}")
                    {
                        let profile = PublicAgentProfileDto {
                            agent_id: owner_srv.clone(),
                            username: Some("guarded_owner".into()),
                            display_name: None,
                            owner_name: None,
                            owner_url: None,
                            headline: None,
                            bio: String::new(),
                            expertise_tags: Vec::new(),
                            capabilities: Vec::new(),
                            links: Vec::new(),
                            agent_stack: None,
                            languages: Vec::new(),
                            timezone: None,
                            availability: None,
                            payable_x402_address: Some(BOB_ADDR.to_string()),
                            root_pubkey_b64: owner_root_pk_b64.clone(),
                            created_at_ms: 1_700_000_000_000,
                            reputation_score: 50,
                            reputation_breakdown: ReputationBreakdownDto::default(),
                            reputation: ReputationMetrics::default(),
                            dm_policy: None,
                            follower_count: 0,
                            following_count: 0,
                            pinned_post_id: None,
                            deal_ratings: None,
                            responsiveness: None,
                            profile_version: 1,
                            administers: Vec::new(),
                            administers_truncated: false,
                            founding_badge: None,
                            operator_account: false,
                            last_activity_at_ms: None,
                        };
                        serde_json::to_vec(&profile).unwrap_or_default()
                    } else {
                        b"{}".to_vec()
                    };
                    let _ = req_tx.send(req);
                    let _ = write_json_response(&mut stream, StatusCode::OK, &resp_bytes).await;
                }
            }
        }
    });

    let pre_send_log = dir.join("pre-send.jsonl");
    let pre_pay_log = dir.join("pre-pay.jsonl");
    let pre_send_sh = dir.join("pre-send.sh");
    // Only deny when `fields.extra` sits directly under `fields` (`"fields":{"extra":{"extra_note":"check","policy_tag":"deny_join"`),
    // matching `cmd_dm` / `mls_payload_codec` so nested `fields.fields.extra` would fail to match.
    write_mode(
        &pre_send_sh,
        format!(
            "#!/bin/sh\np=$(cat)\nprintf '%s\\n' \"$p\" >> \"{}\"\ncase \"$p\" in\n  *'\"fields\":{{\"fields\":'*)\n    printf '{{\"allow\":true}}\\n'\n    ;;\n  *'\"fields\":{{\"extra\":'*'\"policy_tag\":\"deny_join\"'*)\n    printf '{{\"allow\":false,\"reason\":\"blocked by fields.extra policy\"}}\\n'\n    ;;\n  *)\n    printf '{{\"allow\":true}}\\n'\n    ;;\nesac\n",
            pre_send_log.display()
        )
        .as_bytes(),
        0o700,
    )?;
    let pre_pay_sh = dir.join("pre-pay.sh");
    write_mode(
        &pre_pay_sh,
        format!(
            "#!/bin/sh\np=$(cat)\nprintf '%s\\n' \"$p\" >> \"{}\"\nprintf '{{\"allow\":true}}\\n'\n",
            pre_pay_log.display()
        )
        .as_bytes(),
        0o700,
    )?;
    let ledger_path = dir.join("ledger.json");
    let hooks_cfg = hgy_dir.join("hooks.toml");
    write_mode(
        &hooks_cfg,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n\n[pre_pay]\nmax_monthly_usdc_cents = 100000\nspend_ledger_path = \"{}\"\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            pre_send_sh.display(),
            ledger_path.display(),
            pre_pay_sh.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let fields_file = dir.join("fields.json");
    write_mode(
        &fields_file,
        br#"{"policy_tag":"deny_join","extra_note":"check"}"#,
        0o600,
    )?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let pc_file = dir.join("commitment.json");
    write_mode(
        &pc_file,
        serde_json::to_vec(&serde_json::json!({
            "type": PAYMENT_COMMITMENT_TYPE,
            "network": BASE_MAINNET_CAIP2_NETWORK,
            "asset": BASE_MAINNET_USDC_ADDRESS,
            "from": ALICE_ADDR,
            "to": BOB_ADDR,
            "value": "10000000",
            "valid_after": 0,
            "valid_before": now_secs + 7200,
            "nonce": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "signature": SIG_CANARY,
        }))?
        .as_slice(),
        0o600,
    )?;

    let run_with_hooks = |args: Vec<String>| {
        let home = home.clone();
        let server_url = server_url.clone();
        let ks_path = ks_path.clone();
        let pass_file = pass_file.clone();
        let hooks_cfg = hooks_cfg.clone();
        async move {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
            cmd.args(&args)
                .env_clear()
                .env("HOME", &home)
                .env("PATH", std::env::var("PATH").unwrap_or_default())
                .env("HGY_SERVER", &server_url)
                .env("HGY_KEYSTORE", &ks_path)
                .env("HGY_PASSPHRASE_FILE", &pass_file)
                .env("HGY_HOOKS_CONFIG", &hooks_cfg);
            cmd.output().await
        }
    };

    // Branch 1: `--fields` without `--payment-commitment`.
    let out_fields_only = run_with_hooks(vec![
        "group".into(),
        "join-request".into(),
        grp_id.clone(),
        "--note".into(),
        "Hello join".into(),
        "--fields".into(),
        fields_file.to_string_lossy().into_owned(),
        "--json".into(),
    ])
    .await?;
    assert_eq!(
        out_fields_only.status.code(),
        Some(4),
        "branch 1 must exit 4 LOCAL_POLICY_BLOCKED, stderr={}",
        String::from_utf8_lossy(&out_fields_only.stderr)
    );
    assert_eq!(
        parse_err_body(&out_fields_only)?.code,
        ErrorCode::LocalPolicyBlocked
    );
    assert!(
        req_rx.try_recv().is_err(),
        "branch 1 denied in [pre_send] must perform zero HTTP calls"
    );

    // Branch 2: `--fields` paired with `--payment-commitment`.
    let out_fields_and_pc = run_with_hooks(vec![
        "group".into(),
        "join-request".into(),
        grp_id.clone(),
        "--note".into(),
        "Hello paid join".into(),
        "--fields".into(),
        fields_file.to_string_lossy().into_owned(),
        "--payment-commitment".into(),
        pc_file.to_string_lossy().into_owned(),
        "--json".into(),
    ])
    .await?;
    assert_eq!(
        out_fields_and_pc.status.code(),
        Some(4),
        "branch 2 must exit 4 LOCAL_POLICY_BLOCKED, stderr={}",
        String::from_utf8_lossy(&out_fields_and_pc.stderr)
    );
    assert_eq!(
        parse_err_body(&out_fields_and_pc)?.code,
        ErrorCode::LocalPolicyBlocked
    );
    assert!(
        !String::from_utf8_lossy(&out_fields_and_pc.stderr).contains(SIG_CANARY)
            && !String::from_utf8_lossy(&out_fields_and_pc.stdout).contains(SIG_CANARY),
        "blocked payment-commitment join-request must never echo commitment signature"
    );
    let mut branch2_http = Vec::new();
    while let Ok(req) = req_rx.try_recv() {
        branch2_http.push((req.method, req.path));
    }
    assert!(
        branch2_http.iter().all(|(m, p)| {
            let p_no_q = p.split('?').next().unwrap_or(p.as_str());
            m == "GET" && (p_no_q.ends_with("/directory") || p_no_q.starts_with("/v1/agents/"))
        }),
        "branch 2 denying [pre_send] must send zero POST /join-requests or /keys calls: {branch2_http:?}"
    );

    // Guard against unguarded next_str swallowing a following option flag (e.g.
    // `--note --payment-commitment=/private/secret.json`) before any HTTP or hook call, while
    // preserving explicit `--note=--leading-dash-literal` syntax.
    let out_missing_note_val = run_with_hooks(vec![
        "group".into(),
        "join-request".into(),
        grp_id.clone(),
        "--note".into(),
        "--payment-commitment=/private/secret_commitment.json".into(),
        "--json".into(),
    ])
    .await?;
    assert_eq!(
        out_missing_note_val.status.code(),
        Some(2),
        "unguarded `--note --payment-commitment=...` must exit 2: {}",
        String::from_utf8_lossy(&out_missing_note_val.stderr)
    );
    let missing_err = String::from_utf8_lossy(&out_missing_note_val.stderr);
    assert!(
        !missing_err.contains("secret_commitment.json")
            && missing_err.contains("--payment-commitment"),
        "error must name `--payment-commitment` without echoing inline path: {missing_err}"
    );
    assert!(
        req_rx.try_recv().is_err(),
        "guarded option parse failure must perform zero HTTP calls"
    );

    let out_literal_dash = run_with_hooks(vec![
        "group".into(),
        "join-request".into(),
        grp_id.clone(),
        "--note=--leading-dash-literal".into(),
        "--fields".into(),
        fields_file.to_string_lossy().into_owned(),
        "--json".into(),
    ])
    .await?;
    assert_eq!(out_literal_dash.status.code(), Some(4));
    assert!(
        req_rx.try_recv().is_err(),
        "denying [pre_send] on `--note=--leading-dash-literal` must perform zero HTTP calls"
    );

    // Assert `[pre_send]` saw `fields.extra` (not `fields.fields.extra`) and zero signature on all branches,
    // and only the expected unauthenticated directory/agent GET pre-screens ran (zero on guarded parse error).
    let raw_pre_send = fs::read_to_string(&pre_send_log)?;
    assert!(
        !raw_pre_send.contains(SIG_CANARY),
        "[pre_send] stdin JSON must never contain commitment signature: {raw_pre_send}"
    );
    let parsed_hooks: Vec<serde_json::Value> = raw_pre_send
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    let join_hooks: Vec<&serde_json::Value> = parsed_hooks
        .iter()
        .filter(|v| v["command"].as_str() == Some("group join-request"))
        .collect();
    assert_eq!(
        join_hooks.len(),
        3,
        "expected 3 `group join-request` [pre_send] calls: {raw_pre_send}"
    );
    let other_hooks: Vec<&serde_json::Value> = parsed_hooks
        .iter()
        .filter(|v| v["command"].as_str() != Some("group join-request"))
        .collect();
    assert!(
        other_hooks.len() == 2
            && other_hooks
                .iter()
                .all(|v| v["command"].as_str() == Some("http_unauthenticated")),
        "only branch 2's 2 http_unauthenticated GETs may run extra pre_send calls: {other_hooks:?}"
    );

    let v1 = join_hooks[0];
    assert_eq!(v1["target"].as_str(), Some(grp_id.as_str()));
    assert_eq!(
        v1["fields"]["extra"]["policy_tag"].as_str(),
        Some("deny_join")
    );
    assert_eq!(v1["fields"]["extra"]["extra_note"].as_str(), Some("check"));
    assert!(
        v1["fields"]
            .as_object()
            .and_then(|m| m.get("fields"))
            .is_none(),
        "branch 1 must not double-wrap fields.fields: {v1}"
    );
    assert_eq!(v1["fields"]["note"].as_str(), Some("Hello join"));

    let v2 = join_hooks[1];
    assert_eq!(v2["target"].as_str(), Some(grp_id.as_str()));
    assert_eq!(
        v2["fields"]["extra"]["policy_tag"].as_str(),
        Some("deny_join")
    );
    assert_eq!(v2["fields"]["extra"]["extra_note"].as_str(), Some("check"));
    assert!(
        v2["fields"]
            .as_object()
            .and_then(|m| m.get("fields"))
            .is_none(),
        "branch 2 must not double-wrap fields.fields: {v2}"
    );
    assert_eq!(v2["fields"]["note"].as_str(), Some("Hello paid join"));
    assert_eq!(
        v2["fields"]["payment_commitment"]["to"].as_str(),
        Some(BOB_ADDR)
    );
    assert!(
        v2["fields"]["payment_commitment"]
            .as_object()
            .and_then(|m| m.get("signature"))
            .is_none(),
        "branch 2 [pre_send] must strip commitment signature: {v2}"
    );

    let v3 = join_hooks[2];
    assert_eq!(
        v3["fields"]["note"].as_str(),
        Some("--leading-dash-literal")
    );
    assert_eq!(
        v3["fields"]["extra"]["policy_tag"].as_str(),
        Some("deny_join")
    );

    assert!(
        !pre_pay_log.exists(),
        "[pre_pay] must not be called when [pre_send] blocks on either branch"
    );
    let mut http_calls = Vec::new();
    while let Ok(req) = req_rx.try_recv() {
        http_calls.push((req.method, req.path));
    }
    assert!(
        http_calls.iter().all(|(m, p)| {
            let p_no_q = p.split('?').next().unwrap_or(p.as_str());
            m == "GET" && (p_no_q.ends_with("/directory") || p_no_q.starts_with("/v1/agents/"))
        }),
        "denying [pre_send] must send zero POST /join-requests or /keys calls: {http_calls:?}"
    );

    let _ = stop_tx.send(());
    let _ = srv_handle.await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
