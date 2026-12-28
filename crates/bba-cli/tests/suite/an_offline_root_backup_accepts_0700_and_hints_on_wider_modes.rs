//! End-to-end tests proving offline Root key backup files (`--root-backup-file` /
//! `--root-seed-file`) accept owner-only modes (`0600` and `0700`), refuse group/other modes
//! (`0755` and `0640`) with `INVALID_INPUT` and the copy-to-local-disk hint before sending any
//! request, and leave all other secret files on their stricter mode rules without that hint.

#![cfg(unix)]

use crate::common::certified_keystore::certified_keystore;
use crate::common::files::{TempDir, temp_dir, write_mode};
use crate::common::http1::{error_body, read_http_request};
use crate::common::run::HgyRun;
use bba_cli::keystore::{load_keystore, read_key_hex_file, save_keystore, write_root_backup_file};
use bba_proto::{
    AuthChallengeResponseDto, AuthSessionResponseDto, IdKind, SignupRequestDto,
    SignupRequestResponseDto, b64_encode, format_typed_id,
};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn assert_root_backup_mode_refusal(
    out: &std::process::Output,
    expected_mode_str: &str,
) -> TestResult {
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected exit 2 (INVALID_INPUT), got {:?}; stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let err = error_body(out)?;
    assert_eq!(err["code"], "INVALID_INPUT", "err={err}");
    let msg = err["message"].as_str().unwrap_or("");
    assert!(
        msg.contains(expected_mode_str) && msg.contains("0600 or 0700"),
        "expected mode {expected_mode_str} and `0600 or 0700` in message: {msg}"
    );
    let hint = err["hint"]
        .as_str()
        .ok_or_else(|| format!("expected remediation hint on mode refusal, got err={err}"))?;
    assert!(
        hint.contains("computer's own disk")
            && hint.contains("chmod 600")
            && hint.contains("delete the copy"),
        "expected copy/chmod 600/delete-the-copy guidance in hint: {hint}"
    );
    Ok(())
}

async fn spawn_mock_signup_and_bind_server(
    requests: Arc<AtomicUsize>,
) -> std::io::Result<(String, oneshot::Sender<()>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            let accepted = tokio::select! {
                _ = &mut shutdown_rx => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accepted else {
                break;
            };
            let req_counter = Arc::clone(&requests);
            conns.spawn(async move {
                let Some(req) = read_http_request(&mut stream).await else {
                    return;
                };
                req_counter.fetch_add(1, Ordering::SeqCst);
                let (status, body) = match (req.method.as_str(), req.target.as_str()) {
                    ("POST", "/v1/signup/request") => {
                        let parsed: Result<SignupRequestDto, _> =
                            serde_json::from_slice(&req.body);
                        match parsed {
                            Ok(_) => (
                                "200 OK",
                                serde_json::to_string(&SignupRequestResponseDto {
                                    signup_token: "aa".repeat(16),
                                    expires_in_secs: 86_400,
                                    code_expires_in_secs: Some(900),
                                })
                                .unwrap_or_default(),
                            ),
                            Err(e) => (
                                "400 Bad Request",
                                format!(
                                    "{{\"code\":\"INVALID_INPUT\",\"message\":\"bad signup body: {e}\",\"retryable\":false}}"
                                ),
                            ),
                        }
                    }
                    ("POST", "/v1/auth/challenge") => (
                        "200 OK",
                        serde_json::to_string(&AuthChallengeResponseDto {
                            challenge_id: "ch_root_backup_mode_test".to_string(),
                            challenge_b64: b64_encode(&[7u8; 32]),
                            expires_at_ms: 4_102_444_800_000,
                            agent_id: None,
                        })
                        .unwrap_or_default(),
                    ),
                    ("POST", "/v1/auth/session") => (
                        "200 OK",
                        serde_json::to_string(&AuthSessionResponseDto {
                            session_token: format!("bba_sess_{}", "bb".repeat(32)),
                            expires_at_ms: 4_102_444_800_000,
                        })
                        .unwrap_or_default(),
                    ),
                    _ => (
                        "404 Not Found",
                        "{\"code\":\"NOT_FOUND\",\"message\":\"unexpected route\",\"retryable\":false}"
                            .to_string(),
                    ),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
        conns.shutdown().await;
    });
    Ok((format!("http://{addr}"), shutdown_tx, tasks))
}

#[tokio::test]
async fn an_offline_root_backup_accepts_0700_and_hints_on_wider_modes() -> TestResult {
    let dir = TempDir::new(temp_dir("root-backup-mode")?);
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    set_mode(&home, 0o700)?;

    let pass_file = dir.join("passphrase.txt");
    let passphrase = "usb-root-backup-passphrase-123";
    write_mode(&pass_file, format!("{passphrase}\n").as_bytes(), 0o600)?;

    let requests = Arc::new(AtomicUsize::new(0));
    let (server_url, shutdown_tx, mut server_tasks) =
        spawn_mock_signup_and_bind_server(Arc::clone(&requests)).await?;

    // 1. `hgy signup --root-backup-file`: refuse 0755 and 0640 with the copy hint and zero HTTP
    //    requests, then accept 0700 (macOS exFAT/FAT32 USB drive) end to end.
    let signup_ks = dir.join("signup-ks.json");
    let signup_backup = dir.join("usb-root-backup.hex");
    let init_out = HgyRun::new(&home)
        .server_env(&server_url)
        .keystore_env(&signup_ks)
        .passphrase_file_env(&pass_file)
        .output(&[
            "init",
            "--label",
            "usb-laptop",
            "--device-only",
            "--root-backup-file",
            signup_backup.to_string_lossy().as_ref(),
        ])
        .await?;
    assert!(
        init_out.status.success(),
        "hgy init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    for (mode, mode_str) in [(0o755, "0755"), (0o640, "0640")] {
        set_mode(&signup_backup, mode)?;
        let out = HgyRun::new(&home)
            .server_env(&server_url)
            .keystore_env(&signup_ks)
            .passphrase_file_env(&pass_file)
            .output(&[
                "signup",
                "--email",
                "owner@acme-usb-backup.org",
                "--username",
                "usb_backup_signup",
                "--root-backup-file",
                signup_backup.to_string_lossy().as_ref(),
            ])
            .await?;
        assert_root_backup_mode_refusal(&out, mode_str)?;
        assert_eq!(
            requests.load(Ordering::SeqCst),
            0,
            "signup must refuse mode {mode_str} before sending any HTTP request"
        );
    }

    // Missing backup file keeps `hint: None` (no spurious chmod/USB hint).
    let missing_backup = dir.join("does-not-exist.hex");
    let out_missing = HgyRun::new(&home)
        .server_env(&server_url)
        .keystore_env(&signup_ks)
        .passphrase_file_env(&pass_file)
        .output(&[
            "signup",
            "--email",
            "owner@acme-usb-backup.org",
            "--username",
            "usb_backup_signup",
            "--root-backup-file",
            missing_backup.to_string_lossy().as_ref(),
        ])
        .await?;
    assert_eq!(out_missing.status.code(), Some(2));
    let missing_err = error_body(&out_missing)?;
    assert_eq!(missing_err["code"], "INVALID_INPUT");
    assert!(
        missing_err["hint"].is_null(),
        "missing backup file must not carry the mode hint: {missing_err}"
    );

    set_mode(&signup_backup, 0o700)?;
    let signup_0700 = HgyRun::new(&home)
        .server_env(&server_url)
        .keystore_env(&signup_ks)
        .passphrase_file_env(&pass_file)
        .output(&[
            "signup",
            "--email",
            "owner@acme-usb-backup.org",
            "--username",
            "usb_backup_signup",
            "--root-backup-file",
            signup_backup.to_string_lossy().as_ref(),
            "--json",
        ])
        .await?;
    assert!(
        signup_0700.status.success(),
        "hgy signup must accept mode 0700 offline root backup: {}",
        String::from_utf8_lossy(&signup_0700.stderr)
    );
    assert_eq!(requests.load(Ordering::SeqCst), 1);

    // 2. `hgy device bind --device-only --root-backup-file`: refuse 0755 and 0640 with the copy
    //    hint (zero requests, root_seed stays intact), then accept 0700 and strip root_seed.
    let agent_id = format_typed_id(IdKind::Agent, 42_001);
    let device_id = format_typed_id(IdKind::Device, 42_002);
    let mut bind_ks_state = certified_keystore(&agent_id, &device_id)?;
    bind_ks_state.bind_trusted_origin(&server_url, true)?;
    let root_seed = bind_ks_state
        .root_seed
        .ok_or("test fixture keystore must hold root_seed")?;
    let bind_ks_path = dir.join("bind-ks.json");
    save_keystore(&bind_ks_path, passphrase.as_bytes(), &bind_ks_state)?;

    let bind_backup = dir.join("bind-root-backup.hex");
    write_root_backup_file(&bind_backup, &root_seed)?;

    for (mode, mode_str) in [(0o755, "0755"), (0o640, "0640")] {
        set_mode(&bind_backup, mode)?;
        let out = HgyRun::new(&home)
            .server_env(&server_url)
            .keystore_env(&bind_ks_path)
            .passphrase_file_env(&pass_file)
            .output(&[
                "device",
                "bind",
                "--agent",
                &agent_id,
                "--device",
                &device_id,
                "--device-only",
                "--root-backup-file",
                bind_backup.to_string_lossy().as_ref(),
            ])
            .await?;
        assert_root_backup_mode_refusal(&out, mode_str)?;
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "device bind must refuse mode {mode_str} before sending any HTTP request"
        );
        let unchanged = load_keystore(&bind_ks_path, passphrase.as_bytes())?;
        assert!(
            unchanged.root_seed.is_some(),
            "refused device bind must keep root_seed in keystore"
        );
    }

    set_mode(&bind_backup, 0o700)?;
    let bind_0700 = HgyRun::new(&home)
        .server_env(&server_url)
        .keystore_env(&bind_ks_path)
        .passphrase_file_env(&pass_file)
        .output(&[
            "device",
            "bind",
            "--agent",
            &agent_id,
            "--device",
            &device_id,
            "--device-only",
            "--root-backup-file",
            bind_backup.to_string_lossy().as_ref(),
            "--json",
        ])
        .await?;
    assert!(
        bind_0700.status.success(),
        "hgy device bind --device-only must accept mode 0700 offline root backup: {}",
        String::from_utf8_lossy(&bind_0700.stderr)
    );
    assert_eq!(requests.load(Ordering::SeqCst), 3);
    let stripped = load_keystore(&bind_ks_path, passphrase.as_bytes())?;
    assert!(
        stripped.root_seed.is_none(),
        "accepted 0700 backup must let device bind --device-only strip root_seed"
    );

    // 3. Other secret files keep today's stricter 0600 rule (refusing 0700 and 0755 with NO
    //    Root backup copy hint).
    for (mode, mode_str) in [(0o700, "0700"), (0o755, "0755")] {
        let wide_pass = dir.join(format!("pass-{mode_str}.txt"));
        write_mode(&wide_pass, format!("{passphrase}\n").as_bytes(), mode)?;
        let out_pass = HgyRun::new(&home)
            .server_env(&server_url)
            .keystore_env(&bind_ks_path)
            .passphrase_file_env(&wide_pass)
            .output(&["whoami"])
            .await?;
        assert_eq!(
            out_pass.status.code(),
            Some(2),
            "passphrase file mode {mode_str} must stay refused"
        );
        let pass_err = error_body(&out_pass)?;
        assert_eq!(pass_err["code"], "INVALID_INPUT");
        assert!(
            pass_err["message"]
                .as_str()
                .unwrap_or("")
                .contains("expected 0600"),
            "passphrase refusal must keep expected 0600 message: {pass_err}"
        );
        assert!(
            pass_err["hint"].is_null(),
            "passphrase file must not receive the offline Root backup hint: {pass_err}"
        );

        let doc_key = dir.join(format!("doc-key-{mode_str}.hex"));
        write_mode(&doc_key, format!("{}\n", "aa".repeat(32)).as_bytes(), mode)?;
        let Err(doc_err) = read_key_hex_file(&doc_key, "doc key file") else {
            return Err(
                format!("Living Document key file must still refuse mode {mode_str}").into(),
            );
        };
        assert!(
            doc_err.contains("expected 0600"),
            "doc key file refusal must stay expected 0600: {doc_err}"
        );
    }

    let _ = shutdown_tx.send(());
    server_tasks.shutdown().await;
    Ok(())
}
