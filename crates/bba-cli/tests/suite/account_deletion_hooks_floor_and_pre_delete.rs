//! Integration tests for K18 `[account]` owner-floor allowlist, `[pre_delete]` hook schema &
//! runtime enforcement, strict override narrowing/widening, `hook-test --kind pre_delete`, and
//! K18 admin-lane `[watch.routes.*]` registration.

use crate::common::files::{temp_dir, write_mode};
use crate::common::run::HgyRun;
#[cfg(feature = "test-doubles")]
use bba_cli::hooks_config::{AccountLifecycleAction, FloorPaths, load_hooks_config_with_paths};
use bba_cli::hooks_config::{
    DEFAULT_PRE_DELETE_TIMEOUT_MS, MAX_PRE_DELETE_TIMEOUT_MS, MIN_PRE_DELETE_TIMEOUT_MS,
    parse_hooks_toml,
};
use bba_cli::resolve_watch_route_name;
#[cfg(feature = "test-doubles")]
use bba_proto::AccountDeletionStatusDto;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "test-doubles")]
use tokio::io::AsyncReadExt as _;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::task::JoinSet;

async fn spawn_probe_listener() -> std::io::Result<(String, Arc<AtomicUsize>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let count = Arc::new(AtomicUsize::new(0));
    let count_c = Arc::clone(&count);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            count_c.fetch_add(1, Ordering::SeqCst);
            let _ = s
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });
    Ok((format!("http://{addr}"), count, tasks))
}

#[test]
fn hooks_toml_account_and_pre_delete_schema_validation_and_watch_routes()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Valid [account] + [pre_delete] with max 120_000 ms timeout (> 60_000 ms standard hook cap).
    let valid = format!(
        "[account]\nallow = [\"delete\"]\n\n[pre_delete]\ncommand = [\"/usr/bin/true\"]\ntimeout_ms = {MAX_PRE_DELETE_TIMEOUT_MS}\n\n[watch.routes.on_account_deletion_scheduled]\ncommand = [\"/usr/bin/true\"]\n[watch.routes.on_account_deletion_cancelled]\ncommand = [\"/usr/bin/true\"]\n[watch.routes.on_account_deletion_quarantined]\ncommand = [\"/usr/bin/true\"]\n[watch.routes.on_group_key_lost]\ncommand = [\"/usr/bin/true\"]\n[watch.routes.on_pay_notice]\ncommand = [\"/usr/bin/true\"]\n[watch.routes.on_pay_received]\ncommand = [\"/usr/bin/true\"]\n"
    );
    let cfg = parse_hooks_toml(&valid).map_err(|e| format!("expected valid config: {e}"))?;
    assert!(cfg.allows_account_action(bba_cli::hooks_config::AccountLifecycleAction::Delete));
    assert_eq!(cfg.pre_delete.len(), 1);
    assert_eq!(cfg.pre_delete[0].timeout_ms, MAX_PRE_DELETE_TIMEOUT_MS);
    assert!(
        cfg.watch
            .routes
            .contains_key("on_account_deletion_scheduled")
    );
    assert!(
        cfg.watch
            .routes
            .contains_key("on_account_deletion_cancelled")
    );
    assert!(
        cfg.watch
            .routes
            .contains_key("on_account_deletion_quarantined")
    );
    assert!(cfg.watch.routes.contains_key("on_group_key_lost"));
    assert!(cfg.watch.routes.contains_key("on_pay_notice"));
    assert!(cfg.watch.routes.contains_key("on_pay_received"));
    assert!(
        parse_hooks_toml(
            "[watch.routes.on_group_owner_promoted_confirm_pay]\ncommand = [\"/usr/bin/true\"]\n"
        )
        .is_err(),
        "retired on_group_owner_promoted_confirm_pay route must be rejected"
    );

    // Default timeout_ms for [pre_delete] is 10_000 ms.
    let default_t = parse_hooks_toml("[pre_delete]\ncommand = [\"/usr/bin/true\"]\n")
        .map_err(|e| format!("expected default timeout config: {e}"))?;
    assert_eq!(
        default_t.pre_delete[0].timeout_ms,
        DEFAULT_PRE_DELETE_TIMEOUT_MS
    );

    // 2. Reject invalid [account] schemas.
    assert!(parse_hooks_toml("[account]\nallow = [\"purge\"]\n").is_err());
    assert!(parse_hooks_toml("[account]\n").is_err());
    assert!(parse_hooks_toml("[account]\nallow = [\"delete\"]\nextra = true\n").is_err());

    // 3. Reject out-of-range [pre_delete].timeout_ms (< 1_000 or > 120_000) and relative command.
    assert!(
        parse_hooks_toml(&format!(
            "[pre_delete]\ncommand = [\"/usr/bin/true\"]\ntimeout_ms = {}\n",
            MIN_PRE_DELETE_TIMEOUT_MS - 1
        ))
        .is_err()
    );
    assert!(
        parse_hooks_toml(&format!(
            "[pre_delete]\ncommand = [\"/usr/bin/true\"]\ntimeout_ms = {}\n",
            MAX_PRE_DELETE_TIMEOUT_MS + 1
        ))
        .is_err()
    );
    assert!(parse_hooks_toml("[pre_delete]\ncommand = [\"./relative\"]\n").is_err());
    assert!(parse_hooks_toml("[pre_delete]\ntimeout_ms = 5000\n").is_err());

    // 4. Verify K18 admin-lane alerts resolve to canonical watch route names.
    for ev in [
        "on_account_deletion_scheduled",
        "on_account_deletion_cancelled",
        "on_account_deletion_quarantined",
        "on_group_key_lost",
        "on_pay_notice",
        "on_pay_received",
        "on_community_welcome",
        "on_community_member_joined",
    ] {
        let body = format!("{{\"event\":\"{ev}\"}}");
        let lane = if ev.starts_with("on_community_") {
            "social"
        } else {
            "admin"
        };
        assert_eq!(
            resolve_watch_route_name(lane, Some(&body), Some("inbox_alert")),
            ev
        );
        assert_eq!(resolve_watch_route_name(lane, Some(&body), None), ev);
    }
    // Peer-authored `dm_request` cannot spoof community alert watch routes.
    assert_eq!(
        resolve_watch_route_name(
            "social",
            Some(r#"{"event":"on_community_welcome"}"#),
            Some("dm_request"),
        ),
        "on_dm_request"
    );
    Ok(())
}

#[tokio::test]
async fn account_delete_floor_fails_closed_with_zero_http_and_blocks_untrusted_grants()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("floor-deny")?;
    let pass_file = dir.join("pass");
    write_mode(&pass_file, b"test-pass-1234", 0o600)?;
    let ks_path = dir.join("keystore.json");
    let (probe_url, probe_hits, mut probe_tasks) = spawn_probe_listener().await?;

    let hgy = HgyRun::new(&dir)
        .server_env(&probe_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file);

    // 1. Default unconfigured host refuses `hgy account delete` with exit 4 and ZERO HTTP hits.
    let out = hgy
        .output(&[
            "account",
            "delete",
            "--confirm-username",
            "alice",
            "--non-interactive",
        ])
        .await?;
    assert_eq!(
        out.status.code(),
        Some(4),
        "expected exit 4 without [account] floor, got {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        probe_hits.load(Ordering::SeqCst),
        0,
        "must make zero HTTP calls"
    );

    // 2. Untrusted Layer 3/4 sources trying to grant `[account] allow = ["delete"]` fail closed exit 2.
    let untrusted_hooks = dir.join("untrusted-hooks.toml");
    write_mode(
        &untrusted_hooks,
        b"[account]\nallow = [\"delete\"]\n",
        0o600,
    )?;
    let spoof_home = dir.join("spoof-home");
    write_mode(
        &spoof_home.join(".config/hgy/hooks.toml"),
        b"[account]\nallow = [\"delete\"]\n",
        0o600,
    )?;
    let xdg_dir = dir.join("xdg");
    write_mode(
        &xdg_dir.join("hgy/hooks.toml"),
        b"[account]\nallow = [\"delete\"]\n",
        0o600,
    )?;

    for (label, extra_env, extra_args) in [
        (
            "--hooks-config",
            Vec::<(&str, &str)>::new(),
            vec!["--hooks-config", untrusted_hooks.to_str().ok_or("utf8")?],
        ),
        (
            "HGY_HOOKS_CONFIG",
            vec![("HGY_HOOKS_CONFIG", untrusted_hooks.to_str().ok_or("utf8")?)],
            vec![],
        ),
        (
            "XDG_CONFIG_HOME",
            vec![("XDG_CONFIG_HOME", xdg_dir.to_str().ok_or("utf8")?)],
            vec![],
        ),
    ] {
        let mut args = vec![
            "account",
            "delete",
            "--confirm-username",
            "alice",
            "--non-interactive",
        ];
        args.extend(extra_args);
        let mut run = hgy.clone();
        for &(k, v) in &extra_env {
            run = run.env(k, v);
        }
        let out = run.output(&args).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "{label} granting [account] must fail closed exit 2, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Spoofed HOME trying to grant `[account]` also fails closed exit 2.
    let out_home = HgyRun::new(&spoof_home)
        .server_env(&probe_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file)
        .output(&[
            "account",
            "delete",
            "--confirm-username",
            "alice",
            "--non-interactive",
        ])
        .await?;
    assert_eq!(
        out_home.status.code(),
        Some(2),
        "spoofed $HOME granting [account] must fail closed exit 2, got {:?}: {}",
        out_home.status.code(),
        String::from_utf8_lossy(&out_home.stderr)
    );

    // Default production binary ignores `BBA_TEST_PASSWD_HOME` and still exits 4!
    #[cfg(not(feature = "test-doubles"))]
    {
        let out_ignored = hgy
            .clone()
            .env("BBA_TEST_PASSWD_HOME", spoof_home.to_str().ok_or("utf8")?)
            .output(&[
                "account",
                "delete",
                "--confirm-username",
                "alice",
                "--non-interactive",
            ])
            .await?;
        assert_eq!(
            out_ignored.status.code(),
            Some(4),
            "production binary must ignore BBA_TEST_PASSWD_HOME: {}",
            String::from_utf8_lossy(&out_ignored.stderr)
        );
    }

    assert_eq!(
        probe_hits.load(Ordering::SeqCst),
        0,
        "must make zero HTTP calls"
    );
    probe_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn account_floor_override_narrowing_and_pre_delete_hook_verdicts_and_privacy()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("floor-pre-delete")?;
    let floor_home = dir.join("floor-home");
    let floor_toml = floor_home.join(".config/hgy/hooks.toml");

    // 1. Unit-test strict override merge rules on FloorPaths.
    let hook_bin = dir.join("pre-delete-hook.sh");
    write_mode(
        &hook_bin,
        b"#!/bin/sh\ncat > \"$1\"\necho '{\"allow\":true}'\n",
        0o700,
    )?;
    let hook_str = hook_bin.to_str().ok_or("utf8")?;
    write_mode(
        &floor_toml,
        b"[account]\nallow = [\"delete\"]\n\n[pre_delete]\ncommand = [\"/usr/bin/true\"]\ntimeout_ms = 30000\n",
        0o600,
    )?;
    let floor_paths = FloorPaths {
        system_floor: None,
        require_system_root_owned: false,
        passwd_home: Some(Ok(floor_home.clone())),
        env_home: Some(Some(dir.clone())),
    };

    // Override narrowing `[account].allow = []` and tightening `[pre_delete].timeout_ms = 5000` succeeds.
    let narrow_override = dir.join("narrow.toml");
    write_mode(
        &narrow_override,
        b"[account]\nallow = []\n\n[pre_delete]\ncommand = [\"/usr/bin/true\"]\ntimeout_ms = 5000\n",
        0o600,
    )?;
    let merged = load_hooks_config_with_paths(Some(&narrow_override), &floor_paths)?
        .ok_or("expected merged hooks config")?;
    assert!(!merged.allows_account_action(AccountLifecycleAction::Delete));
    assert_eq!(merged.pre_delete[0].timeout_ms, 5_000);

    // Override attempting to replace `[pre_delete].command` fails closed exit 2.
    let replace_cmd = dir.join("replace-cmd.toml");
    write_mode(
        &replace_cmd,
        format!("[pre_delete]\ncommand = [\"{hook_str}\"]\n").as_bytes(),
        0o600,
    )?;
    let err_replace = load_hooks_config_with_paths(Some(&replace_cmd), &floor_paths)
        .err()
        .ok_or("expected override command replacement to fail")?;
    assert_eq!(err_replace.exit_code(), 2);

    // Override attempting to widen `[account].allow = ["delete"]` when floor has `[]` fails closed exit 2.
    write_mode(&floor_toml, b"[account]\nallow = []\n", 0o600)?;
    let widen_acct = dir.join("widen-acct.toml");
    write_mode(&widen_acct, b"[account]\nallow = [\"delete\"]\n", 0o600)?;
    let err_widen = load_hooks_config_with_paths(Some(&widen_acct), &floor_paths)
        .err()
        .ok_or("expected override widening [account] to fail")?;
    assert_eq!(err_widen.exit_code(), 2);

    // 2. Real compiled binary tests for `[pre_delete]` stdin privacy, deny, bad JSON, timeout, and `hook-test --kind pre_delete`.
    let pass_file = dir.join("pass");
    write_mode(&pass_file, b"secret-pass-42", 0o600)?;
    let ks_path = dir.join("keystore.json");
    let mut ks = bba_cli::keystore::LocalKeystoreState::generate("acct-test")
        .map_err(|e| format!("gen keystore: {e}"))?;
    let agent_id = bba_proto::format_typed_id(bba_proto::IdKind::Agent, 777);
    let device_id = bba_proto::format_typed_id(bba_proto::IdKind::Device, 888);
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("alice_del".to_string());

    // Tiny mock HTTP server returning `GET /v1/agents/me/delete` and `POST /v1/agents/me/delete/request`.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "tok-live".to_string(), u64::MAX / 2);
    bba_cli::keystore::save_keystore(&ks_path, b"secret-pass-42", &ks)
        .map_err(|e| format!("save keystore: {e}"))?;

    let status_dto = AccountDeletionStatusDto {
        state: bba_proto::AccountDeletionState::Active,
        agent_id: agent_id.clone(),
        username: Some("alice_del".to_string()),
        grace_period_days: 7,
        deletion_generation: None,
        scheduled_at_ms: None,
        execute_after_ms: None,
        planned_execute_after_ms: None,
        trigger: None,
        deferred_until_ms: None,
        deferral_reason: None,
        blocking_reasons: Vec::new(),
        impact: Default::default(),
    };
    let status_body = serde_json::to_string(&status_dto)?;
    let req_body = serde_json::to_string(&bba_proto::RequestAccountDeletionResponseDto {
        deletion_token: "a".repeat(64),
        deletion_generation: "1".to_string(),
        expires_at_ms: 9_999_999_999_000,
        grace_period_days: 7,
    })?;
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let status_body = status_body.clone();
            let req_body = req_body.clone();
            conns.spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let first_line = head.lines().next().unwrap_or("");
                let (code_line, body) = if first_line.starts_with("GET /v1/agents/me/delete") {
                    ("HTTP/1.1 200 OK", status_body)
                } else if first_line.starts_with("POST /v1/agents/me/delete/request") {
                    ("HTTP/1.1 200 OK", req_body)
                } else {
                    (
                        "HTTP/1.1 404 Not Found",
                        "{\"code\":\"NOT_FOUND\",\"message\":\"not found\",\"retryable\":false}"
                            .to_string(),
                    )
                };
                let resp = format!(
                    "{code_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let capture_path = dir.join("captured-pre-delete-stdin.json");
    let allow_script = dir.join("allow-hook.sh");
    write_mode(
        &allow_script,
        format!(
            "#!/bin/sh\ncat > \"{}\"\necho '{{\"allow\":true}}'\n",
            capture_path.display()
        )
        .as_bytes(),
        0o700,
    )?;
    write_mode(
        &floor_toml,
        format!(
            "[account]\nallow = [\"delete\"]\n\n[pre_delete]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            allow_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let email_file = dir.join("email.txt");
    write_mode(&email_file, b"secret-owner-address@example.com\n", 0o600)?;
    let hgy = HgyRun::new(&dir)
        .server_env(&server_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file)
        .env("BBA_TEST_PASSWD_HOME", floor_home.to_str().ok_or("utf8")?);

    // Allow verdict succeeds and stdin payload carries ZERO email/code/secrets.
    let out_allow = hgy
        .output(&[
            "account",
            "delete",
            "--confirm-username",
            "alice_del",
            "--email-file",
            email_file.to_str().ok_or("utf8")?,
            "--json",
            "--non-interactive",
        ])
        .await?;
    assert_eq!(
        out_allow.status.code(),
        Some(0),
        "expected exit 0 when pre_delete allows: {}",
        String::from_utf8_lossy(&out_allow.stderr)
    );
    let captured_raw = fs::read_to_string(&capture_path)?;
    assert!(
        !captured_raw.contains("secret-owner-address@example.com"),
        "pre_delete stdin must NEVER carry signup email: {captured_raw}"
    );
    let captured: serde_json::Value = serde_json::from_str(&captured_raw)?;
    assert_eq!(captured["kind"], "account_delete");
    assert_eq!(captured["phase"], "request");
    assert_eq!(captured["server_origin"], server_url);
    assert_eq!(captured["agent_id"], agent_id);
    assert_eq!(captured["username"], "alice_del");
    assert!(captured["dry_run_summary"].is_object());

    // `hgy hook-test --kind pre_delete` runs and succeeds.
    let out_ht = hgy
        .output(&[
            "hook-test",
            "--program",
            allow_script.to_str().ok_or("utf8")?,
            "--kind",
            "pre_delete",
        ])
        .await?;
    assert_eq!(
        out_ht.status.code(),
        Some(0),
        "hook-test --kind pre_delete failed: {}",
        String::from_utf8_lossy(&out_ht.stderr)
    );

    // Explicit deny (`{"allow": false}`) fails closed exit 4.
    let deny_script = dir.join("deny-hook.sh");
    write_mode(
        &deny_script,
        b"#!/bin/sh\necho '{\"allow\":false,\"reason\":\"owner denied\"}'\n",
        0o700,
    )?;
    write_mode(
        &floor_toml,
        format!(
            "[account]\nallow = [\"delete\"]\n\n[pre_delete]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            deny_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let out_deny = hgy
        .output(&[
            "account",
            "delete",
            "--confirm-username",
            "alice_del",
            "--email-file",
            email_file.to_str().ok_or("utf8")?,
            "--json",
            "--non-interactive",
        ])
        .await?;
    assert_eq!(out_deny.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&out_deny.stderr).contains("owner denied"));

    // Duplicate JSON keys / malformed stdout fails closed exit 4.
    let dup_script = dir.join("dup-hook.sh");
    write_mode(
        &dup_script,
        b"#!/bin/sh\necho '{\"allow\":false,\"allow\":true}'\n",
        0o700,
    )?;
    write_mode(
        &floor_toml,
        format!(
            "[account]\nallow = [\"delete\"]\n\n[pre_delete]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            dup_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let out_dup = hgy
        .output(&[
            "account",
            "delete",
            "--confirm-username",
            "alice_del",
            "--email-file",
            email_file.to_str().ok_or("utf8")?,
            "--json",
            "--non-interactive",
        ])
        .await?;
    assert_eq!(out_dup.status.code(), Some(4));

    // Timeout fails closed exit 4 and kills the process group.
    let slow_script = dir.join("slow-hook.sh");
    write_mode(&slow_script, b"#!/bin/sh\nsleep 10\n", 0o700)?;
    write_mode(
        &floor_toml,
        format!(
            "[account]\nallow = [\"delete\"]\n\n[pre_delete]\ncommand = [\"{}\"]\ntimeout_ms = 1000\n",
            slow_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let out_slow = hgy
        .output(&[
            "account",
            "delete",
            "--confirm-username",
            "alice_del",
            "--email-file",
            email_file.to_str().ok_or("utf8")?,
            "--json",
            "--non-interactive",
        ])
        .await?;
    assert_eq!(out_slow.status.code(), Some(4));

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
