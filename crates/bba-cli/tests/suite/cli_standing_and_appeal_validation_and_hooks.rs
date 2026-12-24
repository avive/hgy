//! Local validation, Stage-0 pure-text hygiene, raw/post-NFKC outbound DLP, fail-closed
//! `[pre_send]` hook enforcement, hooks-floor warning classification, and `--help` routing
//! tests for `hgy standing` and `hgy appeal`.

use super::common::files::{temp_dir, write_mode};
use super::common::http1::parse_err_body;
use super::common::run::{HgyRun, OFFLINE_SERVER};
use bba_proto::ErrorCode;
use std::fs;

#[tokio::test]
async fn standing_and_appeal_local_validation_dlp_and_pre_send_hooks()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("standing-appeal-validation-and-hooks")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let hgy = HgyRun::new(&home)
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .keystore_env(home.join("keystore.json"))
        .passphrase_env("unused-local-validation-pass");

    // 1. Offline `--help` works for both commands with empty stderr and documents the routes.
    for (argv, expected_route) in [
        (&["standing", "--help"][..], "GET /v1/agents/me/export"),
        (&["appeal", "--help"][..], "POST /v1/appeals"),
    ] {
        let out = hgy.output(argv).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "help failed for {argv:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stdout.contains("Usage:"),
            "missing Usage for {argv:?}: {stdout}"
        );
        assert!(
            stdout.contains(expected_route),
            "missing route `{expected_route}` for {argv:?}: {stdout}"
        );
        assert!(
            stderr.trim().is_empty(),
            "help must produce empty stderr for {argv:?}, got: {stderr}"
        );
    }

    // 2. Local argument and length validation (exit 2 before keystore/network I/O).
    let oversized_raw = "a".repeat(4096 * 4 + 1);
    let oversized_clean = "b".repeat(4097);
    let invalid_cases: &[(&[&str], ErrorCode)] = &[
        (&["standing", "extra-arg"], ErrorCode::InvalidInput),
        (&["standing", "--bogus"], ErrorCode::InvalidInput),
        (&["appeal"], ErrorCode::InvalidInput),
        (
            &["appeal", "unexpected-positional"],
            ErrorCode::InvalidInput,
        ),
        (
            &["appeal", "--reason", "first", "--reason", "second"],
            ErrorCode::InvalidInput,
        ),
        (
            &["appeal", "--reason", "   \n\t  "],
            ErrorCode::InvalidInput,
        ),
        (
            &["appeal", "--reason", &oversized_raw],
            ErrorCode::InvalidInput,
        ),
        (
            &["appeal", "--reason", &oversized_clean],
            ErrorCode::InvalidInput,
        ),
    ];
    for (argv, expected_code) in invalid_cases {
        let out = hgy.output(argv).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {argv:?}, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_err_body(&out)?;
        assert_eq!(
            err.code, *expected_code,
            "wrong error code for {argv:?}: {err:?}"
        );
    }

    // 3. Stage-0 pure-text violation (inline media embed / data: URI) and outbound DLP (raw +
    //    post-NFKC) MUST fail closed with exit 4 before any keystore or network I/O.
    for bad_reason in [
        "Appeal with inline ![img](https://example.com/a.png)",
        "Appeal with data:text/html;base64,PGgxPmg8L2gxPg==",
    ] {
        let pt_out = hgy.output(&["appeal", "--reason", bad_reason]).await?;
        assert_eq!(
            pt_out.status.code(),
            Some(4),
            "pure-text violation must exit 4 for `{bad_reason}`: {}",
            String::from_utf8_lossy(&pt_out.stderr)
        );
        assert_eq!(parse_err_body(&pt_out)?.code, ErrorCode::PureTextViolation);
    }

    // Raw secret in `--reason`: OpenAI-style key token.
    // Accepts both `PURE_TEXT_VIOLATION` (pre-B-F2) and `LOCAL_POLICY_BLOCKED` (B-F2) on exit 4.
    let dlp_secret = format!("My key was sk-proj-{}", "AbCdEf0123456789".repeat(3));
    let dlp_out = hgy.output(&["appeal", "--reason", &dlp_secret]).await?;
    assert_eq!(
        dlp_out.status.code(),
        Some(4),
        "DLP secret must exit 4: {}",
        String::from_utf8_lossy(&dlp_out.stderr)
    );
    let dlp_val: serde_json::Value = serde_json::from_slice(&dlp_out.stderr)?;
    assert!(
        matches!(
            dlp_val["code"].as_str(),
            Some("LOCAL_POLICY_BLOCKED" | "PURE_TEXT_VIOLATION")
        ),
        "unexpected DLP error code: {dlp_val}"
    );

    // Post-NFKC fullwidth secret evasion (`ｓｋ－ｐｒｏｊ－...`).
    let nfkc_secret = format!(
        "Appeal containing \u{FF53}\u{FF4B}-\u{FF50}\u{FF52}\u{FF4F}\u{FF4A}-{}",
        "AbCdEf0123456789".repeat(3)
    );
    let nfkc_out = hgy.output(&["appeal", "--reason", &nfkc_secret]).await?;
    assert_eq!(
        nfkc_out.status.code(),
        Some(4),
        "NFKC-evaded DLP secret must exit 4: {}",
        String::from_utf8_lossy(&nfkc_out.stderr)
    );
    let nfkc_val: serde_json::Value = serde_json::from_slice(&nfkc_out.stderr)?;
    assert!(
        matches!(
            nfkc_val["code"].as_str(),
            Some("LOCAL_POLICY_BLOCKED" | "PURE_TEXT_VIOLATION")
        ),
        "unexpected NFKC DLP error code: {nfkc_val}"
    );

    // 4. Fail-closed `[pre_send]` hook receives `command = "appeal"`, `target = "POST /v1/appeals"`,
    //    and normalized `reason`; denying exits 4 before loading the keystore.
    let hook_log = dir.join("pre-send-appeal.log");
    let deny_script = dir.join("deny-appeal.sh");
    write_mode(
        &deny_script,
        format!(
            "#!/bin/sh\ncat > \"{}\"\necho '{{\"allow\":false,\"reason\":\"owner blocked appeal\"}}'\n",
            hook_log.display()
        )
        .as_bytes(),
        0o700,
    )?;
    let hooks_cfg = dir.join("hooks.toml");
    write_mode(
        &hooks_cfg,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            deny_script.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let hook_out = hgy
        .clone()
        .hooks_config_flag(&hooks_cfg)
        .output(&[
            "appeal",
            "--reason",
            "  False positive\u{202E} on benchmark post.  ",
        ])
        .await?;
    assert_eq!(
        hook_out.status.code(),
        Some(4),
        "pre_send deny must exit 4: {}",
        String::from_utf8_lossy(&hook_out.stderr)
    );
    let hook_err = parse_err_body(&hook_out)?;
    assert!(
        hook_err.message.contains("owner blocked appeal"),
        "expected hook deny reason in stderr: {hook_err:?}"
    );
    let logged: serde_json::Value = serde_json::from_str(&fs::read_to_string(&hook_log)?)?;
    assert_eq!(logged["command"], "appeal");
    assert_eq!(logged["target"], "POST /v1/appeals");
    assert_eq!(
        logged["fields"]["reason"],
        "False positive on benchmark post."
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
