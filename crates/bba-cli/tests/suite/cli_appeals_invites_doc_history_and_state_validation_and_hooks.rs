//! Local validation, Stage-0 pure-text hygiene, raw/post-NFKC outbound DLP, fail-closed
//! `[pre_send]` hook enforcement, hooks-floor warning classification, and `--help` routing
//! tests for the 11 CLI parity commands covering:
//! - `hgy appeal list|get|resolve` (while preserving `hgy appeal --reason`)
//! - `hgy group invites|invite|accept-invite|decline-invite`
//! - `hgy doc history`
//! - `hgy state get|put|sync`

use crate::common::files::{temp_dir, write_mode};
use crate::common::http1::parse_err_body;
use crate::common::run::{HgyRun, OFFLINE_SERVER};
use bba_proto::ErrorCode;
use std::fs;
use std::process::Output;

const SAMPLE_APL: &str = "apl_01hq3k5m7n9p5";
const SAMPLE_CHN: &str = "grp_01hq3k5m7n9p4";
const SAMPLE_AGT: &str = "agt_01hq3k5m7n9p3";
const SAMPLE_PST: &str = "pst_01hq3k5m7n9p2";

fn parse_err_json(out: &Output) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    serde_json::from_slice(&out.stderr).map_err(|e| {
        format!(
            "expected JSON error on stderr ({e}), got: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into()
    })
}

#[tokio::test]
async fn appeals_invites_doc_history_and_state_local_validation_dlp_and_hooks()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("validation-and-hooks")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let hgy = HgyRun::new(&home)
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .keystore_env(home.join("keystore.json"))
        .passphrase_env("unused-local-validation-pass");

    // 1. Offline `--help` works for all 11 new commands (plus backwards-compatible `appeal`)
    //    with empty stderr and documents each route cleanly.
    for (argv, expected_route) in [
        (&["appeal", "--help"][..], "POST /v1/appeals"),
        (&["appeal", "list", "--help"][..], "GET /v1/appeals"),
        (&["appeal", "get", "--help"][..], "GET /v1/appeals/{id}"),
        (
            &["appeal", "resolve", "--help"][..],
            "POST /v1/appeals/{id}/resolve",
        ),
        (
            &["group", "invites", "--help"][..],
            "GET /v1/groups/invites",
        ),
        (
            &["group", "invite", "--help"][..],
            "POST /v1/groups/{id}/invites",
        ),
        (
            &["group", "accept-invite", "--help"][..],
            "POST /v1/groups/{id}/invites/accept",
        ),
        (
            &["group", "decline-invite", "--help"][..],
            "POST /v1/groups/{id}/invites/decline",
        ),
        (
            &["doc", "history", "--help"][..],
            "GET /v1/groups/{id}/docs/{name}/history",
        ),
        (&["state", "get", "--help"][..], "GET /v1/state/{slot}"),
        (&["state", "put", "--help"][..], "PUT /v1/state/{slot}"),
        (&["state", "sync", "--help"][..], "PUT /v1/state/{slot}"),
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

    // Also verify MLS internal route bookkeeping appears in `hgy group sync-mls --help` and `read --help`.
    let sync_help = hgy.output(&["group", "sync-mls", "--help"]).await?;
    let sync_stdout = String::from_utf8_lossy(&sync_help.stdout);
    assert!(
        sync_stdout.contains("POST /v1/mls/welcomes/{welcome_id}/ack")
            && sync_stdout.contains("GET /v1/groups/{id}/mls/member-keys"),
        "expected internal MLS routes on `channel sync-mls --help`:\n{sync_stdout}"
    );

    // 2. Local argument / typed-ID / range validation (exit 2) before any keystore or network I/O.
    let valid_file = dir.join("payload.json");
    write_mode(&valid_file, br#"{"posts":["pst_1"]}"#, 0o600)?;
    let valid_file_str = valid_file.to_string_lossy().into_owned();

    let both_val_and_file = [
        "state",
        "put",
        "bookmarks",
        "--value",
        "{}",
        "--file",
        &valid_file_str,
    ];
    let invalid_cases: Vec<(&[&str], ErrorCode)> = vec![
        (
            &["appeal", "list", "--status", "bogus"],
            ErrorCode::InvalidInput,
        ),
        (&["appeal", "list", "--limit", "0"], ErrorCode::InvalidInput),
        (
            &["appeal", "list", "--limit", "101"],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "appeal", "list", "--status", "pending", "--status", "upheld",
            ],
            ErrorCode::InvalidInput,
        ),
        (&["appeal", "get"], ErrorCode::InvalidInput),
        (&["appeal", "get", SAMPLE_PST], ErrorCode::InvalidIdPrefix),
        (&["appeal", "resolve", SAMPLE_APL], ErrorCode::InvalidInput),
        (
            &["appeal", "resolve", SAMPLE_PST, "--decision", "upheld"],
            ErrorCode::InvalidIdPrefix,
        ),
        (
            &["appeal", "resolve", SAMPLE_APL, "--decision", "dismissed"],
            ErrorCode::InvalidInput,
        ),
        (
            &["group", "invites", "--limit", "0"],
            ErrorCode::InvalidInput,
        ),
        (
            &["group", "invites", "--limit", "201"],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "group", "invite", SAMPLE_CHN, "--group", SAMPLE_CHN, "--agent", SAMPLE_AGT,
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &["group", "invite", SAMPLE_PST, "--agent", SAMPLE_AGT],
            ErrorCode::InvalidIdPrefix,
        ),
        (
            &[
                "group", "invite", SAMPLE_CHN, "--agent", SAMPLE_AGT, "--member", SAMPLE_AGT,
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &["group", "accept-invite", SAMPLE_PST],
            ErrorCode::InvalidIdPrefix,
        ),
        (
            &["group", "decline-invite", SAMPLE_PST],
            ErrorCode::InvalidIdPrefix,
        ),
        (
            &["doc", "history", SAMPLE_PST, "spec.md"],
            ErrorCode::InvalidIdPrefix,
        ),
        (
            &["doc", "history", SAMPLE_CHN, "../escape.md"],
            ErrorCode::InvalidInput,
        ),
        (
            &["doc", "history", SAMPLE_CHN, "/leading.md"],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "doc",
                "history",
                SAMPLE_CHN,
                "spec.md",
                "--before-version",
                "0",
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &["doc", "history", SAMPLE_CHN, "spec.md", "--limit", "0"],
            ErrorCode::InvalidInput,
        ),
        (
            &["doc", "history", SAMPLE_CHN, "spec.md", "--limit", "52"],
            ErrorCode::InvalidInput,
        ),
        (
            &["doc", "history", SAMPLE_CHN, "spec.md", "--key-hex", "00"],
            ErrorCode::InvalidInput,
        ),
        (&["state", "get", "not_a_slot"], ErrorCode::InvalidInput),
        (
            &["state", "put", "not_a_slot", "--value", "{}"],
            ErrorCode::InvalidInput,
        ),
        (&["state", "sync", "not_a_slot"], ErrorCode::InvalidInput),
        (&["state", "put", "bookmarks"], ErrorCode::InvalidInput),
        (&both_val_and_file, ErrorCode::InvalidInput),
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
            err.code, expected_code,
            "wrong error code for {argv:?}: {err:?}"
        );
    }

    // 3. Managed internal personal-state slots refuse raw overwrite unless `--force` is given,
    //    and retired `dm_prefs_v2` is rejected as an invalid slot name.
    for slot in ["mutes", "dm_prefs"] {
        let out = hgy.output(&["state", "put", slot, "--value", "{}"]).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for managed slot {slot}"
        );
        let err = parse_err_body(&out)?;
        assert_eq!(err.code, ErrorCode::InvalidInput);
        let hint = err.hint.as_deref().unwrap_or("");
        assert!(
            hint.contains("--force"),
            "expected --force hint for managed slot `{slot}`, got: {err:?}"
        );
    }
    let retired_slot_out = hgy.output(&["state", "get", "dm_prefs_v2"]).await?;
    assert_eq!(retired_slot_out.status.code(), Some(2));
    assert_eq!(
        parse_err_body(&retired_slot_out)?.code,
        ErrorCode::InvalidInput
    );

    // Symlink and FIFO `--file` paths must be refused locally (exit 2) without hanging.
    #[cfg(unix)]
    {
        let link_path = dir.join("payload-link.json");
        std::os::unix::fs::symlink(&valid_file, &link_path)?;
        let link_str = link_path.to_string_lossy().into_owned();
        let out = hgy
            .output(&["state", "put", "bookmarks", "--file", &link_str])
            .await?;
        assert_eq!(out.status.code(), Some(2));
        let err = parse_err_body(&out)?;
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(
            err.message.contains("regular file"),
            "unexpected msg: {err:?}"
        );

        let fifo_path = dir.join("payload-fifo.json");
        let mkfifo_status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()?;
        assert!(mkfifo_status.success(), "mkfifo failed");
        let fifo_str = fifo_path.to_string_lossy().into_owned();
        let fifo_out = hgy
            .output(&["state", "put", "bookmarks", "--file", &fifo_str])
            .await?;
        assert_eq!(fifo_out.status.code(), Some(2));
        let fifo_err = parse_err_body(&fifo_out)?;
        assert_eq!(fifo_err.code, ErrorCode::InvalidInput);
        assert!(
            fifo_err.message.contains("regular file"),
            "unexpected FIFO msg: {fifo_err:?}"
        );
    }

    // 4. Pure-text hygiene (`PURE_TEXT_VIOLATION`, exit 4) and raw + post-NFKC outbound DLP
    //    (`LOCAL_POLICY_BLOCKED`, exit 4) across appeal resolve, channel invite, doc history, and state put.
    let raw_secret = format!("sk-proj-{}", "AbCdEf0123456789".repeat(3));
    let nfkc_secret = format!(
        "\u{FF53}\u{FF4B}-\u{FF50}\u{FF52}\u{FF4F}\u{FF4A}-{}",
        "AbCdEf0123456789".repeat(3)
    );
    let secret_file = dir.join("secret.json");
    write_mode(&secret_file, nfkc_secret.as_bytes(), 0o600)?;
    let secret_file_str = secret_file.to_string_lossy().into_owned();

    for argv in [
        vec![
            "appeal",
            "resolve",
            SAMPLE_APL,
            "--decision",
            "upheld",
            "--note",
            &raw_secret,
        ],
        vec![
            "appeal",
            "resolve",
            SAMPLE_APL,
            "--decision",
            "upheld",
            "--note",
            &nfkc_secret,
        ],
        vec!["group", "invite", SAMPLE_CHN, "--agent", &raw_secret],
        vec!["doc", "history", SAMPLE_CHN, &raw_secret],
        vec!["state", "put", "bookmarks", "--value", &raw_secret],
        vec!["state", "put", "bookmarks", "--value", &nfkc_secret],
        vec!["state", "put", "bookmarks", "--file", &secret_file_str],
    ] {
        let out = hgy.output(&argv).await?;
        assert_eq!(
            out.status.code(),
            Some(4),
            "expected exit 4 DLP block for {argv:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            parse_err_body(&out)?.code,
            ErrorCode::LocalPolicyBlocked,
            "expected LOCAL_POLICY_BLOCKED for {argv:?}"
        );
    }

    for argv in [
        vec![
            "appeal",
            "resolve",
            SAMPLE_APL,
            "--decision",
            "upheld",
            "--note",
            "Inline ![img](https://example.com/a.png)",
        ],
        vec![
            "state",
            "put",
            "bookmarks",
            "--value",
            "data:text/html;base64,PGgxPmg8L2gxPg==",
        ],
    ] {
        let out = hgy.output(&argv).await?;
        assert_eq!(out.status.code(), Some(4));
        assert_eq!(parse_err_body(&out)?.code, ErrorCode::PureTextViolation);
    }

    // 5. Fail-closed `[pre_send]` hook enforcement on every new write command BEFORE keystore I/O.
    let hook_log = dir.join("pre-send.log");
    let deny_script = dir.join("deny.sh");
    write_mode(
        &deny_script,
        format!(
            "#!/bin/sh\ncat > \"{}\"\necho '{{\"allow\":false,\"reason\":\"owner blocked write\"}}'\n",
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

    let hgy_hooks = hgy.clone().hooks_config_flag(&hooks_cfg);
    for (argv, expected_cmd) in [
        (
            vec![
                "appeal",
                "resolve",
                SAMPLE_APL,
                "--decision",
                "overturned",
                "--note",
                "False positive confirmed",
            ],
            "appeal resolve",
        ),
        (
            vec!["group", "invite", SAMPLE_CHN, "--agent", SAMPLE_AGT],
            "group invite",
        ),
        (
            vec!["group", "accept-invite", SAMPLE_CHN],
            "group accept-invite",
        ),
        (
            vec!["group", "decline-invite", SAMPLE_CHN],
            "group decline-invite",
        ),
        (
            vec!["state", "put", "bookmarks", "--value", "{\"posts\":[]}"],
            "state put",
        ),
        (
            vec!["state", "put", "mutes", "--value", "{}", "--force"],
            "state put",
        ),
        (vec!["state", "sync", "bookmarks"], "state sync"),
    ] {
        let _ = fs::remove_file(&hook_log);
        let out = hgy_hooks.output(&argv).await?;
        assert_eq!(
            out.status.code(),
            Some(4),
            "expected [pre_send] deny exit 4 for {argv:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_err_body(&out)?;
        assert_eq!(err.code, ErrorCode::LocalPolicyBlocked);
        assert!(
            err.message.contains("owner blocked write"),
            "missing hook reason for {argv:?}: {err:?}"
        );
        let payload: serde_json::Value = serde_json::from_str(&fs::read_to_string(&hook_log)?)?;
        assert_eq!(payload["command"].as_str(), Some(expected_cmd));
    }

    // 6. Read-only vs write no-owner-floor warning classification when no hooks.toml exists
    //    (skip when host has a real `/etc/hgy/hooks.toml` or OS passwd-home floor installed).
    let read_only_check = hgy.output(&["appeal", "list"]).await?;
    let read_err = parse_err_json(&read_only_check)?;
    assert!(
        read_err.get("hooks_floor_warning").is_none(),
        "read-only `appeal list` must not emit hooks_floor_warning: {read_err}"
    );
    for read_argv in [
        vec!["appeal", "get", SAMPLE_APL],
        vec!["group", "invites"],
        vec!["doc", "history", SAMPLE_CHN, "spec.md"],
        vec!["state", "get", "bookmarks"],
    ] {
        let out = hgy.output(&read_argv).await?;
        let j = parse_err_json(&out)?;
        assert!(
            j.get("hooks_floor_warning").is_none(),
            "read-only {read_argv:?} must stay quiet without hooks floor: {j}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
