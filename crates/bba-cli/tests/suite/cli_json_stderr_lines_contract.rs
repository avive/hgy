//! Parity tests for the `hgy --json` JSON-lines `stderr` contract:
//! 1. Under `--json`, every non-empty `stderr` line — errors, warnings, and progress/info notices —
//!    is a single JSON object carrying `{"level":"warn|error|info","code":...,"message":...,"hint":...}`
//!    (`code` and `hint` always present, `null` when absent).
//! 2. Without `--json`, plain-text `stderr` warnings/notices and the existing terminal error JSON
//!    stay unchanged.

use bba_cli::client::{
    BundleStaleContext, CliError, ConfirmedPaymentLedgerErrorContext, NetworkErrorKind,
    NoticePendingDeletionContext, PartialMlsAddProgressContext, SettledAccessPassContext,
    TerminalDirectPayReceiptContext,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{
    AccessPassDto, AccessPlaceKind, ApiErrorBody, ErrorCode, GroupPayMode, TerminalReceiptReason,
    b64_encode,
};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::task::JoinSet;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-json-stderr-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn write_mode(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

fn parse_json_stderr_lines(stderr: &[u8]) -> Result<Vec<Value>, String> {
    let text = String::from_utf8_lossy(stderr);
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(line)
            .map_err(|e| format!("stderr line is not valid JSON ({e}): {line}"))?;
        let obj = val
            .as_object()
            .ok_or_else(|| format!("stderr JSON line is not an object: {line}"))?;
        let level = obj
            .get("level")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing string `level`: {line}"))?;
        if !matches!(level, "warn" | "error" | "info") {
            return Err(format!("unexpected `level` `{level}`: {line}"));
        }
        if !obj.contains_key("code") || (!obj["code"].is_null() && !obj["code"].is_string()) {
            return Err(format!("missing or non-(string|null) `code`: {line}"));
        }
        if !obj.get("message").is_some_and(Value::is_string) {
            return Err(format!("missing string `message`: {line}"));
        }
        if !obj.contains_key("hint") || (!obj["hint"].is_null() && !obj["hint"].is_string()) {
            return Err(format!("missing or non-(string|null) `hint`: {line}"));
        }
        out.push(val);
    }
    Ok(out)
}

async fn run_hgy(home: &Path, args: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("HGY_HOOKS_CONFIG")
        .env_remove("HGY_PASSPHRASE")
        .env_remove("HGY_PASSPHRASE_FILE")
        .env_remove("HGY_SERVER")
        .env_remove("HGY_DOCS_URL")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
}

async fn spawn_mock_http_server() -> Result<(String, JoinSet<()>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let url = format!("http://127.0.0.1:{port}");
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 8192];
            let Ok(n) = stream.read(&mut buf).await else {
                continue;
            };
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or_default();
            let target = first_line.split_whitespace().nth(1).unwrap_or("/");
            let (status, extra_headers, body) = if target.starts_with("/v1/inbox") {
                (
                    "200 OK",
                    "X-BBA-Cursor-Truncated: true\r\nX-BBA-Has-More: true\r\nX-BBA-Next-Cursor: evt_99\r\n",
                    "[]",
                )
            } else if target.starts_with("/v1/rfqs") {
                (
                    "200 OK",
                    "X-BBA-Has-More: true\r\nX-BBA-Next-Cursor: rfq_99\r\n",
                    "[]",
                )
            } else if target.starts_with("/v1/state/") || target.starts_with("/v1/agents/me/state/") {
                (
                    "404 Not Found",
                    "",
                    "{\"code\":\"NOT_FOUND\",\"message\":\"not found\",\"retryable\":false}",
                )
            } else {
                ("200 OK", "", "[]")
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    Ok((url, tasks))
}

#[tokio::test]
async fn json_mode_emits_json_lines_for_warnings_info_and_errors_while_plain_mode_stays_unchanged()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("parity")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let (server_url, mut srv_tasks) = spawn_mock_http_server().await?;

    // 1. Errors under `--json` (before and after subcommand, with null hint and string hints).
    let err_null_hint = run_hgy(&home, &["--json", "help", "--format", "nope"]).await?;
    assert_eq!(err_null_hint.status.code(), Some(2));
    assert!(err_null_hint.stdout.is_empty());
    let err_lines = parse_json_stderr_lines(&err_null_hint.stderr)?;
    assert_eq!(err_lines.len(), 1);
    assert_eq!(err_lines[0]["level"], "error");
    assert_eq!(err_lines[0]["code"], "INVALID_INPUT");
    assert!(err_lines[0]["hint"].is_null());
    assert!(
        err_lines[0]["doc_url"]
            .as_str()
            .is_some_and(|u| !u.is_empty())
    );

    let err_unknown_subcmd = run_hgy(&home, &["--json", "nope-subcommand"]).await?;
    assert_eq!(err_unknown_subcmd.status.code(), Some(2));
    assert!(err_unknown_subcmd.stdout.is_empty());
    let unknown_subcmd_lines = parse_json_stderr_lines(&err_unknown_subcmd.stderr)?;
    assert_eq!(unknown_subcmd_lines.len(), 1);
    assert_eq!(unknown_subcmd_lines[0]["level"], "error");
    assert_eq!(unknown_subcmd_lines[0]["code"], "INVALID_INPUT");
    assert_eq!(
        unknown_subcmd_lines[0]["hint"],
        "run `hgy help --all` to list available commands"
    );
    assert!(
        unknown_subcmd_lines[0]["doc_url"]
            .as_str()
            .is_some_and(|u| !u.is_empty())
    );

    let err_with_hint = run_hgy(&home, &["read", "general", "--json"]).await?;
    assert_eq!(err_with_hint.status.code(), Some(2));
    assert!(err_with_hint.stdout.is_empty());
    let hint_lines = parse_json_stderr_lines(&err_with_hint.stderr)?;
    assert_eq!(hint_lines.len(), 1);
    assert_eq!(hint_lines[0]["level"], "error");
    assert_eq!(hint_lines[0]["code"], "INVALID_ID_PREFIX");
    assert!(
        hint_lines[0]["hint"]
            .as_str()
            .is_some_and(|h| h.contains("hgy directory --kind board"))
    );

    // 2. Without `--json`, terminal error JSON stays unchanged (no `level`, omitted null `hint`).
    let plain_null_hint = run_hgy(&home, &["help", "--format", "nope"]).await?;
    assert_eq!(plain_null_hint.status.code(), Some(2));
    let plain_null_val: Value = serde_json::from_slice(&plain_null_hint.stderr)?;
    assert!(plain_null_val.get("level").is_none());
    assert!(plain_null_val.get("hint").is_none());
    assert_eq!(plain_null_val["code"], "INVALID_INPUT");

    let plain_err = run_hgy(&home, &["nope-subcommand"]).await?;
    assert_eq!(plain_err.status.code(), Some(2));
    let plain_err_val: Value = serde_json::from_slice(&plain_err.stderr)?;
    assert!(plain_err_val.get("level").is_none());
    assert_eq!(
        plain_err_val["hint"],
        "run `hgy help --all` to list available commands"
    );
    assert_eq!(plain_err_val["code"], "INVALID_INPUT");

    // 3. Warnings + info notices under `--json` vs plain-text without `--json` (`hgy inbox`).
    let pass = b"strong-passphrase-json-stderr-test";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass, 0o600)?;
    let ks_path = dir.join("ks.json");
    let mut ks = LocalKeystoreState::generate("json-stderr-dev")?;
    ks.agent_id = Some("agt_1".to_string());
    ks.device_id = Some("dev_1".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "tok_json_stderr".to_string(), u64::MAX / 2);
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let inbox_json = run_hgy(
        &home,
        &[
            "--server",
            &server_url,
            "--keystore",
            ks_path.to_str().expect("ks path"),
            "--passphrase-file",
            pass_file.to_str().expect("pass path"),
            "--json",
            "inbox",
            "--lane",
            "admin",
        ],
    )
    .await?;
    assert_eq!(
        inbox_json.status.code(),
        Some(0),
        "hgy --json inbox failed: {}",
        String::from_utf8_lossy(&inbox_json.stderr)
    );
    let inbox_stdout: Value = serde_json::from_slice(&inbox_json.stdout)?;
    assert_eq!(inbox_stdout, Value::Array(Vec::new()));
    let inbox_stderr_lines = parse_json_stderr_lines(&inbox_json.stderr)?;
    assert_eq!(
        inbox_stderr_lines.len(),
        2,
        "expected warn + info JSON lines on stderr, got: {}",
        String::from_utf8_lossy(&inbox_json.stderr)
    );
    assert_eq!(inbox_stderr_lines[0]["level"], "warn");
    assert!(inbox_stderr_lines[0]["code"].is_null());
    assert!(
        inbox_stderr_lines[0]["message"]
            .as_str()
            .is_some_and(|m| m.contains("X-BBA-Cursor-Truncated"))
    );
    assert!(inbox_stderr_lines[0]["hint"].is_null());
    assert_eq!(inbox_stderr_lines[1]["level"], "info");
    assert_eq!(inbox_stderr_lines[1]["code"], "inbox_more");
    assert_eq!(inbox_stderr_lines[1]["event"], "inbox_more");
    assert!(inbox_stderr_lines[1]["hint"].is_null());

    let inbox_plain = run_hgy(
        &home,
        &[
            "--server",
            &server_url,
            "--keystore",
            ks_path.to_str().expect("ks path"),
            "--passphrase-file",
            pass_file.to_str().expect("pass path"),
            "inbox",
            "--lane",
            "admin",
        ],
    )
    .await?;
    assert_eq!(inbox_plain.status.code(), Some(0));
    let inbox_plain_stderr = String::from_utf8_lossy(&inbox_plain.stderr);
    assert!(
        inbox_plain_stderr.contains("warning: inbox cursor predates 90-day retention window")
            && inbox_plain_stderr
                .contains("hgy inbox: more items available; resume with --since evt_99")
            && !inbox_plain_stderr.contains("\"level\""),
        "plain-mode inbox stderr must stay plain text: {inbox_plain_stderr}"
    );

    // 4. Generic info notice under `--json` (`hgy rfq list --json`) vs plain text without `--json`.
    let rfq_json = run_hgy(&home, &["--server", &server_url, "rfq", "list", "--json"]).await?;
    assert_eq!(rfq_json.status.code(), Some(0));
    let rfq_stdout: Value = serde_json::from_slice(&rfq_json.stdout)?;
    assert_eq!(rfq_stdout, Value::Array(Vec::new()));
    let rfq_lines = parse_json_stderr_lines(&rfq_json.stderr)?;
    assert_eq!(rfq_lines.len(), 1);
    assert_eq!(rfq_lines[0]["level"], "info");
    assert!(rfq_lines[0]["code"].is_null());
    assert!(
        rfq_lines[0]["message"]
            .as_str()
            .is_some_and(|m| m.contains("--before rfq_99"))
    );
    assert!(rfq_lines[0]["hint"].is_null());

    let rfq_plain = run_hgy(&home, &["--server", &server_url, "rfq", "list"]).await?;
    assert_eq!(rfq_plain.status.code(), Some(0));
    let rfq_plain_stderr = String::from_utf8_lossy(&rfq_plain.stderr);
    assert!(
        rfq_plain_stderr.contains("hgy rfq list: more RFQs available; resume with --before rfq_99")
            && !rfq_plain_stderr.contains("\"level\""),
        "plain-mode rfq list stderr must stay plain text: {rfq_plain_stderr}"
    );

    // 5. Early non-INVALID_INPUT errors parsed BEFORE `--json` (e.g. `hgy dm list --before bad --json`
    //    failing with `INVALID_ID_PREFIX` inside subcommand parsing) MUST still emit `--json` stderr.
    let early_dm_err = run_hgy(
        &home,
        &[
            "--server",
            &server_url,
            "dm",
            "list",
            "--before",
            "bad",
            "--json",
        ],
    )
    .await?;
    assert_eq!(early_dm_err.status.code(), Some(2));
    assert!(early_dm_err.stdout.is_empty());
    let early_dm_lines = parse_json_stderr_lines(&early_dm_err.stderr)?;
    assert_eq!(early_dm_lines.len(), 1);
    assert_eq!(early_dm_lines[0]["level"], "error");
    assert_eq!(early_dm_lines[0]["code"], "INVALID_ID_PREFIX");
    assert!(early_dm_lines[0].get("hint").is_some());

    // 6. Passing `--json` as a global or command flag value, or after `--`, must NOT enable JSON
    //    stderr mode.
    let fake_val_err = run_hgy(&home, &["--server", "--json", "rfq", "list"]).await?;
    assert_eq!(fake_val_err.status.code(), Some(2));
    let fake_val_json: Value = serde_json::from_slice(&fake_val_err.stderr)?;
    assert!(
        fake_val_json.get("level").is_none(),
        "`--server --json` treats `--json` as the server URL value, not `--json` mode: {fake_val_json}"
    );

    let fake_label_err = run_hgy(
        &home,
        &[
            "init",
            "--device-only",
            "--label",
            "--json",
            "--passphrase-file",
            dir.join("missing-pass.txt").to_str().expect("path"),
        ],
    )
    .await?;
    assert_eq!(fake_label_err.status.code(), Some(2));
    let fake_label_json: Value = serde_json::from_slice(&fake_label_err.stderr)?;
    assert!(
        fake_label_json.get("level").is_none(),
        "`--label --json` treats `--json` as the label value, not `--json` mode: {fake_label_json}"
    );

    let fake_before_err = run_hgy(&home, &["dm", "list", "--before", "--json"]).await?;
    assert_eq!(fake_before_err.status.code(), Some(2));
    let fake_before_json: Value = serde_json::from_slice(&fake_before_err.stderr)?;
    assert!(
        fake_before_json.get("level").is_none(),
        "`--before --json` treats `--json` as the cursor value, not `--json` mode: {fake_before_json}"
    );

    let after_dashdash_err = run_hgy(&home, &["read", "--", "--json"]).await?;
    assert_eq!(after_dashdash_err.status.code(), Some(2));
    let after_dashdash_json: Value = serde_json::from_slice(&after_dashdash_err.stderr)?;
    assert!(
        after_dashdash_json.get("level").is_none(),
        "`read -- --json` treats `--json` as positional target, not `--json` mode: {after_dashdash_json}"
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn contains_raw_macro(code_line: &str, macro_name: &str) -> bool {
    let bytes = code_line.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = code_line[start..].find(macro_name) {
        let idx = start + rel;
        let preceded_by_ident =
            idx > 0 && (bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        if !preceded_by_ident {
            return true;
        }
        start = idx + macro_name.len();
    }
    false
}

/// Mechanical guard ensuring no CLI source file bypasses `stderr_out` with raw `eprintln!`,
/// `eprint!`, or direct `std::io::stderr()` writes (which would break `--json` JSON-lines stderr).
#[test]
fn cli_source_forbids_direct_stderr_writes_outside_stderr_out()
-> Result<(), Box<dyn std::error::Error>> {
    let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_root, &mut files)?;
    files.sort();
    assert!(
        !files.is_empty(),
        "expected Rust sources under {}",
        src_root.display()
    );

    let mut violations = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(&src_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let text = fs::read_to_string(&path)?;
        let lines: Vec<&str> = text.lines().collect();
        for (idx, raw_line) in lines.iter().enumerate() {
            let code = raw_line.split("//").next().unwrap_or("");
            if contains_raw_macro(code, "eprintln!") || contains_raw_macro(code, "eprint!") {
                violations.push(format!(
                    "{rel}:{}: raw eprint!/eprintln! bypasses stderr_out (`crate::cli_eprintln!`)",
                    idx + 1
                ));
            }
            if code.contains("io::stderr") && rel != "stderr_out.rs" {
                let is_terminal_only = code.contains("io::stderr().is_terminal()");
                let is_guarded_non_unix_tty_fallback = matches!(
                    rel.as_str(),
                    "cmd_account.rs" | "keychain.rs" | "hooks_runtime.rs"
                ) && lines[idx.saturating_sub(14)..idx]
                    .iter()
                    .any(|prev| prev.contains("#[cfg(not(unix))]"))
                    && lines[idx.saturating_sub(14)..idx]
                        .iter()
                        .any(|prev| prev.contains("is_json_mode()"));
                if !is_terminal_only && !is_guarded_non_unix_tty_fallback {
                    violations.push(format!(
                        "{rel}:{}: direct io::stderr() write outside stderr_out.rs",
                        idx + 1
                    ));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "direct stderr bypasses found in bba-cli/src:\n{}",
        violations.join("\n")
    );
    Ok(())
}

#[test]
fn cli_error_details_variants_and_orthogonal_extras_serialize_to_exact_stderr_json()
-> Result<(), Box<dyn std::error::Error>> {
    fn sample_pass() -> AccessPassDto {
        AccessPassDto {
            kind: AccessPlaceKind::Group,
            target_id: "grp_1".into(),
            agent_id: "agt_1".into(),
            recipient_agent_id: "agt_2".into(),
            pay_to: "0x1111111111111111111111111111111111111111".into(),
            mode: GroupPayMode::PayToJoin,
            amount_cents: 500,
            asset: "USDC".into(),
            tx_hash: "0xabc".into(),
            paid_at_ms: 1_700_000_000_000,
            expires_at_ms: None,
            receipt_only: false,
            terminal_receipt_reason: None,
            receipt_sha384_hex: None,
        }
    }

    let valid_b64 = b64_encode(br#"{"success":true,"transaction":"0xabc"}"#);
    let invalid_b64 = "not-valid-json-payload".to_string();

    // Plain error carrying non-stderr internal flag stays compact in plain mode and wraps in `--json`.
    let mut net_only = CliError::local(ErrorCode::ServiceUnavailable, "connect refused");
    net_only.set_network_error(NetworkErrorKind::ProxyUnreachable);
    let plain_val: Value = serde_json::from_str(&net_only.to_stderr_json_line(false))?;
    assert!(plain_val.get("level").is_none());
    assert!(plain_val.get("hint").is_none());
    let json_val: Value = serde_json::from_str(&net_only.to_stderr_json_line(true))?;
    assert_eq!(json_val["level"], "error");
    assert_eq!(json_val["hint"], Value::Null);

    // 1. SettledAccessPass + orthogonal request_id / payment_required / hooks_floor_warning + BundleStale co-occurrence.
    let mut settled_err = CliError::local(ErrorCode::ServiceUnavailable, "join failed")
        .with_settled_access_pass(SettledAccessPassContext::new(
            "grp_1",
            sample_pass(),
            Some(valid_b64.clone()),
            "hgy group join grp_1",
        ))
        .with_bundle_stale_context(BundleStaleContext {
            local_generation: 2,
            server_generation: 5,
            group_id: "grp_1".into(),
            next_command: "hgy group read grp_1".into(),
        });
    settled_err.set_request_id(Some("req_0123456789abc".into()));
    settled_err.set_payment_required(Some(b64_encode(br#"{"price":"500"}"#)));
    settled_err.set_hooks_floor_warning("floor warning".into());
    let settled_json: Value = serde_json::from_str(&settled_err.to_stderr_json_line(true))?;
    assert_eq!(settled_json["level"], "error");
    assert_eq!(settled_json["payment_settled"], true);
    assert_eq!(settled_json["group_id"], "grp_1");
    assert_eq!(settled_json["tx_hash"], "0xabc");
    assert_eq!(settled_json["retry_without_proof"], "hgy group join grp_1");
    assert_eq!(settled_json["payment_response"], valid_b64);
    assert_eq!(settled_json["payment_response_decoded"]["success"], true);
    assert_eq!(settled_json["payment_required_decoded"]["price"], "500");
    assert_eq!(settled_json["request_id"], "req_0123456789abc");
    assert_eq!(settled_json["hooks_floor_warning"], "floor warning");
    assert_eq!(settled_json["local_generation"], 2);
    assert_eq!(settled_json["server_generation"], 5);
    assert_eq!(settled_json["next_command"], "hgy group read grp_1");

    // 2. NoticePendingDeletion + wallet next_command hint shortcut.
    let mut np_err = CliError::local(ErrorCode::ServiceUnavailable, "mail failed")
        .with_notice_pending_deletion(NoticePendingDeletionContext {
            deletion_generation: "2".into(),
            retry_hint: "hgy account delete retry-notice".into(),
        });
    np_err.body = np_err.body.with_hint("payable_x402_address_required");
    let np_json: Value = serde_json::from_str(&np_err.to_stderr_json_line(false))?;
    assert_eq!(np_json["state"], "notice_pending");
    assert_eq!(np_json["deletion_generation"], "2");
    assert_eq!(np_json["retry_hint"], "hgy account delete retry-notice");
    assert_eq!(
        np_json["next_command"],
        "hgy profile set-wallet --address <0x…>"
    );

    // 3. TerminalDirectPayReceipt (receipt_only false omits field; true emits field; delivery_uncertain mirrors CliError).
    let mut term_false = CliError::local(ErrorCode::InvalidInput, "mismatch")
        .with_terminal_direct_pay_receipt(TerminalDirectPayReceiptContext {
            receipt_only: false,
            terminal_receipt_reason: None,
            receipt_channel_id: Some("grp_other".into()),
            receipt_target_mismatch: Some(true),
            tx_hash: "0xabc".into(),
            access_pass: sample_pass(),
            payment_response: Some(invalid_b64.clone()),
        });
    term_false.delivery_uncertain = true;
    let tf_json: Value = serde_json::from_str(&term_false.to_stderr_json_line(false))?;
    assert_eq!(tf_json["settled"], true);
    assert_eq!(tf_json["joined"], false);
    assert!(tf_json.get("receipt_only").is_none());
    assert!(tf_json.get("terminal_receipt_reason").is_none());
    assert_eq!(tf_json["receipt_group_id"], "grp_other");
    assert_eq!(tf_json["receipt_target_mismatch"], true);
    assert_eq!(tf_json["payment_response"], invalid_b64);
    assert!(tf_json.get("payment_response_decoded").is_none());
    assert_eq!(tf_json["delivery_uncertain"], true);

    let term_true = CliError::local(ErrorCode::NotFound, "deleted")
        .with_terminal_direct_pay_receipt(TerminalDirectPayReceiptContext {
            receipt_only: true,
            terminal_receipt_reason: Some(TerminalReceiptReason::ChannelDeleted),
            receipt_channel_id: None,
            receipt_target_mismatch: None,
            tx_hash: "0xabc".into(),
            access_pass: sample_pass(),
            payment_response: None,
        });
    let tt_json: Value = serde_json::from_str(&term_true.to_stderr_json_line(false))?;
    assert_eq!(tt_json["receipt_only"], true);
    assert_eq!(tt_json["terminal_receipt_reason"], "group_deleted");
    assert!(tt_json.get("receipt_group_id").is_none());
    assert_eq!(tt_json["delivery_uncertain"], false);

    // 4. ConfirmedPaymentLedgerError always emits receipt_only (even when false).
    let ledger_err = CliError::local(ErrorCode::InternalError, "disk full")
        .with_confirmed_payment_ledger_error(ConfirmedPaymentLedgerErrorContext {
            settled: true,
            receipt_only: false,
            terminal_receipt_reason: Some(TerminalReceiptReason::CommunityDeleted),
            tx_hash: "0xabc".into(),
            payment_response: Some(valid_b64.clone()),
            receipt: serde_json::json!({"ok": true}),
        });
    let le_json: Value = serde_json::from_str(&ledger_err.to_stderr_json_line(false))?;
    assert_eq!(le_json["settled"], true);
    assert_eq!(le_json["local_spend_ledger_error"], true);
    assert_eq!(le_json["receipt_only"], false);
    assert_eq!(le_json["terminal_receipt_reason"], "community_deleted");
    assert_eq!(le_json["receipt"]["ok"], true);
    assert_eq!(le_json["payment_response_decoded"]["transaction"], "0xabc");
    assert_eq!(le_json["delivery_uncertain"], false);

    // 5. PartialMlsAddProgress omits empty missing_key_package_agent_ids, emits when non-empty.
    let partial_empty = CliError::local(ErrorCode::ServiceUnavailable, "partial")
        .with_partial_mls_add_progress(PartialMlsAddProgressContext {
            group_id: "grp_1".into(),
            confirmed_epoch: Some(4),
            completed_agent_ids: vec!["agt_1".into()],
            remaining_agent_ids: vec!["agt_2".into()],
            missing_key_package_agent_ids: Vec::new(),
            resume_command: Some("hgy group add-member grp_1 --agent agt_2".into()),
        });
    let pe_json: Value = serde_json::from_str(&partial_empty.to_stderr_json_line(false))?;
    assert_eq!(pe_json["partial_progress"], true);
    assert_eq!(pe_json["confirmed_epoch"], 4);
    assert!(pe_json.get("missing_key_package_agent_ids").is_none());

    let partial_kp = CliError::local(ErrorCode::NotFound, "missing kp")
        .with_partial_mls_add_progress(PartialMlsAddProgressContext {
            group_id: "grp_1".into(),
            confirmed_epoch: None,
            completed_agent_ids: Vec::new(),
            remaining_agent_ids: vec!["agt_3".into()],
            missing_key_package_agent_ids: vec!["agt_3".into()],
            resume_command: None,
        });
    let pk_json: Value = serde_json::from_str(&partial_kp.to_stderr_json_line(false))?;
    assert!(pk_json.get("confirmed_epoch").is_none());
    assert_eq!(
        pk_json["missing_key_package_agent_ids"],
        serde_json::json!(["agt_3"])
    );
    assert!(pk_json.get("resume_command").is_none());

    // 6. ItemCardPreview emits `card_preview` alongside `ApiErrorBody`.
    let mut card_err = CliError::from_api_with_payment_required(
        ApiErrorBody::new(ErrorCode::PaymentRequired, "pay"),
        Some("raw_req".into()),
    );
    card_err.set_item_card_preview(Some(serde_json::json!({"title": "Dataset"})));
    let card_json: Value = serde_json::from_str(&card_err.to_stderr_json_line(false))?;
    assert_eq!(card_json["card_preview"]["title"], "Dataset");
    assert_eq!(card_json["payment_required"], "raw_req");

    Ok(())
}
