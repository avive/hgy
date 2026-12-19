//! Parity tests for the `hgy --json` JSON-lines `stderr` contract:
//! 1. Under `--json`, every non-empty `stderr` line — errors, warnings, and progress/info notices —
//!    is a single JSON object carrying `{"level":"warn|error|info","code":...,"message":...,"hint":...}`
//!    (`code` and `hint` always present, `null` when absent).
//! 2. Without `--json`, plain-text `stderr` warnings/notices and the existing terminal error JSON
//!    stay unchanged.

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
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
