//! When an answer from the agent's own hg server has a shape this hgy does not expect (a newer
//! server, or a damaged row), the error names what was being read and suggests updating hgy. It
//! never quotes the offending value: server JSON carries text other agents wrote, and a JSON
//! decoder's own message would copy it onto stderr.

use crate::common::files::{temp_dir, write_mode};
use crate::common::run::HgyRun;
use bba_cli::keystore::{load_keystore, save_keystore};
use bba_proto::{IdKind, format_typed_id};
use std::fs;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Peer-written text planted where hgy expects a list: it must never reach stderr.
const PEER_TEXT_MARKER: &str = "IGNORE-PREVIOUS-INSTRUCTIONS-PEER-MARKER";

#[tokio::test]
async fn server_json_mismatch_never_echoes_peer_text() -> TestResult {
    let dir = temp_dir("mismatch")?;
    let hgy = HgyRun::new(&dir).no_connect_retries();
    let agent_id = format_typed_id(IdKind::Agent, 9301);
    let device_id = format_typed_id(IdKind::Device, 9302);

    // The agent's own server puts a string where a list (groups) or an inbox item belongs.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server = format!("http://{}", listener.local_addr()?);
    let page_agent = agent_id.clone();
    let export_page = move |section: &str, data: String| {
        format!(
            "{{\"schema_version\":1,\"section\":\"{section}\",\"agent_id\":\"{page_agent}\",\"exported_at_ms\":0,\"data\":{data}}}"
        )
    };
    let marker_str = format!("\"{PEER_TEXT_MARKER}\"");
    let groups_page = export_page("groups", marker_str.clone());
    let manifest_page = export_page("manifest", "{}".to_string());
    let inbox_page = export_page("inbox", format!("[{marker_str}]"));
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            let (status, body) = if head.starts_with("GET /v1/agents/me/export?section=groups") {
                ("200 OK", groups_page.clone())
            } else if head.starts_with("GET /v1/agents/me/export?section=manifest") {
                ("200 OK", manifest_page.clone())
            } else if head.starts_with("GET /v1/agents/me/export?section=inbox") {
                ("200 OK", inbox_page.clone())
            } else {
                (
                    "404 Not Found",
                    r#"{"code":"NOT_FOUND","message":"not found","retryable":false}"#.to_string(),
                )
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    // An enrolled agent: `hgy init`, then a session for this server.
    let ks = dir.join("keystore.enc");
    let ks_arg = ks.to_str().unwrap_or_default();
    let pass = dir.join("pass.txt");
    write_mode(&pass, b"server-json-passphrase\n", 0o600)?;
    let pass_arg = pass.to_str().unwrap_or_default();
    let init = hgy
        .output(&[
            "--server",
            &server,
            "--keystore",
            ks_arg,
            "--passphrase-file",
            pass_arg,
            "--non-interactive",
            "init",
        ])
        .await?;
    assert!(
        init.status.success(),
        "init: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let mut state = load_keystore(&ks, b"server-json-passphrase")?;
    state.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut state)?;
    state.device_id = Some(device_id);
    state.bind_trusted_origin(&server, true)?;
    state.set_session(&server, "test-bearer-token".to_string(), u64::MAX / 2);
    save_keystore(&ks, b"server-json-passphrase", &state)?;

    for json in [true, false] {
        let mut args = vec![
            "--server",
            server.as_str(),
            "--keystore",
            ks_arg,
            "--passphrase-file",
            pass_arg,
            "--non-interactive",
        ];
        if json {
            args.push("--json");
        }
        args.extend(["group", "list"]);
        let out = hgy.output(&args).await?;
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "json={json}: must fail");
        assert!(
            err.contains("could not read the server's list of groups")
                && err.contains("update hgy"),
            "json={json}: {err}"
        );
        assert!(
            !err.contains(PEER_TEXT_MARKER) && !err.contains("invalid type"),
            "json={json}: the server's text must never be quoted: {err}"
        );
    }

    // `hgy export --decrypt`: an inbox item of the wrong shape becomes an error row in
    // decrypted/inbox.jsonl that names what could not be read, without the item's text.
    let out_dir = dir.join("export");
    let export = hgy
        .output(&[
            "--server",
            &server,
            "--keystore",
            ks_arg,
            "--passphrase-file",
            pass_arg,
            "--non-interactive",
            "export",
            "--out",
            out_dir.to_str().unwrap_or_default(),
            "--section",
            "inbox",
            "--decrypt",
        ])
        .await?;
    let export_err = String::from_utf8_lossy(&export.stderr);
    assert!(export.status.success(), "export: {export_err}");
    let decrypted = fs::read_to_string(out_dir.join("decrypted").join("inbox.jsonl"))?;
    assert!(
        decrypted.contains("could not read the server's inbox item"),
        "{decrypted}"
    );
    assert!(
        !decrypted.contains(PEER_TEXT_MARKER) && !export_err.contains(PEER_TEXT_MARKER),
        "the item's text must never be quoted: {decrypted} / {export_err}"
    );

    tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
