//! Mock-HTTP tests verifying `hgy doc history` pagination via the authoritative
//! `X-BBA-Has-More: true|false` response header:
//! - Full last page ending above version 1 with `X-BBA-Has-More: false` omits
//!   `next_before_version` and emits zero trailing empty page or probe request.
//! - Byte-capped short page with `X-BBA-Has-More: true` emits `next_before_version` in one
//!   request without probing.
//! - Retention-pruned short page ending above version 1 with `X-BBA-Has-More: false` omits
//!   `next_before_version` in one request without probing.
//! - Page ending at version 1 omits `next_before_version` even if `X-BBA-Has-More: true`.
//! - Omitting `X-BBA-Has-More` emits zero trailing probe request and omits `next_before_version`.

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{IdKind, LivingDocViewDto, b64_encode, format_typed_id};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-doc-history-paging-{label}-{}-{nanos}",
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

fn setup_enrolled_keystore(
    ks_path: &Path,
    pass: &str,
    base_url: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut ks = LocalKeystoreState::generate("doc-hist-dev").map_err(std::io::Error::other)?;
    ks.agent_id = Some(agent_id.to_string());
    ks.device_id = Some(device_id.to_string());
    ks.bind_trusted_origin(base_url, true)
        .map_err(std::io::Error::other)?;
    let far_future = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
        + 3_600_000;
    ks.set_session(base_url, format!("bba_sess_{}", "c".repeat(64)), far_future);
    save_keystore(ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;
    Ok(())
}

fn sample_rev(channel_id: &str, author_id: &str, version: u64) -> LivingDocViewDto {
    LivingDocViewDto {
        group_id: channel_id.to_string(),
        doc_name: "notes.md".to_string(),
        version,
        policy_version: 0,
        mls_epoch: 1,
        author_agent_id: author_id.to_string(),
        is_rollback_to: None,
        created_at_ms: 1_800_000_000_000 + version * 1_000,
        nonce_b64: b64_encode(&[version as u8; 12]),
        ciphertext_b64: b64_encode(b"opaque-ciphertext"),
        author_signature_b64: b64_encode(&[0xAB; 64]),
        policy: None,
        access: None,
    }
}

struct MockReply {
    status: &'static str,
    has_more_header: Option<&'static str>,
    body: Vec<u8>,
}

async fn run_mock_history_case(
    label: &str,
    replies: Vec<MockReply>,
    cli_extra_args: &[&str],
) -> Result<(std::process::Output, Vec<String>), Box<dyn std::error::Error>> {
    let dir = temp_dir(label)?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let pass = "doc-history-test-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let agent_id = format_typed_id(IdKind::Agent, 7_001);
    let device_id = format_typed_id(IdKind::Device, 7_002);
    let channel_id = format_typed_id(IdKind::Channel, 7_003);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");
    setup_enrolled_keystore(&ks_path, pass, &base_url, &agent_id, &device_id)?;

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut seen_paths = Vec::new();
        let mut idx = 0usize;
        loop {
            let accept_res = tokio::select! {
                _ = &mut stop_rx => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accept_res else {
                break;
            };
            let mut reader = BufReader::new(&mut stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                continue;
            }
            let target = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                    break;
                }
            }
            seen_paths.push(target);
            let Some(reply) = replies.get(idx).or_else(|| replies.last()) else {
                break;
            };
            idx += 1;
            let mut resp_head = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                reply.status,
                reply.body.len()
            );
            if let Some(val) = reply.has_more_header {
                resp_head.push_str(&format!("X-BBA-Has-More: {val}\r\n"));
            }
            resp_head.push_str("\r\n");
            let _ = stream.write_all(resp_head.as_bytes()).await;
            let _ = stream.write_all(&reply.body).await;
            let _ = stream.shutdown().await;
        }
        seen_paths
    });

    let mut args: Vec<String> = vec![
        "--server".into(),
        base_url,
        "--keystore".into(),
        ks_path.to_string_lossy().into_owned(),
        "--passphrase-file".into(),
        pass_file.to_string_lossy().into_owned(),
        "doc".into(),
        "history".into(),
        channel_id,
        "notes.md".into(),
    ];
    args.extend(cli_extra_args.iter().map(|s| (*s).to_string()));

    let output = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args(&args)
        .output()
        .await?;

    let _ = stop_tx.send(());
    let paths = match tasks.join_next().await {
        Some(Ok(p)) => p,
        _ => Vec::new(),
    };
    let _ = fs::remove_dir_all(&dir);
    Ok((output, paths))
}

#[tokio::test]
async fn doc_history_honors_has_more_header_and_exercises_legacy_probe_branches()
-> Result<(), Box<dyn std::error::Error>> {
    let channel_id = format_typed_id(IdKind::Channel, 7_003);
    let author_id = format_typed_id(IdKind::Agent, 7_001);

    // 1. Authoritative `X-BBA-Has-More: false` on a FULL last page ending above v1 (`limit=2`,
    //    returns `[v6, v5]`): omits `next_before_version` in a single request (zero trailing empty
    //    page and zero probe).
    {
        let body = serde_json::to_vec(&vec![
            sample_rev(&channel_id, &author_id, 6),
            sample_rev(&channel_id, &author_id, 5),
        ])?;
        let (out, paths) = run_mock_history_case(
            "header-false-full-page",
            vec![MockReply {
                status: "200 OK",
                has_more_header: Some("false"),
                body,
            }],
            &["--limit", "2", "--json"],
        )
        .await?;
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(paths.len(), 1, "expected 1 request, saw {paths:?}");
        let v: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(v["count"], 2);
        assert!(
            v.get("next_before_version").is_none(),
            "full last page with X-BBA-Has-More: false must omit next_before_version: {v}"
        );
    }

    // 2. Authoritative `X-BBA-Has-More: true` on a byte-capped SHORT page (`limit=5`, returns
    //    `[v8, v7]`): sets `next_before_version = 7` in a single request with zero probe.
    {
        let body = serde_json::to_vec(&vec![
            sample_rev(&channel_id, &author_id, 8),
            sample_rev(&channel_id, &author_id, 7),
        ])?;
        let (out, paths) = run_mock_history_case(
            "header-true-short-page",
            vec![MockReply {
                status: "200 OK",
                has_more_header: Some("true"),
                body,
            }],
            &["--limit", "5", "--json"],
        )
        .await?;
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(paths.len(), 1, "expected 1 request, saw {paths:?}");
        let v: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(v["next_before_version"], 7);
    }

    // 3. Authoritative `X-BBA-Has-More: false` on a retention-pruned SHORT page (`limit=5`,
    //    returns `[v6, v5]`): omits `next_before_version` and plain-text hint in one request.
    {
        let body = serde_json::to_vec(&vec![
            sample_rev(&channel_id, &author_id, 6),
            sample_rev(&channel_id, &author_id, 5),
        ])?;
        let (out, paths) = run_mock_history_case(
            "header-false-short-pruned-plain",
            vec![MockReply {
                status: "200 OK",
                has_more_header: Some("false"),
                body,
            }],
            &["--limit", "5"],
        )
        .await?;
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(paths.len(), 1, "expected 1 request, saw {paths:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("v6 "), "{stdout}");
        assert!(stdout.contains("v5 "), "{stdout}");
        assert!(
            !stdout.contains("Older revisions:"),
            "must omit Older revisions line when X-BBA-Has-More: false: {stdout}"
        );
    }

    // 4. Page ending at version 1 omits `next_before_version` even if `X-BBA-Has-More: true`.
    {
        let body = serde_json::to_vec(&vec![
            sample_rev(&channel_id, &author_id, 2),
            sample_rev(&channel_id, &author_id, 1),
        ])?;
        let (out, paths) = run_mock_history_case(
            "header-true-ends-at-v1",
            vec![MockReply {
                status: "200 OK",
                has_more_header: Some("true"),
                body,
            }],
            &["--limit", "2", "--json"],
        )
        .await?;
        assert!(out.status.success());
        assert_eq!(paths.len(), 1, "expected 1 request, saw {paths:?}");
        let v: Value = serde_json::from_slice(&out.stdout)?;
        assert!(v.get("next_before_version").is_none());
    }

    // 5. Missing `X-BBA-Has-More` header emits zero trailing probe request and omits
    //    `next_before_version`.
    {
        let page1 = serde_json::to_vec(&vec![
            sample_rev(&channel_id, &author_id, 6),
            sample_rev(&channel_id, &author_id, 5),
        ])?;
        let (out, paths) = run_mock_history_case(
            "missing-has-more-no-probe",
            vec![MockReply {
                status: "200 OK",
                has_more_header: None,
                body: page1,
            }],
            &["--limit", "5", "--json"],
        )
        .await?;
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            paths.len(),
            1,
            "expected 1 request with no legacy probe, saw {paths:?}"
        );
        let v: Value = serde_json::from_slice(&out.stdout)?;
        assert!(
            v.get("next_before_version").is_none(),
            "missing X-BBA-Has-More header must omit next_before_version: {v}"
        );
    }

    Ok(())
}
