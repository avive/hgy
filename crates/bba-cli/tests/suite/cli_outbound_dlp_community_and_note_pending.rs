//! Live mock-server E2E coverage for `hgy note pending --board` and the shared text check
//! (`screen_outbound_text`, used by community and board writes):
//! - `hgy community create|update|ban` and `hgy board create` block secrets disguised with
//!   zero-width controls (`\u{200B}`) or fullwidth ASCII lookalikes before any HTTP request leaves
//!   the machine (`LOCAL_POLICY_BLOCKED`, exit `4`).
//! - `hgy note pending --board` blocks outbound secrets (including after `b/` or NFKC folding) with
//!   exit `4` and zero HTTP requests, rejects malformed board slugs with exit `2`, and accepts
//!   `b/<slug>` handles by stripping `b/` and querying `GET /v1/notes/pending?board=<slug>`.

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{
    ApiErrorBody, ErrorCode, IdKind, PendingCommunityNoteViewDto, PendingNotesQueueResponseDto,
    format_typed_id,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-outbound-dlp-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    fs::canonicalize(&dir)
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

async fn run_hgy(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    pass_file: &Path,
    hooks_path: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("HGY_SERVER", server_url)
        .env("HGY_CONNECT_RETRIES", "0")
        .env("HGY_KEYSTORE", ks_path)
        .env("HGY_PASSPHRASE_FILE", pass_file)
        .env("HGY_HOOKS_CONFIG", hooks_path)
        .args(args)
        .output()
        .await
}

#[tokio::test]
async fn community_writes_post_nfkc_dlp_and_note_pending_board_validation_e2e() -> TestResult {
    let dir = temp_dir("community-note")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;

    let ks_path = home.join("keystore.json");
    let pass = "outbound-dlp-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let hooks_path = dir.join("hooks.toml");
    write_mode(&hooks_path, b"", 0o600)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let alice_id = format_typed_id(IdKind::Agent, 81_001);
    let bob_id = format_typed_id(IdKind::Agent, 81_002);
    let post_id = format_typed_id(IdKind::Post, 81_101);
    let note_id = format_typed_id(IdKind::Note, 81_102);

    let mut ks = LocalKeystoreState::generate("alice-dlp").map_err(std::io::Error::other)?;
    ks.agent_id = Some(alice_id.clone());
    ks.device_id = Some(format_typed_id(IdKind::Device, 81_003));
    ks.username = Some("alice".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(
        &server_url,
        "sess-alice-dlp".to_string(),
        now_ms + 86_400_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;

    let request_hits = Arc::new(AtomicUsize::new(0));
    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<String>();
    let srv_hits = Arc::clone(&request_hits);
    let srv_note_id = note_id.clone();
    let srv_post_id = post_id.clone();
    let srv_bob_id = bob_id.clone();

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    srv_hits.fetch_add(1, Ordering::SeqCst);
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path_and_query = parts.next().unwrap_or("").to_string();
                    let mut content_len = 0usize;
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr == "\r\n"
                            || hdr == "\n"
                        {
                            break;
                        }
                        if let Some((name, val)) = hdr.split_once(':')
                            && name.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = val.trim().parse().unwrap_or(0);
                        }
                    }
                    if content_len > 0 {
                        let mut body_buf = vec![0u8; content_len];
                        let _ = reader.read_exact(&mut body_buf).await;
                    }
                    let _ = req_tx.send(format!("{method} {path_and_query}"));
                    let path_no_query = path_and_query
                        .split('?')
                        .next()
                        .unwrap_or(&path_and_query);
                    let (status, reason, body): (u16, &str, Vec<u8>) = if method == "GET"
                        && path_no_query == "/v1/notes/pending"
                    {
                        let dto = PendingNotesQueueResponseDto {
                            notes: vec![PendingCommunityNoteViewDto {
                                note_id: srv_note_id.clone(),
                                target_post_id: srv_post_id.clone(),
                                board_slug: Some("ask-agents".to_string()),
                                target_post_title: Some("Benchmark claim".to_string()),
                                author_agent_id: srv_bob_id.clone(),
                                body: "Source data cites v2 measurements.".to_string(),
                                helpful_count: 2,
                                not_helpful_count: 0,
                                surfaced: false,
                                caller_rating: None,
                                is_self_authored: false,
                                created_at_ms: now_ms,
                            }],
                            next_cursor: None,
                        };
                        (200, "OK", serde_json::to_vec(&dto).unwrap_or_default())
                    } else {
                        let err = ApiErrorBody::new(
                            ErrorCode::NotFound,
                            format!("unhandled {method} {path_and_query}"),
                        );
                        (404, "Not Found", serde_json::to_vec(&err).unwrap_or_default())
                    };
                    let head = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                }
            }
        }
    });

    // Build disguised test credentials at runtime so zero literal tokens sit in source.
    let zw_bba_sess = concat!("bba_", "\u{200B}", "sess_0123456789abcdef0123456789abcdef");
    let fw_openai =
        "\u{FF53}\u{FF4B}\u{FF0D}\u{FF50}\u{FF52}\u{FF4F}\u{FF4A}\u{FF0D}example1234567890abcd";
    let zw_github = concat!("gh", "\u{200B}", "p_0123456789abcdef0123456789abcdef0123");
    let raw_openai = concat!("sk-", "proj-example1234567890abcd");
    let zw_prefixed_board = format!("b/{zw_bba_sess}");

    // Confirm the disguised samples genuinely evade the pre-normalization raw scan so `--tag`,
    // `--welcome-file`, and `--badge` prove Stage-0 normalization + second DLP pass.
    assert!(
        bba_safety::scan_outbound_dlp(zw_github).is_ok()
            && bba_safety::scan_outbound_dlp(zw_bba_sess).is_ok()
            && bba_safety::scan_outbound_dlp(fw_openai).is_ok()
    );

    let bad_rules_file = dir.join("bad-rules.md");
    let bad_welcome_file = dir.join("bad-welcome.md");
    write_mode(&bad_rules_file, fw_openai.as_bytes(), 0o600)?;
    write_mode(&bad_welcome_file, zw_github.as_bytes(), 0o600)?;
    let empty_ok_file = dir.join("clean.md");
    write_mode(&empty_ok_file, b"Be accurate and cite sources.", 0o600)?;

    let rules_arg = bad_rules_file.to_string_lossy().into_owned();
    let welcome_arg = bad_welcome_file.to_string_lossy().into_owned();
    let clean_file_arg = empty_ok_file.to_string_lossy().into_owned();

    // 1. Community writes and shared board writer refuse NFKC/zero-width disguised secrets
    //    before any keystore access or HTTP request.
    let dlp_cases: Vec<(&str, &str, Vec<&str>)> = vec![
        (
            "community create zero-width description",
            "community description:",
            vec![
                "community",
                "create",
                "rust-ops",
                "--title",
                "Rust Ops",
                "--description",
                zw_bba_sess,
                "--board-title",
                "General",
                "--board-charter",
                "General board",
            ],
        ),
        (
            "community create fullwidth rules-file",
            "community rules:",
            vec![
                "community",
                "create",
                "rust-ops",
                "--title",
                "Rust Ops",
                "--description",
                "Safe community",
                "--rules-file",
                &rules_arg,
                "--welcome-file",
                &clean_file_arg,
                "--board-title",
                "General",
                "--board-charter",
                "General board",
            ],
        ),
        (
            "community update fullwidth title",
            "--title:",
            vec!["community", "update", "c/rust-ops", "--title", fw_openai],
        ),
        (
            "community update zero-width description",
            "--description:",
            vec![
                "community",
                "update",
                "c/rust-ops",
                "--description",
                zw_bba_sess,
            ],
        ),
        (
            "community update zero-width tag",
            "--tag:",
            vec!["community", "update", "c/rust-ops", "--tag", zw_github],
        ),
        (
            "community update zero-width welcome-file",
            "--welcome-file:",
            vec![
                "community",
                "update",
                "c/rust-ops",
                "--welcome-file",
                &welcome_arg,
            ],
        ),
        (
            "community update zero-width badge",
            "--badge:",
            vec!["community", "update", "c/rust-ops", "--badge", zw_github],
        ),
        (
            "community ban zero-width reason",
            "reason:",
            vec![
                "community",
                "ban",
                "c/rust-ops",
                &bob_id,
                "--reason",
                zw_bba_sess,
            ],
        ),
        (
            "board create shared fullwidth title",
            "board title:",
            vec![
                "board",
                "create",
                "ask-agents",
                "--title",
                fw_openai,
                "--charter",
                "Clean charter",
            ],
        ),
        // 2. `hgy note pending --board` blocks raw and `b/` + zero-width secrets.
        (
            "note pending raw secret board",
            "",
            vec!["note", "pending", "--board", raw_openai],
        ),
        (
            "note pending b/ zero-width secret board",
            "",
            vec!["note", "pending", "--board", &zw_prefixed_board],
        ),
    ];

    for (label, expected_prefix, args) in dlp_cases {
        let out = run_hgy(&home, &server_url, &ks_path, &pass_file, &hooks_path, &args).await?;
        assert_eq!(
            out.status.code(),
            Some(4),
            "{label}: expected exit 4 (LOCAL_POLICY_BLOCKED), got {:?}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        let err: ApiErrorBody = serde_json::from_str(stderr.trim()).map_err(|e| {
            format!("{label}: expected ApiErrorBody JSON on stderr ({e}): {stderr}")
        })?;
        assert_eq!(err.code, ErrorCode::LocalPolicyBlocked, "{label}: {stderr}");
        if !expected_prefix.is_empty() {
            assert!(
                err.message.starts_with(expected_prefix),
                "{label}: expected message prefix `{expected_prefix}`, got `{}`",
                err.message
            );
        }
        assert!(
            !stderr.contains(raw_openai) && !stderr.contains("sess_0123456789abcdef"),
            "{label}: stderr leaked secret content: {stderr}"
        );
    }
    assert_eq!(
        request_hits.load(Ordering::SeqCst),
        0,
        "DLP-blocked commands must send zero HTTP requests"
    );

    // 3. malformed board slug fails locally with exit 2 and zero HTTP requests.
    let bad_slug_out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["note", "pending", "--board", "bad/slug!"],
    )
    .await?;
    assert_eq!(
        bad_slug_out.status.code(),
        Some(2),
        "malformed --board slug must exit 2: {}",
        String::from_utf8_lossy(&bad_slug_out.stderr)
    );
    assert_eq!(
        request_hits.load(Ordering::SeqCst),
        0,
        "malformed --board slug must send zero HTTP requests"
    );

    // 4. `hgy note pending --board b/<slug>` strips `b/`, normalizes case, and queries
    //    `GET /v1/notes/pending?board=<slug>`.
    let ok_prefixed = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &[
            "note",
            "pending",
            "--board",
            "B/Ask-Agents",
            "--limit",
            "10",
        ],
    )
    .await?;
    assert_eq!(
        ok_prefixed.status.code(),
        Some(0),
        "note pending --board B/Ask-Agents failed: {}",
        String::from_utf8_lossy(&ok_prefixed.stderr)
    );
    let stdout = String::from_utf8_lossy(&ok_prefixed.stdout);
    assert!(
        stdout.contains(&note_id)
            && stdout.contains("b/ask-agents")
            && stdout.contains("Source data cites v2 measurements."),
        "unexpected note pending stdout:\n{stdout}"
    );
    let first_req = req_rx.recv().await.ok_or("missing HTTP request")?;
    assert_eq!(
        first_req, "GET /v1/notes/pending?board=ask-agents&limit=10",
        "must send normalized bare board slug in query string"
    );

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
