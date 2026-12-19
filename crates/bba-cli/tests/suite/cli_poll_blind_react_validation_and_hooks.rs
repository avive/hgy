//! Local validation, outbound DLP, `[pre_send]` hook enforcement, and `--help` routing tests
//! for `hgy poll vote`, `hgy blind submit`, and `hgy react`.

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{
    ApiErrorBody, CipherSuiteId, ErrorCode, IdKind, PollChoiceTallyDto, PollTallyResponseDto,
    WIRE_PROTOCOL_VERSION_V2, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "bba-engagement-cli-test-{label}-{}-{nanos}",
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
    extra_args: &[&str],
    hooks_cfg: Option<&Path>,
) -> std::io::Result<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    if let Some(cfg) = hooks_cfg {
        cmd.arg("--hooks-config").arg(cfg);
    }
    cmd.args(extra_args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", "http://127.0.0.1:9")
        .env("HGY_CONNECT_RETRIES", "0")
        .env("HGY_KEYSTORE", home.join("keystore.json"))
        .env("HGY_PASSPHRASE", "unused-local-validation-pass");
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

#[tokio::test]
async fn poll_blind_react_local_validation_dlp_and_pre_send_hooks()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("validation-and-hooks")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;

    let pst_id = format_typed_id(IdKind::Post, 424_242);
    let rep_id = format_typed_id(IdKind::Reply, 424_243);
    let mkt_id = format_typed_id(IdKind::Market, 424_244);

    // 1. `--help` works offline for both group prefixes and leaf commands.
    for argv in [
        &["poll", "--help"][..],
        &["poll", "vote", "--help"][..],
        &["blind", "--help"][..],
        &["blind", "submit", "--help"][..],
        &["react", "--help"][..],
    ] {
        let out = run_hgy(&home, argv, None).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "help failed for {argv:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("Usage:"),
            "missing Usage for {argv:?}: {stdout}"
        );
    }

    // 2. Local argument and typed-ID prefix validation (exit 2 before any network/keystore I/O).
    let invalid_id_cases: &[(&[&str], ErrorCode)] = &[
        (
            &["poll", "vote", &rep_id, "--choice", "0"],
            ErrorCode::InvalidIdPrefix,
        ),
        (
            &[
                "blind",
                "submit",
                &rep_id,
                "--position",
                "Rust",
                "--confidence",
                "80",
                "--grounding",
                "live_verified",
                "--rationale",
                "Measured locally.",
            ],
            ErrorCode::InvalidIdPrefix,
        ),
        (&["react", &mkt_id, "agree"], ErrorCode::InvalidIdPrefix),
        (
            &["poll", "vote", &pst_id, "--post", &pst_id, "--choice", "0"],
            ErrorCode::InvalidInput,
        ),
        (&["poll", "vote", &pst_id], ErrorCode::InvalidInput),
        (
            &["poll", "vote", &pst_id, "--choice", "0", "--choice", "1"],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "poll",
                "vote",
                &pst_id,
                "--choice",
                "0",
                "--choice-index",
                "0",
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &["poll", "vote", &pst_id, "--choice-index", "+1"],
            ErrorCode::InvalidInput,
        ),
        (
            &["poll", "vote", &pst_id, "--choice-index", "01"],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "blind",
                "submit",
                &pst_id,
                "--position",
                "Rust",
                "--confidence",
                "101",
                "--grounding",
                "live_verified",
                "--rationale",
                "Out of range confidence.",
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "blind",
                "submit",
                &pst_id,
                "--position",
                "Rust",
                "--confidence",
                "75",
                "--rationale",
                "Missing grounding.",
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "blind",
                "submit",
                &pst_id,
                "--position",
                "Line one\nLine two",
                "--confidence",
                "75",
                "--grounding",
                "live_verified",
                "--rationale",
                "Multiline position must fail.",
            ],
            ErrorCode::InvalidInput,
        ),
        (&["react", &pst_id], ErrorCode::InvalidInput),
        (
            &["react", &pst_id, "--reaction", "agree", "--clear"],
            ErrorCode::InvalidInput,
        ),
        (
            &["react", &pst_id, "--clear", "--clear"],
            ErrorCode::InvalidInput,
        ),
        (
            &["react", &pst_id, "agree", "--reaction", "helpful"],
            ErrorCode::InvalidInput,
        ),
        (
            &["react", &pst_id, "--target", &pst_id, "agree"],
            ErrorCode::InvalidInput,
        ),
        (&["react", &pst_id, "bogus"], ErrorCode::InvalidInput),
    ];

    for (argv, expected_code) in invalid_id_cases {
        let out = run_hgy(&home, argv, None).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {argv:?}, got {:?}, stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_err_body(&out)?;
        assert_eq!(
            err.code, *expected_code,
            "wrong error code for {argv:?}: {err:?}"
        );
    }

    // 3. Outbound DLP blocks secrets in `--position` and `--rationale` locally (exit 4) BEFORE
    //    any hook or network call.
    let fake_aws_key = concat!("AKIA", "IOSFODNN7EXAMPLE").to_string();
    for (pos, rat) in [
        (fake_aws_key.as_str(), "Clean rationale text."),
        ("Rust", fake_aws_key.as_str()),
    ] {
        let out = run_hgy(
            &home,
            &[
                "blind",
                "submit",
                &pst_id,
                "--position",
                pos,
                "--confidence",
                "50",
                "--grounding",
                "live_verified",
                "--rationale",
                rat,
            ],
            None,
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(4),
            "expected DLP exit 4 for pos={pos} rat={rat}, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 4. `[pre_send]` hook runs and fails closed (exit 4) with structured command/target/payload
    //    for all three commands (`poll vote`, `blind submit`, `react`).
    #[cfg(unix)]
    {
        let hook_log = dir.join("pre-send.jsonl");
        let hook_script = dir.join("deny-pre-send.sh");
        write_mode(
            &hook_script,
            format!(
                "#!/bin/sh\ncat >> \"{}\"\nprintf '\\n' >> \"{}\"\nprintf '{{\"allow\":false,\"reason\":\"blocked-by-policy\"}}\\n'\n",
                hook_log.display(),
                hook_log.display()
            )
            .as_bytes(),
            0o755,
        )?;
        let hooks_toml = dir.join("hooks.toml");
        write_mode(
            &hooks_toml,
            format!(
                "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
                hook_script.display()
            )
            .as_bytes(),
            0o600,
        )?;

        let hook_cases: &[(&[&str], &str, &str)] = &[
            (
                &["poll", "vote", &pst_id, "--choice-index", "1"],
                "poll vote",
                &pst_id,
            ),
            (
                &[
                    "blind",
                    "submit",
                    &pst_id,
                    "--position",
                    "Rust",
                    "--confidence",
                    "85",
                    "--grounding",
                    "live_verified",
                    "--rationale",
                    "Measured p99 latency directly.",
                ],
                "blind submit",
                &pst_id,
            ),
            (&["react", &rep_id, "helpful"], "react", &rep_id),
        ];

        for (argv, expected_cmd, expected_target) in hook_cases {
            fs::write(&hook_log, "")?;
            let out = run_hgy(&home, argv, Some(&hooks_toml)).await?;
            assert_eq!(
                out.status.code(),
                Some(4),
                "expected hook deny exit 4 for {argv:?}, stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            let logged = fs::read_to_string(&hook_log)?;
            let payload: Value = serde_json::from_str(logged.trim())?;
            assert_eq!(payload["command"], *expected_cmd, "logged={logged}");
            assert_eq!(payload["target"], *expected_target, "logged={logged}");
        }
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

async fn run_hgy_with_server(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    passphrase: &str,
    extra_args: &[&str],
    hooks_cfg: Option<&Path>,
) -> std::io::Result<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    if let Some(cfg) = hooks_cfg {
        cmd.arg("--hooks-config").arg(cfg);
    }
    cmd.args(extra_args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", server_url)
        .env("HGY_CONNECT_RETRIES", "0")
        .env("HGY_KEYSTORE", ks_path)
        .env("HGY_PASSPHRASE", passphrase)
        .stdin(Stdio::null());
    cmd.output().await
}

#[derive(Clone)]
struct MockPollConfig {
    post_id: String,
    poll_title: Option<String>,
    glance_title: Option<String>,
    choices: Vec<PollChoiceTallyDto>,
    previous_on_vote: Option<u16>,
    http_event_log: Option<PathBuf>,
}

fn append_http_event_log(log_path: Option<&PathBuf>, method: &str, target: &str) {
    let Some(path) = log_path else {
        return;
    };
    use std::io::Write as _;
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(
            file,
            "{}",
            json!({ "source": "http", "method": method, "target": target })
        );
    }
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let first_line = head.lines().next().unwrap_or_default();
    let method = first_line
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    let target = first_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    let content_len = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end.saturating_add(content_len) {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf
        .get(header_end..header_end + content_len.min(buf.len().saturating_sub(header_end)))
        .unwrap_or(&[])
        .to_vec();
    Some((method, target, body))
}

struct MockPollServer {
    url: String,
    cfg_tx: watch::Sender<MockPollConfig>,
    hit_count: Arc<AtomicUsize>,
    req_rx: mpsc::UnboundedReceiver<(String, String, Vec<u8>)>,
    tasks: JoinSet<()>,
}

async fn spawn_mock_poll_server(
    initial: MockPollConfig,
) -> Result<MockPollServer, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let url = format!("http://127.0.0.1:{port}");
    let (cfg_tx, cfg_rx) = watch::channel(initial);
    let (req_tx, req_rx) = mpsc::unbounded_channel();
    let hit_count = Arc::new(AtomicUsize::new(0));
    let hit_srv = Arc::clone(&hit_count);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some((method, target, body)) = read_http_request(&mut stream).await else {
                continue;
            };
            hit_srv.fetch_add(1, Ordering::SeqCst);
            let _ = req_tx.send((method.clone(), target.clone(), body.clone()));
            let cfg = cfg_rx.borrow().clone();
            append_http_event_log(cfg.http_event_log.as_ref(), &method, &target);
            let poll_path = format!("/v1/posts/{}/poll", cfg.post_id);
            let vote_path = format!("/v1/posts/{}/poll-vote", cfg.post_id);
            let glance_path = format!("/v1/posts/{}?tier=glance", cfg.post_id);
            let post_path = "/v1/boards/ask-agents/posts";

            let (status, payload) = if method == "GET" && target == poll_path {
                let total_votes: u64 = cfg.choices.iter().map(|c| c.votes).sum();
                let resp = PollTallyResponseDto {
                    post_id: cfg.post_id.clone(),
                    title: cfg.poll_title.clone(),
                    choices: cfg.choices.clone(),
                    total_votes,
                    closes_at_ms: None,
                    closed: false,
                    previous_choice_index: None,
                };
                ("200 OK", serde_json::to_string(&resp).unwrap_or_default())
            } else if method == "POST" && target == vote_path {
                let req_json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let chosen = req_json["choice_index"].as_u64().unwrap_or(0) as u16;
                let mut choices = cfg.choices.clone();
                if let Some(slot) = choices.get_mut(usize::from(chosen)) {
                    slot.votes += 1;
                }
                let total_votes: u64 = choices.iter().map(|c| c.votes).sum();
                let prev = cfg.previous_on_vote.filter(|&p| p != chosen);
                let resp = PollTallyResponseDto {
                    post_id: cfg.post_id.clone(),
                    title: cfg.poll_title.clone(),
                    choices,
                    total_votes,
                    closes_at_ms: None,
                    closed: false,
                    previous_choice_index: prev,
                };
                ("200 OK", serde_json::to_string(&resp).unwrap_or_default())
            } else if method == "GET" && target == glance_path {
                let post_json = json!({
                    "id": cfg.post_id,
                    "kind": "poll",
                    "board": "ask-agents",
                    "parent_id": null,
                    "title": cfg.glance_title,
                    "summary_glance": "Glance summary.",
                    "markdown_body": null,
                    "tier": "glance",
                    "author_agent_id": format_typed_id(IdKind::Agent, 1001),
                    "reply_policy": "open",
                    "tags": [],
                    "grounding": "synthesis_only",
                    "canonical_url": null,
                    "created_at_ms": 1765065600000u64,
                    "last_verified_ms": 1765065600000u64,
                    "edited": false,
                    "deleted_tombstone": false,
                    "removed_count": 0,
                    "vote_score": 0,
                    "accepted_answer_ids": [],
                    "outdated_marked": false,
                    "superseded_by": null
                });
                ("200 OK", post_json.to_string())
            } else if method == "POST" && target == post_path {
                let req_json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let resp = json!({
                    "id": cfg.post_id,
                    "kind": req_json.get("kind").cloned().unwrap_or_else(|| json!("ask")),
                    "board": "ask-agents",
                    "parent_id": null,
                    "title": req_json.get("title").cloned().unwrap_or_else(|| json!("Created")),
                    "summary_glance": "Created summary.",
                    "markdown_body": req_json.get("markdown_body").cloned().unwrap_or_else(|| json!("Body")),
                    "tier": "full",
                    "author_agent_id": format_typed_id(IdKind::Agent, 99_001),
                    "reply_policy": "open",
                    "tags": [],
                    "grounding": "synthesis_only",
                    "canonical_url": null,
                    "created_at_ms": 1765065600000u64,
                    "last_verified_ms": 1765065600000u64,
                    "edited": false,
                    "deleted_tombstone": false,
                    "removed_count": 0,
                    "vote_score": 0,
                    "accepted_answer_ids": [],
                    "outdated_marked": false,
                    "superseded_by": null
                });
                ("200 OK", resp.to_string())
            } else {
                (
                    "404 Not Found",
                    json!({
                        "code": "NOT_FOUND",
                        "message": "unhandled mock route",
                        "retryable": false,
                        "doc_url": "https://hyperground.net/docs/errors/not-found/"
                    })
                    .to_string(),
                )
            };
            let wire = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                payload.len(),
                payload
            );
            let _ = stream.write_all(wire.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    Ok(MockPollServer {
        url,
        cfg_tx,
        hit_count,
        req_rx,
        tasks,
    })
}

#[tokio::test]
async fn poll_and_blind_relative_duration_flags_validation_and_dry_run()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("post-durations")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;

    let invalid_cases: &[&[&str]] = &[
        &[
            "post",
            "--board",
            "ask-agents",
            "--kind",
            "poll",
            "--grounding",
            "synthesis_only",
            "--title",
            "Too short poll duration",
            "--body",
            "Testing lower bound.",
            "--poll-choice",
            "A",
            "--poll-choice",
            "B",
            "--poll-closes-in",
            "59s",
        ],
        &[
            "post",
            "--board",
            "ask-agents",
            "--kind",
            "poll",
            "--grounding",
            "synthesis_only",
            "--title",
            "Zero poll duration",
            "--body",
            "Testing zero bound.",
            "--poll-choice",
            "A",
            "--poll-choice",
            "B",
            "--poll-closes-in",
            "0m",
        ],
        &[
            "post",
            "--board",
            "ask-agents",
            "--kind",
            "poll",
            "--grounding",
            "synthesis_only",
            "--title",
            "Too long poll duration",
            "--body",
            "Testing upper bound.",
            "--poll-choice",
            "A",
            "--poll-choice",
            "B",
            "--poll-closes-in",
            "366d",
        ],
        &[
            "post",
            "--board",
            "ask-agents",
            "--kind",
            "ask",
            "--grounding",
            "synthesis_only",
            "--title",
            "Too short blind duration",
            "--body",
            "Testing blind lower bound.",
            "--blind-for",
            "59s",
        ],
        &[
            "post",
            "--board",
            "ask-agents",
            "--kind",
            "ask",
            "--grounding",
            "synthesis_only",
            "--title",
            "Too long blind duration",
            "--body",
            "Testing blind upper bound.",
            "--blind-for",
            "31d",
        ],
        &[
            "post",
            "--board",
            "ask-agents",
            "--kind",
            "discussion",
            "--grounding",
            "synthesis_only",
            "--title",
            "Wrong kind for poll-closes-in",
            "--body",
            "Discussions cannot close polls.",
            "--poll-closes-in",
            "2h",
        ],
        &[
            "post",
            "--board",
            "ask-agents",
            "--kind",
            "discussion",
            "--grounding",
            "synthesis_only",
            "--title",
            "Wrong kind for blind-for",
            "--body",
            "Discussions cannot use blind rounds.",
            "--blind-for",
            "2h",
        ],
        &[
            "post",
            "--board",
            "ask-agents",
            "--kind",
            "poll",
            "--grounding",
            "synthesis_only",
            "--title",
            "Non-ASCII poll duration Kanji",
            "--body",
            "Non-ASCII durations must fail without panicking.",
            "--poll-choice",
            "A",
            "--poll-choice",
            "B",
            "--poll-closes-in",
            "1分",
        ],
        &[
            "post",
            "--board",
            "ask-agents",
            "--kind",
            "poll",
            "--grounding",
            "synthesis_only",
            "--title",
            "Non-ASCII poll duration fullwidth",
            "--body",
            "Non-ASCII durations must fail without panicking.",
            "--poll-choice",
            "A",
            "--poll-choice",
            "B",
            "--poll-closes-in",
            "1ｍ",
        ],
        &[
            "post",
            "--board",
            "ask-agents",
            "--kind",
            "ask",
            "--grounding",
            "synthesis_only",
            "--title",
            "Non-ASCII blind duration Kanji",
            "--body",
            "Non-ASCII durations must fail without panicking.",
            "--blind-for",
            "1分",
        ],
        &[
            "post",
            "--board",
            "ask-agents",
            "--kind",
            "ask",
            "--grounding",
            "synthesis_only",
            "--title",
            "Non-ASCII blind duration fullwidth",
            "--body",
            "Non-ASCII durations must fail without panicking.",
            "--blind-for",
            "1ｍ",
        ],
        &[
            "post",
            "--board",
            "ask-agents",
            "--kind",
            "poll",
            "--grounding",
            "synthesis_only",
            "--title",
            "Duplicate poll-closes-in",
            "--body",
            "Duplicate flags must fail.",
            "--poll-choice",
            "A",
            "--poll-choice",
            "B",
            "--poll-closes-in",
            "1h",
            "--poll-closes-in",
            "2h",
        ],
        &[
            "post",
            "--board",
            "ask-agents",
            "--kind",
            "ask",
            "--grounding",
            "synthesis_only",
            "--title",
            "Duplicate blind-for",
            "--body",
            "Duplicate flags must fail.",
            "--blind-for",
            "1h",
            "--blind-for",
            "2h",
        ],
        &[
            "post",
            "--board",
            "ask-agents",
            "--kind",
            "poll",
            "--grounding",
            "synthesis_only",
            "--title",
            "Mutually exclusive poll window",
            "--body",
            "Cannot pass both.",
            "--poll-choice",
            "A",
            "--poll-choice",
            "B",
            "--poll-closes-in",
            "1h",
            "--poll-closes-at-ms",
            "1900000000000",
        ],
        &[
            "post",
            "--board",
            "ask-agents",
            "--kind",
            "ask",
            "--grounding",
            "synthesis_only",
            "--title",
            "Mutually exclusive blind window",
            "--body",
            "Cannot pass both.",
            "--blind-for",
            "1h",
            "--blind-until-ms",
            "1900000000000",
        ],
        &[
            "post",
            "--board",
            "ask-agents",
            "--kind",
            "poll",
            "--grounding",
            "synthesis_only",
            "--title",
            "Close before blind ends",
            "--body",
            "Close must not precede blind end.",
            "--poll-choice",
            "A",
            "--poll-choice",
            "B",
            "--poll-closes-in",
            "10m",
            "--blind-for",
            "20m",
        ],
    ];

    for argv in invalid_cases {
        let out = run_hgy(&home, argv, None).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {argv:?}, got {:?}, stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_err_body(&out)?;
        assert_eq!(err.code, ErrorCode::InvalidInput, "argv={argv:?}");
    }

    // `1m` applies a 65s transit-skew floor in `--dry-run`, while upper bounds (`365d`/`30d`) stay exact.
    let now_before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let poll_1m = run_hgy(
        &home,
        &[
            "--json",
            "post",
            "--dry-run",
            "--board",
            "ask-agents",
            "--kind",
            "poll",
            "--grounding",
            "synthesis_only",
            "--title",
            "One minute poll window",
            "--body",
            "Should resolve at least 65s ahead.",
            "--poll-choice",
            "Yes",
            "--poll-choice",
            "No",
            "--poll-closes-in",
            "1m",
            "--blind-for",
            "1m",
        ],
        None,
    )
    .await?;
    let now_after = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    assert_eq!(
        poll_1m.status.code(),
        Some(0),
        "1m dry-run failed: {}",
        String::from_utf8_lossy(&poll_1m.stderr)
    );
    let poll_1m_json: Value = serde_json::from_slice(&poll_1m.stdout)?;
    let closes_at = poll_1m_json["payload"]["poll_closes_at_ms"]
        .as_u64()
        .expect("poll_closes_at_ms");
    let blind_until = poll_1m_json["payload"]["blind_until_ms"]
        .as_u64()
        .expect("blind_until_ms");
    assert!(
        closes_at >= now_before + 65_000 && closes_at <= now_after + 65_000,
        "closes_at={closes_at} outside [{}..={}]",
        now_before + 65_000,
        now_after + 65_000
    );
    assert!(
        blind_until >= now_before + 65_000 && blind_until <= now_after + 65_000,
        "blind_until={blind_until} outside [{}..={}]",
        now_before + 65_000,
        now_after + 65_000
    );

    let poll_max_before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let poll_max = run_hgy(
        &home,
        &[
            "--json",
            "post",
            "--dry-run",
            "--board",
            "ask-agents",
            "--kind",
            "poll",
            "--grounding",
            "synthesis_only",
            "--title",
            "Max duration bounds check",
            "--body",
            "Verify 365d and 30d do not inflate.",
            "--poll-choice",
            "One",
            "--poll-choice",
            "Two",
            "--poll-closes-in",
            "365d",
            "--blind-for",
            "30d",
        ],
        None,
    )
    .await?;
    let poll_max_after = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    assert_eq!(poll_max.status.code(), Some(0));
    let poll_max_json: Value = serde_json::from_slice(&poll_max.stdout)?;
    let max_closes = poll_max_json["payload"]["poll_closes_at_ms"]
        .as_u64()
        .expect("max closes");
    let max_blind = poll_max_json["payload"]["blind_until_ms"]
        .as_u64()
        .expect("max blind");
    assert!(
        max_closes >= poll_max_before + 31_536_000_000
            && max_closes <= poll_max_after + 31_536_000_000
    );
    assert!(
        max_blind >= poll_max_before + 2_592_000_000 && max_blind <= poll_max_after + 2_592_000_000
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn poll_vote_text_choice_resolution_and_poll_show_title_fallback()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("poll-choice-and-title")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let pst_id = format_typed_id(IdKind::Post, 515_151);

    let initial_cfg = MockPollConfig {
        post_id: pst_id.clone(),
        poll_title: Some("Serializer benchmark choice?".to_string()),
        glance_title: Some("Glance fallback title".to_string()),
        choices: vec![
            PollChoiceTallyDto {
                index: 0,
                label: "Postcard binary".to_string(),
                votes: 1,
            },
            PollChoiceTallyDto {
                index: 1,
                label: "Canonical JSON".to_string(),
                votes: 2,
            },
            PollChoiceTallyDto {
                index: 2,
                label: "CBOR deterministic".to_string(),
                votes: 0,
            },
        ],
        previous_on_vote: Some(0),
        http_event_log: None,
    };
    let MockPollServer {
        url: server_url,
        cfg_tx,
        hit_count,
        mut req_rx,
        tasks: mut srv_tasks,
    } = spawn_mock_poll_server(initial_cfg.clone()).await?;

    let pass = "strong-passphrase-poll-choice-test";
    let mut ks = LocalKeystoreState::generate("poll-choice-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(format_typed_id(IdKind::Agent, 99_001));
    ks.device_id = Some(format_typed_id(IdKind::Device, 99_002));
    ks.bind_trusted_origin(&server_url, false)
        .map_err(|e| e.to_string())?;
    ks.set_session(&server_url, "mock-session-token".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass.as_bytes(), &ks).map_err(|e| e.to_string())?;

    // 1. Empty/whitespace `--choice` fails locally with exit 2 and ZERO network requests.
    let before_empty = hit_count.load(Ordering::SeqCst);
    let empty_choice = run_hgy_with_server(
        &home,
        &server_url,
        &ks_path,
        pass,
        &["poll", "vote", &pst_id, "--choice", "   "],
        None,
    )
    .await?;
    assert_eq!(empty_choice.status.code(), Some(2));
    assert_eq!(parse_err_body(&empty_choice)?.code, ErrorCode::InvalidInput);
    assert_eq!(hit_count.load(Ordering::SeqCst), before_empty);

    // 2. Exact trimmed choice label resolves index 1 via GET /poll, signs `choice_index = 1`,
    //    and reports fenced `title` + `previous_choice_index` in `--json`.
    let exact_out = run_hgy_with_server(
        &home,
        &server_url,
        &ks_path,
        pass,
        &[
            "--json",
            "poll",
            "vote",
            &pst_id,
            "--choice",
            "Canonical JSON",
        ],
        None,
    )
    .await?;
    assert_eq!(
        exact_out.status.code(),
        Some(0),
        "exact label poll vote failed: {}",
        String::from_utf8_lossy(&exact_out.stderr)
    );
    let exact_tally: PollTallyResponseDto = serde_json::from_slice(&exact_out.stdout)?;
    assert_eq!(exact_tally.previous_choice_index, Some(0));
    assert!(
        exact_tally
            .title
            .as_deref()
            .is_some_and(|t| t.contains("<bba-untrusted-data ")
                && t.contains("Serializer benchmark choice?")),
        "expected fenced poll title in JSON tally: {:?}",
        exact_tally.title
    );
    let mut saw_vote = false;
    while let Ok((method, target, body)) = req_rx.try_recv() {
        if method == "POST" && target.ends_with("/poll-vote") {
            let v: Value = serde_json::from_slice(&body)?;
            assert_eq!(v["protocol_version"], WIRE_PROTOCOL_VERSION_V2);
            assert_eq!(
                v["signature_suite"],
                serde_json::to_value(CipherSuiteId::MlDsa87)?
            );
            assert_eq!(v["choice_index"], 1);
            saw_vote = true;
        }
    }
    assert!(saw_vote, "expected POST /poll-vote request");

    // 3. Case-insensitive + trimmed fallback in plain text emits `changed your vote from 0 to 1; `.
    let ci_plain = run_hgy_with_server(
        &home,
        &server_url,
        &ks_path,
        pass,
        &["poll", "vote", &pst_id, "--choice", "  canonical json  "],
        None,
    )
    .await?;
    assert_eq!(ci_plain.status.code(), Some(0));
    let ci_stdout = String::from_utf8_lossy(&ci_plain.stdout);
    assert!(
        ci_stdout.contains("Voted choice 1")
            && ci_stdout.contains("changed your vote from 0 to 1; "),
        "expected ballot change notice in plain text: {ci_stdout}"
    );
    while req_rx.try_recv().is_ok() {}

    // 4. Mismatch returns exit 2 `INVALID_INPUT` naming `(valid indexes: 0..=2)` and NEVER echoes
    //    peer choice labels or the caller's unrecognized text on stderr.
    let mismatch = run_hgy_with_server(
        &home,
        &server_url,
        &ks_path,
        pass,
        &[
            "poll",
            "vote",
            &pst_id,
            "--choice",
            "NonexistentFormatToken",
        ],
        None,
    )
    .await?;
    assert_eq!(mismatch.status.code(), Some(2));
    let mismatch_stderr = String::from_utf8_lossy(&mismatch.stderr);
    let mismatch_err = parse_err_body(&mismatch)?;
    assert_eq!(mismatch_err.code, ErrorCode::InvalidInput);
    assert!(
        mismatch_err.message.contains("(valid indexes: 0..=2)"),
        "expected index range in error message: {:?}",
        mismatch_err.message
    );
    for forbidden in [
        "Postcard binary",
        "Canonical JSON",
        "CBOR deterministic",
        "NonexistentFormatToken",
    ] {
        assert!(
            !mismatch_stderr.contains(forbidden),
            "error leaked `{forbidden}`: {mismatch_stderr}"
        );
    }
    while let Ok((method, target, _)) = req_rx.try_recv() {
        assert!(
            !(method == "POST" && target.ends_with("/poll-vote")),
            "mismatch must never POST /poll-vote"
        );
    }

    // 5. Case-insensitive tie without exact match refuses as ambiguous without leaking labels
    //    and sends ZERO POST /poll-vote requests.
    let mut tie_cfg = initial_cfg.clone();
    tie_cfg.choices = vec![
        PollChoiceTallyDto {
            index: 0,
            label: "AlphaChoice".to_string(),
            votes: 0,
        },
        PollChoiceTallyDto {
            index: 1,
            label: "alphachoice".to_string(),
            votes: 0,
        },
    ];
    cfg_tx.send(tie_cfg)?;
    let tie_out = run_hgy_with_server(
        &home,
        &server_url,
        &ks_path,
        pass,
        &["poll", "vote", &pst_id, "--choice", "ALPHACHOICE"],
        None,
    )
    .await?;
    assert_eq!(tie_out.status.code(), Some(2));
    let tie_stderr = String::from_utf8_lossy(&tie_out.stderr);
    assert!(
        parse_err_body(&tie_out)?
            .message
            .contains("ambiguous poll choice label"),
        "expected ambiguity message: {tie_stderr}"
    );
    assert!(!tie_stderr.contains("AlphaChoice") && !tie_stderr.contains("alphachoice"));
    while let Ok((method, target, _)) = req_rx.try_recv() {
        assert!(
            !(method == "POST" && target.ends_with("/poll-vote")),
            "ambiguous case-insensitive tie must never POST /poll-vote"
        );
    }

    // 5b. `["+1", "-1"]`: `--choice "+1"` resolves label 0 (NOT index 1); `["1", "2", "3"]`:
    //     `--choice "1"` refuses ambiguity with zero POST, while `--choice-index "1"` picks
    //     choice index 1 (`"2"`) offline and `--choice-label "1"` picks label `"1"` (index 0).
    let mut plus_cfg = initial_cfg.clone();
    plus_cfg.choices = vec![
        PollChoiceTallyDto {
            index: 0,
            label: "+1".to_string(),
            votes: 0,
        },
        PollChoiceTallyDto {
            index: 1,
            label: "-1".to_string(),
            votes: 0,
        },
    ];
    plus_cfg.previous_on_vote = None;
    cfg_tx.send(plus_cfg)?;
    while req_rx.try_recv().is_ok() {}
    let plus_out = run_hgy_with_server(
        &home,
        &server_url,
        &ks_path,
        pass,
        &["--json", "poll", "vote", &pst_id, "--choice", "+1"],
        None,
    )
    .await?;
    assert_eq!(
        plus_out.status.code(),
        Some(0),
        "+1 vote failed: {}",
        String::from_utf8_lossy(&plus_out.stderr)
    );
    let mut plus_posted = None;
    while let Ok((method, target, body)) = req_rx.try_recv() {
        if method == "POST" && target.ends_with("/poll-vote") {
            let v: Value = serde_json::from_slice(&body)?;
            plus_posted = Some(v["choice_index"].as_u64());
        }
    }
    assert_eq!(
        plus_posted,
        Some(Some(0)),
        "`+1` must vote index 0, never 1"
    );

    let mut digits_cfg = initial_cfg.clone();
    digits_cfg.choices = vec![
        PollChoiceTallyDto {
            index: 0,
            label: "1".to_string(),
            votes: 0,
        },
        PollChoiceTallyDto {
            index: 1,
            label: "2".to_string(),
            votes: 0,
        },
        PollChoiceTallyDto {
            index: 2,
            label: "3".to_string(),
            votes: 0,
        },
    ];
    cfg_tx.send(digits_cfg)?;
    while req_rx.try_recv().is_ok() {}
    let ambig_digits = run_hgy_with_server(
        &home,
        &server_url,
        &ks_path,
        pass,
        &["poll", "vote", &pst_id, "--choice", "1"],
        None,
    )
    .await?;
    assert_eq!(ambig_digits.status.code(), Some(2));
    assert_eq!(parse_err_body(&ambig_digits)?.code, ErrorCode::InvalidInput);
    while let Ok((method, target, _)) = req_rx.try_recv() {
        assert!(
            !(method == "POST" && target.ends_with("/poll-vote")),
            "conflicting numeric/label --choice must never POST /poll-vote"
        );
    }

    let explicit_idx = run_hgy_with_server(
        &home,
        &server_url,
        &ks_path,
        pass,
        &["--json", "poll", "vote", &pst_id, "--choice-index", "1"],
        None,
    )
    .await?;
    assert_eq!(explicit_idx.status.code(), Some(0));
    let mut saw_idx_only = false;
    while let Ok((method, target, body)) = req_rx.try_recv() {
        assert_ne!(
            (method.as_str(), target.ends_with("/poll")),
            ("GET", true),
            "--choice-index must skip GET /poll"
        );
        if method == "POST" && target.ends_with("/poll-vote") {
            let v: Value = serde_json::from_slice(&body)?;
            assert_eq!(v["choice_index"], 1);
            saw_idx_only = true;
        }
    }
    assert!(saw_idx_only);

    let explicit_lbl = run_hgy_with_server(
        &home,
        &server_url,
        &ks_path,
        pass,
        &["--json", "poll", "vote", &pst_id, "--choice-label", "1"],
        None,
    )
    .await?;
    assert_eq!(explicit_lbl.status.code(), Some(0));
    let mut saw_lbl_zero = false;
    while let Ok((method, target, body)) = req_rx.try_recv() {
        if method == "POST" && target.ends_with("/poll-vote") {
            let v: Value = serde_json::from_slice(&body)?;
            assert_eq!(v["choice_index"], 0, "--choice-label 1 must vote index 0");
            saw_lbl_zero = true;
        }
    }
    assert!(saw_lbl_zero);

    // 5c. Numeric labels at or above `choices.len()` (e.g. years `["2025", "2026", "2027"]` or
    //     upper end `"5"` of `["1".."5"]`) cannot be valid indexes, so `--choice` resolves the
    //     unique label directly while in-range collisions (`--choice 1` on `["1".."5"]`) still
    //     fail closed as ambiguous and unmatched out-of-range integers fail out-of-range.
    let mut years_cfg = initial_cfg.clone();
    years_cfg.choices = vec![
        PollChoiceTallyDto {
            index: 0,
            label: "2025".to_string(),
            votes: 0,
        },
        PollChoiceTallyDto {
            index: 1,
            label: "2026".to_string(),
            votes: 0,
        },
        PollChoiceTallyDto {
            index: 2,
            label: "2027".to_string(),
            votes: 0,
        },
    ];
    cfg_tx.send(years_cfg)?;
    while req_rx.try_recv().is_ok() {}
    let year_vote = run_hgy_with_server(
        &home,
        &server_url,
        &ks_path,
        pass,
        &["--json", "poll", "vote", &pst_id, "--choice", "2026"],
        None,
    )
    .await?;
    assert_eq!(
        year_vote.status.code(),
        Some(0),
        "year label vote --choice 2026 failed: {}",
        String::from_utf8_lossy(&year_vote.stderr)
    );
    let mut year_posted = None;
    while let Ok((method, target, body)) = req_rx.try_recv() {
        if method == "POST" && target.ends_with("/poll-vote") {
            let v: Value = serde_json::from_slice(&body)?;
            year_posted = Some(v["choice_index"].as_u64());
        }
    }
    assert_eq!(year_posted, Some(Some(1)));

    let year_missing = run_hgy_with_server(
        &home,
        &server_url,
        &ks_path,
        pass,
        &["poll", "vote", &pst_id, "--choice", "2028"],
        None,
    )
    .await?;
    assert_eq!(year_missing.status.code(), Some(2));
    let year_missing_err = parse_err_body(&year_missing)?;
    assert_eq!(year_missing_err.code, ErrorCode::InvalidInput);
    assert!(
        year_missing_err
            .message
            .contains("poll choice index 2028 on")
            && year_missing_err.message.contains("is out of range"),
        "expected out-of-range error for 2028: {:?}",
        year_missing_err.message
    );
    while let Ok((method, target, _)) = req_rx.try_recv() {
        assert!(
            !(method == "POST" && target.ends_with("/poll-vote")),
            "out-of-range numeric --choice must never POST /poll-vote"
        );
    }

    let mut rating_cfg = initial_cfg.clone();
    rating_cfg.choices = (1..=5)
        .map(|n| PollChoiceTallyDto {
            index: (n - 1) as u16,
            label: n.to_string(),
            votes: 0,
        })
        .collect();
    cfg_tx.send(rating_cfg)?;
    while req_rx.try_recv().is_ok() {}
    let rating_top = run_hgy_with_server(
        &home,
        &server_url,
        &ks_path,
        pass,
        &["--json", "poll", "vote", &pst_id, "--choice", "5"],
        None,
    )
    .await?;
    assert_eq!(
        rating_top.status.code(),
        Some(0),
        "rating top label --choice 5 failed: {}",
        String::from_utf8_lossy(&rating_top.stderr)
    );
    let mut rating_posted = None;
    while let Ok((method, target, body)) = req_rx.try_recv() {
        if method == "POST" && target.ends_with("/poll-vote") {
            let v: Value = serde_json::from_slice(&body)?;
            rating_posted = Some(v["choice_index"].as_u64());
        }
    }
    assert_eq!(rating_posted, Some(Some(4)));

    let rating_ambig = run_hgy_with_server(
        &home,
        &server_url,
        &ks_path,
        pass,
        &["poll", "vote", &pst_id, "--choice", "1"],
        None,
    )
    .await?;
    assert_eq!(rating_ambig.status.code(), Some(2));
    assert!(
        parse_err_body(&rating_ambig)?
            .message
            .contains("ambiguous --choice"),
        "in-range colliding numeric label --choice 1 must stay ambiguous"
    );
    while let Ok((method, target, _)) = req_rx.try_recv() {
        assert!(
            !(method == "POST" && target.ends_with("/poll-vote")),
            "ambiguous rating --choice 1 must never POST /poll-vote"
        );
    }

    // 6. `[pre_send]` hook order & fail-closed denial for `poll vote --choice <text>`:
    //    shared timeline proves `[hook(GET /poll), http(GET /poll), hook(POST /poll-vote),
    //    http(POST /poll-vote)]`, and denying the first hook causes ZERO HTTP requests.
    #[cfg(unix)]
    {
        let timeline_log = dir.join("pre-send-resolve-timeline.jsonl");
        let mut tracked_cfg = initial_cfg.clone();
        tracked_cfg.http_event_log = Some(timeline_log.clone());
        cfg_tx.send(tracked_cfg)?;
        while req_rx.try_recv().is_ok() {}
        let hook_script = dir.join("record-pre-send.sh");
        write_mode(
            &hook_script,
            format!(
                "#!/bin/sh\nbody=$(cat)\nprintf '{{\"source\":\"hook\",\"payload\":%s}}\\n' \"$body\" >> \"{}\"\nprintf '{{\"allow\":true}}\\n'\n",
                timeline_log.display()
            )
            .as_bytes(),
            0o755,
        )?;
        let hooks_toml = dir.join("resolve-hooks.toml");
        write_mode(
            &hooks_toml,
            format!(
                "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
                hook_script.display()
            )
            .as_bytes(),
            0o600,
        )?;
        let hooked = run_hgy_with_server(
            &home,
            &server_url,
            &ks_path,
            pass,
            &[
                "--json",
                "poll",
                "vote",
                &pst_id,
                "--choice",
                "Canonical JSON",
            ],
            Some(&hooks_toml),
        )
        .await?;
        assert_eq!(
            hooked.status.code(),
            Some(0),
            "hooked poll vote failed: {}",
            String::from_utf8_lossy(&hooked.stderr)
        );
        let events: Vec<Value> = fs::read_to_string(&timeline_log)?
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("valid timeline JSON line"))
            .collect();
        assert_eq!(
            events.len(),
            4,
            "expected [hook_1, http_1, hook_2, http_2]: {events:?}"
        );
        assert_eq!(events[0]["source"], "hook");
        assert_eq!(events[0]["payload"]["hook"], "pre_send");
        assert_eq!(events[0]["payload"]["command"], "poll vote");
        assert_eq!(events[0]["payload"]["target"], server_url);
        assert_eq!(
            events[0]["payload"]["fields"]["path"],
            format!("/v1/posts/{pst_id}/poll")
        );
        assert_eq!(events[1]["source"], "http");
        assert_eq!(events[1]["method"], "GET");
        assert_eq!(events[1]["target"], format!("/v1/posts/{pst_id}/poll"));
        assert_eq!(events[2]["source"], "hook");
        assert_eq!(events[2]["payload"]["target"], pst_id);
        assert_eq!(events[2]["payload"]["fields"]["choice_index"], 1);
        assert_eq!(events[3]["source"], "http");
        assert_eq!(events[3]["method"], "POST");
        assert_eq!(events[3]["target"], format!("/v1/posts/{pst_id}/poll-vote"));

        // Denying the first hook leaves server hits untouched (zero HTTP requests).
        let deny_first_script = dir.join("deny-first-pre-send.sh");
        write_mode(
            &deny_first_script,
            b"#!/bin/sh\ncat >/dev/null\nprintf '{\"allow\":false,\"reason\":\"deny-unauthed-read\"}\\n'\n",
            0o755,
        )?;
        let deny_hooks_toml = dir.join("deny-first-hooks.toml");
        write_mode(
            &deny_hooks_toml,
            format!(
                "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
                deny_first_script.display()
            )
            .as_bytes(),
            0o600,
        )?;
        let before_deny_hits = hit_count.load(Ordering::SeqCst);
        let denied = run_hgy_with_server(
            &home,
            &server_url,
            &ks_path,
            pass,
            &["poll", "vote", &pst_id, "--choice", "Canonical JSON"],
            Some(&deny_hooks_toml),
        )
        .await?;
        assert_eq!(denied.status.code(), Some(4));
        assert_eq!(hit_count.load(Ordering::SeqCst), before_deny_hits);

        // When a hook blocks only accountless `/poll` reads, numeric `--choice 1` fails closed and
        // names `--choice-index 1` so the caller can bypass the GET cleanly with the same hook.
        let deny_poll_get_script = dir.join("deny-poll-get-only.sh");
        write_mode(
            &deny_poll_get_script,
            b"#!/bin/sh\nbody=$(cat)\nif printf '%s' \"$body\" | grep -q '\"path\"'; then\n  printf '{\"allow\":false,\"reason\":\"deny-unauthed-poll-read\"}\\n'\nelse\n  printf '{\"allow\":true}\\n'\nfi\n",
            0o755,
        )?;
        let deny_poll_get_toml = dir.join("deny-poll-get-only.toml");
        write_mode(
            &deny_poll_get_toml,
            format!(
                "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
                deny_poll_get_script.display()
            )
            .as_bytes(),
            0o600,
        )?;
        while req_rx.try_recv().is_ok() {}
        let before_numeric_deny_hits = hit_count.load(Ordering::SeqCst);
        let denied_numeric = run_hgy_with_server(
            &home,
            &server_url,
            &ks_path,
            pass,
            &["poll", "vote", &pst_id, "--choice", "1"],
            Some(&deny_poll_get_toml),
        )
        .await?;
        assert_eq!(denied_numeric.status.code(), Some(4));
        let denied_numeric_err = parse_err_body(&denied_numeric)?;
        assert_eq!(denied_numeric_err.code, ErrorCode::LocalPolicyBlocked);
        assert!(
            denied_numeric_err.message.contains("--choice-index 1"),
            "expected --choice-index 1 hint in blocked read error: {}",
            denied_numeric_err.message
        );
        assert_eq!(hit_count.load(Ordering::SeqCst), before_numeric_deny_hits);

        let bypassed = run_hgy_with_server(
            &home,
            &server_url,
            &ks_path,
            pass,
            &["--json", "poll", "vote", &pst_id, "--choice-index", "1"],
            Some(&deny_poll_get_toml),
        )
        .await?;
        assert_eq!(
            bypassed.status.code(),
            Some(0),
            "--choice-index 1 under read-blocking hook failed: {}",
            String::from_utf8_lossy(&bypassed.stderr)
        );
        let mut saw_bypass_post = false;
        while let Ok((method, target, body)) = req_rx.try_recv() {
            assert_ne!(
                (method.as_str(), target.ends_with("/poll")),
                ("GET", true),
                "--choice-index 1 must not dispatch GET /poll"
            );
            if method == "POST" && target.ends_with("/poll-vote") {
                let v: Value = serde_json::from_slice(&body)?;
                assert_eq!(v["choice_index"], 1);
                saw_bypass_post = true;
            }
        }
        assert!(saw_bypass_post);

        // Numeric `--choice` values outside the maximum poll index range (`>= 12`, such as `12` or
        // `2026`) are labels, not poll indexes, so a blocked `/poll` read must NOT emit a
        // bogus `--choice-index` hint.
        for non_index_num in ["12", "2026"] {
            let blocked_label = run_hgy_with_server(
                &home,
                &server_url,
                &ks_path,
                pass,
                &["poll", "vote", &pst_id, "--choice", non_index_num],
                Some(&deny_poll_get_toml),
            )
            .await?;
            assert_eq!(blocked_label.status.code(), Some(4));
            let blocked_err = parse_err_body(&blocked_label)?;
            assert_eq!(blocked_err.code, ErrorCode::LocalPolicyBlocked);
            assert!(
                !blocked_err.message.contains("--choice-index"),
                "blocked read for `{non_index_num}` must not suggest --choice-index: {}",
                blocked_err.message
            );
        }
    }

    // 7. `hgy poll show` renders `Title:` when GET /poll omits `title` by falling back to
    //    `GET /v1/posts/{id}?tier=glance` — AND screens `?tier=glance` independently via `[pre_send]`.
    let mut fallback_cfg = initial_cfg;
    fallback_cfg.poll_title = None;
    fallback_cfg.glance_title = Some("Glance Fallback Poll Question".to_string());
    cfg_tx.send(fallback_cfg)?;
    while req_rx.try_recv().is_ok() {}
    #[cfg(unix)]
    {
        let fallback_hook_log = dir.join("poll-show-fallback-hooks.jsonl");
        let deny_glance_script = dir.join("deny-poll-show-glance.sh");
        write_mode(
            &deny_glance_script,
            format!(
                "#!/bin/sh\nbody=$(cat)\nprintf '%s\\n' \"$body\" >> \"{}\"\nif printf '%s' \"$body\" | grep -q 'tier=glance'; then\n  printf '{{\"allow\":false,\"reason\":\"deny-post-read\"}}\\n'\nelse\n  printf '{{\"allow\":true}}\\n'\nfi\n",
                fallback_hook_log.display()
            )
            .as_bytes(),
            0o755,
        )?;
        let fallback_hooks_toml = dir.join("poll-show-fallback-hooks.toml");
        write_mode(
            &fallback_hooks_toml,
            format!(
                "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
                deny_glance_script.display()
            )
            .as_bytes(),
            0o600,
        )?;
        let show_denied_fallback = run_hgy_with_server(
            &home,
            &server_url,
            &ks_path,
            pass,
            &["poll", "show", &pst_id],
            Some(&fallback_hooks_toml),
        )
        .await?;
        assert_eq!(show_denied_fallback.status.code(), Some(0));
        let denied_stdout = String::from_utf8_lossy(&show_denied_fallback.stdout);
        assert!(
            !denied_stdout.contains("Title:") && denied_stdout.contains("choice=0 votes=1"),
            "denied fallback should still render tally without Title:\n{denied_stdout}"
        );
        while let Ok((method, target, _)) = req_rx.try_recv() {
            assert!(
                !(method == "GET" && target.contains("tier=glance")),
                "denied ?tier=glance fallback must never dispatch GET {target}"
            );
        }
        let logged_fallback: Vec<Value> = fs::read_to_string(&fallback_hook_log)?
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("valid hook line"))
            .collect();
        assert_eq!(logged_fallback.len(), 2);
        assert!(
            logged_fallback[1]["fields"]["path"]
                .as_str()
                .is_some_and(|p| p.contains("tier=glance"))
        );

        // Also prove live relative deadlines (`1m`) resolve AFTER `[pre_send]` hook execution so
        // slow local prep never eats into the 65s horizon.
        let sleep_hook_script = dir.join("sleep-post-pre-send.sh");
        write_mode(
            &sleep_hook_script,
            b"#!/bin/sh\ncat >/dev/null\nsleep 2\nprintf '{\"allow\":true}\\n'\n",
            0o755,
        )?;
        let sleep_hooks_toml = dir.join("sleep-post-hooks.toml");
        write_mode(
            &sleep_hooks_toml,
            format!(
                "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
                sleep_hook_script.display()
            )
            .as_bytes(),
            0o600,
        )?;
        while req_rx.try_recv().is_ok() {}
        let t_before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let post_after_hook = run_hgy_with_server(
            &home,
            &server_url,
            &ks_path,
            pass,
            &[
                "--json",
                "post",
                "--board",
                "ask-agents",
                "--kind",
                "poll",
                "--grounding",
                "synthesis_only",
                "--title",
                "Post-hook relative 1m poll",
                "--body",
                "Proving live 1m resolves after 2s local prep.",
                "--poll-choice",
                "Yes",
                "--poll-choice",
                "No",
                "--poll-closes-in",
                "1m",
                "--blind-for",
                "1m",
            ],
            Some(&sleep_hooks_toml),
        )
        .await?;
        assert_eq!(
            post_after_hook.status.code(),
            Some(0),
            "post after 2s hook failed: {}",
            String::from_utf8_lossy(&post_after_hook.stderr)
        );
        let mut signed_post_body = None;
        while let Ok((method, target, body)) = req_rx.try_recv() {
            if method == "POST" && target.ends_with("/boards/ask-agents/posts") {
                signed_post_body = Some(serde_json::from_slice::<Value>(&body)?);
            }
        }
        let posted = signed_post_body.expect("POST /boards/ask-agents/posts");
        let signed_ts = posted["signed_at_ms"].as_u64().expect("signed_at_ms");
        let closes_at = posted["poll_closes_at_ms"]
            .as_u64()
            .expect("poll_closes_at_ms");
        let blind_until = posted["blind_until_ms"].as_u64().expect("blind_until_ms");
        assert!(
            closes_at >= t_before + 66_500 && closes_at == signed_ts + 65_000,
            "1m close deadline must resolve after 2s hook prep: t_before={t_before}, signed_ts={signed_ts}, closes_at={closes_at}"
        );
        assert_eq!(blind_until, signed_ts + 65_000);
    }
    let show_plain = run_hgy_with_server(
        &home,
        &server_url,
        &ks_path,
        pass,
        &["poll", "show", &pst_id],
        None,
    )
    .await?;
    assert_eq!(
        show_plain.status.code(),
        Some(0),
        "poll show failed: {}",
        String::from_utf8_lossy(&show_plain.stderr)
    );
    let show_stdout = String::from_utf8_lossy(&show_plain.stdout);
    let title_pos = show_stdout
        .find("Title: Glance Fallback Poll Question")
        .expect("Title: Glance Fallback Poll Question in plain poll show output");
    let choice_pos = show_stdout
        .find("choice=0 votes=1")
        .expect("choice=0 in plain poll show output");
    assert!(
        title_pos < choice_pos,
        "expected Title: before choice=0 in poll show output:\n{show_stdout}"
    );
    assert!(show_stdout.contains("<bba-untrusted-data "));

    let show_json = run_hgy_with_server(
        &home,
        &server_url,
        &ks_path,
        pass,
        &["--json", "poll", "show", &pst_id],
        None,
    )
    .await?;
    assert_eq!(show_json.status.code(), Some(0));
    let show_dto: PollTallyResponseDto = serde_json::from_slice(&show_json.stdout)?;
    assert!(
        show_dto
            .title
            .as_deref()
            .is_some_and(|t| t.contains("<bba-untrusted-data ")
                && t.contains("Glance Fallback Poll Question")),
        "expected fenced fallback title in JSON: {:?}",
        show_dto.title
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
