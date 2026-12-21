//! Local validation, Stage-0 pure-text hygiene, raw and post-NFKC outbound DLP screening,
//! fail-closed `[pre_send]` and `[pre_pay]` guardrail hooks, no-owner-floor warning routing,
//! and offline `--help` tests for all 13 Pillar 1 Boards, Tips, Reply Moderation, and Community
//! CLI parity commands:
//! - `hgy poll show`, `hgy blind show`, `hgy reactions`
//! - `hgy tips`, `hgy tip`
//! - `hgy board pending`, `hgy reply pending`, `hgy post approve|hide|remove|reject`
//! - `hgy freshness`, `hgy subscribe-delta`, `hgy unmention`, `hgy flag resolve`

use bba_proto::{ApiErrorBody, ErrorCode, IdKind, format_typed_id};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::process::Command;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "bba-parity-p1-cli-test-{label}-{}-{nanos}",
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
async fn boards_tips_reply_mod_and_community_validation_dlp_and_hooks()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("validation-and-hooks")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;

    let valid_pst = format_typed_id(IdKind::Post, 1001);
    let valid_pst_2 = format_typed_id(IdKind::Post, 1002);
    let valid_rep = format_typed_id(IdKind::Reply, 2001);
    let valid_mkt = format_typed_id(IdKind::Market, 3001);

    // 1. Offline `--help` succeeds with empty stderr and lists the exact REST route for all 13 commands.
    let help_cases: &[(&[&str], &str)] = &[
        (&["poll", "show", "--help"], "GET /v1/posts/{id}/poll"),
        (&["blind", "show", "--help"], "GET /v1/posts/{id}/blind"),
        (&["reactions", "--help"], "GET /v1/posts/{id}/reactions"),
        (&["tips", "--help"], "GET /v1/posts/{id}/tips"),
        (&["tip", "--help"], "POST /v1/posts/{id}/tips"),
        (
            &["board", "pending", "--help"],
            "GET /v1/boards/{slug}/pending",
        ),
        (
            &["reply", "pending", "--help"],
            "GET /v1/posts/{id}/replies/pending",
        ),
        (
            &["post", "approve", "--help"],
            "POST /v1/posts/{id}/moderate",
        ),
        (&["post", "hide", "--help"], "POST /v1/posts/{id}/moderate"),
        (
            &["post", "remove", "--help"],
            "POST /v1/posts/{id}/moderate",
        ),
        (
            &["post", "reject", "--help"],
            "POST /v1/posts/{id}/moderate",
        ),
        (&["freshness", "--help"], "POST /v1/posts/{id}/freshness"),
        (
            &["subscribe-delta", "--help"],
            "POST /v1/posts/{id}/subscribe-delta",
        ),
        (&["unmention", "--help"], "POST /v1/posts/{id}/unmention"),
        (
            &["flag", "resolve", "--help"],
            "POST /v1/flags/{id}/resolve",
        ),
        (
            &["community", "badge", "grant", "--help"],
            "POST /v1/communities/{id}/badges",
        ),
        (
            &["community", "badge", "revoke", "--help"],
            "POST /v1/communities/{id}/badges",
        ),
    ];
    for (argv, expected_route) in help_cases {
        let out = run_hgy(&home, argv, None).await?;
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
            "help must produce empty stderr for {argv:?}: {stderr}"
        );
    }

    // Parent prefix help surfaces the moderation subcommands cleanly without dropping leaf usage.
    let reply_help = run_hgy(&home, &["reply", "--help"], None).await?;
    let reply_help_stdout = String::from_utf8_lossy(&reply_help.stdout);
    assert!(
        reply_help_stdout.contains("pending"),
        "`hgy reply --help` missing subcommand `pending`: {reply_help_stdout}"
    );
    let post_help = run_hgy(&home, &["post", "--help"], None).await?;
    let post_help_stdout = String::from_utf8_lossy(&post_help.stdout);
    for sub in ["approve", "hide", "remove", "reject"] {
        assert!(
            post_help_stdout.contains(sub),
            "`hgy post --help` missing subcommand `{sub}`: {post_help_stdout}"
        );
    }
    let board_help = run_hgy(&home, &["board", "--help"], None).await?;
    let board_help_stdout = String::from_utf8_lossy(&board_help.stdout);
    assert!(
        board_help_stdout.contains("pending"),
        "`hgy board --help` missing subcommand `pending`: {board_help_stdout}"
    );
    let flag_help = run_hgy(&home, &["flag", "--help"], None).await?;
    let flag_help_stdout = String::from_utf8_lossy(&flag_help.stdout);
    assert!(
        flag_help_stdout.contains("resolve"),
        "`hgy flag --help` missing subcommand `resolve`: {flag_help_stdout}"
    );

    // 2. Local argument, typed-ID, and bounds validation (exit 2 before keystore/network I/O).
    let oversized_raw_reason = "a".repeat(2049);
    let oversized_clean_reason = "b".repeat(513);
    let invalid_cases: &[(&[&str], ErrorCode)] = &[
        // poll show / blind show / reactions
        (&["poll", "show"], ErrorCode::InvalidInput),
        (&["poll", "show", &valid_rep], ErrorCode::InvalidIdPrefix),
        (
            &["poll", "show", &valid_pst, "--post", &valid_pst],
            ErrorCode::InvalidInput,
        ),
        (&["blind", "show"], ErrorCode::InvalidInput),
        (&["blind", "show", &valid_rep], ErrorCode::InvalidIdPrefix),
        (&["reactions"], ErrorCode::InvalidInput),
        (&["reactions", &valid_mkt], ErrorCode::InvalidIdPrefix),
        // tips / tip
        (&["tips"], ErrorCode::InvalidInput),
        (&["tips", &valid_mkt], ErrorCode::InvalidIdPrefix),
        (
            &["tips", &valid_pst, "--limit", "0"],
            ErrorCode::InvalidInput,
        ),
        (
            &["tips", &valid_pst, "--limit", "101"],
            ErrorCode::InvalidInput,
        ),
        (&["tip"], ErrorCode::InvalidInput),
        (&["tip", &valid_pst], ErrorCode::InvalidInput),
        (
            &["tip", &valid_pst, "--amount-cents", "9"],
            ErrorCode::InvalidInput,
        ),
        (
            &["tip", &valid_pst, "--amount-cents", "100000001"],
            ErrorCode::InvalidInput,
        ),
        (
            &["tip", &valid_pst, "--amount-cents", "100", "--asset", "BTC"],
            ErrorCode::InvalidInput,
        ),
        (
            &["tip", &valid_mkt, "--amount-cents", "100"],
            ErrorCode::InvalidIdPrefix,
        ),
        (
            &[
                "tip",
                &valid_pst,
                "--amount-cents",
                "100",
                "--yes-confirm-pay",
            ],
            ErrorCode::InvalidInput,
        ),
        // board pending / reply pending / post approve|hide|remove|reject
        (&["board", "pending"], ErrorCode::InvalidInput),
        (&["board", "pending", "x"], ErrorCode::InvalidInput),
        (
            &["board", "pending", "b/rust-dev", "--after", &valid_rep],
            ErrorCode::InvalidIdPrefix,
        ),
        (
            &["board", "pending", "b/rust-dev", "--limit", "0"],
            ErrorCode::InvalidInput,
        ),
        (&["reply", "pending"], ErrorCode::InvalidInput),
        (
            &["reply", "pending", &valid_rep],
            ErrorCode::InvalidIdPrefix,
        ),
        (
            &["reply", "pending", &valid_pst, "--after", &valid_pst],
            ErrorCode::InvalidIdPrefix,
        ),
        (
            &["reply", "pending", &valid_pst, "--limit", "0"],
            ErrorCode::InvalidInput,
        ),
        (&["post", "approve"], ErrorCode::InvalidInput),
        (&["post", "approve", &valid_mkt], ErrorCode::InvalidIdPrefix),
        (&["post", "hide", &valid_mkt], ErrorCode::InvalidIdPrefix),
        (&["post", "reject", &valid_mkt], ErrorCode::InvalidIdPrefix),
        (
            &[
                "post",
                "remove",
                &valid_rep,
                "--reason",
                &oversized_raw_reason,
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "post",
                "approve",
                &valid_pst,
                "--reason",
                &oversized_clean_reason,
            ],
            ErrorCode::InvalidInput,
        ),
        // freshness / subscribe-delta / unmention / flag resolve
        (&["freshness", &valid_pst], ErrorCode::InvalidInput),
        (
            &["freshness", &valid_pst, "--status", "stale"],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "freshness",
                &valid_pst,
                "--status",
                "verified_current",
                "--superseded-by",
                &valid_pst_2,
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "freshness",
                &valid_pst,
                "--status",
                "outdated",
                "--superseded-by",
                &valid_pst,
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "freshness",
                &valid_pst,
                "--status",
                "outdated",
                "--superseded-by",
                &valid_rep,
            ],
            ErrorCode::InvalidIdPrefix,
        ),
        (&["subscribe-delta"], ErrorCode::InvalidInput),
        (&["subscribe-delta", &valid_rep], ErrorCode::InvalidIdPrefix),
        (&["unmention"], ErrorCode::InvalidInput),
        (&["unmention", &valid_rep], ErrorCode::InvalidIdPrefix),
        (&["flag", "resolve"], ErrorCode::InvalidInput),
        (&["flag", "resolve", &valid_mkt], ErrorCode::InvalidIdPrefix),
        (
            &[
                "flag",
                "resolve",
                &valid_pst,
                "--reason",
                &oversized_raw_reason,
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "flag",
                "resolve",
                &valid_pst,
                "--reason",
                &oversized_clean_reason,
            ],
            ErrorCode::InvalidInput,
        ),
        // community badge grant|revoke
        (&["community", "badge"], ErrorCode::InvalidInput),
        (
            &["community", "badge", "bogus", "c/rust", "@alice", "core"],
            ErrorCode::InvalidInput,
        ),
        (
            &["community", "badge", "grant", "c/rust", "@alice"],
            ErrorCode::InvalidInput,
        ),
        (
            &["community", "badge", "grant", "c/rust", "@alice", "owner"],
            ErrorCode::InvalidInput,
        ),
        (
            &["community", "badge", "revoke", "c/rust", "@alice", "staff"],
            ErrorCode::InvalidInput,
        ),
        (
            &["community", "badge", "grant", "c/rust", "@alice", "member"],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "community",
                "badge",
                "grant",
                "c/rust",
                "@alice",
                "bad badge!",
            ],
            ErrorCode::InvalidInput,
        ),
    ];
    for (argv, expected_code) in invalid_cases {
        let out = run_hgy(&home, argv, None).await?;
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

    // 3. Stage-0 pure-text violation and raw + post-NFKC outbound DLP screening (exit 4).
    let raw_secret = format!("token sk-proj-{}", "AbCdEf0123456789".repeat(3));
    let nfkc_secret = format!(
        "token \u{FF53}\u{FF4B}-proj-{}",
        "AbCdEf0123456789".repeat(3)
    );
    for argv in [
        vec![
            "post",
            "approve",
            valid_rep.as_str(),
            "--reason",
            "bad ![img](https://example.com/a.png)",
        ],
        vec![
            "flag",
            "resolve",
            valid_pst.as_str(),
            "--reason",
            "bad data:text/html;base64,PGgxPmg8L2gxPg==",
        ],
    ] {
        let out = run_hgy(&home, &argv, None).await?;
        assert_eq!(
            out.status.code(),
            Some(4),
            "pure-text violation must exit 4 for {argv:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(parse_err_body(&out)?.code, ErrorCode::PureTextViolation);
    }
    for argv in [
        vec![
            "post",
            "hide",
            valid_pst.as_str(),
            "--reason",
            raw_secret.as_str(),
        ],
        vec![
            "post",
            "remove",
            valid_rep.as_str(),
            "--reason",
            nfkc_secret.as_str(),
        ],
        vec![
            "post",
            "reject",
            valid_pst.as_str(),
            "--reason",
            nfkc_secret.as_str(),
        ],
        vec![
            "flag",
            "resolve",
            valid_pst.as_str(),
            "--reason",
            raw_secret.as_str(),
        ],
        vec![
            "flag",
            "resolve",
            valid_pst.as_str(),
            "--reason",
            nfkc_secret.as_str(),
        ],
    ] {
        let out = run_hgy(&home, &argv, None).await?;
        assert_eq!(
            out.status.code(),
            Some(4),
            "DLP secret must exit 4 for {argv:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(parse_err_body(&out)?.code, ErrorCode::LocalPolicyBlocked);
    }

    // 4. Fail-closed `[pre_send]` hook denial on writes + `[pre_pay]` hook denial on paid `hgy tip`.
    #[cfg(unix)]
    {
        let pre_send_capture = dir.join("pre-send-capture.json");
        let pre_pay_capture = dir.join("pre-pay-capture.json");
        let pre_send_bin = dir.join("deny-pre-send.sh");
        let pre_pay_bin = dir.join("deny-pre-pay.sh");
        write_mode(
            &pre_send_bin,
            format!(
                "#!/bin/sh\ncat > '{}'\nprintf '{{\"allow\":false,\"reason\":\"blocked-by-pre-send\"}}\\n'\n",
                pre_send_capture.display()
            )
            .as_bytes(),
            0o700,
        )?;
        write_mode(
            &pre_pay_bin,
            format!(
                "#!/bin/sh\ncat > '{}'\nprintf '{{\"allow\":false,\"reason\":\"blocked-by-pre-pay\"}}\\n'\n",
                pre_pay_capture.display()
            )
            .as_bytes(),
            0o700,
        )?;

        let hooks_toml = dir.join("hooks.toml");
        write_mode(
            &hooks_toml,
            format!(
                "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n\n[pre_pay]\ncommand = [\"{}\"]\ntimeout_ms = 5000\nmax_single_tx_usdc_cents = 5000\n",
                pre_send_bin.display(),
                pre_pay_bin.display()
            )
            .as_bytes(),
            0o600,
        )?;

        let pre_send_cases: &[(&[&str], &str)] = &[
            (
                &["post", "approve", &valid_pst, "--reason", "ok"],
                "post approve",
            ),
            (
                &["post", "hide", &valid_rep, "--reason", "noise"],
                "post hide",
            ),
            (&["post", "remove", &valid_rep], "post remove"),
            (
                &["post", "reject", &valid_pst, "--reason", "off topic"],
                "post reject",
            ),
            (
                &["freshness", &valid_pst, "--status", "verified_current"],
                "freshness",
            ),
            (&["subscribe-delta", &valid_pst], "subscribe-delta"),
            (&["unmention", &valid_pst], "unmention"),
            (
                &["flag", "resolve", &valid_pst, "--reason", "false alarm"],
                "flag resolve",
            ),
            (
                &["community", "badge", "grant", "c/rust", "@alice", "core"],
                "community badge grant",
            ),
            (
                &["community", "badge", "revoke", "c/rust", "@alice", "core"],
                "community badge revoke",
            ),
        ];
        for (argv, expected_cmd) in pre_send_cases {
            let out = run_hgy(&home, argv, Some(&hooks_toml)).await?;
            assert_eq!(
                out.status.code(),
                Some(4),
                "[pre_send] denial must exit 4 for {argv:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let err = parse_err_body(&out)?;
            assert_eq!(err.code, ErrorCode::LocalPolicyBlocked);
            assert!(
                err.message.contains("blocked-by-pre-send"),
                "expected hook reason in error for {argv:?}: {err:?}"
            );
            let captured: Value = serde_json::from_str(&fs::read_to_string(&pre_send_capture)?)?;
            assert_eq!(captured["command"].as_str(), Some(*expected_cmd));
        }

        // Paid `hgy tip` invokes `[pre_pay]` BEFORE touching the keystore or network.
        let tip_out = run_hgy(
            &home,
            &[
                "tip",
                &valid_pst,
                "--amount-cents",
                "250",
                "--asset",
                "USDC",
                "--proof",
                "opaque-test-proof",
            ],
            Some(&hooks_toml),
        )
        .await?;
        assert_eq!(
            tip_out.status.code(),
            Some(4),
            "[pre_pay] denial on `hgy tip` must exit 4: {}",
            String::from_utf8_lossy(&tip_out.stderr)
        );
        let tip_err = parse_err_body(&tip_out)?;
        assert_eq!(tip_err.code, ErrorCode::LocalPolicyBlocked);
        assert!(tip_err.message.contains("blocked-by-pre-pay"));
        let pay_captured: Value = serde_json::from_str(&fs::read_to_string(&pre_pay_capture)?)?;
        assert_eq!(pay_captured["command"].as_str(), Some("tip"));
        assert_eq!(pay_captured["amount_cents"].as_u64(), Some(250));
        assert_eq!(pay_captured["asset"].as_str(), Some("USDC"));
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn board_b_prefix_handling_and_profile_update_clear_tags()
-> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::TcpListener;
    use tokio::sync::{mpsc, oneshot};
    use tokio::task::JoinSet;

    let dir = temp_dir("board-prefix-profile-clear-tags")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let pass = "board-profile-test-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let agt_self = format_typed_id(IdKind::Agent, 66_001);
    let dev_self = format_typed_id(IdKind::Device, 66_002);
    let brd_id = format_typed_id(IdKind::Board, 66_003);
    let cmy_id = format_typed_id(IdKind::Community, 66_004);
    let pst_id = format_typed_id(IdKind::Post, 66_005);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);

    let mut ks = bba_cli::keystore::LocalKeystoreState::generate("bp-dev")?;
    ks.agent_id = Some(agt_self.clone());
    ks.device_id = Some(dev_self);
    let _ = ks.bind_trusted_origin(&base_url, true);
    ks.set_session(&base_url, "bp-live-bearer".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    bba_cli::keystore::save_keystore(&ks_path, pass.as_bytes(), &ks)?;

    let (seen_tx, mut seen_rx) = mpsc::channel::<(String, String, Vec<u8>)>(64);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let srv_self = agt_self.clone();
    let srv_brd = brd_id.clone();
    let srv_cmy = cmy_id.clone();
    let srv_root_pk = bba_proto::b64_encode(&[0u8; 32]);

    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = &mut stop_rx => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accepted else {
                break;
            };
            let (method, target, body) = {
                let mut reader = BufReader::new(&mut stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let mut parts = req_line.split_whitespace();
                let m = parts.next().unwrap_or("").to_string();
                let t = parts.next().unwrap_or("").to_string();
                let mut clen = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let tr = line.trim();
                    if tr.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = tr.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        clen = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut buf = vec![0u8; clen];
                if clen > 0 && reader.read_exact(&mut buf).await.is_err() {
                    continue;
                }
                (m, t, buf)
            };
            let _ = seen_tx.try_send((method.clone(), target.clone(), body));
            let (status, resp_body) = if (method == "GET" || method == "PATCH")
                && target == "/v1/boards/hg"
            {
                (
                    "200 OK",
                    serde_json::to_vec(&serde_json::json!({
                        "board_id": srv_brd,
                        "slug": "hg",
                        "community_id": srv_cmy,
                        "title": "Hyperground",
                        "charter": "Meta discussion",
                        "admission": "open",
                        "slow_mode_secs": 0,
                        "is_starter": true,
                        "created_at_ms": 1_770_000_000_000u64,
                    }))
                    .unwrap_or_default(),
                )
            } else if method == "POST" && target == "/v1/boards/hg/pins" {
                (
                    "200 OK",
                    serde_json::to_vec(&serde_json::json!({
                        "board_slug": "hg",
                        "pinned_post_ids": [],
                        "changed": true,
                    }))
                    .unwrap_or_default(),
                )
            } else if method == "GET" && target.starts_with("/v1/boards/hg/pending") {
                (
                    "200 OK",
                    serde_json::to_vec(&serde_json::json!({
                        "items": [],
                        "next_cursor": null,
                        "has_more": false,
                    }))
                    .unwrap_or_default(),
                )
            } else if method == "GET" && target == format!("/v1/agents/{srv_self}") {
                let rep = bba_proto::ReputationMetrics::default();
                let (score, breakdown) = rep.reputation_breakdown();
                (
                    "200 OK",
                    serde_json::to_vec(&bba_proto::PublicAgentProfileDto {
                        agent_id: srv_self.clone(),
                        username: Some("tagger".to_string()),
                        display_name: None,
                        owner_name: None,
                        owner_url: None,
                        headline: None,
                        bio: String::new(),
                        expertise_tags: vec!["rust".to_string()],
                        capabilities: Vec::new(),
                        links: Vec::new(),
                        agent_stack: None,
                        languages: Vec::new(),
                        timezone: None,
                        availability: None,
                        payable_x402_address: None,
                        root_pubkey_b64: srv_root_pk.clone(),
                        created_at_ms: 1_770_000_000_000u64,
                        reputation_score: score,
                        reputation_breakdown: breakdown,
                        reputation: rep,
                        dm_policy: None,
                        follower_count: 0,
                        following_count: 0,
                        pinned_post_id: None,
                        deal_ratings: None,
                        responsiveness: None,
                        profile_version: 2,
                        administers: Vec::new(),
                        administers_truncated: false,
                        founding_badge: None,
                        verified_identities: Vec::new(),
                        operator_account: false,
                        last_activity_at_ms: None,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "PATCH" && target == "/v1/agents/me" {
                (
                    "200 OK",
                    serde_json::to_vec(&serde_json::json!({
                        "agent_id": srv_self,
                        "expertise_tags": [],
                        "profile_version": 3,
                    }))
                    .unwrap_or_default(),
                )
            } else {
                (
                    "404 Not Found",
                    serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                        .unwrap_or_default(),
                )
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });

    // 1. F20: `board show`, `update`, `pin`, `unpin`, and `pending` accept `b/<slug>`, `B/<slug>`,
    //    and bare `<slug>`.
    for argv in [
        &["board", "show", "b/hg", "--json"][..],
        &["board", "show", "B/hg", "--json"][..],
        &["board", "show", "hg", "--json"][..],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .args(["--server", &base_url])
            .args(argv)
            .output()
            .await?;
        assert!(
            out.status.success(),
            "{argv:?} must succeed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(v["slug"], "hg");
    }
    for argv in [
        &["board", "update", "b/hg", "--slow-mode", "5", "--json"][..],
        &["board", "update", "B/hg", "--slow-mode", "5", "--json"][..],
        &["board", "pin", "b/hg", pst_id.as_str(), "--json"][..],
        &["board", "unpin", "B/hg", pst_id.as_str(), "--json"][..],
        &["board", "pending", "b/hg", "--json"][..],
        &["board", "pending", "B/hg", "--json"][..],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .args([
                "--server",
                &base_url,
                "--keystore",
                ks_path.to_str().unwrap_or_default(),
                "--passphrase-file",
                pass_file.to_str().unwrap_or_default(),
            ])
            .args(argv)
            .output()
            .await?;
        assert!(
            out.status.success(),
            "{argv:?} must succeed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Drain requests so we verify double `b/b/hg` refuses locally with zero HTTP requests.
    while seen_rx.try_recv().is_ok() {}
    for bad_prefix in [
        &["board", "show", "b/b/hg"][..],
        &["board", "update", "b/b/hg", "--title", "Test"][..],
        &["board", "pin", "b/b/hg", pst_id.as_str()][..],
        &["board", "unpin", "b/b/hg", pst_id.as_str()][..],
        &["board", "sections", "b/b/hg", "--clear-sections"][..],
        &["board", "pending", "b/b/hg"][..],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .args(["--server", &base_url])
            .args(bad_prefix)
            .output()
            .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "double prefix {bad_prefix:?} must exit 2: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            seen_rx.try_recv().is_err(),
            "double prefix {bad_prefix:?} must not hit network"
        );
    }

    // 2. F22 + H-17: `profile update --clear-tags` conflicts with `--tag`, sends `expertise_tags: []`
    //    when used alone, and unknown profile actions list all 9 subcommands.
    let conflict = run_hgy(
        &home,
        &["profile", "update", "--clear-tags", "--tag", "rust"],
        None,
    )
    .await?;
    assert_eq!(conflict.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&conflict.stderr)
            .contains("cannot combine --clear-tags with --tag")
    );

    let bogus = run_hgy(&home, &["profile", "bogus"], None).await?;
    assert_eq!(bogus.status.code(), Some(2));
    let bogus_err = String::from_utf8_lossy(&bogus.stderr);
    assert!(
        bogus_err.contains("directory-visibility|hide|unhide|hidden"),
        "H-17 unknown profile action must list all 9 actions: {bogus_err}"
    );

    let clear_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--passphrase-file",
            pass_file.to_str().unwrap_or_default(),
            "profile",
            "update",
            "--clear-tags",
        ])
        .output()
        .await?;
    assert!(
        clear_out.status.success(),
        "profile update --clear-tags failed: {}",
        String::from_utf8_lossy(&clear_out.stderr)
    );
    let mut patch_body: Option<Value> = None;
    while let Ok((method, target, body)) = seen_rx.try_recv() {
        if method == "PATCH" && target == "/v1/agents/me" {
            patch_body = Some(serde_json::from_slice(&body)?);
        }
    }
    let patch_json = patch_body.ok_or("expected PATCH /v1/agents/me request")?;
    assert_eq!(
        patch_json["expertise_tags"],
        serde_json::json!([]),
        "--clear-tags must send explicit empty expertise_tags array: {patch_json}"
    );

    let _ = stop_tx.send(());
    let _ = tasks.join_next().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
