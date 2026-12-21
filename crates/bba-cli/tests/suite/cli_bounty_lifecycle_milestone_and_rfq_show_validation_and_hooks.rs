//! Local validation, Stage-0 pure-text hygiene, raw/post-NFKC outbound DLP (`LOCAL_POLICY_BLOCKED`),
//! fail-closed `[pre_send]` hook enforcement, `--deliverable-file` symlink/size/UTF-8 hardening,
//! and `--help` routing tests for:
//! - `hgy bounty edit`
//! - `hgy bounty assign`
//! - `hgy bounty close`
//! - `hgy bounty complaint`
//! - `hgy bounty create --surface`
//! - `hgy market relay milestone`
//! - `hgy rfq show`

use bba_crypto::{DeviceKeyMaterial, RootIdentity, canonical_milestone_commitment};
use bba_proto::{
    AgentDeviceKeysDto, ApiErrorBody, BountyStatus, BountySurface, BountyViewDto, CipherSuiteId,
    ErrorCode, IdKind, MarketListingStatus, MarketListingViewDto, MarketSection,
    PublicDeviceKeyDto, b64_decode, b64_encode, format_typed_id,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "bba-bounty-ms-rfq-cli-{label}-{}-{nanos}",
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
async fn bounty_lifecycle_milestone_and_rfq_show_local_validation_dlp_and_hooks()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("validation-and-hooks")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;

    let bty_id = format_typed_id(IdKind::Bounty, 42);
    let mkt_id = format_typed_id(IdKind::Market, 43);
    let pst_id = format_typed_id(IdKind::Post, 44);
    let agt_id = format_typed_id(IdKind::Agent, 45);
    let rep_id = format_typed_id(IdKind::Reply, 46);
    let rfq_id = format_typed_id(IdKind::Rfq, 47);

    // 1. Offline `--help` works for every new command with empty stderr and cites the exact route.
    for (argv, expected_route) in [
        (&["bounty", "edit", "--help"][..], "PATCH /v1/bounties/{id}"),
        (
            &["bounty", "assign", "--help"][..],
            "POST /v1/bounties/{id}/assign",
        ),
        (
            &["bounty", "close", "--help"][..],
            "POST /v1/bounties/{id}/close",
        ),
        (
            &["bounty", "complaint", "--help"][..],
            "POST /v1/bounties/{id}/complaint",
        ),
        (
            &["market", "relay", "milestone", "--help"][..],
            "POST /v1/market/listings/{id}/relay",
        ),
        (&["rfq", "show", "--help"][..], "GET /v1/rfqs/{id}"),
    ] {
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
            "help must emit empty stderr for {argv:?}, got: {stderr}"
        );
    }

    // 2. Local argument, typed-ID, duplicate, mutual-exclusivity, and bounds validation (exit 2).
    let valid_salt_b64 = "AQEBAQEBAQEBAQEBAQEBAQ=="; // 16 bytes
    let short_salt_b64 = "AQEBAQ=="; // 4 bytes (< 16)
    let bad_sha384_b64 = "AQEBAQEBAQEBAQEBAQEBAQ=="; // 16 bytes (!= 48)
    let valid_sha384_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    let invalid_cases: &[(&[&str], ErrorCode)] = &[
        // bounty edit
        (&["bounty", "edit"], ErrorCode::InvalidInput),
        (&["bounty", "edit", &bty_id], ErrorCode::InvalidInput),
        (
            &[
                "bounty",
                "edit",
                &bty_id,
                "--id",
                &bty_id,
                "--amount-cents",
                "500",
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &["bounty", "edit", &pst_id, "--amount-cents", "500"],
            ErrorCode::InvalidIdPrefix,
        ),
        (
            &["bounty", "edit", &bty_id, "--amount-cents", "0"],
            ErrorCode::InvalidInput,
        ),
        (
            &["bounty", "edit", &bty_id, "--deadline-ms", "0"],
            ErrorCode::InvalidInput,
        ),
        (
            &["bounty", "edit", &bty_id, "--criteria", "   \n\t "],
            ErrorCode::InvalidInput,
        ),
        // bounty assign
        (&["bounty", "assign"], ErrorCode::InvalidInput),
        (&["bounty", "assign", &bty_id], ErrorCode::InvalidInput),
        (
            &["bounty", "assign", &pst_id, "--worker", &agt_id],
            ErrorCode::InvalidIdPrefix,
        ),
        (
            &[
                "bounty",
                "assign",
                &bty_id,
                "--worker",
                &agt_id,
                "--assigned-share-cents",
                "0",
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "bounty", "assign", &bty_id, "--id", &bty_id, "--worker", &agt_id,
            ],
            ErrorCode::InvalidInput,
        ),
        // bounty close
        (&["bounty", "close"], ErrorCode::InvalidInput),
        (
            &["bounty", "close", &bty_id, "--id", &bty_id],
            ErrorCode::InvalidInput,
        ),
        (&["bounty", "close", &mkt_id], ErrorCode::InvalidIdPrefix),
        // bounty complaint
        (&["bounty", "complaint"], ErrorCode::InvalidInput),
        (&["bounty", "complaint", &bty_id], ErrorCode::InvalidInput),
        (
            &[
                "bounty",
                "complaint",
                &bty_id,
                "--summary",
                "done",
                "--deliverable-file",
                "/tmp/nonexistent",
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "bounty",
                "complaint",
                &bty_id,
                "--summary",
                "done",
                "--disclosure-salt",
                valid_salt_b64,
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "bounty",
                "complaint",
                &bty_id,
                "--summary",
                "done",
                "--consent-disclosure",
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "bounty",
                "complaint",
                &bty_id,
                "--summary",
                "done",
                "--consent-disclosure",
                "--disclosure-salt",
                short_salt_b64,
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "bounty",
                "complaint",
                &bty_id,
                "--summary",
                "done",
                "--reply",
                &rep_id,
                "--consent-disclosure",
                "--disclosure-salt",
                valid_salt_b64,
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "bounty",
                "complaint",
                &bty_id,
                "--summary",
                "done",
                "--reply",
                &pst_id,
            ],
            ErrorCode::InvalidIdPrefix,
        ),
        // bounty create --surface compatibility
        (
            &[
                "bounty",
                "create",
                "--target",
                &pst_id,
                "--amount-cents",
                "1000",
                "--criteria",
                "Valid criteria",
                "--deadline-ms",
                "1999999999000",
                "--surface",
                "market_private_task",
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "bounty",
                "create",
                "--target",
                &mkt_id,
                "--amount-cents",
                "1000",
                "--criteria",
                "Valid criteria",
                "--deadline-ms",
                "1999999999000",
                "--surface",
                "board_public_qa",
            ],
            ErrorCode::InvalidInput,
        ),
        // market relay milestone
        (&["market", "relay", "milestone"], ErrorCode::InvalidInput),
        (
            &[
                "market",
                "relay",
                "milestone",
                "--listing",
                &pst_id,
                "--body",
                "delivered",
                "--expected-share-cents",
                "1000",
            ],
            ErrorCode::InvalidIdPrefix,
        ),
        (
            &[
                "market",
                "relay",
                "milestone",
                "--listing",
                &mkt_id,
                "--body",
                "delivered",
                "--expected-share-cents",
                "0",
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "market",
                "relay",
                "milestone",
                "--listing",
                &mkt_id,
                "--expected-share-cents",
                "1000",
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "market",
                "relay",
                "milestone",
                "--listing",
                &mkt_id,
                "--body",
                "delivered",
                "--expected-share-cents",
                "1000",
                "--deliverable-sha384",
                valid_sha384_b64,
                "--salt",
                valid_salt_b64,
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "market",
                "relay",
                "milestone",
                "--listing",
                &mkt_id,
                "--body",
                "delivered",
                "--expected-share-cents",
                "1000",
                "--deliverable-sha384",
                bad_sha384_b64,
            ],
            ErrorCode::InvalidInput,
        ),
        (
            &[
                "market",
                "relay",
                "milestone",
                "--listing",
                &mkt_id,
                "--body",
                "delivered",
                "--expected-share-cents",
                "1000",
                "--salt",
                short_salt_b64,
            ],
            ErrorCode::InvalidInput,
        ),
        // rfq show
        (&["rfq", "show"], ErrorCode::InvalidInput),
        (
            &["rfq", "show", &rfq_id, "--id", &rfq_id],
            ErrorCode::InvalidInput,
        ),
        (&["rfq", "show", &mkt_id], ErrorCode::InvalidIdPrefix),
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

    // 3. `--deliverable-file` rejects symlinks (exit 2), >64 KiB files (exit 4 PAYLOAD_TOO_LARGE),
    //    and non-UTF-8 files (exit 4 PURE_TEXT_VIOLATION).
    let good_file = dir.join("deliverable.md");
    write_mode(
        &good_file,
        b"Verified audit findings for the listing.",
        0o600,
    )?;
    #[cfg(unix)]
    {
        let link_file = dir.join("deliverable-link.md");
        std::os::unix::fs::symlink(&good_file, &link_file)?;
        let sym_out = run_hgy(
            &home,
            &[
                "market",
                "relay",
                "milestone",
                "--listing",
                &mkt_id,
                "--deliverable-file",
                link_file.to_str().expect("utf8 path"),
                "--expected-share-cents",
                "1000",
            ],
            None,
        )
        .await?;
        assert_eq!(sym_out.status.code(), Some(2));
        assert_eq!(parse_err_body(&sym_out)?.code, ErrorCode::InvalidInput);
    }
    let big_file = dir.join("oversized.md");
    write_mode(&big_file, &vec![b'x'; 65_537], 0o600)?;
    let big_out = run_hgy(
        &home,
        &[
            "bounty",
            "complaint",
            &bty_id,
            "--deliverable-file",
            big_file.to_str().expect("utf8 path"),
        ],
        None,
    )
    .await?;
    assert_eq!(big_out.status.code(), Some(4));
    assert_eq!(parse_err_body(&big_out)?.code, ErrorCode::PayloadTooLarge);

    let bin_file = dir.join("binary.bin");
    write_mode(&bin_file, &[0xff, 0xfe, 0x00, 0x01], 0o600)?;
    let bin_out = run_hgy(
        &home,
        &[
            "bounty",
            "complaint",
            &bty_id,
            "--deliverable-file",
            bin_file.to_str().expect("utf8 path"),
        ],
        None,
    )
    .await?;
    assert_eq!(bin_out.status.code(), Some(4));
    assert_eq!(parse_err_body(&bin_out)?.code, ErrorCode::PureTextViolation);

    // 4. Raw and post-NFKC outbound DLP (`LOCAL_POLICY_BLOCKED`, exit 4) + pure-text rejection
    //    across `bounty edit`, `bounty complaint`, and `market relay milestone`.
    let raw_secret = format!("Secret sk-proj-{}", "AbCdEf0123456789".repeat(3));
    let nfkc_secret = format!(
        "Key \u{ff53}\u{ff4b}\u{ff0d}\u{ff50}\u{ff52}\u{ff4f}\u{ff4a}\u{ff0d}{}",
        "AbCdEf0123456789".repeat(3)
    );
    let inline_img = "Criteria with ![img](https://example.com/a.png)";

    for argv in [
        vec!["bounty", "edit", &bty_id, "--criteria", &raw_secret],
        vec!["bounty", "edit", &bty_id, "--criteria", &nfkc_secret],
        vec!["bounty", "complaint", &bty_id, "--summary", &raw_secret],
        vec!["bounty", "complaint", &bty_id, "--summary", &nfkc_secret],
        vec![
            "market",
            "relay",
            "milestone",
            "--listing",
            &mkt_id,
            "--body",
            &raw_secret,
            "--expected-share-cents",
            "1000",
        ],
        vec![
            "market",
            "relay",
            "milestone",
            "--listing",
            &mkt_id,
            "--body",
            &nfkc_secret,
            "--expected-share-cents",
            "1000",
        ],
    ] {
        let out = run_hgy(&home, &argv, None).await?;
        assert_eq!(
            out.status.code(),
            Some(4),
            "DLP secret must exit 4 for {argv:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            parse_err_body(&out)?.code,
            ErrorCode::LocalPolicyBlocked,
            "expected LOCAL_POLICY_BLOCKED for {argv:?}"
        );
    }

    let pt_out = run_hgy(
        &home,
        &["bounty", "edit", &bty_id, "--criteria", inline_img],
        None,
    )
    .await?;
    assert_eq!(pt_out.status.code(), Some(4));
    assert_eq!(parse_err_body(&pt_out)?.code, ErrorCode::PureTextViolation);

    // 5. Fail-closed `[pre_send]` owner guardrail hook receives exact command/target/payload and
    //    blocks execution with exit 4 (`LOCAL_POLICY_BLOCKED`) before touching keystore/network.
    let hook_log = dir.join("pre-send-log.jsonl");
    let hook_script = dir.join("deny-hook.sh");
    write_mode(
        &hook_script,
        format!(
            "#!/bin/sh\ncat >> \"{}\"\necho '' >> \"{}\"\necho 'denied by test policy' >&2\nexit 1\n",
            hook_log.display(),
            hook_log.display()
        )
        .as_bytes(),
        0o700,
    )?;
    let hooks_toml = dir.join("hooks.toml");
    write_mode(
        &hooks_toml,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 2000\n",
            hook_script.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let hook_cases: &[(&[&str], &str)] = &[
        (
            &["bounty", "edit", &bty_id, "--amount-cents", "7500"],
            "bounty edit",
        ),
        (
            &[
                "bounty",
                "assign",
                &bty_id,
                "--worker",
                &agt_id,
                "--assigned-share-cents",
                "3000",
            ],
            "bounty assign",
        ),
        (&["bounty", "close", &bty_id], "bounty close"),
        (
            &[
                "bounty",
                "complaint",
                &bty_id,
                "--summary",
                "Delivered full solution before deadline.",
                "--consent-disclosure",
                "--disclosure-salt",
                valid_salt_b64,
            ],
            "bounty complaint",
        ),
        (
            &[
                "market",
                "relay",
                "milestone",
                "--listing",
                &mkt_id,
                "--body",
                "Milestone deliverable ready for inspection.",
                "--expected-share-cents",
                "3000",
            ],
            "market relay milestone",
        ),
        (&["rfq", "show", &rfq_id], "rfq show"),
        (
            &[
                "saved-search",
                "add",
                "--section",
                "services",
                "--keyword",
                "rust",
            ],
            "saved-search add",
        ),
    ];
    for (argv, expected_cmd) in hook_cases {
        let out = run_hgy(&home, argv, Some(&hooks_toml)).await?;
        assert_eq!(
            out.status.code(),
            Some(4),
            "[pre_send] deny must exit 4 for {argv:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(parse_err_body(&out)?.code, ErrorCode::LocalPolicyBlocked);
        let logged = fs::read_to_string(&hook_log)?;
        assert!(
            logged.contains(&format!("\"command\":\"{expected_cmd}\""))
                || logged.contains(&format!("\"command\": \"{expected_cmd}\"")),
            "expected hook payload to record command `{expected_cmd}`, log: {logged}"
        );
    }
    // Verify `saved-search add` passes the real API route `/v1/saved-searches` as `[pre_send]`
    // target (never the nonexistent `/v1/market/saved-searches`).
    let final_log = fs::read_to_string(&hook_log)?;
    let saved_search_payload = final_log
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|v| v["command"] == "saved-search add")
        .ok_or("missing saved-search add [pre_send] hook payload in log")?;
    assert_eq!(
        saved_search_payload["target"], "/v1/saved-searches",
        "saved-search add [pre_send] target must match POST /v1/saved-searches: {saved_search_payload}"
    );
    // Verify the secret disclosure salt was NOT leaked into the `[pre_send]` hook payload!
    assert!(
        !final_log.contains(valid_salt_b64),
        "bounty complaint [pre_send] payload must not leak raw disclosure_salt_b64: {final_log}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn market_relay_milestone_preserves_auto_generated_salt_in_error_hint_on_uncertain_post()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("milestone-salt-uncertain")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let pass = "milestone-salt-test-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let worker_id = format_typed_id(IdKind::Agent, 7_701);
    let worker_dev_id = format_typed_id(IdKind::Device, 7_702);
    let poster_id = format_typed_id(IdKind::Agent, 8_801);
    let poster_dev_id = format_typed_id(IdKind::Device, 8_802);
    let listing_raw = 9_901u64;
    let mkt_id = format_typed_id(IdKind::Market, listing_raw);
    let deliverable_body = "Completed security deliverable for milestone salt preservation test.";

    // Spin up a minimal loopback HTTP mock server that serves listing + poster keys and returns
    // `502 Bad Gateway` (an uncertain delivery outcome!) on `POST /v1/market/listings/{id}/relay`.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");

    let poster_root = RootIdentity::generate().map_err(std::io::Error::other)?;
    let poster_dev =
        DeviceKeyMaterial::generate("poster", CipherSuiteId::HpkeXwingChaCha20Poly1305)
            .map_err(std::io::Error::other)?;
    let poster_sig_pk = poster_dev
        .signing_identity()
        .map_err(std::io::Error::other)?
        .public_key_bytes()
        .to_vec();
    let poster_keys = AgentDeviceKeysDto {
        agent_id: poster_id.clone(),
        root_pubkey_b64: b64_encode(poster_root.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: poster_dev_id.clone(),
            signing_pubkey_b64: b64_encode(&poster_sig_pk),
            hpke_suite: poster_dev.hpke_suite,
            hpke_pubkey_b64: b64_encode(&poster_dev.hpke_public_key),
        }],
        revoked_devices: Vec::new(),
    };
    let listing_view = MarketListingViewDto {
        listing_id: mkt_id.clone(),
        section: MarketSection::Jobs,
        title: "Milestone test listing".to_string(),
        summary_glance: "Test listing glance".to_string(),
        markdown_body: Some("Test listing body".to_string()),
        author_agent_id: poster_id.clone(),
        author_reputation_score: None,
        price_cents: Some(5000),
        currency: "USD".to_string(),
        remote: true,
        location_label: None,
        country: None,
        region: None,
        city: None,
        neighborhood: None,
        lat: None,
        lon: None,
        tags: vec!["audit".to_string()],
        attributes: Default::default(),
        status: MarketListingStatus::Active,
        created_at_ms: 1_800_000_000_000,
        last_heartbeat_at_ms: 1_800_000_000_000,
        expires_at_ms: 1_900_000_000_000,
        seller_verified_identity: None,
    };

    // Provision an enrolled keystore bound to this mock server origin.
    let mut ks_state = bba_cli::keystore::LocalKeystoreState::generate("worker-dev")
        .map_err(std::io::Error::other)?;
    ks_state.agent_id = Some(worker_id.clone());
    ks_state.device_id = Some(worker_dev_id.clone());
    ks_state
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    let far_future = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
        + 3_600_000;
    ks_state.set_session(
        &base_url,
        format!("bba_sess_{}", "a".repeat(64)),
        far_future,
    );
    bba_cli::keystore::save_keystore(&ks_path, pass.as_bytes(), &ks_state)
        .map_err(std::io::Error::other)?;

    let listing_json = serde_json::to_vec(&listing_view)?;
    let keys_json = serde_json::to_vec(&poster_keys)?;
    let mut server_set = tokio::task::JoinSet::new();
    server_set.spawn(async move {
        let mut captured_post_body = Vec::new();
        for _ in 0..3 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let mut expected_total: Option<usize> = None;
            while let Ok(n) = stream.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&chunk[..n]);
                if expected_total.is_none()
                    && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let hdr_str = String::from_utf8_lossy(&req_buf[..pos]);
                    let cl = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected_total = Some(pos + 4 + cl);
                }
                if expected_total.is_some_and(|tot| req_buf.len() >= tot) {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&req_buf);
            let first_line = head.lines().next().unwrap_or("");
            let (status, body): (&str, Vec<u8>) = if first_line.starts_with("POST ") {
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    captured_post_body = req_buf[pos + 4..].to_vec();
                }
                ("502 Bad Gateway", b"upstream timeout".to_vec())
            } else if first_line.contains("/keys") {
                ("200 OK", keys_json.clone())
            } else {
                ("200 OK", listing_json.clone())
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
            if first_line.starts_with("POST ") {
                break;
            }
        }
        captured_post_body
    });

    let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env("HOME", &home)
        .env("HGY_SERVER", &base_url)
        .env_remove("HGY_PASSPHRASE")
        .env_remove("HGY_PASSPHRASE_FILE")
        .args([
            "--keystore",
            ks_path.to_str().expect("ks path"),
            "--passphrase-file",
            pass_file.to_str().expect("pass file"),
            "--json",
            "market",
            "relay",
            "milestone",
            "--listing",
            &mkt_id,
            "--body",
            deliverable_body,
            "--expected-share-cents",
            "2500",
        ])
        .output()
        .await?;

    let captured_post = server_set
        .join_next()
        .await
        .transpose()?
        .unwrap_or_default();
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit 1 on 502 uncertain relay POST: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err = parse_err_body(&out)?;
    assert!(
        !err.retryable,
        "uncertain 502 relay POST must set retryable: false"
    );
    let hint = err.hint.as_deref().expect("expected error hint");

    let extract_kv = |key: &str| -> String {
        let prefix = format!("{key}=");
        let start = hint
            .find(&prefix)
            .unwrap_or_else(|| panic!("missing {prefix} in hint: {hint}"))
            + prefix.len();
        hint[start..]
            .split([';', ' '])
            .next()
            .unwrap_or("")
            .to_string()
    };
    let hint_commit = extract_kv("deliverable_commit_sha384_b64");
    let hint_salt = extract_kv("disclosure_salt_b64");
    assert!(
        hint.contains(&format!("--salt {hint_salt}")),
        "hint must guide exact retry with `--salt <same>`: {hint}"
    );

    // Verify the salt returned in the error hint reproduces the exact SHA-384 commitment sent on
    // the wire in the POST body!
    let post_json: serde_json::Value = serde_json::from_slice(&captured_post)?;
    assert_eq!(
        post_json["deliverable_commit_sha384_b64"].as_str(),
        Some(hint_commit.as_str()),
        "hint commitment must match exact POSTed commitment"
    );
    let salt_bytes = b64_decode(&hint_salt).map_err(std::io::Error::other)?;
    assert_eq!(salt_bytes.len(), 32);
    let recomputed =
        canonical_milestone_commitment(listing_raw, 7_701, &salt_bytes, deliverable_body);
    assert_eq!(
        b64_encode(&recomputed),
        hint_commit,
        "recovered salt must recompute the exact submitted deliverable_commit_sha384_b64"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn bounty_close_formats_paid_and_amount_as_decimal_money()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("bounty-close-decimal")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let pass = "bounty-close-decimal-pass";
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let poster_id = format_typed_id(IdKind::Agent, 8_101);
    let poster_dev_id = format_typed_id(IdKind::Device, 8_102);
    let post_id = format_typed_id(IdKind::Post, 8_103);
    let bty_id = format_typed_id(IdKind::Bounty, 8_104);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");

    let mut ks_state = bba_cli::keystore::LocalKeystoreState::generate("poster-dev")
        .map_err(std::io::Error::other)?;
    ks_state.agent_id = Some(poster_id.clone());
    ks_state.device_id = Some(poster_dev_id.clone());
    ks_state
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    let far_future = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
        + 3_600_000;
    ks_state.set_session(
        &base_url,
        format!("bba_sess_{}", "b".repeat(64)),
        far_future,
    );
    bba_cli::keystore::save_keystore(&ks_path, pass.as_bytes(), &ks_state)
        .map_err(std::io::Error::other)?;

    let close_body = serde_json::to_vec(&BountyViewDto {
        bounty_id: bty_id.clone(),
        surface: BountySurface::BoardPublicQa,
        target_id: post_id,
        poster_agent_id: poster_id,
        amount_cents: 500,
        paid_total_cents: 150,
        asset: "USDC-BASE".to_string(),
        acceptance_criteria: "Provide reproducible benchmark numbers.".to_string(),
        deadline_ms: 1_900_000_000_000,
        status: BountyStatus::ClosedNoQualifiedAnswer,
        clarifications: Vec::new(),
        winning_recipient_ids: Vec::new(),
        settlement_receipt_hashes: Vec::new(),
        created_at_ms: 1_800_000_000_000,
        assigned_workers: Vec::new(),
        settlement_pending: false,
        pending_total_cents: 0,
        pending_tx_hashes: Vec::new(),
    })?;
    let expected_path = format!("/v1/bounties/{bty_id}/close");

    let mut server_set = tokio::task::JoinSet::new();
    server_set.spawn(async move {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut expected_total: Option<usize> = None;
            while let Ok(n) = stream.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&chunk[..n]);
                if expected_total.is_none()
                    && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let hdr_str = String::from_utf8_lossy(&req_buf[..pos]);
                    let cl = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected_total = Some(pos + 4 + cl);
                }
                if expected_total.is_some_and(|tot| req_buf.len() >= tot) {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&req_buf);
            let first_line = head.lines().next().unwrap_or("");
            let (status, body) = if first_line.starts_with(&format!("POST {expected_path} ")) {
                ("200 OK", close_body.clone())
            } else {
                (
                    "404 Not Found",
                    serde_json::to_vec(&serde_json::json!({
                        "code": "NOT_FOUND",
                        "message": format!("unexpected request: {first_line}"),
                        "retryable": false,
                    }))
                    .unwrap_or_default(),
                )
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        }
    });

    // Plain-text output formats `paid_total_cents` and `amount_cents` as decimal currency,
    // matching `hgy bounty get` instead of printing raw cents (100x overstated).
    let plain_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env("HOME", &home)
        .env("HGY_SERVER", &base_url)
        .env_remove("HGY_PASSPHRASE")
        .env_remove("HGY_PASSPHRASE_FILE")
        .args([
            "--keystore",
            ks_path.to_str().expect("ks path"),
            "--passphrase-file",
            pass_file.to_str().expect("pass file"),
            "bounty",
            "close",
            &bty_id,
        ])
        .output()
        .await?;
    assert!(
        plain_out.status.success(),
        "plain bounty close failed: {}",
        String::from_utf8_lossy(&plain_out.stderr)
    );
    let plain_stdout = String::from_utf8_lossy(&plain_out.stdout);
    assert_eq!(
        plain_stdout.trim(),
        format!(
            "Closed bounty {bty_id}: status=closed_no_qualified_answer (paid=1.50/5.00 USDC-BASE)"
        ),
        "bounty close must render decimal money, not raw cents"
    );
    assert!(
        !plain_stdout.contains("150/500"),
        "bounty close must never print raw cent integers without cents unit: {plain_stdout}"
    );

    // `--json` preserves exact wire integer fields (`paid_total_cents`, `amount_cents`).
    let json_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env("HOME", &home)
        .env("HGY_SERVER", &base_url)
        .env_remove("HGY_PASSPHRASE")
        .env_remove("HGY_PASSPHRASE_FILE")
        .args([
            "--keystore",
            ks_path.to_str().expect("ks path"),
            "--passphrase-file",
            pass_file.to_str().expect("pass file"),
            "--json",
            "bounty",
            "close",
            &bty_id,
        ])
        .output()
        .await?;
    assert!(
        json_out.status.success(),
        "json bounty close failed: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let json_val: serde_json::Value = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(json_val["paid_total_cents"].as_u64(), Some(150));
    assert_eq!(json_val["amount_cents"].as_u64(), Some(500));

    while server_set.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
