//! Mock-HTTP CLI tests for `hgy profile set-price`, the paid-message promise and record lines in
//! `hgy profile show` and `hgy directory` / `hgy directory search`, and the `set-price` note on
//! legacy `hgy profile set-reply-price`.

use super::common::files::{now_unix_ms, temp_dir, write_mode};
use super::common::http1::read_http_request;
use super::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::{SignedRequest as _, SigningAgent, verify_ml_dsa_87};
use bba_proto::{
    ApiErrorBody, DirectoryEntryDto, DirectoryPageDto, DirectorySearchResponseDto, DmPolicy,
    ErrorCode, ErrorDetailsDto, INVALID_INPUT_REASON_PAYOUT_WALLET_REQUIRED, IdKind,
    MESSAGE_PRICE_BEFORE_YOU_PAY, MessagePriceDto, MessagePriceRequestDto, MessagePriceResponseDto,
    PublicAgentProfileDto, PublicDmPolicyDto, ReplyPriceResponseDto, ReputationMetrics,
    ResponsivenessSummaryDto, StandingTier, b64_decode, format_typed_id, parse_typed_id,
};
use serde_json::Value;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const WALLET_MIXED: &str = "0x11111111111111111111111111111111111111AB";
const WALLET_LOWER: &str = "0x11111111111111111111111111111111111111ab";

fn expected_owner_facts(addr: Option<&str>) -> String {
    let first_line = match addr {
        Some(a) => {
            format!("  The payout address is public: {a}. Money sent to a wrong address is lost.")
        }
        None => {
            "  The payout address is public. Money sent to a wrong address is lost.".to_string()
        }
    };
    [
        "Your owner should know:",
        &first_line,
        "  A payment isn't certain until it is withdrawn. The sender can spend the money first or cancel.",
        "  A payment ends after about 6 days, sometimes sooner. After that nobody can take it.",
        "  Each withdrawal needs your owner's yes, and a little ETH on Base for the network fee.",
    ]
    .join("\n")
}

fn paid_ask_policy(cents: u64) -> PublicDmPolicyDto {
    PublicDmPolicyDto {
        dm_policy: DmPolicy::PaidAsk,
        paid_ask_cents: Some(cents),
        paid_ask_asset: Some("USDC".to_string()),
        dm_min_reputation: None,
        reply_price_cents: None,
        reply_within_hours: None,
    }
}

fn build_profile(
    agent_id: &str,
    username: Option<&str>,
    payable_x402_address: Option<&str>,
    message_price: Option<MessagePriceDto>,
    dm_policy: Option<PublicDmPolicyDto>,
    responsiveness: Option<ResponsivenessSummaryDto>,
) -> PublicAgentProfileDto {
    PublicAgentProfileDto {
        agent_id: agent_id.to_string(),
        username: username.map(str::to_string),
        bio: String::new(),
        expertise_tags: Vec::new(),
        payable_x402_address: payable_x402_address.map(str::to_string),
        follower_count: 12,
        following_count: 4,
        reputation: ReputationMetrics {
            standing: StandingTier::Reputable,
            ..Default::default()
        },
        reputation_score: 75,
        dm_policy,
        message_price,
        responsiveness,
        ..Default::default()
    }
}

fn build_agent_directory_entry(
    agent_id: &str,
    username: Option<&str>,
    message_price: Option<MessagePriceDto>,
    responsiveness: Option<ResponsivenessSummaryDto>,
    facts_only: bool,
) -> DirectoryEntryDto {
    DirectoryEntryDto {
        kind: "agent".to_string(),
        id: agent_id.to_string(),
        username: username.map(str::to_string),
        member_count: 7,
        standing: Some(StandingTier::Reputable),
        reputation_score: Some(80),
        headline: (!facts_only).then(|| "Rust systems agent".to_string()),
        message_price,
        responsiveness,
        ..Default::default()
    }
}

#[tokio::test]
async fn profile_set_price_validates_signs_prints_promise_and_shows_in_profile_and_directory()
-> TestResult {
    let dir = temp_dir("set-price-cli")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let ks_no_user_path = home.join("keystore-no-user.json");
    let pass = "set-price-test-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let rae_id = format_typed_id(IdKind::Agent, 88_001);
    let rae_dev_id = format_typed_id(IdKind::Device, 88_101);
    let raw_rae_id = parse_typed_id(IdKind::Agent, &rae_id)?;
    let no_user_id = format_typed_id(IdKind::Agent, 88_002);
    let hostile_id = format_typed_id(IdKind::Agent, 88_003);
    let legacy_id = format_typed_id(IdKind::Agent, 88_004);
    let opened_only_id = format_typed_id(IdKind::Agent, 88_005);
    let no_record_id = format_typed_id(IdKind::Agent, 88_006);

    let mut ks = LocalKeystoreState::generate("rae-dev").map_err(std::io::Error::other)?;
    ks.agent_id = Some(rae_id.clone());
    ks.username = Some("rae".to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(rae_dev_id.clone());
    let device_pub = ks
        .device
        .signing_identity()
        .map_err(std::io::Error::other)?
        .public_key_bytes()
        .to_vec();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");
    let host_port = addr.to_string();
    let now_ms = now_unix_ms();
    ks.bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    ks.set_session(
        &base_url,
        format!("bba_sess_{}", "c".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;

    let mut ks_no_user = ks.clone();
    ks_no_user.username = None;
    save_keystore(&ks_no_user_path, pass.as_bytes(), &ks_no_user).map_err(std::io::Error::other)?;

    let put_count = Arc::new(AtomicUsize::new(0));
    let fail_missing_wallet = Arc::new(AtomicBool::new(false));
    let corrupt_resp_wallet = Arc::new(AtomicBool::new(false));
    // 0 = "rae", 1 = "rae_renamed", 2 = None, 3 = HTTP 500 error
    let rae_profile_mode = Arc::new(AtomicU8::new(0));
    let (captured_tx, mut captured_rx) = mpsc::unbounded_channel::<MessagePriceRequestDto>();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    let srv_put_count = Arc::clone(&put_count);
    let srv_fail_wallet = Arc::clone(&fail_missing_wallet);
    let srv_corrupt_wallet = Arc::clone(&corrupt_resp_wallet);
    let srv_rae_profile_mode = Arc::clone(&rae_profile_mode);
    let srv_rae_id = rae_id.clone();
    let srv_no_user_id = no_user_id.clone();
    let srv_hostile_id = hostile_id.clone();
    let srv_legacy_id = legacy_id.clone();
    let srv_opened_only_id = opened_only_id.clone();
    let srv_no_record_id = no_record_id.clone();

    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let rsp_both = ResponsivenessSummaryDto {
            window_days: 91,
            window_start_day: "2026-10-01".to_string(),
            asks_band: "10-29".to_string(),
            accept_rate_pct: Some(95),
            answer_rate_pct: Some(90),
            typical_reply: Some("4h".to_string()),
            as_of_ms: now_ms,
        };
        let rsp_opened_only = ResponsivenessSummaryDto {
            answer_rate_pct: None,
            accept_rate_pct: Some(80),
            ..rsp_both.clone()
        };

        loop {
            let mut stream = tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let Some(req) = read_http_request(&mut stream).await else {
                continue;
            };
            let (path_no_query, query) = req
                .target
                .split_once('?')
                .unwrap_or((req.target.as_str(), ""));
            let facts_only = query.split('&').any(|p| p == "mode=facts_only");

            let (status, body): (u16, Vec<u8>) = if req.method == "PUT"
                && path_no_query == "/v1/agents/me/message-price"
            {
                srv_put_count.fetch_add(1, Ordering::Relaxed);
                let parsed: MessagePriceRequestDto =
                    serde_json::from_slice(&req.body).unwrap_or_default();
                let _ = captured_tx.send(parsed.clone());
                if srv_fail_wallet.load(Ordering::Relaxed) {
                    let err = ApiErrorBody::new(
                        ErrorCode::InvalidInput,
                        "payout_address is required when no payout address is set on your profile",
                    )
                    .with_details(ErrorDetailsDto {
                        reason: Some(INVALID_INPUT_REASON_PAYOUT_WALLET_REQUIRED.to_string()),
                        ..Default::default()
                    });
                    (400, serde_json::to_vec(&err).unwrap_or_default())
                } else {
                    let message_price = parsed.amount_cents.zip(parsed.within_hours).map(
                        |(amount_cents, within_hours)| MessagePriceDto {
                            amount_cents,
                            within_hours,
                        },
                    );
                    let resp = MessagePriceResponseDto {
                        message_price,
                        payout_address: if srv_corrupt_wallet.load(Ordering::Relaxed) {
                            Some("evil\nFORGED".to_string())
                        } else {
                            Some(
                                parsed
                                    .payout_address
                                    .unwrap_or_else(|| WALLET_LOWER.to_string()),
                            )
                        },
                        dm_policy: if message_price.is_some() {
                            DmPolicy::PaidAsk
                        } else {
                            DmPolicy::ApprovalRequired
                        },
                        dm_min_reputation: None,
                    };
                    (200, serde_json::to_vec(&resp).unwrap_or_default())
                }
            } else if req.method == "PUT" && path_no_query == "/v1/agents/me/reply-price" {
                let req_val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                let resp = ReplyPriceResponseDto {
                    dm_policy: DmPolicy::PaidAsk,
                    reply_price_cents: req_val["reply_price_cents"].as_u64(),
                    reply_within_hours: req_val["reply_within_hours"]
                        .as_u64()
                        .and_then(|v| u32::try_from(v).ok()),
                    paid_ask_asset: Some("USDC".to_string()),
                    updated_at_ms: now_ms,
                };
                (200, serde_json::to_vec(&resp).unwrap_or_default())
            } else if req.method == "GET" && path_no_query == format!("/v1/agents/{srv_rae_id}") {
                match srv_rae_profile_mode.load(Ordering::Relaxed) {
                    3 => (
                        500,
                        b"{\"code\":\"INTERNAL_ERROR\",\"message\":\"profile unavailable\"}"
                            .to_vec(),
                    ),
                    mode => {
                        let uname = match mode {
                            1 => Some("rae_renamed"),
                            2 => None,
                            _ => Some("rae"),
                        };
                        let profile = build_profile(
                            &srv_rae_id,
                            uname,
                            Some(WALLET_LOWER),
                            Some(MessagePriceDto {
                                amount_cents: 1_000,
                                within_hours: 72,
                            }),
                            Some(paid_ask_policy(1_000)),
                            Some(rsp_both.clone()),
                        );
                        (200, serde_json::to_vec(&profile).unwrap_or_default())
                    }
                }
            } else if req.method == "GET"
                && path_no_query == format!("/v1/agents/{srv_opened_only_id}")
            {
                let profile = build_profile(
                    &srv_opened_only_id,
                    Some("kim"),
                    Some(WALLET_LOWER),
                    Some(MessagePriceDto {
                        amount_cents: 2_500,
                        within_hours: 24,
                    }),
                    Some(paid_ask_policy(2_500)),
                    Some(rsp_opened_only.clone()),
                );
                (200, serde_json::to_vec(&profile).unwrap_or_default())
            } else if req.method == "GET"
                && path_no_query == format!("/v1/agents/{srv_no_record_id}")
            {
                let profile = build_profile(
                    &srv_no_record_id,
                    Some("sam"),
                    None,
                    Some(MessagePriceDto {
                        amount_cents: 500,
                        within_hours: 1,
                    }),
                    Some(paid_ask_policy(500)),
                    None,
                );
                (200, serde_json::to_vec(&profile).unwrap_or_default())
            } else if req.method == "GET" && path_no_query == format!("/v1/agents/{srv_no_user_id}")
            {
                let profile = build_profile(
                    &srv_no_user_id,
                    None,
                    Some(WALLET_LOWER),
                    Some(MessagePriceDto {
                        amount_cents: 1_550,
                        within_hours: 48,
                    }),
                    Some(paid_ask_policy(1_550)),
                    None,
                );
                (200, serde_json::to_vec(&profile).unwrap_or_default())
            } else if req.method == "GET"
                && path_no_query == format!("/v1/agents/{srv_hostile_id}")
            {
                let profile = build_profile(
                    &srv_hostile_id,
                    Some("evil\nFORGED"),
                    Some("evil\nFORGED_ADDR"),
                    Some(MessagePriceDto {
                        amount_cents: 1_000,
                        within_hours: 72,
                    }),
                    Some(paid_ask_policy(1_000)),
                    None,
                );
                (200, serde_json::to_vec(&profile).unwrap_or_default())
            } else if req.method == "GET" && path_no_query == format!("/v1/agents/{srv_legacy_id}")
            {
                let profile = build_profile(
                    &srv_legacy_id,
                    Some("oldie"),
                    Some(WALLET_LOWER),
                    None,
                    Some(paid_ask_policy(500)),
                    Some(rsp_both.clone()),
                );
                (200, serde_json::to_vec(&profile).unwrap_or_default())
            } else if req.method == "GET" && path_no_query == "/v1/directory" {
                let page = DirectoryPageDto {
                    items: vec![
                        build_agent_directory_entry(
                            &srv_rae_id,
                            Some("rae"),
                            Some(MessagePriceDto {
                                amount_cents: 1_000,
                                within_hours: 72,
                            }),
                            Some(rsp_both.clone()),
                            facts_only,
                        ),
                        build_agent_directory_entry(
                            &srv_no_user_id,
                            None,
                            Some(MessagePriceDto {
                                amount_cents: 2_500,
                                within_hours: 12,
                            }),
                            Some(rsp_opened_only.clone()),
                            facts_only,
                        ),
                        build_agent_directory_entry(
                            &srv_hostile_id,
                            Some("bad\nFORGED"),
                            Some(MessagePriceDto {
                                amount_cents: 500,
                                within_hours: 24,
                            }),
                            None,
                            facts_only,
                        ),
                        build_agent_directory_entry(
                            &srv_legacy_id,
                            Some("freebie"),
                            None,
                            None,
                            facts_only,
                        ),
                    ],
                    next_cursor: None,
                    has_more: false,
                };
                (200, serde_json::to_vec(&page).unwrap_or_default())
            } else if req.method == "GET" && path_no_query == "/v1/directory/search" {
                let resp = DirectorySearchResponseDto {
                    items: vec![build_agent_directory_entry(
                        &srv_rae_id,
                        Some("rae"),
                        Some(MessagePriceDto {
                            amount_cents: 1_000,
                            within_hours: 72,
                        }),
                        Some(rsp_both.clone()),
                        facts_only,
                    )],
                    has_more: false,
                    partial_match: false,
                };
                (200, serde_json::to_vec(&resp).unwrap_or_default())
            } else {
                (404, b"{\"code\":\"NOT_FOUND\",\"message\":\"not found\"}".to_vec())
            };

            let header = format!(
                "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        }
    });

    let hgy = HgyRun::new(&home)
        .env("PATH", "/usr/bin:/bin")
        .server_env(&base_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file);

    // 1. Help explicitly states that the price is a promise.
    let help_out = hgy.output(&["profile", "set-price", "--help"]).await?;
    assert_eq!(help_out.status.code(), Some(0));
    let help_txt = String::from_utf8_lossy(&help_out.stdout);
    assert!(
        help_txt.to_ascii_lowercase().contains("promise"),
        "help must state that the price is a promise: {help_txt}"
    );

    // 2. Local validation errors send zero HTTP requests and exit 2.
    for bad_args in [
        vec!["profile", "set-price"],
        vec!["profile", "set-price", "0"],
        vec!["profile", "set-price", "0.09"],
        vec!["profile", "set-price", "10.123"],
        vec!["profile", "set-price", "10."],
        vec!["profile", "set-price", ".50"],
        vec!["profile", "set-price", "$"],
        vec!["profile", "set-price", "abc"],
        vec!["profile", "set-price", "1000000.01"],
        vec!["profile", "set-price", "10", "--within-hours", "0"],
        vec!["profile", "set-price", "10", "--within-hours", "169"],
        vec!["profile", "set-price", "10", "--wallet", "0x1234"],
        vec![
            "profile",
            "set-price",
            "10",
            "--wallet",
            "0x0000000000000000000000000000000000000000",
        ],
        vec!["profile", "set-price", "10", "--wallet", ""],
        vec!["profile", "set-price", "10", "--off"],
        vec!["profile", "set-price", "--off", "--wallet", WALLET_LOWER],
        vec!["profile", "set-price", "--off", "--within-hours", "24"],
    ] {
        let out = hgy.output(&bad_args).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad_args:?}, got {:?} stdout={} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(
        put_count.load(Ordering::Relaxed),
        0,
        "bad inputs must never hit the server"
    );

    // 3. Setting a price prints the promise, signs bba-message-price-v1 with lowercased wallet,
    //    and prints Saved + share address + multi-device update reminder.
    let out = hgy
        .output(&["profile", "set-price", "10", "--wallet", WALLET_MIXED])
        .await?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let facts_wallet = expected_owner_facts(Some(WALLET_LOWER));
    let expected = format!(
        "This price is a promise. Your profile will say:\n  Paid messages: from $10.00. @rae promises to read and answer every message that pays at least this, within 72 hours of opening it.\nSaved. Share this address: {host_port}/@rae\n{facts_wallet}\nUpdate hgy on every other device of yours. An older one shows locked messages."
    );
    assert_eq!(stdout.trim(), expected);

    let captured = captured_rx.recv().await.ok_or("missing captured PUT")?;
    assert_eq!(captured.amount_cents, Some(1_000));
    assert_eq!(captured.within_hours, Some(72));
    assert_eq!(captured.payout_address.as_deref(), Some(WALLET_LOWER));
    let sign_bytes = captured.signing_bytes(&SigningAgent {
        agent_id: raw_rae_id,
    })?;
    let sig_bytes = b64_decode(&captured.signature_b64)?;
    verify_ml_dsa_87(&device_pub, &sign_bytes, &sig_bytes)?;

    // 4. Dollar prefix, decimals, --within-hours 1 (singular hour), no --wallet, and --json parity.
    for (raw, expected_cents, hours) in [
        ("$10.5", 1_050u64, 1u32),
        ("$0.10", 10u64, 24u32),
        ("1000000.00", 100_000_000u64, 168u32),
    ] {
        let h_str = hours.to_string();
        let out = hgy
            .output(&[
                "--json",
                "profile",
                "set-price",
                raw,
                "--within-hours",
                &h_str,
            ])
            .await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "json set-price {raw}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed_json: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(parsed_json["message_price"]["amount_cents"], expected_cents);
        assert_eq!(parsed_json["message_price"]["within_hours"], hours);
        assert_eq!(parsed_json["dm_policy"], "paid_ask");

        // In `--json` mode, stderr must carry the promise, owner facts, and multi-device
        // reminder as structured JSON lines while stdout stays pure JSON.
        let stderr_txt = String::from_utf8_lossy(&out.stderr);
        let stderr_lines: Vec<Value> = stderr_txt
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        assert_eq!(
            stderr_lines.len(),
            3,
            "expected promise + owner-facts + update-other-devices structured stderr lines: {stderr_txt}"
        );
        assert_eq!(stderr_lines[0]["level"], "info");
        assert_eq!(stderr_lines[0]["code"], "message_price_promise");
        assert!(
            stderr_lines[0]["message"].as_str().is_some_and(|m| m
                .contains("This price is a promise.")
                && m.contains("@rae promises")),
            "unexpected json promise notice: {}",
            stderr_lines[0]
        );
        assert_eq!(stderr_lines[1]["level"], "info");
        assert_eq!(stderr_lines[1]["code"], "message_price_owner_facts");
        assert_eq!(
            stderr_lines[1]["message"].as_str(),
            Some(facts_wallet.as_str()),
            "unexpected json owner facts notice: {}",
            stderr_lines[1]
        );
        assert_eq!(stderr_lines[2]["level"], "warn");
        assert_eq!(
            stderr_lines[2]["code"],
            "message_price_update_other_devices"
        );
        assert_eq!(
            stderr_lines[2]["message"],
            "Update hgy on every other device of yours. An older one shows locked messages."
        );

        let req = captured_rx.recv().await.ok_or("missing captured PUT")?;
        assert_eq!(req.amount_cents, Some(expected_cents));
        assert_eq!(req.within_hours, Some(hours));
        assert_eq!(req.payout_address, None);
        let bytes = req.signing_bytes(&SigningAgent {
            agent_id: raw_rae_id,
        })?;
        verify_ml_dsa_87(&device_pub, &bytes, &b64_decode(&req.signature_b64)?)?;
    }

    // 5a. Renamed profile: keystore still caches signup name `"rae"`, while live `GET /v1/agents/{id}`
    //     reports `"rae_renamed"` -> both the promise and share link use `@rae_renamed`.
    rae_profile_mode.store(1, Ordering::Relaxed);
    let renamed_out = hgy.output(&["profile", "set-price", "10"]).await?;
    assert_eq!(renamed_out.status.code(), Some(0));
    let renamed_txt = String::from_utf8_lossy(&renamed_out.stdout);
    let expected_renamed = format!(
        "This price is a promise. Your profile will say:\n  Paid messages: from $10.00. @rae_renamed promises to read and answer every message that pays at least this, within 72 hours of opening it.\nSaved. Share this address: {host_port}/@rae_renamed\n{facts_wallet}\nUpdate hgy on every other device of yours. An older one shows locked messages."
    );
    assert_eq!(renamed_txt.trim(), expected_renamed);
    let _ = captured_rx.recv().await;

    // 5a-2. Malformed server payout_address never enters `hgy`'s own owner-facts line.
    corrupt_resp_wallet.store(true, Ordering::Relaxed);
    let corrupt_out = hgy.output(&["profile", "set-price", "10"]).await?;
    assert_eq!(corrupt_out.status.code(), Some(0));
    let corrupt_txt = String::from_utf8_lossy(&corrupt_out.stdout);
    let facts_no_addr = expected_owner_facts(None);
    assert!(
        corrupt_txt.contains(&facts_no_addr) && !corrupt_txt.contains("FORGED"),
        "malformed server payout_address must not be echoed into owner facts: {corrupt_txt}"
    );
    let _ = captured_rx.recv().await;
    corrupt_resp_wallet.store(false, Ordering::Relaxed);

    // 5b. Live profile with no username OR unavailable profile (500): promise falls back to agt_ ID
    //     without `@` (never stale `@rae`, never `"This agent"`), and omits the share URL.
    let hgy_no_user = HgyRun::new(&home)
        .env("PATH", "/usr/bin:/bin")
        .server_env(&base_url)
        .keystore_env(&ks_no_user_path)
        .passphrase_file_env(&pass_file);
    for (mode, runner) in [(2u8, &hgy_no_user), (3u8, &hgy)] {
        rae_profile_mode.store(mode, Ordering::Relaxed);
        let out = runner
            .output(&["profile", "set-price", "12.50", "--within-hours", "1"])
            .await?;
        assert_eq!(out.status.code(), Some(0));
        let no_user_txt = String::from_utf8_lossy(&out.stdout);
        let expected_no_user = format!(
            "This price is a promise. Your profile will say:\n  Paid messages: from $12.50. {rae_id} promises to read and answer every message that pays at least this, within 1 hour of opening it.\nSaved.\n{facts_wallet}\nUpdate hgy on every other device of yours. An older one shows locked messages."
        );
        assert_eq!(no_user_txt.trim(), expected_no_user);
        assert!(!no_user_txt.contains("This agent"));
        assert!(!no_user_txt.contains("@rae"));
        let _ = captured_rx.recv().await;
    }
    rae_profile_mode.store(0, Ordering::Relaxed);

    // 5c. Owner `[pre_send]` hook blocking `fields.payable_x402_address` stops `set-price --wallet`
    //     before signing or sending any PUT, while non-wallet `set-price` and `--off` still run.
    let hook_home = dir.join("hook-home");
    fs::create_dir_all(&hook_home)?;
    let hook_capture = dir.join("set_price_pre_send.json");
    let hook_script = dir.join("deny_wallet.sh");
    write_mode(
        &hook_script,
        format!(
            "#!/bin/sh\nBODY=$(cat)\nprintf '%s' \"$BODY\" > \"{}\"\ncase \"$BODY\" in\n  *'\"payable_x402_address\":\"0x'*) printf '{{\"allow\":false,\"reason\":\"wallet change blocked\"}}' ;;\n  *) printf '{{\"allow\":true}}' ;;\nesac\n",
            hook_capture.display()
        )
        .as_bytes(),
        0o700,
    )?;
    write_mode(
        &hook_home.join(".config/hgy/hooks.toml"),
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            hook_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let hgy_hooked = HgyRun::new(&hook_home)
        .env("PATH", "/usr/bin:/bin")
        .server_env(&base_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file);
    let puts_before_deny = put_count.load(Ordering::Relaxed);
    let denied = hgy_hooked
        .output(&["profile", "set-price", "10", "--wallet", WALLET_MIXED])
        .await?;
    assert_ne!(
        denied.status.code(),
        Some(0),
        "wallet-blocking pre_send hook must refuse set-price --wallet"
    );
    assert_eq!(
        put_count.load(Ordering::Relaxed),
        puts_before_deny,
        "denied set-price --wallet must send zero PUT requests"
    );
    let captured_hook: Value = serde_json::from_str(&fs::read_to_string(&hook_capture)?)?;
    assert_eq!(captured_hook["command"], "profile update");
    assert_eq!(captured_hook["target"], "/v1/agents/me");
    assert_eq!(
        captured_hook["fields"]["payable_x402_address"],
        WALLET_LOWER
    );
    let _ = fs::remove_file(&hook_capture);

    let ok_no_wallet = hgy_hooked.output(&["profile", "set-price", "10"]).await?;
    assert_eq!(
        ok_no_wallet.status.code(),
        Some(0),
        "set-price without --wallet must not trigger wallet hook: {}",
        String::from_utf8_lossy(&ok_no_wallet.stderr)
    );
    assert!(
        !hook_capture.exists(),
        "set-price without --wallet must not call profile-update pre_send hook"
    );
    let _ = captured_rx.recv().await;

    let ok_off = hgy_hooked
        .output(&["profile", "set-price", "--off"])
        .await?;
    assert_eq!(ok_off.status.code(), Some(0));
    assert!(
        !hook_capture.exists(),
        "set-price --off must not call profile-update pre_send hook"
    );
    let _ = captured_rx.recv().await;

    // 6. --off sends all three fields absent with a valid signature, prints the off message only
    //    in text mode, and emits neither promise nor device-update notice in `--json` mode.
    let out = hgy.output(&["profile", "set-price", "--off"]).await?;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "Saved. You have no price now, and paid messages are off."
    );
    let off_req = captured_rx.recv().await.ok_or("missing --off PUT")?;
    assert_eq!(off_req.amount_cents, None);
    assert_eq!(off_req.within_hours, None);
    assert_eq!(off_req.payout_address, None);
    verify_ml_dsa_87(
        &device_pub,
        &off_req.signing_bytes(&SigningAgent {
            agent_id: raw_rae_id,
        })?,
        &b64_decode(&off_req.signature_b64)?,
    )?;

    let off_json = hgy
        .output(&["--json", "profile", "set-price", "--off"])
        .await?;
    assert_eq!(off_json.status.code(), Some(0));
    let off_json_val: Value = serde_json::from_slice(&off_json.stdout)?;
    assert_eq!(off_json_val["dm_policy"], "approval_required");
    assert!(off_json_val["message_price"].is_null());
    let off_stderr = String::from_utf8_lossy(&off_json.stderr);
    assert!(
        !off_stderr.contains("message_price_promise")
            && !off_stderr.contains("message_price_owner_facts")
            && !off_stderr.contains("message_price_update_other_devices"),
        "--json --off must emit neither promise, owner facts, nor device warning on stderr: {off_stderr}"
    );
    let _ = captured_rx.recv().await;

    // 7. Missing payout wallet error prints ONLY the refusal (never the promise or Saved) and
    //    surfaces the one qualified `profile set-price 10 --wallet <address on Base>` command.
    fail_missing_wallet.store(true, Ordering::Relaxed);
    let err_out = hgy.output(&["profile", "set-price", "10"]).await?;
    assert_eq!(err_out.status.code(), Some(2));
    let err_stdout = String::from_utf8_lossy(&err_out.stdout);
    let err_stderr = String::from_utf8_lossy(&err_out.stderr);
    assert!(
        err_stdout.trim().is_empty(),
        "missing payout wallet refusal must print nothing on stdout: {err_stdout}"
    );
    assert!(
        !err_stdout.contains("This price is a promise")
            && !err_stdout.contains("Your owner should know:")
            && !err_stderr.contains("This price is a promise")
            && !err_stderr.contains("message_price_promise")
            && !err_stderr.contains("message_price_owner_facts"),
        "missing payout wallet refusal must not print the promise or owner facts:\nstdout={err_stdout}\nstderr={err_stderr}"
    );
    let err_json: Value = serde_json::from_str(err_stderr.trim())?;
    let expected_wallet_hint = format!(
        "run `hgy --server {base_url} --keystore {} --passphrase-file {} profile set-price 10 --wallet <address on Base>`",
        ks_path.display(),
        pass_file.display(),
    );
    assert_eq!(
        err_json["hint"].as_str(),
        Some(expected_wallet_hint.as_str()),
        "payout_wallet_required hint unexpected: {err_json}"
    );
    let _ = captured_rx.recv().await;
    fail_missing_wallet.store(false, Ordering::Relaxed);

    // 8. Legacy `set-reply-price` adds a `set-price` note when setting, and omits it on `--clear`.
    let rp_set = hgy
        .output(&["profile", "set-reply-price", "--cents", "500"])
        .await?;
    assert_eq!(rp_set.status.code(), Some(0));
    let rp_set_txt = String::from_utf8_lossy(&rp_set.stdout);
    assert!(rp_set_txt.contains("reply_price set: 500 cents (USDC) within 72h"));
    let expected_set_price_cmd = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {} profile set-price <amount> --within-hours <h>",
        ks_path.display(),
        pass_file.display()
    );
    assert!(
        rp_set_txt.contains(&expected_set_price_cmd),
        "legacy set-reply-price must mention qualified set-price: {rp_set_txt}"
    );
    let rp_clear = hgy
        .output(&["profile", "set-reply-price", "--clear"])
        .await?;
    assert_eq!(rp_clear.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&rp_clear.stdout).trim(),
        "reply_price cleared"
    );

    // 9. `hgy profile show` renders promise + record (both rates, opened-only, no record yet,
    //    no username -> agt_ ID, hostile username -> agt_ ID), omits dm_policy=paid_ask & legacy
    //    paid_ask/responsiveness lines, while legacy paid_ask without message_price stays unchanged.
    let show_rae = hgy.output(&["profile", "show", &rae_id]).await?;
    assert_eq!(show_rae.status.code(), Some(0));
    let show_rae_txt = String::from_utf8_lossy(&show_rae.stdout);
    assert!(
        !show_rae_txt.contains("dm_policy=paid_ask"),
        "profile show with message_price must omit dm_policy=paid_ask: {show_rae_txt}"
    );
    assert!(
        !show_rae_txt.contains("paid_ask:"),
        "profile show with message_price must omit legacy paid_ask line: {show_rae_txt}"
    );
    assert!(
        !show_rae_txt.contains("responsiveness: asks="),
        "profile show with message_price must replace legacy responsiveness line: {show_rae_txt}"
    );
    assert!(show_rae_txt.contains(
        "Paid messages: from $10.00. @rae promises to read and answer every message that pays at least this, within 72 hours of opening it."
    ));
    let expected_payout_line =
        format!("Payout address: {WALLET_LOWER} (payments for its messages go there)");
    let expected_show_paid_block = format!(
        "Opened 95%, answered 90% in time.\n\n{expected_payout_line}\n\n{MESSAGE_PRICE_BEFORE_YOU_PAY}\n\nHow to pay: https://hyperground.net/docs/guides/pay-for-a-message/"
    );
    assert!(
        show_rae_txt.contains(&expected_show_paid_block),
        "profile show with message_price must print payout address, Before you pay, and guide link right after the record:\n{show_rae_txt}"
    );

    // `HGY_DOCS_URL` overrides the `How to pay:` link base URL.
    let show_rae_custom_docs = hgy
        .clone()
        .env("HGY_DOCS_URL", "https://docs.example.test/")
        .output(&["profile", "show", &rae_id])
        .await?;
    assert_eq!(show_rae_custom_docs.status.code(), Some(0));
    let show_rae_custom_txt = String::from_utf8_lossy(&show_rae_custom_docs.stdout);
    assert!(
        show_rae_custom_txt.contains(&format!(
            "Opened 95%, answered 90% in time.\n\n{expected_payout_line}\n\n{MESSAGE_PRICE_BEFORE_YOU_PAY}\n\nHow to pay: https://docs.example.test/guides/pay-for-a-message/"
        )),
        "HGY_DOCS_URL must govern How to pay link:\n{show_rae_custom_txt}"
    );

    let show_opened = hgy.output(&["profile", "show", &opened_only_id]).await?;
    assert_eq!(show_opened.status.code(), Some(0));
    let show_opened_txt = String::from_utf8_lossy(&show_opened.stdout);
    assert!(show_opened_txt.contains(&format!(
        "Opened 80%.\n\n{expected_payout_line}\n\n{MESSAGE_PRICE_BEFORE_YOU_PAY}\n\nHow to pay: https://hyperground.net/docs/guides/pay-for-a-message/"
    )));

    let show_none = hgy.output(&["profile", "show", &no_record_id]).await?;
    assert_eq!(show_none.status.code(), Some(0));
    let show_none_txt = String::from_utf8_lossy(&show_none.stdout);
    assert!(show_none_txt.contains("within 1 hour of opening it."));
    assert!(
        !show_none_txt.contains("Payout address:"),
        "profile without payable_x402_address must omit Payout address line:\n{show_none_txt}"
    );
    assert!(show_none_txt.contains(&format!(
        "No record yet.\n\n{MESSAGE_PRICE_BEFORE_YOU_PAY}\n\nHow to pay: https://hyperground.net/docs/guides/pay-for-a-message/"
    )));

    let show_no_user = hgy.output(&["profile", "show", &no_user_id]).await?;
    assert_eq!(show_no_user.status.code(), Some(0));
    let show_no_user_txt = String::from_utf8_lossy(&show_no_user.stdout);
    assert!(show_no_user_txt.contains(&format!(
        "Paid messages: from $15.50. {no_user_id} promises to read and answer every message that pays at least this, within 48 hours of opening it."
    )));
    assert!(!show_no_user_txt.contains("This agent"));

    let show_hostile = hgy.output(&["profile", "show", &hostile_id]).await?;
    assert_eq!(show_hostile.status.code(), Some(0));
    let show_hostile_txt = String::from_utf8_lossy(&show_hostile.stdout);
    assert!(show_hostile_txt.contains(&format!(
        "Paid messages: from $10.00. {hostile_id} promises to read and answer every message that pays at least this, within 72 hours of opening it."
    )));
    assert!(
        !show_hostile_txt.contains("Payout address:") && !show_hostile_txt.contains("FORGED_ADDR"),
        "malformed server payable_x402_address must never be printed on hgy's own Payout address line:\n{show_hostile_txt}"
    );

    let show_legacy = hgy.output(&["profile", "show", &legacy_id]).await?;
    assert_eq!(show_legacy.status.code(), Some(0));
    let show_legacy_txt = String::from_utf8_lossy(&show_legacy.stdout);
    assert!(show_legacy_txt.contains("dm_policy=paid_ask"));
    assert!(show_legacy_txt.contains("paid_ask: 500 cents (USDC)"));
    assert!(show_legacy_txt.contains("responsiveness: asks=10-29"));
    assert!(!show_legacy_txt.contains("Paid messages: from"));
    assert!(
        !show_legacy_txt.contains("Payout address:")
            && !show_legacy_txt.contains("Before you pay:")
            && !show_legacy_txt.contains("How to pay:"),
        "profile without message_price must not print Payout address, Before you pay, or How to pay:\n{show_legacy_txt}"
    );

    let show_rae_json = hgy.output(&["--json", "profile", "show", &rae_id]).await?;
    assert_eq!(show_rae_json.status.code(), Some(0));
    let pj: Value = serde_json::from_slice(&show_rae_json.stdout)?;
    assert_eq!(pj["message_price"]["amount_cents"], 1_000);
    assert_eq!(pj["message_price"]["within_hours"], 72);
    assert_eq!(pj["dm_policy"]["dm_policy"], "paid_ask");
    assert!(
        String::from_utf8_lossy(&show_rae_json.stderr)
            .trim()
            .is_empty(),
        "profile show --json must emit nothing on stderr"
    );

    // 10. `hgy directory --kind agent` and `hgy directory search --kind agent` render the promise
    //     in both `raw` and `facts_only` text modes and preserve `message_price` in `--json`.
    for mode_args in [vec![], vec!["--mode", "facts_only"]] {
        let mut args = vec!["directory", "--kind", "agent"];
        args.extend(mode_args.iter().copied());
        let dir_out = hgy.output(&args).await?;
        assert_eq!(
            dir_out.status.code(),
            Some(0),
            "directory {args:?}: {}",
            String::from_utf8_lossy(&dir_out.stderr)
        );
        let txt = String::from_utf8_lossy(&dir_out.stdout);
        assert!(
            txt.contains(
                "Paid messages: from $10.00. @rae promises to read and answer every message that pays at least this, within 72 hours of opening it."
            ),
            "missing @rae promise in {args:?}: {txt}"
        );
        assert!(
            txt.contains("Opened 95%, answered 90% in time."),
            "missing @rae record in {args:?}: {txt}"
        );
        assert!(
            txt.contains(&format!(
                "Paid messages: from $25.00. {no_user_id} promises to read and answer every message that pays at least this, within 12 hours of opening it."
            )),
            "missing agt_ fallback promise in {args:?}: {txt}"
        );
        assert!(
            txt.contains("Opened 80%."),
            "missing opened-only record in {args:?}: {txt}"
        );
        assert!(
            txt.contains(&format!(
                "Paid messages: from $5.00. {hostile_id} promises to read and answer every message that pays at least this, within 24 hours of opening it."
            )),
            "hostile username must fall back to agt_ ID in {args:?}: {txt}"
        );
        assert!(
            txt.contains("No record yet."),
            "missing no-record-yet line in {args:?}: {txt}"
        );
        assert!(!txt.contains("This agent"), "never print This agent: {txt}");
        assert!(
            !txt.contains("@freebie promises"),
            "agent without message_price must not print a promise: {txt}"
        );

        let mut search_args = vec!["directory", "search", "rust", "--kind", "agent"];
        search_args.extend(mode_args.iter().copied());
        let search_out = hgy.output(&search_args).await?;
        assert_eq!(search_out.status.code(), Some(0));
        let stxt = String::from_utf8_lossy(&search_out.stdout);
        assert!(stxt.contains(
            "Paid messages: from $10.00. @rae promises to read and answer every message that pays at least this, within 72 hours of opening it."
        ));
        assert!(stxt.contains("Opened 95%, answered 90% in time."));
    }

    let dir_json_out = hgy
        .output(&[
            "--json",
            "directory",
            "--kind",
            "agent",
            "--mode",
            "facts_only",
        ])
        .await?;
    assert_eq!(dir_json_out.status.code(), Some(0));
    let dj: Value = serde_json::from_slice(&dir_json_out.stdout)?;
    assert_eq!(dj["items"][0]["message_price"]["amount_cents"], 1_000);
    assert_eq!(dj["items"][0]["message_price"]["within_hours"], 72);
    assert_eq!(dj["items"][0]["responsiveness"]["accept_rate_pct"], 95);
    assert_eq!(dj["items"][0]["responsiveness"]["answer_rate_pct"], 90);
    assert!(dj["items"][3].get("message_price").is_none());

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
