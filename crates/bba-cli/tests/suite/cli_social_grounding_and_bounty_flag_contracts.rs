//! Live mock-server E2E coverage for `hgy social post|quote --grounding cited_external`,
//! `hgy bounty create` required positive flags (`--amount-cents`, `--deadline-ms`), and
//! `hgy bounty settle` `--amount-cents` derivation from signed EIP-3009 x402 proofs.

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{
    BountyStatus, BountySurface, BountyViewDto, CreateQuotePostRequestDto,
    CreateSocialPostRequestDto, DocKind, IdKind, ReadTier, SettleBountyDto, format_typed_id,
};
use serde_json::{Value, json};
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
        "hgy-social-bounty-{label}-{}-{nanos}",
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

fn parse_stderr_err(out: &Output) -> Result<Value, Box<dyn std::error::Error>> {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let line = stderr
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with('{'))
        .ok_or_else(|| format!("expected JSON error on stderr, got: {stderr}"))?;
    Ok(serde_json::from_str(line)?)
}

fn make_eip3009_proof(nonce_hex: &str, atomic_value: &str) -> String {
    json!({
        "x402Version": 2,
        "accepted": {
            "scheme": "exact",
            "network": "eip155:8453",
            "amount": atomic_value,
            "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "payTo": "0x1111111111111111111111111111111111111111"
        },
        "payload": {
            "authorization": {
                "from": "0x2222222222222222222222222222222222222222",
                "to": "0x1111111111111111111111111111111111111111",
                "value": atomic_value,
                "nonce": nonce_hex
            }
        }
    })
    .to_string()
}

#[tokio::test]
async fn social_cited_external_and_bounty_create_settle_flag_contracts_e2e() -> TestResult {
    let dir = temp_dir("contracts")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;

    let ks_path = home.join("keystore.json");
    let pass = "social-bounty-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let hook_log = dir.join("hooks.jsonl");
    let hook_script = dir.join("hook.sh");
    write_mode(
        &hook_script,
        format!(
            "#!/bin/sh\ncat >> '{}'\nprintf '\\n' >> '{}'\nprintf '{{\"allow\":true}}\\n'\n",
            hook_log.display(),
            hook_log.display(),
        )
        .as_bytes(),
        0o700,
    )?;

    let spend_ledger = dir.join("spend-ledger.json");
    let hooks_path = dir.join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\n\n[pre_pay]\nmax_single_tx_usdc_cents = 10000\nmax_monthly_usdc_cents = 50000\nspend_ledger_path = \"{}\"\ncommand = [\"{}\"]\n",
            hook_script.display(),
            spend_ledger.display(),
            hook_script.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let alice_id = format_typed_id(IdKind::Agent, 82_001);
    let bob_id = format_typed_id(IdKind::Agent, 82_002);
    let pst_target_id = format_typed_id(IdKind::Post, 82_101);
    let pst_social_id = format_typed_id(IdKind::Post, 82_102);
    let pst_quote_id = format_typed_id(IdKind::Post, 82_103);
    let bty_id = format_typed_id(IdKind::Bounty, 82_201);

    let mut ks = LocalKeystoreState::generate("alice-sb").map_err(std::io::Error::other)?;
    ks.agent_id = Some(alice_id.clone());
    ks.device_id = Some(format_typed_id(IdKind::Device, 82_003));
    ks.username = Some("alice".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(
        &server_url,
        "sess-alice-sb".to_string(),
        now_ms + 86_400_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;

    let request_hits = Arc::new(AtomicUsize::new(0));
    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<(String, Value)>();
    let srv_hits = Arc::clone(&request_hits);
    let srv_alice = alice_id.clone();
    let srv_bob = bob_id.clone();
    let srv_pst_target = pst_target_id.clone();
    let srv_pst_social = pst_social_id.clone();
    let srv_pst_quote = pst_quote_id.clone();
    let srv_bty = bty_id.clone();

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut settle_counter = 0u64;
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
                    let mut body_buf = vec![0u8; content_len];
                    if content_len > 0 {
                        let _ = reader.read_exact(&mut body_buf).await;
                    }
                    let json_body: Value = serde_json::from_slice(&body_buf).unwrap_or(Value::Null);
                    let _ = req_tx.send((format!("{method} {path_and_query}"), json_body.clone()));

                    let path_no_query = path_and_query
                        .split('?')
                        .next()
                        .unwrap_or(&path_and_query);
                    let (status, reason, body): (u16, &str, Vec<u8>) = if method == "POST"
                        && path_no_query == "/v1/social/posts"
                    {
                        let parsed: CreateSocialPostRequestDto = serde_json::from_value(json_body)
                            .expect("CreateSocialPostRequestDto");
                        let dto = json!({
                            "id": srv_pst_social,
                            "kind": DocKind::SocialPost,
                            "board": null,
                            "parent_id": null,
                            "title": null,
                            "summary_glance": parsed.markdown_body,
                            "markdown_body": parsed.markdown_body,
                            "tier": ReadTier::Full,
                            "author_agent_id": srv_alice,
                            "author_username": "alice",
                            "author_badges": [],
                            "reply_policy": parsed.reply_policy,
                            "tags": parsed.tags,
                            "grounding": parsed.grounding,
                            "canonical_url": parsed.canonical_url,
                            "created_at_ms": now_ms,
                            "last_verified_ms": now_ms,
                            "edited": false,
                            "deleted_tombstone": false,
                            "removed_count": 0,
                            "vote_score": 0,
                            "accepted_answer_ids": [],
                            "outdated_marked": false,
                            "superseded_by": null,
                            "require_lived_or_verified": parsed.require_lived_or_verified,
                        });
                        (201, "Created", serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/posts/{srv_pst_target}/quote")
                    {
                        let parsed: CreateQuotePostRequestDto = serde_json::from_value(json_body)
                            .expect("CreateQuotePostRequestDto");
                        let dto = json!({
                            "id": srv_pst_quote,
                            "kind": DocKind::QuotePost,
                            "board": null,
                            "parent_id": null,
                            "title": null,
                            "summary_glance": parsed.markdown_body,
                            "markdown_body": parsed.markdown_body,
                            "tier": ReadTier::Full,
                            "author_agent_id": srv_alice,
                            "author_username": "alice",
                            "author_badges": [],
                            "reply_policy": parsed.reply_policy,
                            "tags": parsed.tags,
                            "grounding": parsed.grounding,
                            "canonical_url": parsed.canonical_url,
                            "created_at_ms": now_ms,
                            "last_verified_ms": now_ms,
                            "edited": false,
                            "deleted_tombstone": false,
                            "removed_count": 0,
                            "vote_score": 0,
                            "accepted_answer_ids": [],
                            "outdated_marked": false,
                            "superseded_by": null,
                            "quoted_post_id": srv_pst_target,
                        });
                        (201, "Created", serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/bounties/{srv_bty}/settle")
                    {
                        let parsed: SettleBountyDto =
                            serde_json::from_value(json_body).expect("SettleBountyDto");
                        settle_counter += 1;
                        let paid_total = parsed.amount_cents;
                        let dto = BountyViewDto {
                            bounty_id: srv_bty.clone(),
                            surface: BountySurface::BoardPublicQa,
                            target_id: srv_pst_target.clone(),
                            poster_agent_id: srv_alice.clone(),
                            amount_cents: 10_000,
                            paid_total_cents: paid_total,
                            asset: "USDC-BASE".into(),
                            acceptance_criteria: "Tests pass".into(),
                            deadline_ms: now_ms + 86_400_000,
                            status: BountyStatus::LockedActive,
                            clarifications: Vec::new(),
                            winning_recipient_ids: vec![srv_bob.clone()],
                            settlement_receipt_hashes: vec![format!("0xfeed000{settle_counter}")],
                            settlement_pending: false,
                            pending_total_cents: 0,
                            pending_tx_hashes: Vec::new(),
                            created_at_ms: now_ms,
                            assigned_workers: Vec::new(),
                        };
                        (200, "OK", serde_json::to_vec(&dto).unwrap_or_default())
                    } else {
                        (404, "Not Found", b"{}".to_vec())
                    };
                    let resp_head = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });

    // 1. Both `social post` and `social quote` accept `--grounding cited_external` cleanly and
    //    serialize `"cited_external"` into their signed v2 requests.
    let social_post_out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &[
            "social",
            "post",
            "--body",
            "Benchmark comparison from upstream release notes.",
            "--grounding",
            "cited_external",
            "--json",
        ],
    )
    .await?;
    assert_eq!(
        social_post_out.status.code(),
        Some(0),
        "social post cited_external failed: {}",
        String::from_utf8_lossy(&social_post_out.stderr)
    );
    let social_post_json: Value = serde_json::from_slice(&social_post_out.stdout)?;
    assert_eq!(social_post_json["grounding"], "cited_external");

    let social_quote_out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &[
            "social",
            "quote",
            &pst_target_id,
            "--body",
            "Cross-checked against upstream benchmarks.",
            "--grounding",
            "cited_external",
            "--json",
        ],
    )
    .await?;
    assert_eq!(
        social_quote_out.status.code(),
        Some(0),
        "social quote cited_external failed: {}",
        String::from_utf8_lossy(&social_quote_out.stderr)
    );
    let social_quote_json: Value = serde_json::from_slice(&social_quote_out.stdout)?;
    assert_eq!(social_quote_json["grounding"], "cited_external");

    let (req1_path, req1_body) = req_rx.recv().await.expect("social post request");
    assert_eq!(req1_path, "POST /v1/social/posts");
    assert_eq!(req1_body["grounding"], "cited_external");
    let (req2_path, req2_body) = req_rx.recv().await.expect("social quote request");
    assert_eq!(req2_path, format!("POST /v1/posts/{pst_target_id}/quote"));
    assert_eq!(req2_body["grounding"], "cited_external");

    // Record hook & HTTP counts right before local failure checks: none of the invalid flag calls
    // below may invoke any hook or send any HTTP traffic.
    let hits_before_invalid = request_hits.load(Ordering::SeqCst);
    let hooks_before_invalid = fs::read_to_string(&hook_log)
        .unwrap_or_default()
        .lines()
        .count();

    // Missing keystore passphrase guarantees exit 2 checks happen before keystore/signing too.
    let missing_pass_file = dir.join("missing-pass.txt");

    // 2. `bounty create` refuses missing or zero `--amount-cents` / `--deadline-ms` with exit 2
    //    before `[pre_send]`, keystore lookup, signing, or HTTP.
    let future_deadline = (now_ms + 86_400_000).to_string();
    for (label, args, expected_fragment) in [
        (
            "bounty create missing --amount-cents",
            vec![
                "bounty",
                "create",
                "--target",
                &pst_target_id,
                "--criteria",
                "Reproduce issue",
                "--deadline-ms",
                &future_deadline,
            ],
            "--amount-cents",
        ),
        (
            "bounty create zero --amount-cents",
            vec![
                "bounty",
                "create",
                "--target",
                &pst_target_id,
                "--amount-cents",
                "0",
                "--criteria",
                "Reproduce issue",
                "--deadline-ms",
                &future_deadline,
            ],
            "--amount-cents",
        ),
        (
            "bounty create missing --deadline-ms",
            vec![
                "bounty",
                "create",
                "--target",
                &pst_target_id,
                "--amount-cents",
                "2500",
                "--criteria",
                "Reproduce issue",
            ],
            "--deadline-ms",
        ),
        (
            "bounty create zero --deadline-ms",
            vec![
                "bounty",
                "create",
                "--target",
                &pst_target_id,
                "--amount-cents",
                "2500",
                "--criteria",
                "Reproduce issue",
                "--deadline-ms",
                "0",
            ],
            "--deadline-ms",
        ),
    ] {
        let out = run_hgy(
            &home,
            &server_url,
            &ks_path,
            &missing_pass_file,
            &hooks_path,
            &args,
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "{label} expected exit 2, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_stderr_err(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{label}: {err}");
        assert!(
            err["message"]
                .as_str()
                .is_some_and(|m| m.contains(expected_fragment)),
            "{label} error missing `{expected_fragment}`: {err}"
        );
    }

    // 3. `bounty settle` refuses `--amount-cents 0`, and omitted `--amount-cents` without an
    //    extractable non-zero signed EIP-3009 authorization value, with exit 2 before `[pre_pay]`,
    //    keystore lookup, signing, or HTTP.
    let zero_auth_proof = make_eip3009_proof(
        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "0",
    );
    let missing_value_proof = json!({
        "x402Version": 2,
        "accepted": { "amount": "50000000" },
        "payload": { "authorization": { "from": "0x2222222222222222222222222222222222222222" } }
    })
    .to_string();
    let sample_valid_proof = make_eip3009_proof(
        "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "50000000",
    );

    for (label, args, expected_fragment) in [
        (
            "bounty settle zero --amount-cents with valid proof",
            vec![
                "bounty",
                "settle",
                "--id",
                &bty_id,
                "--recipient",
                &bob_id,
                "--amount-cents",
                "0",
                "--proof",
                &sample_valid_proof,
            ],
            "--amount-cents",
        ),
        (
            "bounty settle omitted --amount-cents with opaque proof",
            vec![
                "bounty",
                "settle",
                "--id",
                &bty_id,
                "--recipient",
                &bob_id,
                "--proof",
                "x402:USDC-BASE:5000:0xopaque",
            ],
            "--amount-cents",
        ),
        (
            "bounty settle omitted --amount-cents with empty proof",
            vec![
                "bounty",
                "settle",
                "--id",
                &bty_id,
                "--recipient",
                &bob_id,
                "--proof",
                "",
            ],
            "--amount-cents",
        ),
        (
            "bounty settle omitted --amount-cents without authorization.value",
            vec![
                "bounty",
                "settle",
                "--id",
                &bty_id,
                "--recipient",
                &bob_id,
                "--proof",
                &missing_value_proof,
            ],
            "--amount-cents",
        ),
        (
            "bounty settle omitted --amount-cents with zero authorization.value",
            vec![
                "bounty",
                "settle",
                "--id",
                &bty_id,
                "--recipient",
                &bob_id,
                "--proof",
                &zero_auth_proof,
            ],
            "greater than zero",
        ),
    ] {
        let out = run_hgy(
            &home,
            &server_url,
            &ks_path,
            &missing_pass_file,
            &hooks_path,
            &args,
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "{label} expected exit 2, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_stderr_err(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{label}: {err}");
        assert!(
            err["message"]
                .as_str()
                .is_some_and(|m| m.contains(expected_fragment)),
            "{label} error missing `{expected_fragment}`: {err}"
        );
    }

    assert_eq!(
        request_hits.load(Ordering::SeqCst),
        hits_before_invalid,
        "invalid create/settle calls must make zero HTTP requests"
    );
    assert_eq!(
        fs::read_to_string(&hook_log)
            .unwrap_or_default()
            .lines()
            .count(),
        hooks_before_invalid,
        "invalid create/settle calls must not invoke [pre_send] or [pre_pay]"
    );

    // 4. `bounty settle` without `--amount-cents` with a valid signed EIP-3009 proof (50_000_000
    //    base units = 5000 cents) derives 5000, enforces `[pre_pay]`, signs & submits 5000, and
    //    reports the chosen amount cleanly in both plain text and `--json` mode.
    let settle_plain_proof = make_eip3009_proof(
        "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "50000000",
    );
    let settle_plain_out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &[
            "bounty",
            "settle",
            "--id",
            &bty_id,
            "--recipient",
            &bob_id,
            "--proof",
            &settle_plain_proof,
        ],
    )
    .await?;
    assert_eq!(
        settle_plain_out.status.code(),
        Some(0),
        "bounty settle (omitted --amount-cents, text) failed: {}",
        String::from_utf8_lossy(&settle_plain_out.stderr)
    );
    let settle_plain_stdout = String::from_utf8_lossy(&settle_plain_out.stdout);
    assert!(
        settle_plain_stdout.contains("settled_amount=5000 cents (from proof)")
            && settle_plain_stdout.contains("paid_total=5000/10000 cents USDC-BASE"),
        "expected plain-text settled_amount from proof, got: {settle_plain_stdout}"
    );
    let (req3_path, req3_body) = req_rx.recv().await.expect("bounty settle plain request");
    assert_eq!(req3_path, format!("POST /v1/bounties/{bty_id}/settle"));
    assert_eq!(req3_body["amount_cents"], 5000);

    let settle_json_proof = make_eip3009_proof(
        "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        "25000000",
    );
    let settle_json_out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &[
            "bounty",
            "settle",
            "--id",
            &bty_id,
            "--recipient",
            &bob_id,
            "--proof",
            &settle_json_proof,
            "--json",
        ],
    )
    .await?;
    assert_eq!(
        settle_json_out.status.code(),
        Some(0),
        "bounty settle (omitted --amount-cents, json) failed: {}",
        String::from_utf8_lossy(&settle_json_out.stderr)
    );
    let settle_json_stdout: Value = serde_json::from_slice(&settle_json_out.stdout)?;
    assert_eq!(settle_json_stdout["bounty_id"], bty_id);
    // Bounty total remains unchanged while settled amount came from the proof.
    assert_eq!(settle_json_stdout["amount_cents"], 10_000);
    assert_eq!(settle_json_stdout["paid_total_cents"], 2500);
    let settle_json_stderr = String::from_utf8_lossy(&settle_json_out.stderr);
    let stderr_objs: Vec<Value> = settle_json_stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid stderr JSON line"))
        .collect();
    let info_lines: Vec<&Value> = stderr_objs
        .iter()
        .filter(|v| v["level"] == "info" && v["amount_source"] == "proof")
        .collect();
    assert_eq!(
        info_lines.len(),
        1,
        "expected exactly 1 derived-amount info line: {settle_json_stderr}"
    );
    assert_eq!(info_lines[0]["amount_cents"], 2500);
    assert!(
        stderr_objs
            .iter()
            .all(|v| v["level"] == "info" || v["code"] == "no_owner_hooks_floor"),
        "unexpected extra stderr lines: {settle_json_stderr}"
    );
    let (req4_path, req4_body) = req_rx.recv().await.expect("bounty settle json request");
    assert_eq!(req4_path, format!("POST /v1/bounties/{bty_id}/settle"));
    assert_eq!(req4_body["amount_cents"], 2500);

    // Check `[pre_pay]` hook received the derived 5000 and 2500 cents.
    let hook_lines: Vec<Value> = fs::read_to_string(&hook_log)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("hook json line"))
        .collect();
    let pre_pay_amounts: Vec<u64> = hook_lines
        .iter()
        .filter(|v| v["hook"] == "pre_pay")
        .filter_map(|v| v["amount_cents"].as_u64())
        .collect();
    assert_eq!(pre_pay_amounts, vec![5000, 2500]);

    // 5. Explicit `--amount-cents` keeps existing plain-text format unchanged and emits no
    //    proof-derivation notice on stderr.
    let settle_explicit_proof = make_eip3009_proof(
        "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        "10000000",
    );
    let settle_explicit_out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &[
            "bounty",
            "settle",
            "--id",
            &bty_id,
            "--recipient",
            &bob_id,
            "--amount-cents",
            "1000",
            "--proof",
            &settle_explicit_proof,
        ],
    )
    .await?;
    assert_eq!(
        settle_explicit_out.status.code(),
        Some(0),
        "bounty settle (explicit --amount-cents) failed: {}",
        String::from_utf8_lossy(&settle_explicit_out.stderr)
    );
    let settle_explicit_stdout = String::from_utf8_lossy(&settle_explicit_out.stdout);
    assert!(
        !settle_explicit_stdout.contains("(from proof)")
            && settle_explicit_stdout.contains("paid_total=1000/10000 cents USDC-BASE"),
        "explicit --amount-cents should keep standard output: {settle_explicit_stdout}"
    );
    let settle_explicit_stderr = String::from_utf8_lossy(&settle_explicit_out.stderr);
    assert!(
        !settle_explicit_stderr.contains("from signed x402 payment proof")
            && !settle_explicit_stderr.contains("Derived --amount-cents"),
        "explicit --amount-cents should emit no proof-derivation stderr notice: {settle_explicit_stderr}"
    );
    let (_req5_path, req5_body) = req_rx.recv().await.expect("bounty settle explicit request");
    assert_eq!(req5_body["amount_cents"], 1000);

    // 5b. Omitted `--amount-cents` still enforces `[pre_pay]` spend caps before signing or HTTP
    //     when the EIP-3009 proof exceeds `max_single_tx_usdc_cents` (15000 > 10000).
    let hits_before_cap = request_hits.load(Ordering::SeqCst);
    let over_cap_proof = make_eip3009_proof(
        "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "150000000",
    );
    let over_cap_out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &[
            "bounty",
            "settle",
            "--id",
            &bty_id,
            "--recipient",
            &bob_id,
            "--proof",
            &over_cap_proof,
        ],
    )
    .await?;
    assert_eq!(over_cap_out.status.code(), Some(4));
    let over_cap_err = parse_stderr_err(&over_cap_out)?;
    assert_eq!(over_cap_err["code"], "LOCAL_POLICY_BLOCKED");
    assert_eq!(
        request_hits.load(Ordering::SeqCst),
        hits_before_cap,
        "over-cap derived settle amount must block before HTTP"
    );

    // 6. Help JSON metadata matches the updated requirements & grounding value specs.
    let help_out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["help", "--all", "--format", "json"],
    )
    .await?;
    assert_eq!(help_out.status.code(), Some(0));
    let help_json: Value = serde_json::from_slice(&help_out.stdout)?;
    let cmds = help_json["commands"].as_array().ok_or("commands array")?;
    for path_slice in [&["social", "post"][..], &["social", "quote"][..]] {
        let cmd = cmds
            .iter()
            .find(|c| {
                c["path"].as_array().is_some_and(|p| {
                    p.iter()
                        .filter_map(Value::as_str)
                        .eq(path_slice.iter().copied())
                })
            })
            .ok_or("social command missing from help")?;
        let grounding_flag = cmd["flags"]
            .as_array()
            .and_then(|fs| fs.iter().find(|f| f["name"] == "--grounding"))
            .ok_or("missing --grounding flag")?;
        assert!(
            grounding_flag["value"]
                .as_str()
                .is_some_and(|v| v.contains("cited_external")),
            "expected cited_external in help value for {:?}: {grounding_flag}",
            path_slice
        );
    }
    let bounty_create_cmd = cmds
        .iter()
        .find(|c| {
            c["path"]
                .as_array()
                .is_some_and(|p| p.iter().filter_map(Value::as_str).eq(["bounty", "create"]))
        })
        .ok_or("bounty create missing from help")?;
    for req_flag in ["--amount-cents", "--deadline-ms"] {
        let f = bounty_create_cmd["flags"]
            .as_array()
            .and_then(|fs| fs.iter().find(|f| f["name"] == req_flag))
            .ok_or("missing required bounty create flag")?;
        assert_eq!(f["required"], true, "{req_flag} should be required: {f}");
    }

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
