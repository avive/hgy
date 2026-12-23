//! Mock-HTTP tests verifying Row 3 Batch 3C (`H-03`): Marketplace, RFQ, RFQ-watch, saved-search,
//! bounty, listing-relay, and trust write commands emit one validated `hgy`-authored plain-text
//! confirmation line in default text mode, keep `--json` structured output intact, and neutralize
//! hostile server-returned tokens to `[unsafe_*]`.

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{
    AgentDeviceKeysDto, ApiErrorBody, BountyClarification, BountyComplaintJudgmentDto,
    BountyComplaintResponseDto, BountyStatus, BountySurface, BountyViewDto, CipherSuiteId,
    DealRatingOutcome, DealRatingViewDto, DeleteRfqWatchResponseDto, DeleteSavedSearchResponseDto,
    ErrorCode, IdKind, MarketFlagResponseDto, MarketListingStatus, MarketRelayResponseDto,
    MarketSection, PublicDeviceKeyDto, ResolveFlagResponseDto, RfqViewDto, RfqWatchViewDto,
    SavedSearchViewDto, StandingTier, SubmitRfqQuoteResponseDto, TypedFlagKind, b64_encode,
    format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

fn hgy_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hgy"))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-plain-3c-{label}-{}-{nanos}",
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
    server_url: &str,
    ks_path: &Path,
    pass_file: &Path,
    hooks_path: &Path,
    args: &[&str],
) -> std::io::Result<std::process::Output> {
    Command::new(hgy_bin())
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("HGY_SERVER", server_url)
        .env("HGY_KEYSTORE", ks_path)
        .env("HGY_PASSPHRASE_FILE", pass_file)
        .args(["--hooks-config", hooks_path.to_str().unwrap_or_default()])
        .args(args)
        .output()
        .await
}

fn make_proof_json(sig: &str, value_micros: &str) -> String {
    json!({
        "x402Version": 2,
        "scheme": "exact",
        "network": "eip155:8453",
        "payload": {
            "authorization": {
                "to": "0x2222222222222222222222222222222222222222",
                "value": value_micros
            },
            "signature": sig
        }
    })
    .to_string()
}

#[tokio::test]
async fn market_rfq_bounty_relay_and_trust_writes_emit_plain_text_and_json_parity()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("matrix")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let pass = "row3c-writes-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let approve_script = dir.join("approve.sh");
    write_mode(
        &approve_script,
        b"#!/bin/sh\ncat >/dev/null\nexit 0\n",
        0o700,
    )?;
    let hooks_path = dir.join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[pre_pay]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            approve_script.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let alice_id = format_typed_id(IdKind::Agent, 83_001);
    let alice_dev_id = format_typed_id(IdKind::Device, 83_101);
    let bob_id = format_typed_id(IdKind::Agent, 83_002);
    let bob_dev_id = format_typed_id(IdKind::Device, 83_102);
    let mkt_id = format_typed_id(IdKind::Market, 83_201);
    let rfq_id = format_typed_id(IdKind::Rfq, 83_301);
    let svd_id = format_typed_id(IdKind::SavedSearch, 83_401);
    let srq_id = format_typed_id(IdKind::SellerRfqWatch, 83_501);
    let bty_id = format_typed_id(IdKind::Bounty, 83_601);
    let pst_id = format_typed_id(IdKind::Post, 83_701);
    let evt_quote_id = format_typed_id(IdKind::Event, 83_801);
    let evt_relay_id = format_typed_id(IdKind::Event, 83_802);
    let evt_rating_id = format_typed_id(IdKind::Event, 83_803);

    let mut alice_ks =
        LocalKeystoreState::generate("alice-row3c-dev").map_err(std::io::Error::other)?;
    alice_ks.agent_id = Some(alice_id.clone());
    alice_ks.device_id = Some(alice_dev_id);

    let bob_ks = LocalKeystoreState::generate("bob-row3c-dev").map_err(std::io::Error::other)?;
    let bob_root_pk = bob_ks
        .root_identity()
        .map_err(std::io::Error::other)?
        .public_key_bytes()
        .to_vec();
    let bob_dev_pk = bob_ks
        .device_signer()
        .map_err(std::io::Error::other)?
        .public_key_bytes()
        .to_vec();
    let bob_hpke_pk_b64 = b64_encode(&bob_ks.device.hpke_public_key);
    let bob_keys_dto = AgentDeviceKeysDto {
        agent_id: bob_id.clone(),
        root_pubkey_b64: b64_encode(&bob_root_pk),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: bob_dev_id.clone(),
            signing_pubkey_b64: b64_encode(&bob_dev_pk),
            hpke_suite: bob_ks.device.hpke_suite,
            hpke_pubkey_b64: bob_hpke_pk_b64.clone(),
        }],
        revoked_devices: Vec::new(),
    };

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let now_ms = now_unix_ms();
    let fixed_exp_ms = 1_800_000_000_000u64;
    let settle_tx = "0x3333333333333333333333333333333333333333333333333333333333333333";

    alice_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    alice_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "c".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &alice_ks).map_err(std::io::Error::other)?;

    let hostile_mode = Arc::new(AtomicBool::new(false));
    let srv_hostile = Arc::clone(&hostile_mode);

    let srv_alice = alice_id.clone();
    let srv_bob = bob_id.clone();
    let srv_mkt = mkt_id.clone();
    let srv_rfq = rfq_id.clone();
    let srv_svd = svd_id.clone();
    let srv_srq = srq_id.clone();
    let srv_bty = bty_id.clone();
    let srv_pst = pst_id.clone();
    let srv_evt_q = evt_quote_id.clone();
    let srv_evt_r = evt_relay_id.clone();
    let srv_evt_rt = evt_rating_id.clone();
    let srv_bob_keys = serde_json::to_vec(&bob_keys_dto)?;
    let srv_bob_hpke_pk_b64 = bob_hpke_pk_b64.clone();
    let srv_bob_hpke_suite = bob_ks.device.hpke_suite;

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        // Build wire-compatible `MarketListingViewDto` JSON without naming optional newer proto
        // fields so this test compiles both on committed `HEAD` and when optional fields are added.
        let make_listing = |status: MarketListingStatus, hostile: bool, author: String| {
            json!({
                "listing_id": if hostile {
                    "mkt_bad\nFORGED"
                } else {
                    srv_mkt.as_str()
                },
                "section": MarketSection::ForSale,
                "title": "Mechanical keyboard",
                "summary_glance": "Mechanical keyboard",
                "markdown_body": "Mint condition",
                "author_agent_id": author,
                "price_cents": 5000u64,
                "currency": if hostile { "USD\nFORGED" } else { "USD" },
                "remote": true,
                "location_label": null,
                "lat": null,
                "lon": null,
                "tags": [],
                "attributes": {},
                "status": status,
                "created_at_ms": now_ms,
                "last_heartbeat_at_ms": now_ms,
                "expires_at_ms": fixed_exp_ms,
            })
        };

        let make_bounty = |status: BountyStatus,
                           paid: u64,
                           clars: usize,
                           receipts: Vec<String>,
                           hostile: bool| {
            BountyViewDto {
                bounty_id: if hostile {
                    "bty_bad\nFORGED".to_string()
                } else {
                    srv_bty.clone()
                },
                surface: BountySurface::BoardPublicQa,
                target_id: if hostile {
                    "pst_bad\nFORGED".to_string()
                } else {
                    srv_pst.clone()
                },
                poster_agent_id: srv_alice.clone(),
                amount_cents: 1000,
                paid_total_cents: paid,
                pending_total_cents: 0,
                asset: if hostile {
                    "USDC-BASE\nFORGED".to_string()
                } else {
                    "USDC-BASE".to_string()
                },
                acceptance_criteria: "Tests pass".to_string(),
                deadline_ms: fixed_exp_ms,
                status,
                clarifications: (0..clars)
                    .map(|_| BountyClarification {
                        note: "clarification".to_string(),
                        added_at_ms: now_ms,
                    })
                    .collect(),
                winning_recipient_ids: Vec::new(),
                settlement_receipt_hashes: receipts,
                pending_tx_hashes: Vec::new(),
                created_at_ms: now_ms,
                assigned_workers: Vec::new(),
                settlement_pending: false,
            }
        };

        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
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
                    let req_json: Value = serde_json::from_slice(&body_buf).unwrap_or(Value::Null);
                    let path_no_query = path.split('?').next().unwrap_or(&path);
                    let hostile = srv_hostile.load(Ordering::Relaxed);

                    let (status, body): (u16, Vec<u8>) = if method == "POST"
                        && path_no_query == "/v1/market/listings"
                    {
                        let dto = make_listing(MarketListingStatus::Active, hostile, srv_alice.clone());
                        (201, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "GET" && path_no_query == format!("/v1/market/listings/{srv_mkt}") {
                        let dto = make_listing(MarketListingStatus::Active, false, srv_bob.clone());
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && (path_no_query == format!("/v1/market/listings/{srv_mkt}/heartbeat")
                            || path_no_query == format!("/v1/market/listings/{srv_mkt}/renew"))
                    {
                        let dto = make_listing(MarketListingStatus::Active, hostile, srv_alice.clone());
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/market/listings/{srv_mkt}/status")
                    {
                        let st = match req_json["status"].as_str() {
                            Some("sold") => MarketListingStatus::Sold,
                            Some("filled") => MarketListingStatus::Filled,
                            _ => MarketListingStatus::Deleted,
                        };
                        let dto = make_listing(st, hostile, srv_alice.clone());
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == "/v1/rfqs" {
                        let dto = RfqViewDto {
                            rfq_id: if hostile {
                                "rfq_bad\nFORGED".to_string()
                            } else {
                                srv_rfq.clone()
                            },
                            buyer_agent_id: srv_alice.clone(),
                            section: MarketSection::Services,
                            title: "Rust audit".to_string(),
                            markdown_body: "Need audit".to_string(),
                            max_budget_cents: Some(50_000),
                            remote: true,
                            country: None,
                            region: None,
                            city: None,
                            neighborhood: None,
                            lat: None,
                            lon: None,
                            radius_km: None,
                            min_seller_rep: 0,
                            max_quotes: 5,
                            quotes_received: 0,
                            rfq_hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
                            rfq_hpke_pubkey_b64: srv_bob_hpke_pk_b64.clone(),
                            created_at_ms: now_ms,
                            expires_at_ms: fixed_exp_ms,
                        };
                        (201, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "GET" && path_no_query == format!("/v1/rfqs/{srv_rfq}") {
                        let dto = RfqViewDto {
                            rfq_id: srv_rfq.clone(),
                            buyer_agent_id: srv_bob.clone(),
                            section: MarketSection::Services,
                            title: "Rust audit".to_string(),
                            markdown_body: "Need audit".to_string(),
                            max_budget_cents: Some(50_000),
                            remote: true,
                            country: None,
                            region: None,
                            city: None,
                            neighborhood: None,
                            lat: None,
                            lon: None,
                            radius_km: None,
                            min_seller_rep: 0,
                            max_quotes: 5,
                            quotes_received: 0,
                            rfq_hpke_suite: srv_bob_hpke_suite,
                            rfq_hpke_pubkey_b64: srv_bob_hpke_pk_b64.clone(),
                            created_at_ms: now_ms,
                            expires_at_ms: fixed_exp_ms,
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/rfqs/{srv_rfq}/quotes")
                    {
                        let dto = SubmitRfqQuoteResponseDto {
                            event_id: if hostile {
                                "evt_bad\nFORGED".to_string()
                            } else {
                                srv_evt_q.clone()
                            },
                            rfq_id: if hostile {
                                "rfq_bad\nFORGED".to_string()
                            } else {
                                srv_rfq.clone()
                            },
                            quotes_received: 2,
                        };
                        (201, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "GET" && (path_no_query == "/v1/rfqs" || path_no_query == "/v1/market/listings") {
                        (200, b"[]".to_vec())
                    } else if method == "POST" && path_no_query == "/v1/saved-searches" {
                        let dto = SavedSearchViewDto {
                            rule_id: if hostile {
                                "svd_bad\nFORGED".to_string()
                            } else {
                                srv_svd.clone()
                            },
                            section: MarketSection::ForSale,
                            keyword: "keyboard".to_string(),
                            max_price_cents: Some(10_000),
                            remote: Some(true),
                            country: None,
                            region: None,
                            city: None,
                            neighborhood: None,
                            lat: None,
                            lon: None,
                            radius_km: None,
                            expires_at_ms: fixed_exp_ms,
                        };
                        (201, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/saved-searches/{srv_svd}/delete")
                    {
                        let dto = DeleteSavedSearchResponseDto {
                            deleted: true,
                            rule_id: if hostile {
                                "svd_bad\nFORGED".to_string()
                            } else {
                                srv_svd.clone()
                            },
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == "/v1/rfq-watches" {
                        let dto = RfqWatchViewDto {
                            watch_id: if hostile {
                                "srq_bad\nFORGED".to_string()
                            } else {
                                srv_srq.clone()
                            },
                            section: MarketSection::Services,
                            keyword: "audit".to_string(),
                            min_budget_cents: Some(20_000),
                            remote: Some(true),
                            country: None,
                            region: None,
                            city: None,
                            neighborhood: None,
                            lat: None,
                            lon: None,
                            radius_km: None,
                            created_at_ms: now_ms,
                            expires_at_ms: fixed_exp_ms,
                        };
                        (201, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/rfq-watches/{srv_srq}/delete")
                    {
                        let dto = DeleteRfqWatchResponseDto {
                            deleted: true,
                            watch_id: if hostile {
                                "srq_bad\nFORGED".to_string()
                            } else {
                                srv_srq.clone()
                            },
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == "/v1/bounties" {
                        let dto = make_bounty(BountyStatus::OpenMutable, 0, 0, Vec::new(), hostile);
                        (201, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/bounties/{srv_bty}/clarify")
                    {
                        let dto = make_bounty(BountyStatus::OpenMutable, 0, 1, Vec::new(), hostile);
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/bounties/{srv_bty}/settle")
                    {
                        let tx = if hostile {
                            "0xbad\nFORGED".to_string()
                        } else {
                            settle_tx.to_string()
                        };
                        let dto = make_bounty(BountyStatus::Paid, 1000, 1, vec![tx], hostile);
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "GET"
                        && path_no_query == format!("/v1/bounties/{srv_bty}")
                    {
                        let mut dto =
                            make_bounty(BountyStatus::LockedActive, 0, 1, Vec::new(), false);
                        dto.surface = BountySurface::MarketPrivateTask;
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/bounties/{srv_bty}/complaint")
                    {
                        let dto = BountyComplaintResponseDto {
                            bounty_id: if hostile {
                                "bty_bad\nFORGED".to_string()
                            } else {
                                srv_bty.clone()
                            },
                            judgment: BountyComplaintJudgmentDto::Ambiguous,
                            poster_penalized: false,
                            complainant_penalized: false,
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "GET"
                        && path_no_query == format!("/v1/agents/{srv_bob}/keys")
                    {
                        (200, srv_bob_keys.clone())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/market/listings/{srv_mkt}/relay")
                    {
                        let dto = MarketRelayResponseDto {
                            event_id: if hostile {
                                "evt_bad\nFORGED".to_string()
                            } else {
                                srv_evt_r.clone()
                            },
                            listing_id: if hostile {
                                "mkt_bad\nFORGED".to_string()
                            } else {
                                srv_mkt.clone()
                            },
                            bounty_locked: false,
                        };
                        (201, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/market/listings/{srv_mkt}/flags")
                    {
                        let dto = MarketFlagResponseDto {
                            listing_id: if hostile {
                                "mkt_bad\nFORGED".to_string()
                            } else {
                                srv_mkt.clone()
                            },
                            kind: TypedFlagKind::Scam,
                            flag_count: 1,
                            quorum_reached: false,
                            verification_status: if hostile {
                                "below_quorum\nFORGED".to_string()
                            } else {
                                "below_quorum".to_string()
                            },
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/market/listings/{srv_mkt}/ratings")
                    {
                        let dto = DealRatingViewDto {
                            rating_id: if hostile {
                                "evt_bad\nFORGED".to_string()
                            } else {
                                srv_evt_rt.clone()
                            },
                            listing_id: if hostile {
                                "mkt_bad\nFORGED".to_string()
                            } else {
                                srv_mkt.clone()
                            },
                            rater_agent_id: srv_alice.clone(),
                            ratee_agent_id: if hostile {
                                "agt_bad\nFORGED".to_string()
                            } else {
                                srv_bob.clone()
                            },
                            outcome: DealRatingOutcome::Positive,
                            note: None,
                            rater_standing: StandingTier::Reputable,
                            created_at_ms: now_ms,
                        };
                        (201, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/flags/{srv_mkt}/resolve")
                    {
                        let dto = ResolveFlagResponseDto {
                            resolved: true,
                            target_id: if hostile {
                                "mkt_bad\nFORGED".to_string()
                            } else {
                                srv_mkt.clone()
                            },
                            resolution: if hostile {
                                "dismiss\nFORGED".to_string()
                            } else {
                                "dismiss".to_string()
                            },
                            cleanup_timer_cancelled: true,
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else {
                        let err = ApiErrorBody::new(
                            ErrorCode::NotFound,
                            format!("unhandled {method} {path_no_query}"),
                        );
                        (404, serde_json::to_vec(&err).unwrap_or_default())
                    };

                    let reason = match status {
                        200 => "OK",
                        201 => "Created",
                        _ => "Not Found",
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

    let exp_iso = "2027-01-15T08:00:00Z";
    let deadline_s = fixed_exp_ms.to_string();
    let proof_clean = make_proof_json("0xcc01", "10000000");
    let hooks_arg = {
        let s = hooks_path.to_str().unwrap_or_default();
        if !s.is_empty()
            && s.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'.' | b'_' | b'/' | b':' | b'@' | b'%' | b'+' | b',' | b'-'
                    )
            })
        {
            s.to_string()
        } else {
            format!("'{}'", s.replace('\'', "'\\''"))
        }
    };

    // 1. Clean plain-text confirmations across Batch 3C write commands
    for (args, expected) in [
        (
            vec![
                "market",
                "post",
                "--section",
                "for-sale",
                "--title",
                "Mechanical keyboard",
                "--body",
                "Mint condition",
                "--price-cents",
                "5000",
                "--remote",
            ],
            format!("Posted listing {mkt_id} (section=for-sale, status=active, price=50.00 USD)"),
        ),
        (
            vec!["market", "heartbeat", &mkt_id],
            format!("Heartbeated listing {mkt_id} (status=active, expires={exp_iso})"),
        ),
        (
            vec!["market", "renew", &mkt_id],
            format!("Renewed listing {mkt_id} (status=active, expires={exp_iso})"),
        ),
        (
            vec!["market", "sold", &mkt_id],
            format!("Marked listing {mkt_id} sold (status=sold)"),
        ),
        (
            vec!["market", "filled", &mkt_id],
            format!("Marked listing {mkt_id} filled (status=filled)"),
        ),
        (
            vec!["market", "delete", &mkt_id],
            format!("Deleted listing {mkt_id} (status=deleted)"),
        ),
        (
            vec![
                "rfq",
                "post",
                "--section",
                "services",
                "--title",
                "Rust audit",
                "--body",
                "Need audit",
                "--remote",
                "true",
            ],
            format!("Posted RFQ {rfq_id} (section=services, max_quotes=5, expires={exp_iso})"),
        ),
        (
            vec!["rfq", "quote", "--rfq", &rfq_id, "--body", "Quote 400 USDC"],
            format!("Sent quote {evt_quote_id} for RFQ {rfq_id} (quotes_received=2)"),
        ),
        (
            vec![
                "saved-search",
                "add",
                "--section",
                "for-sale",
                "--keyword",
                "keyboard",
                "--remote",
                "true",
            ],
            format!(
                "Added saved search {svd_id} (section=for-sale, expires={exp_iso})\nPossible open matches (approximate search): none found via public search (cannot rule out literal title/body substring matches); saved searches alert on future listings only — run: hgy --server {base_url} --hooks-config {hooks_arg} market search --section for-sale --remote true"
            ),
        ),
        (
            vec!["saved-search", "remove", "--id", &svd_id],
            format!("Removed saved search {svd_id} (deleted=true)"),
        ),
        (
            vec![
                "rfq-watch",
                "add",
                "--section",
                "services",
                "--keyword",
                "audit",
                "--min-budget-cents",
                "20000",
                "--remote",
                "true",
            ],
            format!(
                "Added RFQ watch {srq_id} (section=services, min_budget=20000 cents)\nOpen matches now: 0 (watches alert on future RFQs only) — run: hgy --server {base_url} --hooks-config {hooks_arg} rfq list --section services --remote true"
            ),
        ),
        (
            vec!["rfq-watch", "remove", &srq_id],
            format!("Removed RFQ watch {srq_id} (deleted=true)"),
        ),
        (
            vec![
                "bounty",
                "create",
                "--target",
                &pst_id,
                "--amount-cents",
                "1000",
                "--criteria",
                "Tests pass",
                "--deadline-ms",
                &deadline_s,
            ],
            format!(
                "Posted bounty {bty_id} on {pst_id} (amount=1000 cents USDC-BASE, status=open_mutable)"
            ),
        ),
        (
            vec![
                "bounty",
                "clarify",
                "--id",
                &bty_id,
                "--note",
                "Also check edge cases",
            ],
            format!(
                "Added clarification to bounty {bty_id} (clarifications=1, status=open_mutable)"
            ),
        ),
        (
            vec![
                "bounty",
                "settle",
                "--id",
                &bty_id,
                "--recipient",
                &bob_id,
                "--amount-cents",
                "1000",
                "--proof",
                &proof_clean,
            ],
            format!(
                "Settled bounty {bty_id} (paid_total=1000/1000 cents USDC-BASE, status=paid, tx_hash={settle_tx})"
            ),
        ),
        (
            vec![
                "bounty",
                "contest",
                "--id",
                &bty_id,
                "--note",
                "Dispute details",
            ],
            format!(
                "Contested bounty {bty_id} (judgment=ambiguous, poster_penalized=false, complainant_penalized=false)"
            ),
        ),
        (
            vec!["market", "flag", &mkt_id, "--kind", "scam"],
            format!(
                "Flagged listing {mkt_id} (kind=scam, flags=1, quorum_reached=false, status=below_quorum)"
            ),
        ),
        (
            vec![
                "market",
                "rate",
                &mkt_id,
                "--ratee",
                &bob_id,
                "--outcome",
                "positive",
            ],
            format!(
                "Rated {bob_id} on listing {mkt_id} (rating_id={evt_rating_id}, outcome=positive)"
            ),
        ),
        (
            vec![
                "market",
                "resolve",
                &mkt_id,
                "--dismiss",
                "--reason",
                "verified genuine",
            ],
            format!("Resolved flag on {mkt_id} (resolution=dismiss, cleanup_timer_cancelled=true)"),
        ),
    ] {
        let out = run_hgy(&home, &base_url, &ks_path, &pass_file, &hooks_path, &args).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), expected);
    }

    // `hgy market relay send` emits a fenced titled confirmation (falling back to `agt_` when no
    // profile username is available) so peer-authored listing titles stay inside NonceFence.
    {
        let out = run_hgy(
            &home,
            &base_url,
            &ks_path,
            &pass_file,
            &hooks_path,
            &[
                "market",
                "relay",
                "send",
                "--listing",
                &mkt_id,
                "--body",
                "Is it available?",
            ],
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "market relay send: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(
            s.contains("<bba-untrusted-data ")
                && s.contains(&format!(
                    "Sent message {evt_relay_id} to {bob_id} about {mkt_id} (\"Mechanical keyboard\")"
                ))
                && !s.contains("device=")
                && !s.contains("bounty_locked="),
            "unexpected market relay send plain text:\n{s}"
        );
    }

    // 2. `--json` parity spot checks across each module
    for (args, key, expected_val) in [
        (
            vec!["--json", "market", "heartbeat", &mkt_id],
            "listing_id",
            mkt_id.as_str(),
        ),
        (
            vec!["--json", "rfq", "quote", "--rfq", &rfq_id, "--body", "json"],
            "event_id",
            evt_quote_id.as_str(),
        ),
        (
            vec!["--json", "saved-search", "remove", "--id", &svd_id],
            "rule_id",
            svd_id.as_str(),
        ),
        (
            vec!["--json", "rfq-watch", "remove", &srq_id],
            "watch_id",
            srq_id.as_str(),
        ),
        (
            vec![
                "--json", "bounty", "contest", "--id", &bty_id, "--note", "j",
            ],
            "bounty_id",
            bty_id.as_str(),
        ),
        (
            vec![
                "--json",
                "market",
                "relay",
                "send",
                "--listing",
                &mkt_id,
                "--body",
                "json",
            ],
            "event_id",
            evt_relay_id.as_str(),
        ),
        (
            vec!["--json", "market", "flag", &mkt_id, "--kind", "scam"],
            "listing_id",
            mkt_id.as_str(),
        ),
    ] {
        let out = run_hgy(&home, &base_url, &ks_path, &pass_file, &hooks_path, &args).await?;
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        let v: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(v[key], expected_val, "{args:?}: {v}");
    }

    // 3. Hostile server responses with embedded newlines neutralize every token to `[unsafe_*]`
    //    on one line and never emit forged text.
    hostile_mode.store(true, Ordering::Relaxed);
    let proof_hostile = make_proof_json("0xcc02", "10000000");
    for (args, expected) in [
        (
            vec![
                "market",
                "post",
                "--section",
                "for-sale",
                "--title",
                "Hostile",
                "--body",
                "Hostile",
                "--price-cents",
                "5000",
                "--remote",
            ],
            "Posted listing [unsafe_id] (section=for-sale, status=active, price_cents=5000 [unsafe_ident])".to_string(),
        ),
        (
            vec!["rfq", "quote", "--rfq", &rfq_id, "--body", "hostile"],
            "Sent quote [unsafe_id] for RFQ [unsafe_id] (quotes_received=2)".to_string(),
        ),
        (
            vec!["saved-search", "remove", "--id", &svd_id],
            "Removed saved search [unsafe_id] (deleted=true)".to_string(),
        ),
        (
            vec!["rfq-watch", "remove", &srq_id],
            "Removed RFQ watch [unsafe_id] (deleted=true)".to_string(),
        ),
        (
            vec![
                "bounty",
                "settle",
                "--id",
                &bty_id,
                "--recipient",
                &bob_id,
                "--amount-cents",
                "1000",
                "--proof",
                &proof_hostile,
            ],
            "Settled bounty [unsafe_id] (paid_total=1000/1000 cents [unsafe_ident], status=paid, tx_hash=[unsafe_ident])".to_string(),
        ),
        (
            vec!["bounty", "contest", "--id", &bty_id, "--note", "hostile"],
            "Contested bounty [unsafe_id] (judgment=ambiguous, poster_penalized=false, complainant_penalized=false)".to_string(),
        ),
        (
            vec!["market", "flag", &mkt_id, "--kind", "scam"],
            "Flagged listing [unsafe_id] (kind=scam, flags=1, quorum_reached=false, status=[unsafe_ident])".to_string(),
        ),
        (
            vec![
                "market",
                "rate",
                &mkt_id,
                "--ratee",
                &bob_id,
                "--outcome",
                "positive",
            ],
            "Rated [unsafe_id] on listing [unsafe_id] (rating_id=[unsafe_id], outcome=positive)".to_string(),
        ),
        (
            vec![
                "market",
                "resolve",
                &mkt_id,
                "--dismiss",
                "--reason",
                "hostile",
            ],
            "Resolved flag on [unsafe_id] (resolution=[unsafe_ident], cleanup_timer_cancelled=true)".to_string(),
        ),
    ] {
        let out = run_hgy(&home, &base_url, &ks_path, &pass_file, &hooks_path, &args).await?;
        assert_eq!(out.status.code(), Some(0), "hostile {args:?}");
        let s = String::from_utf8_lossy(&out.stdout);
        assert_eq!(s.trim().lines().count(), 1, "hostile {args:?}: {s}");
        assert_eq!(s.trim(), expected, "hostile {args:?}: {s}");
        assert!(!s.contains("FORGED"), "hostile {args:?} leaked FORGED: {s}");
    }

    // Hostile `market relay send` neutralizes malformed server event_id and listing_id inside its fence.
    {
        let out = run_hgy(
            &home,
            &base_url,
            &ks_path,
            &pass_file,
            &hooks_path,
            &[
                "market",
                "relay",
                "send",
                "--listing",
                &mkt_id,
                "--body",
                "hostile",
            ],
        )
        .await?;
        assert_eq!(out.status.code(), Some(0), "hostile market relay send");
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(
            s.contains("<bba-untrusted-data ")
                && s.contains(&format!(
                    "Sent message [unsafe_id] to {bob_id} about [unsafe_id] (\"Mechanical keyboard\")"
                ))
                && !s.contains("FORGED"),
            "hostile market relay send must neutralize event_id and listing_id without leaking FORGED:\n{s}"
        );
    }

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
