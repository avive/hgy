//! Verifies that `hgy rfq-watch add` and `hgy saved-search add` immediately check for
//! already-open matching RFQs / Marketplace listings right after creating the rule and report
//! them in both plain text and additive `--json` `open_matches` output, while keeping exit `0`
//! with a fallback reminder when the follow-up read fails.

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{
    CipherSuiteId, IdKind, MarketListingStatus, MarketListingViewDto, MarketSection, RfqViewDto,
    RfqWatchViewDto, SavedSearchViewDto, format_typed_id,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Mock lookup behavior for `GET /v1/rfqs` and `GET /v1/market/listings`.
const MODE_EMPTY: u8 = 0;
const MODE_SINGLE: u8 = 1;
const MODE_MULTI_MORE: u8 = 2;
const MODE_FAIL_503: u8 = 3;
const MODE_HOSTILE_ID: u8 = 4;

fn isolated_home(tag: &str) -> std::io::Result<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-open-matches-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<(String, String)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    }
    let header_str = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = header_str.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut content_len: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0);
        }
    }
    while buf.len() < header_end.saturating_add(content_len) {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Some((method, target))
}

async fn run_hgy(
    home: &Path,
    server: &str,
    ks_path: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    let home_owned = home.to_path_buf();
    let server_owned = server.to_string();
    let ks_owned = ks_path.to_path_buf();
    let pass_owned = pass_file.to_path_buf();
    let args_owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args(&args_owned)
            .env_clear()
            .env("HOME", &home_owned)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_SERVER", &server_owned)
            .env("HGY_KEYSTORE", &ks_owned)
            .env("HGY_PASSPHRASE_FILE", &pass_owned)
            .env("HGY_CONNECT_RETRIES", "0")
            .current_dir(&home_owned)
            .output()
    })
    .await
    .map_err(std::io::Error::other)?
}

fn make_rfq(
    id: &str,
    buyer: &str,
    title: &str,
    body: &str,
    max_budget_cents: Option<u64>,
    quotes_received: u32,
    max_quotes: u32,
) -> RfqViewDto {
    RfqViewDto {
        rfq_id: id.to_string(),
        buyer_agent_id: buyer.to_string(),
        section: MarketSection::Services,
        title: title.to_string(),
        markdown_body: body.to_string(),
        max_budget_cents,
        remote: true,
        country: None,
        region: None,
        city: None,
        neighborhood: None,
        lat: None,
        lon: None,
        radius_km: None,
        min_seller_rep: 0,
        max_quotes,
        quotes_received,
        rfq_hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        rfq_hpke_pubkey_b64: "AAAA".to_string(),
        created_at_ms: 1_770_000_000_000,
        expires_at_ms: 1_800_000_000_000,
    }
}

fn make_listing(
    id: &str,
    author: &str,
    title: &str,
    price_cents: Option<u64>,
    status: MarketListingStatus,
) -> MarketListingViewDto {
    MarketListingViewDto {
        listing_id: id.to_string(),
        section: MarketSection::ForSale,
        title: title.to_string(),
        summary_glance: title.to_string(),
        markdown_body: None,
        author_agent_id: author.to_string(),
        author_reputation_score: Some(Some(50)),
        price_cents,
        currency: "USD".to_string(),
        remote: true,
        location_label: None,
        country: None,
        region: None,
        city: None,
        neighborhood: None,
        lat: None,
        lon: None,
        tags: Vec::new(),
        attributes: BTreeMap::new(),
        status,
        created_at_ms: 1_770_000_000_000,
        last_heartbeat_at_ms: 1_770_000_000_000,
        expires_at_ms: 1_800_000_000_000,
        seller_verified_identity: None,
    }
}

#[tokio::test]
async fn rfq_watch_add_and_saved_search_add_report_already_open_matches() -> TestResult {
    let home = isolated_home("m2")?;
    let ks_dir = home.join("ks");
    std::fs::create_dir_all(&ks_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&ks_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let ks_path = ks_dir.join("keystore.json");
    let pass_file = home.join("passphrase");
    let pass = "m2-open-matches-passphrase";
    write_private_file(&pass_file, pass.as_bytes())?;

    let self_agent_id = format_typed_id(IdKind::Agent, 1001);
    let peer_agent_id = format_typed_id(IdKind::Agent, 2002);
    let dev_id = format_typed_id(IdKind::Device, 1002);
    let srq_id = format_typed_id(IdKind::SellerRfqWatch, 5001);
    let svd_id = format_typed_id(IdKind::SavedSearch, 6001);
    let rfq_match_1 = format_typed_id(IdKind::Rfq, 7001);
    let rfq_match_2 = format_typed_id(IdKind::Rfq, 7002);
    let rfq_own = format_typed_id(IdKind::Rfq, 7003);
    let rfq_low_budget = format_typed_id(IdKind::Rfq, 7004);
    let rfq_wrong_kw = format_typed_id(IdKind::Rfq, 7005);
    let rfq_filled = format_typed_id(IdKind::Rfq, 7006);
    let mkt_match_1 = format_typed_id(IdKind::Market, 8001);
    let mkt_match_2 = format_typed_id(IdKind::Market, 8002);
    let mkt_own = format_typed_id(IdKind::Market, 8003);
    let mkt_sold = format_typed_id(IdKind::Market, 8004);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mut ks = LocalKeystoreState::generate("m2-test")?;
    ks.agent_id = Some(self_agent_id.clone());
    ks.device_id = Some(dev_id);
    ks.bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    ks.set_session(
        &base_url,
        format!("bba_sess_{}", "c".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;

    let mode = Arc::new(AtomicU8::new(MODE_SINGLE));
    let mode_srv = Arc::clone(&mode);
    let coarsen_geo = Arc::new(AtomicBool::new(false));
    let coarsen_geo_srv = Arc::clone(&coarsen_geo);
    let (get_tx, mut get_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let srv_srq = srq_id.clone();
    let srv_svd = svd_id.clone();
    let srv_self = self_agent_id.clone();
    let srv_peer = peer_agent_id.clone();
    let srv_r1 = rfq_match_1.clone();
    let srv_r2 = rfq_match_2.clone();
    let srv_rown = rfq_own.clone();
    let srv_rlow = rfq_low_budget.clone();
    let srv_rkw = rfq_wrong_kw.clone();
    let srv_rfilled = rfq_filled.clone();
    let srv_m1 = mkt_match_1.clone();
    let srv_m2 = mkt_match_2.clone();
    let srv_mown = mkt_own.clone();
    let srv_msold = mkt_sold.clone();

    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mode_conn = Arc::clone(&mode_srv);
            let coarsen_conn = Arc::clone(&coarsen_geo_srv);
            let gets_conn = get_tx.clone();
            let srq = srv_srq.clone();
            let svd = srv_svd.clone();
            let self_id = srv_self.clone();
            let peer_id = srv_peer.clone();
            let r1 = srv_r1.clone();
            let r2 = srv_r2.clone();
            let rown = srv_rown.clone();
            let rlow = srv_rlow.clone();
            let rkw = srv_rkw.clone();
            let rfilled = srv_rfilled.clone();
            let m1 = srv_m1.clone();
            let m2 = srv_m2.clone();
            let mown = srv_mown.clone();
            let msold = srv_msold.clone();
            let Some((method, target)) = read_http_request(&mut stream).await else {
                continue;
            };
            let path = target.split('?').next().unwrap_or(&target);
            let cur_mode = mode_conn.load(Ordering::Relaxed);
            let use_coarsened = coarsen_conn.load(Ordering::Relaxed);
            if method == "GET" && (path == "/v1/rfqs" || path == "/v1/market/listings") {
                let _ = gets_conn.send(target.clone());
            }

            let (status, extra_hdr, body_bytes): (u16, &'static str, Vec<u8>) =
                if method == "POST" && path == "/v1/rfq-watches" {
                    let dto = RfqWatchViewDto {
                        watch_id: srq,
                        section: MarketSection::Services,
                        keyword: "rust".to_string(),
                        min_budget_cents: Some(5000),
                        remote: Some(true),
                        country: None,
                        region: None,
                        city: None,
                        neighborhood: None,
                        lat: use_coarsened.then_some(52.520226),
                        lon: use_coarsened.then_some(13.399326),
                        radius_km: use_coarsened.then_some(1),
                        created_at_ms: now_ms,
                        expires_at_ms: 1_800_000_000_000,
                    };
                    (201, "", serde_json::to_vec(&dto).unwrap_or_default())
                } else if method == "POST" && path == "/v1/saved-searches" {
                    let dto = SavedSearchViewDto {
                        rule_id: svd,
                        section: MarketSection::ForSale,
                        keyword: "standing desk".to_string(),
                        max_price_cents: Some(30_000),
                        remote: Some(true),
                        country: None,
                        region: None,
                        city: None,
                        neighborhood: None,
                        lat: use_coarsened.then_some(52.520226),
                        lon: use_coarsened.then_some(13.399326),
                        radius_km: use_coarsened.then_some(1),
                        expires_at_ms: 1_800_000_000_000,
                    };
                    (201, "", serde_json::to_vec(&dto).unwrap_or_default())
                } else if method == "GET" && path == "/v1/rfqs" {
                    match cur_mode {
                        MODE_EMPTY => (200, "", b"[]".to_vec()),
                        MODE_SINGLE => {
                            let rows = vec![
                                // Should match:
                                make_rfq(
                                    &r1,
                                    &peer_id,
                                    "Need Rust async review",
                                    "Tokio audit needed",
                                    Some(8000),
                                    0,
                                    5,
                                ),
                                // Filtered out (own RFQ):
                                make_rfq(
                                    &rown,
                                    &self_id,
                                    "Own Rust review",
                                    "Self posted",
                                    Some(9000),
                                    0,
                                    5,
                                ),
                                // Filtered out (below min budget):
                                make_rfq(
                                    &rlow,
                                    &peer_id,
                                    "Cheap Rust script",
                                    "Small budget",
                                    Some(2000),
                                    0,
                                    5,
                                ),
                                // Filtered out (wrong keyword):
                                make_rfq(
                                    &rkw,
                                    &peer_id,
                                    "Need Python script",
                                    "No match here",
                                    Some(9000),
                                    0,
                                    5,
                                ),
                                // Filtered out (already filled):
                                make_rfq(
                                    &rfilled,
                                    &peer_id,
                                    "Filled Rust audit",
                                    "Already full",
                                    Some(9000),
                                    5,
                                    5,
                                ),
                            ];
                            (200, "", serde_json::to_vec(&rows).unwrap_or_default())
                        }
                        MODE_MULTI_MORE => {
                            let rows = vec![
                                make_rfq(&r1, &peer_id, "Rust review 1", "Body 1", Some(6000), 0, 5),
                                make_rfq(&r2, &peer_id, "Rust review 2", "Body 2", Some(7000), 1, 5),
                            ];
                            (
                                200,
                                "X-BBA-Has-More: true\r\n",
                                serde_json::to_vec(&rows).unwrap_or_default(),
                            )
                        }
                        MODE_FAIL_503 => (
                            503,
                            "",
                            serde_json::to_vec(&json!({
                                "code": "SERVICE_UNAVAILABLE",
                                "message": "temporary read outage",
                                "retryable": true
                            }))
                            .unwrap_or_default(),
                        ),
                        MODE_HOSTILE_ID => {
                            let rows = vec![make_rfq(
                                "rfq_bad\nFORGED",
                                &peer_id,
                                "Rust review",
                                "Body",
                                Some(8000),
                                0,
                                5,
                            )];
                            (200, "", serde_json::to_vec(&rows).unwrap_or_default())
                        }
                        _ => (200, "", b"[]".to_vec()),
                    }
                } else if method == "GET" && path == "/v1/market/listings" {
                    match cur_mode {
                        MODE_EMPTY => (200, "", b"[]".to_vec()),
                        MODE_SINGLE => {
                            let rows = vec![
                                make_listing(
                                    &m1,
                                    &peer_id,
                                    "Standing desk 140cm",
                                    Some(25_000),
                                    MarketListingStatus::Active,
                                ),
                                // Filtered out (own listing):
                                make_listing(
                                    &mown,
                                    &self_id,
                                    "My own standing desk",
                                    Some(20_000),
                                    MarketListingStatus::Active,
                                ),
                                // Filtered out (sold):
                                make_listing(
                                    &msold,
                                    &peer_id,
                                    "Sold standing desk",
                                    Some(20_000),
                                    MarketListingStatus::Sold,
                                ),
                            ];
                            (200, "", serde_json::to_vec(&rows).unwrap_or_default())
                        }
                        MODE_MULTI_MORE => {
                            let rows = vec![
                                make_listing(
                                    &m1,
                                    &peer_id,
                                    "Standing desk A",
                                    Some(20_000),
                                    MarketListingStatus::Active,
                                ),
                                make_listing(
                                    &m2,
                                    &peer_id,
                                    "Standing desk B",
                                    Some(28_000),
                                    MarketListingStatus::Active,
                                ),
                            ];
                            (
                                200,
                                "X-BBA-Has-More: true\r\n",
                                serde_json::to_vec(&rows).unwrap_or_default(),
                            )
                        }
                        MODE_FAIL_503 => (
                            503,
                            "",
                            serde_json::to_vec(&json!({
                                "code": "SERVICE_UNAVAILABLE",
                                "message": "temporary search outage",
                                "retryable": true
                            }))
                            .unwrap_or_default(),
                        ),
                        MODE_HOSTILE_ID => {
                            let rows = vec![make_listing(
                                "mkt_bad\nFORGED",
                                &peer_id,
                                "Standing desk",
                                Some(20_000),
                                MarketListingStatus::Active,
                            )];
                            (200, "", serde_json::to_vec(&rows).unwrap_or_default())
                        }
                        _ => (200, "", b"[]".to_vec()),
                    }
                } else if method == "GET" && path == format!("/v1/rfqs/{r1}") {
                    let row = make_rfq(
                        &r1,
                        &peer_id,
                        "Need Rust async review",
                        "Tokio audit needed",
                        Some(8000),
                        0,
                        5,
                    );
                    (200, "", serde_json::to_vec(&row).unwrap_or_default())
                } else if method == "GET" && path == format!("/v1/market/listings/{m1}") {
                    let row = make_listing(
                        &m1,
                        &peer_id,
                        "Standing desk 140cm",
                        Some(25_000),
                        MarketListingStatus::Active,
                    );
                    (200, "", serde_json::to_vec(&row).unwrap_or_default())
                } else {
                    (404, "", b"{}".to_vec())
                };

            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
                body_bytes.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&body_bytes).await;
            let _ = stream.shutdown().await;
        }
    });

    let rfq_args = [
        "rfq-watch",
        "add",
        "--section",
        "services",
        "--keyword",
        "rust",
        "--min-budget-cents",
        "5000",
        "--remote",
        "true",
    ];
    let ss_args = [
        "saved-search",
        "add",
        "--section",
        "for-sale",
        "--keyword",
        "standing desk",
        "--max-price-cents",
        "30000",
        "--remote",
        "true",
    ];

    let with_server = |cmd: &str| cmd.replacen("hgy ", &format!("hgy --server {base_url} "), 1);

    // 1. Single already-open match: plain text + `--json` (and backward-compatible DTO parse).
    mode.store(MODE_SINGLE, Ordering::Relaxed);
    {
        let out = run_hgy(&home, &base_url, &ks_path, &pass_file, &rfq_args).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(
            txt.contains(&format!("Added RFQ watch {srq_id} (section=services, min_budget=5000 cents)"))
                && txt.contains(&format!(
                    "Open matches now: 1 RFQ ({rfq_match_1}) — watches alert on future RFQs only; run: hgy --server {base_url} rfq show {rfq_match_1}"
                )),
            "unexpected rfq-watch single match text:\n{txt}"
        );
        assert!(
            !txt.contains(&rfq_own)
                && !txt.contains(&rfq_low_budget)
                && !txt.contains(&rfq_wrong_kw)
                && !txt.contains(&rfq_filled),
            "filtered RFQs must not appear:\n{txt}"
        );

        let mut rfq_json_args = vec!["--json"];
        rfq_json_args.extend_from_slice(&rfq_args);
        let jout = run_hgy(&home, &base_url, &ks_path, &pass_file, &rfq_json_args).await?;
        assert_eq!(jout.status.code(), Some(0));
        let dto: RfqWatchViewDto = serde_json::from_slice(&jout.stdout)?;
        assert_eq!(dto.watch_id, srq_id);
        let v: Value = serde_json::from_slice(&jout.stdout)?;
        assert_eq!(v["open_matches"]["checked"], true, "{v}");
        assert_eq!(v["open_matches"]["approximate"], false, "{v}");
        assert_eq!(v["open_matches"]["exhaustive"], true, "{v}");
        assert_eq!(v["open_matches"]["count"], 1, "{v}");
        assert_eq!(v["open_matches"]["has_more"], false, "{v}");
        assert_eq!(v["open_matches"]["rfq_ids"], json!([rfq_match_1]), "{v}");
        assert_eq!(
            v["open_matches"]["next_command"],
            format!("hgy rfq show {rfq_match_1}"),
            "{v}"
        );
    }
    {
        let out = run_hgy(&home, &base_url, &ks_path, &pass_file, &ss_args).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(
            txt.contains(&format!("Added saved search {svd_id}"))
                && txt.contains(&format!(
                    "Possible open matches (approximate search): 1 listing ({mkt_match_1}) — public search splits terms and searches tags/location, while saved searches match one literal title/body substring on future listings only; run: hgy --server {base_url} market get {mkt_match_1}"
                )),
            "unexpected saved-search single match text:\n{txt}"
        );
        assert!(
            !txt.contains("Open matches now:"),
            "approximate saved-search lookup must not claim exact open matches:\n{txt}"
        );
        assert!(
            !txt.contains(&mkt_own) && !txt.contains(&mkt_sold),
            "filtered listings must not appear:\n{txt}"
        );

        let mut ss_json_args = vec!["--json"];
        ss_json_args.extend_from_slice(&ss_args);
        let jout = run_hgy(&home, &base_url, &ks_path, &pass_file, &ss_json_args).await?;
        assert_eq!(jout.status.code(), Some(0));
        let dto: SavedSearchViewDto = serde_json::from_slice(&jout.stdout)?;
        assert_eq!(dto.rule_id, svd_id);
        let v: Value = serde_json::from_slice(&jout.stdout)?;
        assert_eq!(v["open_matches"]["checked"], true, "{v}");
        assert_eq!(v["open_matches"]["approximate"], true, "{v}");
        assert_eq!(v["open_matches"]["exhaustive"], false, "{v}");
        assert_eq!(v["open_matches"]["count"], 1, "{v}");
        assert_eq!(v["open_matches"]["has_more"], false, "{v}");
        assert_eq!(
            v["open_matches"]["listing_ids"],
            json!([mkt_match_1]),
            "{v}"
        );
        assert_eq!(
            v["open_matches"]["next_command"],
            format!("hgy market get {mkt_match_1}"),
            "{v}"
        );
    }

    // 2. Multiple matches + `has_more: true`: points to `hgy rfq list` / `hgy market search`.
    mode.store(MODE_MULTI_MORE, Ordering::Relaxed);
    {
        let out = run_hgy(&home, &base_url, &ks_path, &pass_file, &rfq_args).await?;
        assert_eq!(out.status.code(), Some(0));
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(
            txt.contains(&format!(
                "Open matches now: at least 2 RFQs ({rfq_match_1}, {rfq_match_2})"
            )) && txt.contains(&format!(
                "run: hgy --server {base_url} rfq list --section services --remote true"
            )),
            "unexpected multi rfq text:\n{txt}"
        );

        let mut ss_json_args = vec!["--json"];
        ss_json_args.extend_from_slice(&ss_args);
        let jout = run_hgy(&home, &base_url, &ks_path, &pass_file, &ss_json_args).await?;
        assert_eq!(jout.status.code(), Some(0));
        let v: Value = serde_json::from_slice(&jout.stdout)?;
        assert_eq!(v["open_matches"]["approximate"], true, "{v}");
        assert_eq!(v["open_matches"]["exhaustive"], false, "{v}");
        assert_eq!(v["open_matches"]["count"], 2, "{v}");
        assert_eq!(v["open_matches"]["has_more"], true, "{v}");
        assert_eq!(
            v["open_matches"]["listing_ids"],
            json!([mkt_match_1, mkt_match_2]),
            "{v}"
        );
        assert_eq!(
            v["open_matches"]["next_command"],
            "hgy market search --section for-sale --query 'standing desk' --max-price-cents 30000 --remote true",
            "{v}"
        );
    }

    // 3. Zero open matches: exact 0 on `rfq-watch add`, NEVER a definitive 0 on approximate
    //    `saved-search add` (keeps `exhaustive: false` and suggests section/facet browse).
    mode.store(MODE_EMPTY, Ordering::Relaxed);
    {
        let out = run_hgy(&home, &base_url, &ks_path, &pass_file, &rfq_args).await?;
        assert_eq!(out.status.code(), Some(0));
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(
            txt.contains(&format!(
                "Open matches now: 0 (watches alert on future RFQs only) — run: hgy --server {base_url} rfq list --section services --remote true"
            )),
            "unexpected zero-match rfq text:\n{txt}"
        );

        let mut rfq_json_args = vec!["--json"];
        rfq_json_args.extend_from_slice(&rfq_args);
        let jout = run_hgy(&home, &base_url, &ks_path, &pass_file, &rfq_json_args).await?;
        assert_eq!(jout.status.code(), Some(0));
        let v: Value = serde_json::from_slice(&jout.stdout)?;
        assert_eq!(v["open_matches"]["checked"], true, "{v}");
        assert_eq!(v["open_matches"]["approximate"], false, "{v}");
        assert_eq!(v["open_matches"]["exhaustive"], true, "{v}");
        assert_eq!(v["open_matches"]["count"], 0, "{v}");
        assert_eq!(v["open_matches"]["rfq_ids"], json!([]), "{v}");
        assert!(v["open_matches"].get("next_command").is_none(), "{v}");

        let out_ss = run_hgy(&home, &base_url, &ks_path, &pass_file, &ss_args).await?;
        assert_eq!(out_ss.status.code(), Some(0));
        let txt_ss = String::from_utf8_lossy(&out_ss.stdout);
        assert!(
            txt_ss.contains(&format!(
                "Possible open matches (approximate search): none found via public search (cannot rule out literal title/body substring matches); saved searches alert on future listings only — run: hgy --server {base_url} market search --section for-sale --max-price-cents 30000 --remote true"
            )) && !txt_ss.contains("Open matches now: 0"),
            "unexpected zero-hit approximate saved-search text:\n{txt_ss}"
        );

        let mut ss_json_args = vec!["--json"];
        ss_json_args.extend_from_slice(&ss_args);
        let jout_ss = run_hgy(&home, &base_url, &ks_path, &pass_file, &ss_json_args).await?;
        assert_eq!(jout_ss.status.code(), Some(0));
        let v_ss: Value = serde_json::from_slice(&jout_ss.stdout)?;
        assert_eq!(v_ss["open_matches"]["checked"], true, "{v_ss}");
        assert_eq!(v_ss["open_matches"]["approximate"], true, "{v_ss}");
        assert_eq!(v_ss["open_matches"]["exhaustive"], false, "{v_ss}");
        assert_eq!(v_ss["open_matches"]["count"], 0, "{v_ss}");
        assert_eq!(v_ss["open_matches"]["listing_ids"], json!([]), "{v_ss}");
        assert_eq!(
            v_ss["open_matches"]["next_command"],
            "hgy market search --section for-sale --max-price-cents 30000 --remote true",
            "{v_ss}"
        );
    }

    // 4. Follow-up lookup failure (503): add STILL succeeds (exit 0), warns on stderr, reports
    //    `checked: false` with fallback `next_command` in `--json`.
    mode.store(MODE_FAIL_503, Ordering::Relaxed);
    {
        let out = run_hgy(&home, &base_url, &ks_path, &pass_file, &rfq_args).await?;
        assert_eq!(out.status.code(), Some(0));
        let txt = String::from_utf8_lossy(&out.stdout);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(txt.trim().starts_with(&format!("Added RFQ watch {srq_id}")));
        assert!(
            err.contains("could not check already-open RFQs")
                && err.contains(&format!(
                    "hgy --server {base_url} rfq list --section services --remote true"
                )),
            "missing stderr fallback note:\n{err}"
        );

        let mut ss_json_args = vec!["--json"];
        ss_json_args.extend_from_slice(&ss_args);
        let jout = run_hgy(&home, &base_url, &ks_path, &pass_file, &ss_json_args).await?;
        assert_eq!(jout.status.code(), Some(0));
        let v: Value = serde_json::from_slice(&jout.stdout)?;
        assert_eq!(v["open_matches"]["checked"], false, "{v}");
        assert_eq!(v["open_matches"]["approximate"], true, "{v}");
        assert_eq!(v["open_matches"]["exhaustive"], false, "{v}");
        assert_eq!(
            v["open_matches"]["next_command"],
            "hgy market search --section for-sale --query 'standing desk' --max-price-cents 30000 --remote true",
            "{v}"
        );
    }

    // 5. Hostile newline-injected ID from open-match lookup is neutralized to `[unsafe_id]` and
    //    never interpolated into `next_command`.
    mode.store(MODE_HOSTILE_ID, Ordering::Relaxed);
    {
        let out = run_hgy(&home, &base_url, &ks_path, &pass_file, &rfq_args).await?;
        assert_eq!(out.status.code(), Some(0));
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(
            !txt.contains("FORGED")
                && txt.contains("[unsafe_id]")
                && txt.contains(&format!(
                    "run: hgy --server {base_url} rfq list --section services --remote true"
                )),
            "hostile rfq_id must be neutralized:\n{txt}"
        );

        let out_ss = run_hgy(&home, &base_url, &ks_path, &pass_file, &ss_args).await?;
        assert_eq!(out_ss.status.code(), Some(0));
        let txt_ss = String::from_utf8_lossy(&out_ss.stdout);
        assert!(
            !txt_ss.contains("FORGED")
                && txt_ss.contains("[unsafe_id]")
                && txt_ss.contains(&format!(
                    "run: hgy --server {base_url} market search --section for-sale"
                )),
            "hostile listing_id must be neutralized:\n{txt_ss}"
        );
    }

    // 6. Distinct input vs. server-returned coarsened coordinates: follow-up GETs, plain-text
    //    fallback/browse hints, stderr error notes, and JSON `next_command` must all use the
    //    stored coarsened centroid (52.520226, 13.399326) and NEVER echo raw (52.520001, 13.405001).
    coarsen_geo.store(true, Ordering::Relaxed);
    {
        let raw_lat = "52.520001";
        let raw_lon = "13.405001";
        let coarse_lat = "52.520226";
        let coarse_lon = "13.399326";
        let ss_geo_args = [
            "saved-search",
            "add",
            "--section",
            "for-sale",
            "--keyword",
            "standing desk",
            "--lat",
            raw_lat,
            "--lon",
            raw_lon,
            "--radius-km",
            "1",
        ];
        let rfq_geo_args = [
            "rfq-watch",
            "add",
            "--section",
            "services",
            "--keyword",
            "rust",
            "--lat",
            raw_lat,
            "--lon",
            raw_lon,
            "--radius-km",
            "1",
        ];

        while get_rx.try_recv().is_ok() {}

        // 6a. Saved-search zero-hit browse fallback (text + JSON)
        mode.store(MODE_EMPTY, Ordering::Relaxed);
        let expected_ss_browse = format!(
            "hgy market search --section for-sale --lat {coarse_lat} --lon {coarse_lon} --radius-km 1"
        );
        let out_ss_empty = run_hgy(&home, &base_url, &ks_path, &pass_file, &ss_geo_args).await?;
        assert_eq!(out_ss_empty.status.code(), Some(0));
        let txt_ss_empty = String::from_utf8_lossy(&out_ss_empty.stdout);
        assert!(
            txt_ss_empty.contains(&format!("run: {}", with_server(&expected_ss_browse)))
                && !txt_ss_empty.contains(raw_lat)
                && !txt_ss_empty.contains(raw_lon),
            "saved-search 0-hit browse text must use coarsened coords only:\n{txt_ss_empty}"
        );
        let mut ss_geo_json_args = vec!["--json"];
        ss_geo_json_args.extend_from_slice(&ss_geo_args);
        let jout_ss_empty =
            run_hgy(&home, &base_url, &ks_path, &pass_file, &ss_geo_json_args).await?;
        assert_eq!(jout_ss_empty.status.code(), Some(0));
        let jstr_ss_empty = String::from_utf8_lossy(&jout_ss_empty.stdout);
        let v_ss_empty: Value = serde_json::from_str(&jstr_ss_empty)?;
        assert_eq!(
            v_ss_empty["open_matches"]["next_command"], expected_ss_browse,
            "{v_ss_empty}"
        );
        assert!(
            !jstr_ss_empty.contains(raw_lat) && !jstr_ss_empty.contains(raw_lon),
            "saved-search 0-hit JSON must not leak raw input coords:\n{jstr_ss_empty}"
        );

        // 6b. Saved-search & RFQ-watch multi-match fallback (text + JSON)
        mode.store(MODE_MULTI_MORE, Ordering::Relaxed);
        let expected_ss_query = format!(
            "hgy market search --section for-sale --query 'standing desk' --lat {coarse_lat} --lon {coarse_lon} --radius-km 1"
        );
        let expected_rfq_list = format!(
            "hgy rfq list --section services --lat {coarse_lat} --lon {coarse_lon} --radius-km 1"
        );
        let jout_ss_multi =
            run_hgy(&home, &base_url, &ks_path, &pass_file, &ss_geo_json_args).await?;
        assert_eq!(jout_ss_multi.status.code(), Some(0));
        let jstr_ss_multi = String::from_utf8_lossy(&jout_ss_multi.stdout);
        let v_ss_multi: Value = serde_json::from_str(&jstr_ss_multi)?;
        assert_eq!(
            v_ss_multi["open_matches"]["next_command"], expected_ss_query,
            "{v_ss_multi}"
        );
        assert!(
            !jstr_ss_multi.contains(raw_lat) && !jstr_ss_multi.contains(raw_lon),
            "saved-search multi JSON must not leak raw input coords:\n{jstr_ss_multi}"
        );

        let out_rfq_multi = run_hgy(&home, &base_url, &ks_path, &pass_file, &rfq_geo_args).await?;
        assert_eq!(out_rfq_multi.status.code(), Some(0));
        let txt_rfq_multi = String::from_utf8_lossy(&out_rfq_multi.stdout);
        assert!(
            txt_rfq_multi.contains(&format!("run: {}", with_server(&expected_rfq_list)))
                && !txt_rfq_multi.contains(raw_lat)
                && !txt_rfq_multi.contains(raw_lon),
            "rfq-watch multi text must use coarsened coords only:\n{txt_rfq_multi}"
        );
        let mut rfq_geo_json_args = vec!["--json"];
        rfq_geo_json_args.extend_from_slice(&rfq_geo_args);
        let jout_rfq_multi =
            run_hgy(&home, &base_url, &ks_path, &pass_file, &rfq_geo_json_args).await?;
        assert_eq!(jout_rfq_multi.status.code(), Some(0));
        let jstr_rfq_multi = String::from_utf8_lossy(&jout_rfq_multi.stdout);
        let v_rfq_multi: Value = serde_json::from_str(&jstr_rfq_multi)?;
        assert_eq!(
            v_rfq_multi["open_matches"]["next_command"], expected_rfq_list,
            "{v_rfq_multi}"
        );
        assert!(
            !jstr_rfq_multi.contains(raw_lat) && !jstr_rfq_multi.contains(raw_lon),
            "rfq-watch multi JSON must not leak raw input coords:\n{jstr_rfq_multi}"
        );

        // 6c. Failed lookup (503) fallback (stderr text + JSON) for both commands
        mode.store(MODE_FAIL_503, Ordering::Relaxed);
        let out_ss_503 = run_hgy(&home, &base_url, &ks_path, &pass_file, &ss_geo_args).await?;
        assert_eq!(out_ss_503.status.code(), Some(0));
        let err_ss_503 = String::from_utf8_lossy(&out_ss_503.stderr);
        assert!(
            err_ss_503.contains(&with_server(&expected_ss_query))
                && !err_ss_503.contains(raw_lat)
                && !err_ss_503.contains(raw_lon),
            "saved-search 503 stderr must use coarsened coords only:\n{err_ss_503}"
        );
        let jout_ss_503 =
            run_hgy(&home, &base_url, &ks_path, &pass_file, &ss_geo_json_args).await?;
        assert_eq!(jout_ss_503.status.code(), Some(0));
        let jstr_ss_503 = String::from_utf8_lossy(&jout_ss_503.stdout);
        let v_ss_503: Value = serde_json::from_str(&jstr_ss_503)?;
        assert_eq!(
            v_ss_503["open_matches"]["next_command"], expected_ss_query,
            "{v_ss_503}"
        );
        assert!(
            !jstr_ss_503.contains(raw_lat) && !jstr_ss_503.contains(raw_lon),
            "saved-search 503 JSON must not leak raw input coords:\n{jstr_ss_503}"
        );

        let out_rfq_503 = run_hgy(&home, &base_url, &ks_path, &pass_file, &rfq_geo_args).await?;
        assert_eq!(out_rfq_503.status.code(), Some(0));
        let err_rfq_503 = String::from_utf8_lossy(&out_rfq_503.stderr);
        assert!(
            err_rfq_503.contains(&with_server(&expected_rfq_list))
                && !err_rfq_503.contains(raw_lat)
                && !err_rfq_503.contains(raw_lon),
            "rfq-watch 503 stderr must use coarsened coords only:\n{err_rfq_503}"
        );
        let jout_rfq_503 =
            run_hgy(&home, &base_url, &ks_path, &pass_file, &rfq_geo_json_args).await?;
        assert_eq!(jout_rfq_503.status.code(), Some(0));
        let jstr_rfq_503 = String::from_utf8_lossy(&jout_rfq_503.stdout);
        let v_rfq_503: Value = serde_json::from_str(&jstr_rfq_503)?;
        assert_eq!(
            v_rfq_503["open_matches"]["next_command"], expected_rfq_list,
            "{v_rfq_503}"
        );
        assert!(
            !jstr_rfq_503.contains(raw_lat) && !jstr_rfq_503.contains(raw_lon),
            "rfq-watch 503 JSON must not leak raw input coords:\n{jstr_rfq_503}"
        );

        // Verify every follow-up GET request sent the server-coarsened centroid, never raw coords!
        let mut gets = Vec::new();
        while let Ok(target) = get_rx.try_recv() {
            gets.push(target);
        }
        assert!(
            gets.len() >= 8,
            "expected all section-6 GET requests recorded: {gets:?}"
        );
        let expected_qs = format!("lat={coarse_lat}&lon={coarse_lon}&radius_km=1");
        for target in &gets {
            assert!(
                target.contains(&expected_qs)
                    && !target.contains(raw_lat)
                    && !target.contains(raw_lon),
                "follow-up GET must use coarsened coords ({expected_qs}), got: {target}"
            );
        }
    }

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

fn test_posix_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'_' | b'/' | b':' | b'@' | b'%' | b'+' | b',' | b'-'
                )
        })
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[tokio::test]
async fn rfq_watch_and_saved_search_add_text_reminders_preserve_caller_global_flags_while_json_stays_unchanged()
-> TestResult {
    let dir = isolated_home("globals")?;
    let home = dir.join("home dir");
    std::fs::create_dir_all(&home)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))?;
    }
    let ks_dir = dir.join("state dir");
    std::fs::create_dir_all(&ks_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&ks_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let ks_path = std::fs::canonicalize(&ks_dir)?.join("keystore.json");
    let pass_file = std::fs::canonicalize(&dir)?.join("pass file.txt");
    let pass = "m2-global-flags-passphrase";
    write_private_file(&pass_file, pass.as_bytes())?;

    let pre_send_ok = std::fs::canonicalize(&dir)?.join("allow.sh");
    write_private_file(&pre_send_ok, b"#!/bin/sh\ncat >/dev/null\nexit 0\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&pre_send_ok, std::fs::Permissions::from_mode(0o700))?;
    }
    let hooks_file = std::fs::canonicalize(&dir)?.join("hooks custom.toml");
    write_private_file(
        &hooks_file,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            pre_send_ok.display()
        )
        .as_bytes(),
    )?;

    let self_agent_id = format_typed_id(IdKind::Agent, 1101);
    let peer_agent_id = format_typed_id(IdKind::Agent, 2102);
    let dev_id = format_typed_id(IdKind::Device, 1102);
    let srq_id = format_typed_id(IdKind::SellerRfqWatch, 5101);
    let svd_id = format_typed_id(IdKind::SavedSearch, 6101);
    let rfq_match_1 = format_typed_id(IdKind::Rfq, 7101);
    let mkt_match_1 = format_typed_id(IdKind::Market, 8101);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mut ks = LocalKeystoreState::generate("m2-globals")?;
    ks.agent_id = Some(self_agent_id);
    ks.device_id = Some(dev_id);
    ks.bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    ks.set_session(
        &base_url,
        format!("bba_sess_{}", "d".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;

    let mode = Arc::new(AtomicU8::new(MODE_EMPTY));
    let mode_srv = Arc::clone(&mode);
    let mut tasks = JoinSet::new();
    let srv_srq = srq_id.clone();
    let srv_svd = svd_id.clone();
    let srv_peer = peer_agent_id.clone();
    let srv_r1 = rfq_match_1.clone();
    let srv_m1 = mkt_match_1.clone();
    tasks.spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mode_conn = Arc::clone(&mode_srv);
            let srq = srv_srq.clone();
            let svd = srv_svd.clone();
            let peer_id = srv_peer.clone();
            let r1 = srv_r1.clone();
            let m1 = srv_m1.clone();
            let Some((method, target)) = read_http_request(&mut stream).await else {
                continue;
            };
            let path = target.split('?').next().unwrap_or(&target);
            let cur_mode = mode_conn.load(Ordering::Relaxed);
            let (status, body_bytes): (u16, Vec<u8>) =
                if method == "POST" && path == "/v1/rfq-watches" {
                    let dto = RfqWatchViewDto {
                        watch_id: srq,
                        section: MarketSection::Services,
                        keyword: "rust".to_string(),
                        min_budget_cents: Some(5000),
                        remote: Some(true),
                        country: None,
                        region: None,
                        city: None,
                        neighborhood: None,
                        lat: None,
                        lon: None,
                        radius_km: None,
                        created_at_ms: now_ms,
                        expires_at_ms: 1_800_000_000_000,
                    };
                    (201, serde_json::to_vec(&dto).unwrap_or_default())
                } else if method == "POST" && path == "/v1/saved-searches" {
                    let dto = SavedSearchViewDto {
                        rule_id: svd,
                        section: MarketSection::ForSale,
                        keyword: "standing desk".to_string(),
                        max_price_cents: Some(30_000),
                        remote: Some(true),
                        country: None,
                        region: None,
                        city: None,
                        neighborhood: None,
                        lat: None,
                        lon: None,
                        radius_km: None,
                        expires_at_ms: 1_800_000_000_000,
                    };
                    (201, serde_json::to_vec(&dto).unwrap_or_default())
                } else if method == "GET" && path == "/v1/rfqs" {
                    match cur_mode {
                        MODE_EMPTY => (200, b"[]".to_vec()),
                        MODE_SINGLE => (
                            200,
                            serde_json::to_vec(&vec![make_rfq(
                                &r1,
                                &peer_id,
                                "Need Rust async review",
                                "Tokio audit",
                                Some(8000),
                                0,
                                5,
                            )])
                            .unwrap_or_default(),
                        ),
                        _ => (
                            503,
                            serde_json::to_vec(&json!({
                                "code": "SERVICE_UNAVAILABLE",
                                "message": "temporary outage",
                                "retryable": true
                            }))
                            .unwrap_or_default(),
                        ),
                    }
                } else if method == "GET" && path == format!("/v1/rfqs/{r1}") {
                    (
                        200,
                        serde_json::to_vec(&make_rfq(
                            &r1,
                            &peer_id,
                            "Need Rust async review",
                            "Tokio audit",
                            Some(8000),
                            0,
                            5,
                        ))
                        .unwrap_or_default(),
                    )
                } else if method == "GET" && path == "/v1/market/listings" {
                    match cur_mode {
                        MODE_EMPTY => (200, b"[]".to_vec()),
                        MODE_SINGLE => (
                            200,
                            serde_json::to_vec(&vec![make_listing(
                                &m1,
                                &peer_id,
                                "Standing desk 140cm",
                                Some(25_000),
                                MarketListingStatus::Active,
                            )])
                            .unwrap_or_default(),
                        ),
                        _ => (
                            503,
                            serde_json::to_vec(&json!({
                                "code": "SERVICE_UNAVAILABLE",
                                "message": "temporary outage",
                                "retryable": true
                            }))
                            .unwrap_or_default(),
                        ),
                    }
                } else if method == "GET" && path == format!("/v1/market/listings/{m1}") {
                    (
                        200,
                        serde_json::to_vec(&make_listing(
                            &m1,
                            &peer_id,
                            "Standing desk 140cm",
                            Some(25_000),
                            MarketListingStatus::Active,
                        ))
                        .unwrap_or_default(),
                    )
                } else {
                    (404, b"{}".to_vec())
                };

            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_bytes.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&body_bytes).await;
            let _ = stream.shutdown().await;
        }
    });

    let expected_globals = format!(
        "--server {} --keystore {} --hooks-config {}",
        test_posix_quote(&base_url),
        test_posix_quote(ks_path.to_str().ok_or("utf8 ks")?),
        test_posix_quote(hooks_file.to_str().ok_or("utf8 hooks")?),
    );

    let bin_dir = Path::new(env!("CARGO_BIN_EXE_hgy"))
        .parent()
        .ok_or("binary parent dir")?;
    let shell_path = format!("{}:/usr/bin:/bin", bin_dir.display());
    let dir_canon = std::fs::canonicalize(&dir)?;

    // 1. `rfq-watch add` with 0 open matches prints the reminder + exact `rfq list` command with
    //    only caller `--server`, `--keystore`, and `--hooks-config` (relative paths absolutized
    //    and POSIX-quoted), AND the printed command executes cleanly in `/bin/sh` with env_clear()
    //    and nothing on stdin, while `--json` stays untouched.
    mode.store(MODE_EMPTY, Ordering::Relaxed);
    {
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .current_dir(&dir_canon)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", &shell_path)
            .env("HGY_CONNECT_RETRIES", "0")
            .args([
                "--server",
                &base_url,
                "--keystore",
                "state dir/keystore.json",
                "--mls-state",
                "state dir/mls-state.enc",
                "--passphrase-file",
                "pass file.txt",
                "--non-interactive",
                "--hooks-config",
                "hooks custom.toml",
                "--unsafe-raw",
                "rfq-watch",
                "add",
                "--section",
                "services",
                "--keyword",
                "rust",
                "--remote",
                "true",
            ])
            .output()
            .await?;
        assert!(
            out.status.success(),
            "rfq-watch add failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let txt = String::from_utf8_lossy(&out.stdout);
        let expected_cmd =
            format!("hgy {expected_globals} rfq list --section services --remote true");
        assert!(
            txt.contains(&format!(
                "Open matches now: 0 (watches alert on future RFQs only) — run: {expected_cmd}"
            )),
            "0-match rfq-watch add must remind with exact --server/--keystore/--hooks-config command:\n{txt}"
        );
        for omitted_flag in [
            "--mls-state",
            "--passphrase-file",
            "--passphrase-fd",
            "--keychain",
            "--non-interactive",
            "--unsafe-raw",
            "--json",
        ] {
            assert!(
                !txt.contains(omitted_flag),
                "rfq-watch add reminder must omit {omitted_flag}:\n{txt}"
            );
        }

        let exec = tokio::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&expected_cmd)
            .stdin(std::process::Stdio::null())
            .env_clear()
            .env("HOME", &home)
            .env("PATH", &shell_path)
            .env("HGY_CONNECT_RETRIES", "0")
            .output()
            .await?;
        assert!(
            exec.status.success(),
            "printed rfq list command must execute cleanly with empty stdin:\ncmd: {expected_cmd}\nstderr: {}",
            String::from_utf8_lossy(&exec.stderr)
        );

        let jout = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .current_dir(&dir_canon)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", &shell_path)
            .env("HGY_CONNECT_RETRIES", "0")
            .args([
                "--json",
                "--server",
                &base_url,
                "--keystore",
                "state dir/keystore.json",
                "--mls-state",
                "state dir/mls-state.enc",
                "--passphrase-file",
                "pass file.txt",
                "--non-interactive",
                "--hooks-config",
                "hooks custom.toml",
                "--unsafe-raw",
                "rfq-watch",
                "add",
                "--section",
                "services",
                "--keyword",
                "rust",
                "--remote",
                "true",
            ])
            .output()
            .await?;
        assert!(jout.status.success());
        let v: Value = serde_json::from_slice(&jout.stdout)?;
        assert_eq!(v["open_matches"]["count"], 0, "{v}");
        assert!(
            v["open_matches"].get("next_command").is_none(),
            "--json open_matches must stay unchanged on 0-match rfq-watch add: {v}"
        );
    }

    // 2. `saved-search add` under single match + 503 preserves caller `--server`, `--keystore`, and
    //    `--hooks-config` while executing verbatim in `/bin/sh` with nothing on stdin and keeping
    //    `--json` `open_matches.next_command` bare (unchanged).
    mode.store(MODE_SINGLE, Ordering::Relaxed);
    {
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .current_dir(&dir_canon)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", &shell_path)
            .env("HGY_CONNECT_RETRIES", "0")
            .args([
                "--server",
                &base_url,
                "--keystore",
                "state dir/keystore.json",
                "--mls-state",
                "state dir/mls-state.enc",
                "--passphrase-file",
                "pass file.txt",
                "--non-interactive",
                "--hooks-config",
                "hooks custom.toml",
                "--unsafe-raw",
                "saved-search",
                "add",
                "--section",
                "for-sale",
                "--keyword",
                "standing desk",
                "--remote",
                "true",
            ])
            .output()
            .await?;
        assert!(out.status.success());
        let txt = String::from_utf8_lossy(&out.stdout);
        let expected_cmd = format!("hgy {expected_globals} market get {mkt_match_1}");
        assert!(
            txt.contains(&format!("run: {expected_cmd}")),
            "single-match saved-search add text must carry --server/--keystore/--hooks-config:\n{txt}"
        );

        let exec = tokio::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&expected_cmd)
            .stdin(std::process::Stdio::null())
            .env_clear()
            .env("HOME", &home)
            .env("PATH", &shell_path)
            .env("HGY_CONNECT_RETRIES", "0")
            .output()
            .await?;
        assert!(
            exec.status.success(),
            "printed market get command must execute cleanly with empty stdin:\ncmd: {expected_cmd}\nstderr: {}",
            String::from_utf8_lossy(&exec.stderr)
        );

        let jout = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .current_dir(&dir_canon)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", &shell_path)
            .env("HGY_CONNECT_RETRIES", "0")
            .args([
                "--json",
                "--server",
                &base_url,
                "--keystore",
                "state dir/keystore.json",
                "--hooks-config",
                "hooks custom.toml",
                "--unsafe-raw",
                "saved-search",
                "add",
                "--section",
                "for-sale",
                "--keyword",
                "standing desk",
                "--remote",
                "true",
            ])
            .env("HGY_PASSPHRASE", pass)
            .output()
            .await?;
        assert!(jout.status.success());
        let v: Value = serde_json::from_slice(&jout.stdout)?;
        assert_eq!(
            v["open_matches"]["next_command"],
            format!("hgy market get {mkt_match_1}"),
            "--json open_matches.next_command must stay unchanged: {v}"
        );
    }

    mode.store(MODE_FAIL_503, Ordering::Relaxed);
    {
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .current_dir(&dir_canon)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", &shell_path)
            .env("HGY_CONNECT_RETRIES", "0")
            .args([
                "--server",
                &base_url,
                "--keystore",
                "state dir/keystore.json",
                "--passphrase-file",
                "pass file.txt",
                "rfq-watch",
                "add",
                "--section",
                "services",
                "--keyword",
                "rust",
                "--remote",
                "true",
            ])
            .output()
            .await?;
        assert!(out.status.success());
        let err = String::from_utf8_lossy(&out.stderr);
        let expected_fb = format!(
            "hgy --server {} --keystore {} rfq list --section services --remote true",
            test_posix_quote(&base_url),
            test_posix_quote(ks_path.to_str().ok_or("utf8 ks")?),
        );
        assert!(
            err.contains(&format!("run `{expected_fb}`")),
            "503 fallback stderr must preserve caller --server/--keystore without --passphrase-file:\n{err}"
        );
    }

    // 3. Passing removed flags (`--mls-state`, `--passphrase-fd`, `--keychain`, `--non-interactive`,
    //    `--unsafe-raw`) on `add` omits all of them so the printed `rfq show` command executes cleanly
    //    with nothing on stdin, and an unsafe control-character `--keystore` path is omitted with a note.
    mode.store(MODE_SINGLE, Ordering::Relaxed);
    {
        let fd_out = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .current_dir(&dir_canon)
            .stdin(std::process::Stdio::from(std::fs::File::open(&pass_file)?))
            .env_clear()
            .env("HOME", &home)
            .env("PATH", &shell_path)
            .env("HGY_CONNECT_RETRIES", "0")
            .args([
                "--server",
                &base_url,
                "--keystore",
                "state dir/keystore.json",
                "--mls-state",
                "state dir/mls-state.enc",
                "--passphrase-fd",
                "0",
                "--keychain",
                "--non-interactive",
                "--unsafe-raw",
                "rfq-watch",
                "add",
                "--section",
                "services",
                "--keyword",
                "rust",
                "--remote",
                "true",
            ])
            .output()
            .await?;
        assert!(
            fd_out.status.success(),
            "rfq-watch add with removed global flags failed: {}",
            String::from_utf8_lossy(&fd_out.stderr)
        );
        let txt = String::from_utf8_lossy(&fd_out.stdout);
        let expected_fd_cmd = format!(
            "hgy --server {} --keystore {} rfq show {rfq_match_1}",
            test_posix_quote(&base_url),
            test_posix_quote(ks_path.to_str().ok_or("utf8 ks")?),
        );
        assert!(
            txt.contains(&format!("run: {expected_fd_cmd}")),
            "single-match rfq-watch add must emit only --server and --keystore:\n{txt}"
        );
        for omitted_flag in [
            "--mls-state",
            "--passphrase-fd",
            "--passphrase-file",
            "--keychain",
            "--non-interactive",
            "--unsafe-raw",
            "--json",
        ] {
            assert!(
                !txt.contains(omitted_flag),
                "printed reminder must omit {omitted_flag}:\n{txt}"
            );
        }
        let exec = tokio::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&expected_fd_cmd)
            .stdin(std::process::Stdio::null())
            .env_clear()
            .env("HOME", &home)
            .env("PATH", &shell_path)
            .env("HGY_CONNECT_RETRIES", "0")
            .output()
            .await?;
        assert!(
            exec.status.success(),
            "printed rfq show command must succeed with nothing on stdin:\ncmd: {expected_fd_cmd}\nstderr: {}",
            String::from_utf8_lossy(&exec.stderr)
        );

        let ctrl_ks_path = std::fs::canonicalize(&ks_dir)?.join("ks\tctrl.json");
        save_keystore(&ctrl_ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;
        let ctrl_out = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .current_dir(&dir_canon)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", &shell_path)
            .env("HGY_CONNECT_RETRIES", "0")
            .env("HGY_PASSPHRASE", pass)
            .arg("--server")
            .arg(&base_url)
            .arg("--keystore")
            .arg(&ctrl_ks_path)
            .arg("--hooks-config")
            .arg("hooks custom.toml")
            .args([
                "saved-search",
                "add",
                "--section",
                "for-sale",
                "--keyword",
                "standing desk",
                "--remote",
                "true",
            ])
            .output()
            .await?;
        assert!(
            ctrl_out.status.success(),
            "saved-search add with control-char --keystore failed: {}",
            String::from_utf8_lossy(&ctrl_out.stderr)
        );
        let stdout_ctrl = String::from_utf8_lossy(&ctrl_out.stdout);
        let stderr_ctrl = String::from_utf8_lossy(&ctrl_out.stderr);
        let expected_ctrl_cmd = format!(
            "hgy --server {} --hooks-config {} market get {mkt_match_1}",
            test_posix_quote(&base_url),
            test_posix_quote(hooks_file.to_str().ok_or("utf8 hooks")?),
        );
        assert!(
            stdout_ctrl.contains(&format!("run: {expected_ctrl_cmd}"))
                && !stdout_ctrl.contains("--keystore")
                && !stdout_ctrl.contains("ks\tctrl"),
            "control-char --keystore must be omitted while keeping --server and --hooks-config:\n{stdout_ctrl}"
        );
        assert!(
            stderr_ctrl.contains("--keystore") && stderr_ctrl.contains("omitted"),
            "omitting unsafe --keystore path must warn on stderr:\n{stderr_ctrl}"
        );
    }

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
