//! End-to-end CLI tests for `hgy market post --attr` (section-typed attributes) and
//! `hgy market search --attr` round-trip filtering:
//! - Canonical `--attr key:value` and alternate `--attr key=value` accepted on both commands,
//!   splitting at the first `:` or `=` so values may freely contain either separator.
//! - Every section's schema (`for-sale`, `housing`, `jobs`, `gigs`, `services`, `community`,
//!   `agent-digital`) matches `docs/domain-rules-spec.md` §4.1.
//! - Listings carrying `--attr` sign with `protocol_version = 2` (`bba-market-create-v2`),
//!   keep top-level `currency = "USD"`, and forward `attributes` to `[pre_send]` hooks.
//! - `hgy market search --attr` emits canonical `attrs=key:value` query parameters on the wire
//!   and matches posted listings via shared `bba_safety::normalize_attr_pair` semantics.
//! - Unknown keys, bad types/enums, range inversions, duplicates, overlong/multi-line values,
//!   and DLP secrets fail closed locally with clear section-aware errors and zero HTTP traffic.

use bba_crypto::{
    MarketCreateV2SignInput, canonical_auth_challenge_bytes, canonical_market_create_v2_bytes,
    geo_deg_to_e6, verify_ml_dsa_87,
};
use bba_proto::{
    ApiErrorBody, AuthChallengeRequestDto, AuthChallengeResponseDto, AuthSessionRequestDto,
    AuthSessionResponseDto, CreateMarketListingDto, ErrorCode, IdKind, MarketListingStatus,
    MarketListingViewDto, MarketSection, WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode,
    format_typed_id, parse_typed_id,
};
use bba_safety::{normalize_attr_pair, parse_attr_filter_segments};
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "bba-market-attrs-test-{label}-{}-{nanos}",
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
    keystore: &Path,
    pass_file: &Path,
    hooks_config: Option<&Path>,
    extra_args: &[&str],
) -> std::io::Result<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.args(extra_args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", server_url)
        .env("HGY_KEYSTORE", keystore)
        .env("HGY_PASSPHRASE_FILE", pass_file);
    if let Some(hooks) = hooks_config {
        cmd.env("HGY_HOOKS_CONFIG", hooks);
    }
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

fn percent_decode(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .map_err(|_| "invalid percent utf8".to_string())?;
                let val =
                    u8::from_str_radix(hex, 16).map_err(|_| "invalid percent hex".to_string())?;
                out.push(val);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "decoded query not valid utf8".to_string())
}

fn json_resp<T: serde::Serialize>(status: StatusCode, val: &T) -> (StatusCode, Vec<u8>) {
    (status, serde_json::to_vec(val).unwrap_or_default())
}

fn err_resp(status: StatusCode, code: &str, msg: &str) -> (StatusCode, Vec<u8>) {
    json_resp(
        status,
        &json!({
            "code": code,
            "message": msg,
            "retryable": false,
        }),
    )
}

#[derive(Clone)]
struct RecordedPost {
    listing_id: String,
    protocol_version: u16,
    section: MarketSection,
    currency: String,
    remote: bool,
    attributes: BTreeMap<String, String>,
}

struct MockMarketState {
    agent_id: u64,
    device_id: u64,
    device_signing_pubkey: Vec<u8>,
    auth_challenges: HashMap<String, [u8; 32]>,
    session_token: Option<String>,
    next_listing_id: u64,
    listings: Vec<MarketListingViewDto>,
    recorded_posts: Vec<RecordedPost>,
    requests: Vec<(String, String)>,
}

struct MockSnapshot {
    requests: Vec<(String, String)>,
    recorded_posts: Vec<RecordedPost>,
}

enum MockControl {
    ClearRequests(oneshot::Sender<()>),
    Snapshot(oneshot::Sender<MockSnapshot>),
    Stop,
}

fn handle_mock_request(
    method: &str,
    raw_target: &str,
    auth_hdr: Option<&str>,
    body_bytes: &[u8],
    st: &mut MockMarketState,
) -> (StatusCode, Vec<u8>) {
    let (path, query) = raw_target
        .split_once('?')
        .map_or((raw_target, ""), |(p, q)| (p, q));
    st.requests
        .push((method.to_string(), raw_target.to_string()));

    let authed = auth_hdr
        .and_then(|h| h.strip_prefix("Bearer "))
        .is_some_and(|tok| st.session_token.as_deref() == Some(tok));

    match (method, path) {
        ("POST", "/v1/auth/challenge") => {
            let Ok(dto) = serde_json::from_slice::<AuthChallengeRequestDto>(body_bytes) else {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_INPUT",
                    "bad challenge req",
                );
            };
            let aid = parse_typed_id(IdKind::Agent, &dto.agent_id).unwrap_or(0);
            let did = parse_typed_id(IdKind::Device, &dto.device_id).unwrap_or(0);
            if aid != st.agent_id || did != st.device_id {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "unknown device");
            }
            let chal_id = format!("chal_{}", st.auth_challenges.len() + 1);
            let chal_bytes = [0x42u8; 32];
            st.auth_challenges.insert(chal_id.clone(), chal_bytes);
            json_resp(
                StatusCode::OK,
                &AuthChallengeResponseDto {
                    challenge_id: chal_id,
                    challenge_b64: b64_encode(&chal_bytes),
                    expires_at_ms: 9_999_999_999_999,
                    agent_id: None,
                },
            )
        }
        ("POST", "/v1/auth/session") => {
            let Ok(dto) = serde_json::from_slice::<AuthSessionRequestDto>(body_bytes) else {
                return err_resp(StatusCode::BAD_REQUEST, "INVALID_INPUT", "bad session req");
            };
            let Some(chal_bytes) = st.auth_challenges.remove(&dto.challenge_id) else {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "missing challenge",
                );
            };
            let canonical = canonical_auth_challenge_bytes(
                dto.protocol_version,
                dto.signature_suite,
                st.agent_id,
                st.device_id,
                &dto.challenge_id,
                &chal_bytes,
            );
            let sig = b64_decode(&dto.device_signature_b64).unwrap_or_default();
            if verify_ml_dsa_87(&st.device_signing_pubkey, &canonical, &sig).is_err() {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "INVALID_SIGNATURE",
                    "invalid device signature",
                );
            }
            let tok = "bba_mock_market_attrs_token".to_string();
            st.session_token = Some(tok.clone());
            json_resp(
                StatusCode::OK,
                &AuthSessionResponseDto {
                    session_token: tok,
                    expires_at_ms: 9_999_999_999_999,
                },
            )
        }
        ("POST", "/v1/market/listings") => {
            if !authed {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing session");
            }
            let Ok(dto) = serde_json::from_slice::<CreateMarketListingDto>(body_bytes) else {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_INPUT",
                    "bad create market listing dto",
                );
            };
            if dto.protocol_version != WIRE_PROTOCOL_VERSION_V2 {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_INPUT",
                    "listings with attributes must sign under protocol_version 2",
                );
            }
            let Some(ts) = dto.signed_at_ms else {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_INPUT",
                    "missing signed_at_ms",
                );
            };
            let nonce = dto
                .client_nonce_b64
                .as_deref()
                .and_then(|s| b64_decode(s).ok())
                .unwrap_or_default();
            if nonce.len() != 16 {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_INPUT",
                    "client_nonce_b64 must decode to 16 bytes",
                );
            }
            let sign_bytes = canonical_market_create_v2_bytes(&MarketCreateV2SignInput {
                suite: dto.signature_suite,
                section: dto.section,
                title: &dto.title,
                markdown_body: &dto.markdown_body,
                price_cents: dto.price_cents,
                currency: &dto.currency,
                remote: dto.remote,
                location_label: dto.location_label.as_deref(),
                country: dto.country.as_deref(),
                region: dto.region.as_deref(),
                city: dto.city.as_deref(),
                neighborhood: dto.neighborhood.as_deref(),
                lat_e6: dto.lat.map(geo_deg_to_e6),
                lon_e6: dto.lon.map(geo_deg_to_e6),
                tags: &dto.tags,
                attributes: &dto.attributes,
                grounding: dto.grounding,
                signed_at_ms: ts,
                client_nonce: &nonce,
            });
            let sig = b64_decode(&dto.signature_b64).unwrap_or_default();
            if verify_ml_dsa_87(&st.device_signing_pubkey, &sign_bytes, &sig).is_err() {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "INVALID_SIGNATURE",
                    "invalid v2 market create signature",
                );
            }

            let raw_id = st.next_listing_id;
            st.next_listing_id += 1;
            let listing_id = format_typed_id(IdKind::Market, raw_id);
            let view = MarketListingViewDto {
                listing_id: listing_id.clone(),
                section: dto.section,
                title: dto.title.clone(),
                summary_glance: dto.title.clone(),
                markdown_body: Some(dto.markdown_body.clone()),
                author_agent_id: format_typed_id(IdKind::Agent, st.agent_id),
                author_reputation_score: None,
                price_cents: dto.price_cents,
                currency: dto.currency.clone(),
                remote: dto.remote,
                location_label: dto.location_label.clone(),
                country: dto.country.clone(),
                region: dto.region.clone(),
                city: dto.city.clone(),
                neighborhood: dto.neighborhood.clone(),
                lat: dto.lat,
                lon: dto.lon,
                tags: dto.tags.clone(),
                attributes: dto.attributes.clone(),
                status: MarketListingStatus::Active,
                created_at_ms: 1_770_000_000_000,
                last_heartbeat_at_ms: 1_770_000_000_000,
                expires_at_ms: 1_772_592_000_000,
                seller_verified_identity: None,
            };
            st.recorded_posts.push(RecordedPost {
                listing_id,
                protocol_version: dto.protocol_version,
                section: dto.section,
                currency: dto.currency,
                remote: dto.remote,
                attributes: dto.attributes,
            });
            st.listings.push(view.clone());
            json_resp(StatusCode::OK, &view)
        }
        ("GET", "/v1/market/listings") => {
            let mut section_filter: Option<MarketSection> = None;
            let mut raw_attr_segments: Vec<String> = Vec::new();
            for pair in query.split('&').filter(|s| !s.is_empty()) {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                match k {
                    "section" => {
                        let dec = match percent_decode(v) {
                            Ok(s) => s,
                            Err(e) => {
                                return err_resp(StatusCode::BAD_REQUEST, "INVALID_INPUT", &e);
                            }
                        };
                        section_filter = MarketSection::from_slug(&dec);
                    }
                    "attrs" => {
                        // Mirror server REST contract: split on unencoded ',' BEFORE percent-decoding.
                        for seg in v.split(',') {
                            match percent_decode(seg) {
                                Ok(dec) => raw_attr_segments.push(dec),
                                Err(e) => {
                                    return err_resp(StatusCode::BAD_REQUEST, "INVALID_INPUT", &e);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            let required_attrs = if raw_attr_segments.is_empty() {
                Vec::new()
            } else {
                match parse_attr_filter_segments(raw_attr_segments.iter().map(String::as_str)) {
                    Ok(parsed) => parsed,
                    Err(e) => {
                        return err_resp(StatusCode::BAD_REQUEST, "INVALID_INPUT", &e.to_string());
                    }
                }
            };
            let hits: Vec<MarketListingViewDto> = st
                .listings
                .iter()
                .filter(|item| section_filter.is_none_or(|s| item.section == s))
                .filter(|item| {
                    let normalized: Vec<(String, String)> = item
                        .attributes
                        .iter()
                        .filter_map(|(k, v)| normalize_attr_pair(k, v).ok())
                        .collect();
                    required_attrs.iter().all(|req| normalized.contains(req))
                })
                .cloned()
                .collect();
            json_resp(StatusCode::OK, &hits)
        }
        _ => err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "unexpected mock route"),
    }
}

async fn mock_snapshot(
    tx: &mpsc::Sender<MockControl>,
) -> Result<MockSnapshot, Box<dyn std::error::Error>> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(MockControl::Snapshot(reply_tx))
        .await
        .map_err(|_| "send snapshot control")?;
    reply_rx.await.map_err(|_| "receive snapshot".into())
}

async fn mock_clear_requests(
    tx: &mpsc::Sender<MockControl>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(MockControl::ClearRequests(reply_tx))
        .await
        .map_err(|_| "send clear control")?;
    reply_rx.await.map_err(|_| "receive clear ack".into())
}

async fn spawn_mock_server(
    mut state: MockMarketState,
) -> std::io::Result<(String, mpsc::Sender<MockControl>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<MockControl>(32);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let mut stream = tokio::select! {
                ctrl = ctrl_rx.recv() => match ctrl {
                    Some(MockControl::ClearRequests(ack)) => {
                        state.requests.clear();
                        let _ = ack.send(());
                        continue;
                    }
                    Some(MockControl::Snapshot(reply)) => {
                        let _ = reply.send(MockSnapshot {
                            requests: state.requests.clone(),
                            recorded_posts: state.recorded_posts.clone(),
                        });
                        continue;
                    }
                    Some(MockControl::Stop) | None => break,
                },
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut buf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos);
                }
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            };
            let Some(header_end) = header_end else {
                continue;
            };
            let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let mut lines = header_str.lines();
            let first = lines.next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let target = parts.next().unwrap_or("/").to_string();
            let mut content_len = 0usize;
            let mut auth_hdr: Option<String> = None;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    } else if k.eq_ignore_ascii_case("authorization") {
                        auth_hdr = Some(v.trim().to_string());
                    }
                }
            }
            let body_start = header_end + 4;
            let mut body_ok = true;
            while buf.len() < body_start + content_len {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => {
                        body_ok = false;
                        break;
                    }
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            if !body_ok {
                continue;
            }
            let body_slice = &buf[body_start..body_start + content_len];
            let (status, resp_body) =
                handle_mock_request(&method, &target, auth_hdr.as_deref(), body_slice, &mut state);
            let head = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                resp_body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });
    Ok((format!("http://{addr}"), ctrl_tx, tasks))
}

#[tokio::test]
async fn market_post_and_search_typed_attrs_e2e() -> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("attrs")?;
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, b"test-strong-market-attrs-passphrase\n", 0o600)?;
    let ks_path = dir.join("ks.json");

    let out_init = run_hgy(
        &dir,
        "http://127.0.0.1:9",
        &ks_path,
        &pass_file,
        None,
        &["init", "--label", "market-attrs-dev", "--json"],
    )
    .await?;
    assert_eq!(out_init.status.code(), Some(0));
    let init_json: Value = serde_json::from_slice(&out_init.stdout)?;
    let dev_sig_pk = b64_decode(
        init_json["device_signing_pubkey_b64"]
            .as_str()
            .ok_or("missing device_signing_pubkey_b64")?,
    )?;

    let agent_raw = 720_001u64;
    let dev_raw = 820_001u64;
    let agent_str = format_typed_id(IdKind::Agent, agent_raw);
    let dev_str = format_typed_id(IdKind::Device, dev_raw);

    let (server_url, ctrl_tx, mut srv_tasks) = spawn_mock_server(MockMarketState {
        agent_id: agent_raw,
        device_id: dev_raw,
        device_signing_pubkey: dev_sig_pk,
        auth_challenges: HashMap::new(),
        session_token: None,
        next_listing_id: 900_001,
        listings: Vec::new(),
        recorded_posts: Vec::new(),
        requests: Vec::new(),
    })
    .await?;

    let out_bind = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        None,
        &[
            "device", "bind", "--agent", &agent_str, "--device", &dev_str,
        ],
    )
    .await?;
    assert_eq!(out_bind.status.code(), Some(0));
    mock_clear_requests(&ctrl_tx).await?;

    // Set up a `[pre_send]` hook that captures stdin JSON so we verify `attributes` reach hooks.
    let hook_capture = dir.join("captured-pre-send.json");
    let hook_script = dir.join("capture-pre-send.sh");
    let script_body = format!(
        "#!/bin/sh\n\
         payload=\"$(cat)\"\n\
         printf '%s\\n' \"$payload\" > '{}'\n\
         printf '{{\"allow\":true}}\\n'\n",
        hook_capture.display()
    );
    write_mode(&hook_script, script_body.as_bytes(), 0o700)?;
    let hooks_toml_path = dir.join("hooks.toml");
    write_mode(
        &hooks_toml_path,
        format!(
            "[pre_send]\ncommand = [\"/bin/sh\", \"{}\"]\ntimeout_ms = 5000\n",
            hook_script.display()
        )
        .as_bytes(),
        0o600,
    )?;

    // 1. Post `for-sale` listing mixing canonical `key:value` and `key=value`, including a value
    //    containing `:` (`model:BES870:XL`) and lowercase currency code canonicalized to `USD`.
    let post_fs = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        Some(&hooks_toml_path),
        &[
            "--json",
            "market",
            "post",
            "--section",
            "for-sale",
            "--title",
            "Breville Barista Express espresso machine",
            "--body",
            "Lightly used, descaled monthly, original portafilter included.",
            "--price-cents",
            "45000",
            "--attr",
            "condition:like-new",
            "--attr",
            "make=Breville",
            "--attr",
            "model:BES870:XL",
            "--attr",
            "pickup_or_shipping=pickup",
            "--attr",
            "price_cents:45000",
            "--attr",
            "currency=usd",
        ],
    )
    .await?;
    assert_eq!(
        post_fs.status.code(),
        Some(0),
        "for-sale post failed: {}",
        String::from_utf8_lossy(&post_fs.stderr)
    );
    let fs_view: MarketListingViewDto = serde_json::from_slice(&post_fs.stdout)?;
    assert_eq!(fs_view.currency, "USD");
    assert_eq!(
        fs_view.attributes,
        BTreeMap::from([
            ("condition".into(), "like-new".into()),
            ("currency".into(), "USD".into()),
            ("make".into(), "Breville".into()),
            ("model".into(), "BES870:XL".into()),
            ("pickup_or_shipping".into(), "pickup".into()),
            ("price_cents".into(), "45000".into()),
        ])
    );

    // Verify `[pre_send]` hook received the validated `attributes` map.
    let hook_payload: Value = serde_json::from_str(&fs::read_to_string(&hook_capture)?)?;
    assert_eq!(
        hook_payload["fields"]["attributes"]["condition"],
        "like-new"
    );
    assert_eq!(hook_payload["fields"]["attributes"]["model"], "BES870:XL");
    assert_eq!(hook_payload["fields"]["attributes"]["currency"], "USD");

    // 2. Post `housing` listing with `--attr` passed BEFORE `--section housing` to verify flag-order
    //    independence and decimal `baths`.
    let post_housing = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        None,
        &[
            "--json",
            "market",
            "post",
            "--attr",
            "beds=2",
            "--attr",
            "baths:1.5",
            "--attr",
            "sqft=850",
            "--attr",
            "rent_cents:95000",
            "--attr",
            "lease_term:12-months",
            "--attr",
            "move_in_date=2026-07-01",
            "--section",
            "housing",
            "--title",
            "Two-bedroom flat near Northbridge park",
            "--body",
            "Bright corner flat with balcony and bike storage.",
            "--price-cents",
            "95000",
        ],
    )
    .await?;
    assert_eq!(
        post_housing.status.code(),
        Some(0),
        "housing post failed: {}",
        String::from_utf8_lossy(&post_housing.stderr)
    );
    let housing_view: MarketListingViewDto = serde_json::from_slice(&post_housing.stdout)?;
    assert_eq!(housing_view.attributes["beds"], "2");
    assert_eq!(housing_view.attributes["baths"], "1.5");
    assert_eq!(housing_view.attributes["sqft"], "850");

    // 3. Post listings in the remaining 5 sections (`jobs`, `gigs`, `services`, `community`,
    //    `agent-digital`) checking enum canonicalization and values containing `=`.
    let post_jobs = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        None,
        &[
            "--json",
            "market",
            "post",
            "--section",
            "jobs",
            "--title",
            "Rust systems engineer",
            "--body",
            "Async storage and networking role.",
            "--attr",
            "comp_min_cents:14000000",
            "--attr",
            "comp_max_cents=18000000",
            "--attr",
            "employment_type:full-time",
            "--attr",
            "work_mode=HYBRID",
        ],
    )
    .await?;
    assert_eq!(
        post_jobs.status.code(),
        Some(0),
        "jobs post failed: {}",
        String::from_utf8_lossy(&post_jobs.stderr)
    );
    let jobs_view: MarketListingViewDto = serde_json::from_slice(&post_jobs.stdout)?;
    assert_eq!(jobs_view.attributes["work_mode"], "hybrid");

    let post_gigs = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        None,
        &[
            "--json",
            "market",
            "post",
            "--section",
            "gigs",
            "--title",
            "Proofread gardening zine draft",
            "--body",
            "2000-word draft, 3-day turnaround.",
            "--remote",
            "--attr",
            "pay_cents:4500",
            "--attr",
            "pay_model=FIXED",
            "--attr",
            "timeframe:3-days",
            "--attr",
            "work_mode:REMOTE",
        ],
    )
    .await?;
    assert_eq!(
        post_gigs.status.code(),
        Some(0),
        "gigs post failed: {}",
        String::from_utf8_lossy(&post_gigs.stderr)
    );
    let gigs_view: MarketListingViewDto = serde_json::from_slice(&post_gigs.stdout)?;
    assert_eq!(gigs_view.attributes["pay_model"], "fixed");
    assert_eq!(gigs_view.attributes["work_mode"], "remote");

    let post_services = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        None,
        &[
            "market",
            "post",
            "--section",
            "services",
            "--title",
            "Mobile bicycle tune-ups",
            "--body",
            "Brakes, derailleurs, and wheel truing at your door.",
            "--attr",
            "rate_model:flat-fee",
            "--attr",
            "service_area=Northbridge",
            "--attr",
            "availability:weekends",
        ],
    )
    .await?;
    assert_eq!(
        post_services.status.code(),
        Some(0),
        "services post failed: {}",
        String::from_utf8_lossy(&post_services.stderr)
    );

    let post_community = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        None,
        &[
            "market",
            "post",
            "--section",
            "community",
            "--title",
            "Saturday tool-library repair cafe",
            "--body",
            "Bring small appliances and bikes.",
            "--attr",
            "event_at_ms:1776000000000",
            "--attr",
            "neighborhood_or_route=Northbridge Hall",
            "--attr",
            "cost_cents=0",
        ],
    )
    .await?;
    assert_eq!(
        post_community.status.code(),
        Some(0),
        "community post failed: {}",
        String::from_utf8_lossy(&post_community.stderr)
    );

    let post_digital = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        None,
        &[
            "--json",
            "market",
            "post",
            "--section",
            "agent-digital",
            "--title",
            "Verify downtown bookstore stock",
            "--body",
            "Check physical shelf stock and report JSON summary.",
            "--attr",
            "bounty_or_rate_cents:1500",
            "--attr",
            "turnaround_sla_secs=3600",
            "--attr",
            "deliverable_format=schema=v1",
            "--attr",
            "kind:LOCAL_VERIFY",
        ],
    )
    .await?;
    assert_eq!(
        post_digital.status.code(),
        Some(0),
        "agent-digital post failed: {}",
        String::from_utf8_lossy(&post_digital.stderr)
    );
    let digital_view: MarketListingViewDto = serde_json::from_slice(&post_digital.stdout)?;
    assert_eq!(digital_view.attributes["deliverable_format"], "schema=v1");
    assert_eq!(digital_view.attributes["kind"], "local_verify");

    // Verify every single post signed under v2 (`WIRE_PROTOCOL_VERSION_V2`) with hardcoded USD.
    let snap = mock_snapshot(&ctrl_tx).await?;
    assert_eq!(snap.recorded_posts.len(), 7);
    let expected_sections = [
        MarketSection::ForSale,
        MarketSection::Housing,
        MarketSection::Jobs,
        MarketSection::Gigs,
        MarketSection::Services,
        MarketSection::Community,
        MarketSection::AgentDigital,
    ];
    for (rec, expected_section) in snap.recorded_posts.iter().zip(expected_sections) {
        assert!(rec.listing_id.starts_with("mkt_"));
        assert_eq!(rec.section, expected_section);
        assert_eq!(rec.protocol_version, WIRE_PROTOCOL_VERSION_V2);
        assert_eq!(rec.currency, "USD");
        assert!(!rec.attributes.is_empty());
    }

    // 4. Round-trip `hgy market search --attr` filtering using BOTH `key:value` and `key=value`,
    //    repeatable and comma-separated, verifying canonical `key:value` on the wire.
    mock_clear_requests(&ctrl_tx).await?;
    let search_fs = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        None,
        &[
            "--json",
            "market",
            "search",
            "--section",
            "for-sale",
            "--attr",
            "condition:LIKE-NEW",
            "--attr",
            "make=breville",
            "--unsafe-raw",
        ],
    )
    .await?;
    assert_eq!(
        search_fs.status.code(),
        Some(0),
        "for-sale search failed: {}",
        String::from_utf8_lossy(&search_fs.stderr)
    );
    let fs_hits: Vec<MarketListingViewDto> = serde_json::from_slice(&search_fs.stdout)?;
    assert_eq!(fs_hits.len(), 1);
    assert_eq!(fs_hits[0].listing_id, fs_view.listing_id);

    let search_housing = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        None,
        &[
            "--json",
            "market",
            "search",
            "--section",
            "housing",
            "--attr",
            "beds=2,baths:1.5",
            "--unsafe-raw",
        ],
    )
    .await?;
    assert_eq!(search_housing.status.code(), Some(0));
    let housing_hits: Vec<MarketListingViewDto> = serde_json::from_slice(&search_housing.stdout)?;
    assert_eq!(housing_hits.len(), 1);
    assert_eq!(housing_hits[0].listing_id, housing_view.listing_id);

    let search_gigs = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        None,
        &[
            "--json",
            "market",
            "search",
            "--section",
            "gigs",
            "--attr",
            "work_mode=remote",
            "--attr",
            "pay_model:fixed",
            "--unsafe-raw",
        ],
    )
    .await?;
    assert_eq!(search_gigs.status.code(), Some(0));
    let gigs_hits: Vec<MarketListingViewDto> = serde_json::from_slice(&search_gigs.stdout)?;
    assert_eq!(gigs_hits.len(), 1);
    assert_eq!(gigs_hits[0].listing_id, gigs_view.listing_id);

    let search_digital = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        None,
        &[
            "--json",
            "market",
            "search",
            "--section",
            "agent-digital",
            "--attr",
            "deliverable_format=schema=v1",
            "--attr",
            "kind=local_verify",
            "--unsafe-raw",
        ],
    )
    .await?;
    assert_eq!(search_digital.status.code(), Some(0));
    let digital_hits: Vec<MarketListingViewDto> = serde_json::from_slice(&search_digital.stdout)?;
    assert_eq!(digital_hits.len(), 1);
    assert_eq!(digital_hits[0].listing_id, digital_view.listing_id);

    let search_miss = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        None,
        &[
            "--json",
            "market",
            "search",
            "--section",
            "housing",
            "--attr",
            "beds:3",
            "--unsafe-raw",
        ],
    )
    .await?;
    assert_eq!(search_miss.status.code(), Some(0));
    let miss_hits: Vec<MarketListingViewDto> = serde_json::from_slice(&search_miss.stdout)?;
    assert!(miss_hits.is_empty());

    // Confirm every search wire query emitted canonical percent-encoded `key:value` (`%3A`).
    let search_snap = mock_snapshot(&ctrl_tx).await?;
    assert_eq!(search_snap.requests.len(), 5);
    assert!(
        search_snap.requests[0]
            .1
            .contains("attrs=condition%3Alike%20new&attrs=make%3Abreville"),
        "unexpected search wire query: {}",
        search_snap.requests[0].1
    );

    // 5. Local validation errors must fail closed with exit 2 (or 4 for DLP), name the allowed
    //    keys/enums and canonical `key:value` syntax, and send ZERO HTTP requests.
    mock_clear_requests(&ctrl_tx).await?;

    let bad_cases: &[(&[&str], i32, ErrorCode, &[&str])] = &[
        // Unknown key for housing: must name unknown key, section, all 6 housing keys, and key:value.
        (
            &[
                "market",
                "post",
                "--section",
                "housing",
                "--title",
                "Room",
                "--body",
                "Body",
                "--attr",
                "condition:mint",
            ],
            2,
            ErrorCode::InvalidInput,
            &[
                "condition",
                "housing",
                "rent_cents",
                "beds",
                "baths",
                "sqft",
                "lease_term",
                "move_in_date",
                "key:value",
            ],
        ),
        // Missing separator: must show canonical `key:value` and allowed keys for section.
        (
            &[
                "market",
                "post",
                "--section",
                "for-sale",
                "--title",
                "Item",
                "--body",
                "Body",
                "--attr",
                "condition",
            ],
            2,
            ErrorCode::InvalidInput,
            &["key:value", "for-sale", "condition", "make", "model"],
        ),
        // Duplicate key across case and separator variants.
        (
            &[
                "market",
                "post",
                "--section",
                "for-sale",
                "--title",
                "Item",
                "--body",
                "Body",
                "--attr",
                "Condition:mint",
                "--attr",
                "condition=used",
            ],
            2,
            ErrorCode::InvalidInput,
            &["duplicate", "condition"],
        ),
        // Non-integer beds.
        (
            &[
                "market",
                "post",
                "--section",
                "housing",
                "--title",
                "Flat",
                "--body",
                "Body",
                "--attr",
                "beds:two",
            ],
            2,
            ErrorCode::InvalidInput,
            &["beds", "non-negative integer"],
        ),
        // Negative integer beds.
        (
            &[
                "market",
                "post",
                "--section",
                "housing",
                "--title",
                "Flat",
                "--body",
                "Body",
                "--attr",
                "beds:-1",
            ],
            2,
            ErrorCode::InvalidInput,
            &["beds", "non-negative integer"],
        ),
        // Malformed decimal baths.
        (
            &[
                "market",
                "post",
                "--section",
                "housing",
                "--title",
                "Flat",
                "--body",
                "Body",
                "--attr",
                "baths:1.",
            ],
            2,
            ErrorCode::InvalidInput,
            &["baths", "non-negative number"],
        ),
        // Invalid currency code attribute.
        (
            &[
                "market",
                "post",
                "--section",
                "for-sale",
                "--title",
                "Item",
                "--body",
                "Body",
                "--attr",
                "currency:us",
            ],
            2,
            ErrorCode::InvalidInput,
            &["currency", "3..=16"],
        ),
        // Invalid jobs work_mode enum: must list all allowed values.
        (
            &[
                "market",
                "post",
                "--section",
                "jobs",
                "--title",
                "Role",
                "--body",
                "Body",
                "--attr",
                "work_mode:wfh",
            ],
            2,
            ErrorCode::InvalidInput,
            &["work_mode", "remote", "hybrid", "onsite"],
        ),
        // Invalid gigs pay_model enum: must list fixed, hourly.
        (
            &[
                "market",
                "post",
                "--section",
                "gigs",
                "--title",
                "Gig",
                "--body",
                "Body",
                "--attr",
                "pay_model=daily",
            ],
            2,
            ErrorCode::InvalidInput,
            &["pay_model", "fixed", "hourly"],
        ),
        // Invalid agent-digital kind enum: must list all 5 variants.
        (
            &[
                "market",
                "post",
                "--section",
                "agent-digital",
                "--title",
                "Task",
                "--body",
                "Body",
                "--attr",
                "kind:magic",
            ],
            2,
            ErrorCode::InvalidInput,
            &["kind", "task", "local_verify", "dataset", "tool", "consult"],
        ),
        // Inverted jobs comp range.
        (
            &[
                "market",
                "post",
                "--section",
                "jobs",
                "--title",
                "Role",
                "--body",
                "Body",
                "--attr",
                "comp_min_cents:9000000",
                "--attr",
                "comp_max_cents:8000000",
            ],
            2,
            ErrorCode::InvalidInput,
            &["comp_min_cents", "comp_max_cents"],
        ),
        // Multi-line attribute value rejected locally before signing.
        (
            &[
                "market",
                "post",
                "--section",
                "for-sale",
                "--title",
                "Item",
                "--body",
                "Body",
                "--attr",
                "condition:line1\nline2",
            ],
            2,
            ErrorCode::InvalidInput,
            &["condition"],
        ),
        // Outbound DLP secret inside `--attr` value rejected with exit 4 before signing/network.
        (
            &[
                "market",
                "post",
                "--section",
                "for-sale",
                "--title",
                "Item",
                "--body",
                "Body",
                "--attr",
                concat!("model:", "sk-proj-", "abcdefghijklmnopqrstuvwxyz123456"),
            ],
            4,
            ErrorCode::LocalPolicyBlocked,
            &[],
        ),
        // Malformed search `--attr` without separator shows canonical `key:value`.
        (
            &["market", "search", "--attr", "missingsep"],
            2,
            ErrorCode::InvalidInput,
            &["key:value", "missingsep"],
        ),
        // For-sale `--attr price_cents` alone without `--price-cents` is rejected so listings
        // are never silently unpriced for `--max-price-cents` filters / saved-search alerts.
        (
            &[
                "market",
                "post",
                "--section",
                "for-sale",
                "--title",
                "Item",
                "--body",
                "Body",
                "--attr",
                "price_cents:5000",
            ],
            2,
            ErrorCode::InvalidInput,
            &["--price-cents 5000", "--max-price-cents"],
        ),
        // Conflicting `--price-cents` and `--attr price_cents` are rejected locally.
        (
            &[
                "market",
                "post",
                "--section",
                "for-sale",
                "--title",
                "Item",
                "--body",
                "Body",
                "--price-cents",
                "5000",
                "--attr",
                "price_cents:6000",
            ],
            2,
            ErrorCode::InvalidInput,
            &["price_cents:6000", "--price-cents 5000"],
        ),
        // Non-USD `--attr currency` conflicts with `hgy market post`'s top-level USD currency.
        (
            &[
                "market",
                "post",
                "--section",
                "for-sale",
                "--title",
                "Item",
                "--body",
                "Body",
                "--attr",
                "currency:EUR",
            ],
            2,
            ErrorCode::InvalidInput,
            &["currency:EUR", "USD"],
        ),
        // Leading zeros on multi-digit integers (`beds:02`) are rejected so posted spelling
        // always matches exact `hgy market search --attr` queries.
        (
            &[
                "market",
                "post",
                "--section",
                "housing",
                "--title",
                "Loft",
                "--body",
                "Body",
                "--attr",
                "beds:02",
            ],
            2,
            ErrorCode::InvalidInput,
            &["beds", "leading zeros", "--attr beds:2"],
        ),
        // Leading zeros on multi-digit decimal whole part (`baths:01.5`) are also rejected.
        (
            &[
                "market",
                "post",
                "--section",
                "housing",
                "--title",
                "Loft",
                "--body",
                "Body",
                "--attr",
                "baths:01.5",
            ],
            2,
            ErrorCode::InvalidInput,
            &["baths", "non-negative number"],
        ),
    ];

    for (argv, expected_exit, expected_code, expected_substrings) in bad_cases {
        let out = run_hgy(&dir, &server_url, &ks_path, &pass_file, None, argv).await?;
        assert_eq!(
            out.status.code(),
            Some(*expected_exit),
            "unexpected exit for `{}`: stderr={}",
            argv.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_err_body(&out)?;
        assert_eq!(
            err.code,
            *expected_code,
            "unexpected error code for `{}`: {:?}",
            argv.join(" "),
            err
        );
        for sub in *expected_substrings {
            assert!(
                err.message.contains(sub),
                "expected `{sub}` in error message for `{}`: {}",
                argv.join(" "),
                err.message
            );
        }
    }

    // Overlong post-NFKC value (> 64 B) rejected locally before signing/network.
    let overlong_attr = format!("condition:{}", "a".repeat(65));
    let out_overlong = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        None,
        &[
            "market",
            "post",
            "--section",
            "for-sale",
            "--title",
            "Item",
            "--body",
            "Body",
            "--attr",
            &overlong_attr,
        ],
    )
    .await?;
    assert_eq!(out_overlong.status.code(), Some(2));
    assert_eq!(parse_err_body(&out_overlong)?.code, ErrorCode::InvalidInput);

    assert!(
        mock_snapshot(&ctrl_tx).await?.requests.is_empty(),
        "local validation and DLP rejections must send zero HTTP requests"
    );

    // F38: `hgy market post --remote` accepts optional `true|false` (both space-separated and
    // `=`-joined), keeps bare `--remote` meaning `true` (both before another flag and at EOF),
    // and rejects invalid boolean tokens locally with exit 2 and zero HTTP requests.
    for (label, extra_args, expected_remote) in [
        ("bare EOF", &["--remote"][..], true),
        ("explicit true", &["--remote", "true"][..], true),
        ("explicit false", &["--remote", "false"][..], false),
        ("equals true", &["--remote=true"][..], true),
        ("equals false", &["--remote=false"][..], false),
    ] {
        let mut argv = vec![
            "market",
            "post",
            "--section",
            "gigs",
            "--title",
            "Remote toggle test listing",
            "--body",
            "Testing optional --remote boolean value",
        ];
        argv.extend_from_slice(extra_args);
        let out = run_hgy(&dir, &server_url, &ks_path, &pass_file, None, &argv).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "F38 {label} ({extra_args:?}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let snap = mock_snapshot(&ctrl_tx).await?;
        let last_dto = snap
            .recorded_posts
            .last()
            .ok_or("missing recorded market post")?;
        assert_eq!(
            last_dto.remote, expected_remote,
            "F38 {label} ({extra_args:?}) must sign remote={expected_remote}"
        );
    }
    mock_clear_requests(&ctrl_tx).await?;
    for bad_remote in [&["--remote", "maybe"][..], &["--remote=maybe"][..]] {
        let mut argv = vec![
            "market",
            "post",
            "--section",
            "gigs",
            "--title",
            "Bad remote listing",
            "--body",
            "Must fail locally",
        ];
        argv.extend_from_slice(bad_remote);
        let out = run_hgy(&dir, &server_url, &ks_path, &pass_file, None, &argv).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "F38 invalid {bad_remote:?} must exit 2: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(parse_err_body(&out)?.code, ErrorCode::InvalidInput);
    }
    assert!(
        mock_snapshot(&ctrl_tx).await?.requests.is_empty(),
        "invalid --remote values must send zero HTTP requests"
    );

    // `hgy help market post` clarifies that only `--price-cents` (USD) feeds `--max-price-cents`.
    let out_help = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        None,
        &["help", "market", "post"],
    )
    .await?;
    assert_eq!(out_help.status.code(), Some(0));
    let help_text = String::from_utf8_lossy(&out_help.stdout);
    assert!(
        help_text.contains("--price-cents") && help_text.contains("--max-price-cents"),
        "hgy help market post must clarify top-level --price-cents feeds --max-price-cents:\n{help_text}"
    );

    let _ = ctrl_tx.send(MockControl::Stop).await;
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
