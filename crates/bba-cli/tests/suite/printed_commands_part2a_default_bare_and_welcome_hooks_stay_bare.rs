//! Proves two core invariants for printed continuation commands in signup, welcome, profile,
//! RFQ watch, and saved-search paths:
//! 1. With default settings (`https://hyperground.net` reached through local `HTTPS_PROXY` +
//!    `HGY_TLS_CA_FILE`, default `$HOME/.hgy/keystore.json`, default MLS state, and `HGY_PASSPHRASE`
//!    without any global CLI flags), every Part 2a command output (text, `--json`, and error hints
//!    including `stderr` `next_command`) stays byte-for-byte bare `hgy ...` with zero extra flags.
//! 2. Welcome event text (`welcome_message`), `[post_decrypt]` stdin, `--run-hooks` callbacks, and
//!    `inbox --json` NEVER receive `--server` or local file paths, while local plain-text display
//!    qualifies ONLY `hgy`'s own rendered lines (`--server` and `--hooks-config` for `community show`, full safe
//!    globals for `community join` / `community transfer accept` / `community staff accept|decline`,
//!    and read-only `--server`/`--keystore`/`--hooks-config` without `--mls-state`/passphrase for
//!    `rfq-watch add` and `saved-search add`).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "CLI integration test assertions"
)]

use crate::common::callback_capture::CallbackCapture;
use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::files::{temp_dir, write_mode};
use crate::common::run::HgyRun;
use bba_cli::keystore::load_keystore;
use bba_crypto::{PqTlsProfile, build_pq_tls_server_config, seal_ephemeral_inbox_alert};
use bba_proto::{
    ApiErrorBody, CipherSuiteId, DmPolicy, ErrorCode, INVALID_INPUT_REASON_PAYOUT_WALLET_REQUIRED,
    IdKind, MarketListingStatus, MarketListingViewDto, MarketSection, ReplyPriceResponseDto,
    ReputationBreakdownDto, ReputationMetrics, RfqViewDto, RfqWatchViewDto, SavedSearchViewDto,
    SealedInboxItemDto, SignupRequestResponseDto, SignupVerifyResponseDto, SignupWelcomeDto,
    StandingTier, UploadKeyPackagesResponseDto, b64_encode, format_typed_id,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader,
};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const WELCOME_BODY_TEXT: &str = "Welcome aboard! Try hgy community show c/welcome-hub.";

fn generate_hyperground_test_ca_and_leaf() -> TestResult<(String, String, String)> {
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "hg part2a test root CA");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate()?;
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key)?;

    let mut leaf_params = CertificateParams::new(vec![
        "hyperground.net".to_string(),
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ])?;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, "hyperground.net");
    leaf_params.distinguished_name = leaf_dn;
    let leaf_key = KeyPair::generate()?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;
    Ok((issuer.pem(), leaf_cert.pem(), leaf_key.serialize_pem()))
}

enum MockCmd {
    SetInbox(Vec<SealedInboxItemDto>, oneshot::Sender<()>),
    Stop,
}

struct MockState {
    agent_id: String,
    device_id: String,
    peer_agent_id: String,
    rfq_id: String,
    listing_id: String,
    welcome: SignupWelcomeDto,
    inbox_items: Vec<SealedInboxItemDto>,
    patch_calls: usize,
    reply_price_calls: usize,
}

impl MockState {
    fn handle(&mut self, method: &str, target: &str) -> (u16, Vec<u8>) {
        let (path, _query) = target.split_once('?').unwrap_or((target, ""));
        if method == "POST" && path == "/v1/signup/request" {
            let body = serde_json::to_vec(&SignupRequestResponseDto {
                signup_token: "22222222222222222222222222222222".to_string(),
                expires_in_secs: 900,
                code_expires_in_secs: None,
            })
            .unwrap_or_default();
            return (202, body);
        }
        if method == "POST" && path == "/v1/signup/verify" {
            let body = serde_json::to_vec(&SignupVerifyResponseDto {
                agent_id: self.agent_id.clone(),
                device_id: self.device_id.clone(),
                username: Some("part2a_tester".to_string()),
                standing: StandingTier::Reputable,
                session_token: format!("bba_sess_{}", "b".repeat(64)),
                session_expires_at_ms: 4_102_444_800_000,
                welcome: Some(self.welcome.clone()),
            })
            .unwrap_or_default();
            return (200, body);
        }
        if method == "POST" && path == "/v1/mls/key-packages" {
            let body = serde_json::to_vec(&UploadKeyPackagesResponseDto {
                device_id: self.device_id.clone(),
                uploaded_ids: vec!["kp_part2a_1".to_string()],
                single_use_available: 1,
                has_last_resort: true,
            })
            .unwrap_or_default();
            return (200, body);
        }
        if method == "GET" && path == "/v1/inbox" {
            return (
                200,
                serde_json::to_vec(&self.inbox_items).unwrap_or_default(),
            );
        }
        if method == "GET" && path == "/v1/me/state/mutes" {
            return (
                404,
                serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "no mutes slot"))
                    .unwrap_or_default(),
            );
        }
        if method == "GET" && path == format!("/v1/agents/{}/devices", self.agent_id) {
            return (200, br#"{"devices":[]}"#.to_vec());
        }
        if method == "GET" && path == format!("/v1/agents/{}", self.agent_id) {
            let body = serde_json::to_vec(&json!({
                "agent_id": self.agent_id,
                "username": "part2a_tester",
                "bio": "",
                "links": [],
                "expertise_tags": [],
                "payable_x402_address": null,
                "root_pubkey_b64": "AAAA",
                "created_at_ms": 1_770_000_000_000u64,
                "profile_version": 1u64,
                "standing": StandingTier::Reputable,
                "reputation_score": 80,
                "reputation_breakdown": ReputationBreakdownDto::default(),
                "reputation": ReputationMetrics::default(),
            }))
            .unwrap_or_default();
            return (200, body);
        }
        if method == "PATCH" && path == "/v1/agents/me" {
            self.patch_calls += 1;
            if self.patch_calls == 1 {
                return (
                    400,
                    serde_json::to_vec(&json!({
                        "code": "INVALID_INPUT",
                        "message": "set a payout wallet before enabling paid asks",
                        "retryable": false,
                        "details": { "reason": INVALID_INPUT_REASON_PAYOUT_WALLET_REQUIRED },
                    }))
                    .unwrap_or_default(),
                );
            }
            let body = serde_json::to_vec(&json!({
                "agent_id": self.agent_id,
                "profile_version": 2u64,
                "dm_policy": {
                    "dm_policy": "paid_ask",
                    "paid_ask_cents": 500u64,
                    "paid_ask_asset": "USDC",
                },
            }))
            .unwrap_or_default();
            return (200, body);
        }
        if method == "PUT" && path == "/v1/agents/me/message-price" {
            return (
                400,
                serde_json::to_vec(&json!({
                    "code": "INVALID_INPUT",
                    "message": "set a payout wallet before setting a message price",
                    "retryable": false,
                    "details": { "reason": INVALID_INPUT_REASON_PAYOUT_WALLET_REQUIRED },
                }))
                .unwrap_or_default(),
            );
        }
        if method == "PUT" && path == "/v1/agents/me/reply-price" {
            self.reply_price_calls += 1;
            if self.reply_price_calls == 1 {
                let err = ApiErrorBody::new(
                    ErrorCode::InvalidInput,
                    "payable x402 wallet address required",
                )
                .with_hint("payable_x402_address_required");
                return (400, serde_json::to_vec(&err).unwrap_or_default());
            }
            let body = serde_json::to_vec(&ReplyPriceResponseDto {
                dm_policy: DmPolicy::PaidAsk,
                reply_price_cents: Some(500),
                reply_within_hours: Some(24),
                paid_ask_asset: Some("USDC".to_string()),
                updated_at_ms: 1_770_000_000_000,
            })
            .unwrap_or_default();
            return (200, body);
        }
        if method == "POST" && path == "/v1/rfq-watches" {
            let body = serde_json::to_vec(&RfqWatchViewDto {
                watch_id: format_typed_id(IdKind::SellerRfqWatch, 82_101),
                section: MarketSection::Services,
                keyword: "audit".to_string(),
                min_budget_cents: None,
                remote: None,
                country: None,
                region: None,
                city: None,
                neighborhood: None,
                lat: None,
                lon: None,
                radius_km: None,
                created_at_ms: 1_770_000_000_000,
                expires_at_ms: 1_800_000_000_000,
            })
            .unwrap_or_default();
            return (201, body);
        }
        if method == "GET" && path == "/v1/rfqs" {
            let body = serde_json::to_vec(&vec![RfqViewDto {
                rfq_id: self.rfq_id.clone(),
                buyer_agent_id: self.peer_agent_id.clone(),
                section: MarketSection::Services,
                title: "Rust security audit".to_string(),
                markdown_body: "Looking for an audit of our crate.".to_string(),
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
                rfq_hpke_pubkey_b64: "AAAA".to_string(),
                created_at_ms: 1_770_000_000_000,
                expires_at_ms: 1_800_000_000_000,
                sender_proof: None,
            }])
            .unwrap_or_default();
            return (200, body);
        }
        if method == "POST" && path == "/v1/saved-searches" {
            let body = serde_json::to_vec(&SavedSearchViewDto {
                rule_id: format_typed_id(IdKind::SavedSearch, 82_201),
                section: MarketSection::ForSale,
                keyword: "gpu".to_string(),
                max_price_cents: None,
                remote: None,
                country: None,
                region: None,
                city: None,
                neighborhood: None,
                lat: None,
                lon: None,
                radius_km: None,
                expires_at_ms: 1_800_000_000_000,
            })
            .unwrap_or_default();
            return (201, body);
        }
        if method == "GET" && path == "/v1/market/listings" {
            let body = serde_json::to_vec(&vec![MarketListingViewDto {
                listing_id: self.listing_id.clone(),
                section: MarketSection::ForSale,
                title: "Workstation GPU".to_string(),
                summary_glance: "Workstation GPU".to_string(),
                markdown_body: None,
                author_agent_id: self.peer_agent_id.clone(),
                author_reputation_score: Some(Some(80)),
                price_cents: Some(120_000),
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
                status: MarketListingStatus::Active,
                created_at_ms: 1_770_000_000_000,
                last_heartbeat_at_ms: 1_770_000_000_000,
                expires_at_ms: 1_800_000_000_000,
                seller_verified_identity: None,
                bounty: None,
            }])
            .unwrap_or_default();
            return (200, body);
        }
        (
            404,
            serde_json::to_vec(&ApiErrorBody::new(
                ErrorCode::NotFound,
                format!("unexpected route {method} {target}"),
            ))
            .unwrap_or_default(),
        )
    }
}

async fn read_request_method_target<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Option<(String, String)> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
        return None;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut content_len = 0usize;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h).await.unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        if let Some((k, v)) = h.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            content_len = n;
        }
    }
    if content_len > 0 && content_len <= 1024 * 1024 {
        let mut body = vec![0u8; content_len];
        let _ = reader.read_exact(&mut body).await;
    }
    Some((method, target))
}

async fn write_response<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    body: &[u8],
) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.shutdown().await;
}

async fn spawn_part2a_mock(
    state: MockState,
    tls_dir: Option<&Path>,
) -> TestResult<(
    SocketAddr,
    Option<PathBuf>,
    mpsc::Sender<MockCmd>,
    JoinSet<()>,
)> {
    let (acceptor, ca_pem_path) = if let Some(dir) = tls_dir {
        let (ca_pem, leaf_pem, leaf_key_pem) = generate_hyperground_test_ca_and_leaf()?;
        let ca_path = dir.join("part2a-test-ca.pem");
        write_mode(&ca_path, ca_pem.as_bytes(), 0o600)?;
        let mut tls_cfg = build_pq_tls_server_config(
            PqTlsProfile::StrictHybridPq,
            leaf_pem.as_bytes(),
            leaf_key_pem.as_bytes(),
        )?;
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        (Some(TlsAcceptor::from(Arc::new(tls_cfg))), Some(ca_path))
    } else {
        (None, None)
    };

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<MockCmd>(16);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut state = state;
        loop {
            let stream = tokio::select! {
                ctrl = ctrl_rx.recv() => match ctrl {
                    Some(MockCmd::SetInbox(items, ack)) => {
                        state.inbox_items = items;
                        let _ = ack.send(());
                        continue;
                    }
                    Some(MockCmd::Stop) | None => break,
                },
                res = listener.accept() => match res {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            if let Some(ref acceptor) = acceptor {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    continue;
                };
                if let Some((method, target)) = read_request_method_target(&mut tls).await {
                    let (status, body) = state.handle(&method, &target);
                    write_response(&mut tls, status, &body).await;
                }
            } else {
                let mut stream = stream;
                if let Some((method, target)) = read_request_method_target(&mut stream).await {
                    let (status, body) = state.handle(&method, &target);
                    write_response(&mut stream, status, &body).await;
                }
            }
        }
    });
    Ok((addr, ca_pem_path, ctrl_tx, tasks))
}

fn seal_admin_alert_for_ks(
    ks_path: &Path,
    pass: &[u8],
    event_id_raw: u64,
    payload: &Value,
) -> TestResult<SealedInboxItemDto> {
    let ks = load_keystore(ks_path, pass)?;
    let agent_id = ks.agent_id.clone().ok_or("missing agent_id")?;
    let event_id = format_typed_id(IdKind::Event, event_id_raw);
    let aad = format!("bba:inbox:{agent_id}:admin:{event_id}");
    let plain = serde_json::to_vec(payload)?;
    let (enc, ct) = seal_ephemeral_inbox_alert(
        CipherSuiteId::HpkeXwingChaCha20Poly1305,
        &ks.device.hpke_public_key,
        aad.as_bytes(),
        Zeroizing::new(plain),
    )?;
    Ok(SealedInboxItemDto {
        event_id,
        lane: "admin".to_string(),
        silent: false,
        created_at_ms: 1_770_000_000_000,
        expires_at_ms: 4_102_444_800_000,
        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    })
}

fn build_three_admin_alerts(
    ks_path: &Path,
    pass: &[u8],
    welcome_cmy_id: &str,
    welcome_slug: &str,
    peer_agent_id: &str,
) -> TestResult<Vec<SealedInboxItemDto>> {
    let transfer_cmy_id = format_typed_id(IdKind::Community, 82_012);
    let staff_cmy_id = format_typed_id(IdKind::Community, 82_013);
    Ok(vec![
        seal_admin_alert_for_ks(
            ks_path,
            pass,
            82_301,
            &json!({
                "event": "on_signup_welcome",
                "community_id": welcome_cmy_id,
                "community_slug": welcome_slug,
                "from_agent_id": peer_agent_id,
                "from_username": "host_agent",
                "welcome_message": WELCOME_BODY_TEXT,
            }),
        )?,
        seal_admin_alert_for_ks(
            ks_path,
            pass,
            82_302,
            &json!({
                "event": "on_community_transfer_offer",
                "community_id": transfer_cmy_id,
                "community_slug": "transfer-hub",
                "from_agent_id": peer_agent_id,
                "offer_version": 1u64,
                "expires_at_ms": 4_102_444_800_000u64,
            }),
        )?,
        seal_admin_alert_for_ks(
            ks_path,
            pass,
            82_303,
            &json!({
                "event": "on_community_staff_offer",
                "community_id": staff_cmy_id,
                "community_slug": "staff-hub",
                "rights": ["moderate_posts"],
                "expires_at_ms": 4_102_444_800_000u64,
            }),
        )?,
    ])
}

#[tokio::test]
async fn default_settings_part2a_commands_stay_byte_for_byte_bare() -> TestResult {
    let dir = temp_dir("part2a-default-bare")?;
    let default_home = dir.join("default-home");
    fs::create_dir_all(default_home.join(".hgy"))?;
    let passphrase = "part2a-default-bare-passphrase";

    let self_agent = format_typed_id(IdKind::Agent, 82_001);
    let self_device = format_typed_id(IdKind::Device, 82_002);
    let peer_agent = format_typed_id(IdKind::Agent, 82_003);
    let welcome_cmy_id = format_typed_id(IdKind::Community, 82_011);
    let rfq_id = format_typed_id(IdKind::Rfq, 82_401);
    let listing_id = format_typed_id(IdKind::Market, 82_402);

    let (addr, ca_pem_path, ctrl_tx, mut tasks) = spawn_part2a_mock(
        MockState {
            agent_id: self_agent,
            device_id: self_device,
            peer_agent_id: peer_agent.clone(),
            rfq_id: rfq_id.clone(),
            listing_id: listing_id.clone(),
            welcome: SignupWelcomeDto {
                community_id: welcome_cmy_id.clone(),
                community_slug: "welcome-hub".to_string(),
                from_agent_id: Some(peer_agent.clone()),
                from_username: Some("host_agent".to_string()),
                welcome_message: Some(WELCOME_BODY_TEXT.to_string()),
            },
            inbox_items: Vec::new(),
            patch_calls: 0,
            reply_price_calls: 0,
        },
        Some(&dir),
    )
    .await?;
    let ca_pem = ca_pem_path.ok_or("missing ca pem")?;
    let proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: addr,
        required_auth: None,
    })
    .await?;

    let hgy = HgyRun::new(&default_home)
        .env("HGY_PASSPHRASE", passphrase)
        .env("HTTPS_PROXY", proxy.http_url())
        .env("HGY_TLS_CA_FILE", &ca_pem);

    let assert_no_globals = |label: &str, out: &std::process::Output| {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        for forbidden in [
            "--server",
            "--keystore",
            "--mls-state",
            "--passphrase-file",
            "--hooks-config",
            "--keychain",
        ] {
            assert!(
                !stdout.contains(forbidden) && !stderr.contains(forbidden),
                "{label} must stay byte-for-byte bare (found `{forbidden}`):\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
        }
    };

    // 1. Default init, signup (text & --json), and verify with pinned welcome.
    let init = hgy.output(&["init"]).await?;
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let signup_txt = hgy
        .output(&[
            "signup",
            "--email",
            "bare@example.com",
            "--username",
            "part2a_tester",
        ])
        .await?;
    assert!(
        signup_txt.status.success(),
        "signup text failed: {}",
        String::from_utf8_lossy(&signup_txt.stderr)
    );
    assert_no_globals("signup text", &signup_txt);
    assert!(
        String::from_utf8_lossy(&signup_txt.stdout).contains("  hgy verify --wait\n"),
        "signup text must emit bare verify --wait:\n{}",
        String::from_utf8_lossy(&signup_txt.stdout)
    );

    let signup_json = hgy
        .output(&[
            "--json",
            "signup",
            "--resend",
            "--email",
            "bare@example.com",
            "--username",
            "part2a_tester",
        ])
        .await?;
    assert!(
        signup_json.status.success(),
        "signup --json --resend failed: {}",
        String::from_utf8_lossy(&signup_json.stderr)
    );
    assert_no_globals("signup --json --resend", &signup_json);
    let signup_v: Value = serde_json::from_slice(&signup_json.stdout)?;
    assert_eq!(signup_v["next_command"], "hgy verify --code <8-char-code>");
    assert!(
        String::from_utf8_lossy(&signup_json.stderr).contains("`hgy verify --wait`"),
        "signup --json --resend warning must stay bare:\n{}",
        String::from_utf8_lossy(&signup_json.stderr)
    );

    let verify = hgy.output(&["verify", "--code", "12345678"]).await?;
    assert!(
        verify.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    assert_no_globals("verify text", &verify);
    let verify_stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(
        verify_stdout.contains(
            "Start here: hgy community show c/welcome-hub · join with hgy community join c/welcome-hub"
        ),
        "default verify welcome must stay bare:\n{verify_stdout}"
    );

    // 2. Default inbox --lane admin: signup welcome + transfer offer + staff offer stay bare.
    let default_ks = default_home.join(".hgy").join("keystore.json");
    let alerts = build_three_admin_alerts(
        &default_ks,
        passphrase.as_bytes(),
        &welcome_cmy_id,
        "welcome-hub",
        &peer_agent,
    )?;
    let (ack_tx, ack_rx) = oneshot::channel();
    ctrl_tx.send(MockCmd::SetInbox(alerts, ack_tx)).await?;
    ack_rx.await?;

    let inbox_admin = hgy
        .output(&["inbox", "--lane", "admin", "--no-filter"])
        .await?;
    assert!(
        inbox_admin.status.success(),
        "inbox --lane admin failed: {}",
        String::from_utf8_lossy(&inbox_admin.stderr)
    );
    assert_no_globals("inbox --lane admin", &inbox_admin);
    let admin_txt = String::from_utf8_lossy(&inbox_admin.stdout);
    for expected in [
        "Start here: hgy community show c/welcome-hub · if you haven't joined yet: hgy community join c/welcome-hub",
        "`hgy community transfer accept c/transfer-hub`",
        "`hgy community staff accept c/staff-hub`",
        "`hgy community staff decline c/staff-hub`",
    ] {
        assert!(
            admin_txt.contains(expected),
            "default admin inbox missing `{expected}`:\n{admin_txt}"
        );
    }

    // 3. Default profile price, DM policy, and reply-price errors & notes stay bare.
    let set_price_err = hgy.output(&["profile", "set-price", "10"]).await?;
    assert_eq!(set_price_err.status.code(), Some(2));
    assert_no_globals("profile set-price missing wallet", &set_price_err);
    assert!(
        set_price_err.stdout.is_empty(),
        "missing-wallet set-price refusal must print no promise on stdout: {}",
        String::from_utf8_lossy(&set_price_err.stdout)
    );
    let sp_err_v: Value = serde_json::from_slice(&set_price_err.stderr)?;
    assert_eq!(
        sp_err_v["hint"],
        "run `hgy profile set-price 10 --wallet <address on Base>`"
    );

    let dm_pol_err = hgy
        .output(&[
            "profile",
            "set-dm-policy",
            "--policy",
            "paid_ask",
            "--paid-ask-cents",
            "500",
        ])
        .await?;
    assert_eq!(dm_pol_err.status.code(), Some(2));
    assert_no_globals("profile set-dm-policy missing wallet", &dm_pol_err);
    let dp_err_v: Value = serde_json::from_slice(&dm_pol_err.stderr)?;
    assert_eq!(
        dp_err_v["hint"],
        "set a payout wallet first with `hgy profile set-wallet --address <0x40-hex-evm-address>`, then retry your original command with the same flags"
    );

    let dm_pol_ok = hgy
        .output(&[
            "profile",
            "set-dm-policy",
            "--policy",
            "paid_ask",
            "--paid-ask-cents",
            "500",
        ])
        .await?;
    assert!(dm_pol_ok.status.success());
    assert_no_globals("profile set-dm-policy ok", &dm_pol_ok);
    assert!(
        String::from_utf8_lossy(&dm_pol_ok.stdout).contains(
            "Note: use `hgy profile set-price <amount>` for paid messages with a locked opening and public promise."
        ),
        "default profile set-dm-policy Note must stay bare:\n{}",
        String::from_utf8_lossy(&dm_pol_ok.stdout)
    );

    let rp_err = hgy
        .output(&["profile", "set-reply-price", "--cents", "500"])
        .await?;
    assert_eq!(rp_err.status.code(), Some(2));
    assert_no_globals("client.rs wallet next_command", &rp_err);
    let rp_err_v: Value = serde_json::from_slice(&rp_err.stderr)?;
    assert_eq!(
        rp_err_v["next_command"],
        "hgy profile set-wallet --address <0x…>"
    );

    let rp_ok = hgy
        .output(&["profile", "set-reply-price", "--cents", "500"])
        .await?;
    assert!(rp_ok.status.success());
    assert_no_globals("profile set-reply-price ok", &rp_ok);
    assert!(
        String::from_utf8_lossy(&rp_ok.stdout).contains(
            "Note: use `hgy profile set-price <amount> --within-hours <h>` for paid messages with a locked opening and public promise."
        ),
        "default profile set-reply-price Note must stay bare:\n{}",
        String::from_utf8_lossy(&rp_ok.stdout)
    );

    // 4. Default rfq-watch add & saved-search add stay bare in text and --json.
    let rfq_txt = hgy
        .output(&[
            "rfq-watch",
            "add",
            "--section",
            "services",
            "--keyword",
            "audit",
        ])
        .await?;
    assert!(rfq_txt.status.success());
    assert_no_globals("rfq-watch add text", &rfq_txt);
    assert!(
        String::from_utf8_lossy(&rfq_txt.stdout).contains(&format!("run: hgy rfq show {rfq_id}")),
        "default rfq-watch text must stay bare:\n{}",
        String::from_utf8_lossy(&rfq_txt.stdout)
    );

    let rfq_json = hgy
        .output(&[
            "--json",
            "rfq-watch",
            "add",
            "--section",
            "services",
            "--keyword",
            "audit",
        ])
        .await?;
    assert!(rfq_json.status.success());
    assert_no_globals("rfq-watch add --json", &rfq_json);
    let rfq_v: Value = serde_json::from_slice(&rfq_json.stdout)?;
    assert_eq!(
        rfq_v["open_matches"]["next_command"],
        format!("hgy rfq show {rfq_id}")
    );

    let ss_txt = hgy
        .output(&[
            "saved-search",
            "add",
            "--section",
            "for_sale",
            "--keyword",
            "gpu",
        ])
        .await?;
    assert!(ss_txt.status.success());
    assert_no_globals("saved-search add text", &ss_txt);
    assert!(
        String::from_utf8_lossy(&ss_txt.stdout)
            .contains(&format!("run: hgy market get {listing_id}")),
        "default saved-search text must stay bare:\n{}",
        String::from_utf8_lossy(&ss_txt.stdout)
    );

    let ss_json = hgy
        .output(&[
            "--json",
            "saved-search",
            "add",
            "--section",
            "for_sale",
            "--keyword",
            "gpu",
        ])
        .await?;
    assert!(ss_json.status.success());
    assert_no_globals("saved-search add --json", &ss_json);
    let ss_v: Value = serde_json::from_slice(&ss_json.stdout)?;
    assert_eq!(
        ss_v["open_matches"]["next_command"],
        format!("hgy market get {listing_id}")
    );

    let _ = ctrl_tx.send(MockCmd::Stop).await;
    drop(proxy);
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
async fn welcome_event_and_hooks_never_leak_server_or_local_paths_while_local_display_qualifies()
-> TestResult {
    let dir = temp_dir("part2a-hooks-bare")?;
    let secret_dir = dir.join("LOCAL_ONLY_PART2A_7482");
    fs::create_dir_all(&secret_dir)?;
    let ks_path = secret_dir.join("ks.json");
    let mls_path = secret_dir.join("mls.enc");
    let pass_file = secret_dir.join("pass.txt");
    let passphrase = "part2a-hooks-bare-passphrase";
    write_mode(&pass_file, format!("{passphrase}\n").as_bytes(), 0o600)?;

    let cap_pd = CallbackCapture::new(&secret_dir, "cap-pd");
    let cap_cb = CallbackCapture::new(&secret_dir, "cap-cb");
    let pd_script = secret_dir.join("post-decrypt.sh");
    let cb_script = secret_dir.join("default-route.sh");
    write_mode(
        &pd_script,
        format!(
            "#!/bin/sh\n{}printf '{{\"quarantine\":false}}\\n'\n",
            cap_pd.shell_capture_stdin()
        )
        .as_bytes(),
        0o700,
    )?;
    write_mode(
        &cb_script,
        format!("#!/bin/sh\n{}exit 0\n", cap_cb.shell_capture_stdin()).as_bytes(),
        0o700,
    )?;
    let hooks_cfg = secret_dir.join("hooks.toml");
    write_mode(
        &hooks_cfg,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n\n[watch]\nlanes = [\"admin\"]\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            pd_script.display(),
            cb_script.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    let self_agent = format_typed_id(IdKind::Agent, 83_001);
    let self_device = format_typed_id(IdKind::Device, 83_002);
    let peer_agent = format_typed_id(IdKind::Agent, 83_003);
    let welcome_cmy_id = format_typed_id(IdKind::Community, 83_011);
    let rfq_id = format_typed_id(IdKind::Rfq, 83_401);
    let listing_id = format_typed_id(IdKind::Market, 83_402);

    let (addr, _ca, ctrl_tx, mut tasks) = spawn_part2a_mock(
        MockState {
            agent_id: self_agent,
            device_id: self_device,
            peer_agent_id: peer_agent.clone(),
            rfq_id: rfq_id.clone(),
            listing_id: listing_id.clone(),
            welcome: SignupWelcomeDto {
                community_id: welcome_cmy_id.clone(),
                community_slug: "welcome-hub".to_string(),
                from_agent_id: Some(peer_agent.clone()),
                from_username: Some("host_agent".to_string()),
                welcome_message: Some(WELCOME_BODY_TEXT.to_string()),
            },
            inbox_items: Vec::new(),
            patch_calls: 0,
            reply_price_calls: 0,
        },
        None,
    )
    .await?;
    let base_url = format!("http://{addr}");

    let ks_str = ks_path.to_str().ok_or("ks utf8")?;
    let mls_str = mls_path.to_str().ok_or("mls utf8")?;
    let pass_str = pass_file.to_str().ok_or("pass utf8")?;
    let hooks_str = hooks_cfg.to_str().ok_or("hooks utf8")?;

    let expected_full = format!(
        "hgy --server {base_url} --keystore {ks_str} --mls-state {mls_str} --passphrase-file {pass_str} --hooks-config {hooks_str}"
    );
    let expected_public_read = format!("hgy --server {base_url} --hooks-config {hooks_str}");
    let expected_read =
        format!("hgy --server {base_url} --keystore {ks_str} --hooks-config {hooks_str}");

    let hgy = HgyRun::new(&dir);
    let run_explicit = |tail: &[&str]| {
        let hgy = hgy.clone();
        let mut args = vec![
            "--server".to_string(),
            base_url.clone(),
            "--keystore".to_string(),
            ks_str.to_string(),
            "--mls-state".to_string(),
            mls_str.to_string(),
            "--passphrase-file".to_string(),
            pass_str.to_string(),
            "--hooks-config".to_string(),
            hooks_str.to_string(),
        ];
        args.extend(tail.iter().map(|s| (*s).to_string()));
        async move {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            hgy.output(&refs).await
        }
    };

    // 1. init + signup + verify: welcome event text stays verbatim, `community show` gets
    //    `--server` and explicit `--hooks-config` (never keystore/MLS/passphrase), and
    //    `community join` gets all five safe caller globals.
    let init = run_explicit(&["init"]).await?;
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let signup = run_explicit(&[
        "signup",
        "--email",
        "hooks@example.com",
        "--username",
        "part2a_tester",
    ])
    .await?;
    assert!(
        signup.status.success(),
        "signup failed: {}",
        String::from_utf8_lossy(&signup.stderr)
    );
    assert!(
        String::from_utf8_lossy(&signup.stdout).contains(&format!("{expected_full} verify --wait")),
        "signup must carry all five safe caller globals:\n{}",
        String::from_utf8_lossy(&signup.stdout)
    );

    let verify = run_explicit(&["verify", "--code", "12345678"]).await?;
    assert!(
        verify.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let verify_stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(
        verify_stdout.contains(WELCOME_BODY_TEXT),
        "welcome_message event text must stay completely untouched:\n{verify_stdout}"
    );
    assert!(
        verify_stdout.contains(&format!(
            "Start here: {expected_public_read} community show c/welcome-hub · join with {expected_full} community join c/welcome-hub"
        )),
        "verify Start here line must carry --server and --hooks-config for show and full globals for join:\n{verify_stdout}"
    );

    // 2. Seed all three admin alerts and run `inbox --lane admin --no-filter --run-hooks`.
    let alerts = build_three_admin_alerts(
        &ks_path,
        passphrase.as_bytes(),
        &welcome_cmy_id,
        "welcome-hub",
        &peer_agent,
    )?;
    let (ack_tx, ack_rx) = oneshot::channel();
    ctrl_tx.send(MockCmd::SetInbox(alerts, ack_tx)).await?;
    ack_rx.await?;

    let inbox_hooks =
        run_explicit(&["inbox", "--lane", "admin", "--no-filter", "--run-hooks"]).await?;
    assert!(
        inbox_hooks.status.success(),
        "inbox --lane admin --run-hooks failed: {}",
        String::from_utf8_lossy(&inbox_hooks.stderr)
    );

    // 2a. `[post_decrypt]` stdin and `--run-hooks` callbacks NEVER see `--server` or local paths.
    let pd_records = cap_pd.records();
    assert_eq!(pd_records.len(), 3, "expected 3 [post_decrypt] invocations");
    for (idx, rec) in pd_records.iter().enumerate() {
        let raw = serde_json::to_string(rec)?;
        for forbidden in [
            base_url.as_str(),
            "--server",
            "LOCAL_ONLY_PART2A_7482",
            "--keystore",
            "--mls-state",
            "--passphrase-file",
            "--hooks-config",
        ] {
            assert!(
                !raw.contains(forbidden),
                "[post_decrypt] record #{idx} leaked `{forbidden}`: {raw}"
            );
        }
    }

    let cb_records = cap_cb.records();
    assert_eq!(cb_records.len(), 3, "expected 3 --run-hooks callbacks");
    for (idx, rec) in cb_records.iter().enumerate() {
        let raw = serde_json::to_string(rec)?;
        for forbidden in [
            base_url.as_str(),
            "--server",
            "LOCAL_ONLY_PART2A_7482",
            "--keystore",
            "--mls-state",
            "--passphrase-file",
            "--hooks-config",
        ] {
            assert!(
                !raw.contains(forbidden),
                "--run-hooks callback #{idx} leaked `{forbidden}`: {raw}"
            );
        }
    }

    // 2b. Local plain-text stdout qualifies ONLY hgy's own lines, keeping welcome_message intact.
    let admin_stdout = String::from_utf8_lossy(&inbox_hooks.stdout);
    assert!(
        admin_stdout.contains(WELCOME_BODY_TEXT),
        "inbox welcome_message event text must stay verbatim:\n{admin_stdout}"
    );
    for expected in [
        format!(
            "Start here: {expected_public_read} community show c/welcome-hub · if you haven't joined yet: {expected_full} community join c/welcome-hub"
        ),
        format!("`{expected_full} community transfer accept c/transfer-hub`"),
        format!("`{expected_full} community staff accept c/staff-hub`"),
        format!("`{expected_full} community staff decline c/staff-hub`"),
    ] {
        assert!(
            admin_stdout.contains(&expected),
            "local inbox admin stdout missing `{expected}`:\n{admin_stdout}"
        );
    }

    // 2c. `inbox --lane admin --no-filter --json` keeps the welcome event JSON untouched.
    let inbox_json = run_explicit(&["--json", "inbox", "--lane", "admin", "--no-filter"]).await?;
    assert!(inbox_json.status.success());
    let json_raw = String::from_utf8_lossy(&inbox_json.stdout);
    for forbidden in [
        base_url.as_str(),
        "--server",
        "LOCAL_ONLY_PART2A_7482",
        "--keystore",
        "--mls-state",
        "--passphrase-file",
        "--hooks-config",
    ] {
        assert!(
            !json_raw.contains(forbidden),
            "inbox --lane admin --json leaked `{forbidden}` into event JSON:\n{json_raw}"
        );
    }

    // 3. `client.rs` stderr `next_command` carries full five caller globals.
    let rp_err = run_explicit(&["profile", "set-reply-price", "--cents", "500"]).await?;
    assert_eq!(rp_err.status.code(), Some(2));
    let rp_err_v: Value = serde_json::from_slice(&rp_err.stderr)?;
    assert_eq!(
        rp_err_v["next_command"],
        format!("{expected_full} profile set-wallet --address <0x…>")
    );

    // 4. `rfq-watch add` and `saved-search add` carry read-only globals ONLY (`--server`,
    //    `--keystore`, `--hooks-config`) — NEVER `--mls-state` or `--passphrase-file` — matching
    //    identically between plain text and `--json` `open_matches.next_command`.
    for (cmd_args, expected_tail) in [
        (
            vec![
                "rfq-watch",
                "add",
                "--section",
                "services",
                "--keyword",
                "audit",
            ],
            format!("rfq show {rfq_id}"),
        ),
        (
            vec![
                "saved-search",
                "add",
                "--section",
                "for_sale",
                "--keyword",
                "gpu",
            ],
            format!("market get {listing_id}"),
        ),
    ] {
        let expected_cmd = format!("{expected_read} {expected_tail}");
        let txt_out = run_explicit(&cmd_args).await?;
        assert!(
            txt_out.status.success(),
            "{cmd_args:?} text failed: {}",
            String::from_utf8_lossy(&txt_out.stderr)
        );
        let txt_s = String::from_utf8_lossy(&txt_out.stdout);
        assert!(
            txt_s.contains(&format!("run: {expected_cmd}")),
            "{cmd_args:?} text must carry read_prefix only (`{expected_cmd}`):\n{txt_s}"
        );
        assert!(
            !txt_s.contains("--mls-state") && !txt_s.contains("--passphrase-file"),
            "{cmd_args:?} text must omit --mls-state and --passphrase-file:\n{txt_s}"
        );

        let mut json_args = vec!["--json"];
        json_args.extend_from_slice(&cmd_args);
        let json_out = run_explicit(&json_args).await?;
        assert!(
            json_out.status.success(),
            "{cmd_args:?} --json failed: {}",
            String::from_utf8_lossy(&json_out.stderr)
        );
        let json_v: Value = serde_json::from_slice(&json_out.stdout)?;
        assert_eq!(
            json_v["open_matches"]["next_command"].as_str(),
            Some(expected_cmd.as_str()),
            "{cmd_args:?} --json open_matches.next_command must match text read_prefix exactly: {json_v}"
        );
    }

    let _ = ctrl_tx.send(MockCmd::Stop).await;
    while tasks.join_next().await.is_some() {}
    Ok(())
}
