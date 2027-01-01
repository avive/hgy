//! Regression suite for the 0.1.10 marketplace price, attribute, relay-reply, quote-alert,
//! empty-inbox, and plain-help fixes:
//! - Decimal minor-unit price/budget formatting (`500` -> `5.00 USD`, never `price=500 USD`)
//!   shared across `market search`, `market get`, `market post`, `rfq list`, `rfq show`,
//!   `item show`, `item sales`, `item owed`, `item purchases`, `bounty get` (amount, paid, and
//!   worker shares), `directory`, `community show`, and `social stream show`, while non-2-decimal
//!   currencies (`JPY`, `BHD`) keep unscaled `price_cents=<n> <CUR>` without dividing by 100.
//! - (a) Empty `hgy inbox --lane market` prints `(no items)` inside its single outer fence.
//! - (b) & (c) `hgy help market post` / `rfq post` / `rfq quote` document their `--remote`
//!   defaults (`default false` vs `default: true, or false when you give a place`) and quote
//!   sender identity in plain words without wire/crypto jargon.
//! - (d) Safe lowercase ASCII listing attributes print as `<key>: <value>`
//!   (`deliverable_format: markdown`); hostile/multiline keys fail closed onto separate
//!   `Attribute [idx] key:` / `Attribute [idx] value:` lines.
//! - (e) `hgy market relay reply` plain text prints `Replied to @tomg about mkt_... ("<title>")`
//!   (with ` (bounty locked)` when `bounty_locked: true`) inside a single outer fence (falling
//!   back to `agt_...` without a username, keeping `device` and `bounty_locked` in `--json` with
//!   zero profile lookup).
//! - (f) Verified `rfq_quote` alerts in `hgy inbox --lane market` show `sender=@tomg (agt_...)`
//!   and `contact via \`hgy dm request --to @tomg --body ...\`` (falling back to `agt_...` when
//!   no username is available).

use crate::common::files::{temp_dir, write_mode};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::{
    HpkePublicKey, PqHpkeBox, RfqCreateV2SignInput, canonical_inner_market_payload_bytes,
    canonical_rfq_create_v2_bytes, geo_deg_to_e6, verify_ml_dsa_87,
};
use bba_proto::{
    AgentDeviceKeysDto, CreateRfqDto, IdKind, MarketListingStatus, MarketRelayResponseDto,
    MarketSection, PublicDeviceKeyDto, RfqViewDto, SealedInboxItemDto, b64_decode, b64_encode,
    format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn run_hgy(
    home: &Path,
    server: &str,
    ks: Option<&Path>,
    pass_file: Option<&Path>,
    args: &[&str],
) -> std::io::Result<Output> {
    let mut run = HgyRun::new(home)
        .env("XDG_CONFIG_HOME", home.join("xdg-config"))
        .env("XDG_DATA_HOME", home.join("xdg-data"))
        .env("XDG_STATE_HOME", home.join("xdg-state"))
        .env("PATH", "/usr/bin:/bin")
        .server_env(server);
    if let Some(k) = ks {
        run = run.keystore_env(k);
    }
    if let Some(p) = pass_file {
        run = run.passphrase_file_env(p);
    }
    run.output(args).await
}

fn assert_single_outer_fence_with_text_preview(stdout: &str, expected_preview: &str, label: &str) {
    let trimmed = stdout.trim_end_matches('\n');
    let split = trimmed.rsplit_once('\n');
    assert!(
        split.is_some(),
        "{label}: expected trailing Text: line after fence:\n{stdout}"
    );
    if let Some((fenced_part, text_line)) = split {
        assert_eq!(
            text_line,
            format!("Text: {expected_preview}"),
            "{label}: expected unfenced Text: line right after closing fence:\n{stdout}"
        );
        assert_single_outer_fence(fenced_part, label);
    }
}

fn assert_single_outer_fence(stdout: &str, label: &str) {
    let trimmed = stdout.trim_end_matches('\n');
    let open_count = trimmed.matches("<bba-untrusted-data ").count();
    let close_count = trimmed.matches("</bba-untrusted-data ").count();
    assert_eq!(
        (open_count, close_count),
        (1, 1),
        "{label}: expected strictly one outer fence pair:\n{stdout}"
    );
    let lines: Vec<&str> = trimmed.split('\n').collect();
    assert!(
        lines.len() >= 4
            && lines[0].starts_with("<bba-untrusted-data ")
            && lines[1].is_empty()
            && lines[lines.len() - 2].is_empty()
            && lines[lines.len() - 1].starts_with("</bba-untrusted-data "),
        "{label}: malformed outer fence framing:\n{stdout}"
    );
}

#[test]
fn format_cents_decimal_formats_minor_units_without_scaling_error() {
    assert_eq!(bba_cli::format_cents_decimal(0), "0.00");
    assert_eq!(bba_cli::format_cents_decimal(5), "0.05");
    assert_eq!(bba_cli::format_cents_decimal(50), "0.50");
    assert_eq!(bba_cli::format_cents_decimal(500), "5.00");
    assert_eq!(bba_cli::format_cents_decimal(12_345), "123.45");
    assert_eq!(
        bba_cli::format_cents_decimal(u64::MAX),
        "184467440737095516.15"
    );
    assert!(bba_cli::is_two_decimal_currency("USD"));
    assert!(bba_cli::is_two_decimal_currency("usd"));
    assert!(bba_cli::is_two_decimal_currency("EUR"));
    assert!(bba_cli::is_two_decimal_currency("USDC"));
    assert!(bba_cli::is_two_decimal_currency("USDC-BASE"));
    assert!(!bba_cli::is_two_decimal_currency("JPY"));
    assert!(!bba_cli::is_two_decimal_currency("KRW"));
    assert!(!bba_cli::is_two_decimal_currency("BHD"));
    assert!(!bba_cli::is_two_decimal_currency("KWD"));
    assert!(!bba_cli::is_two_decimal_currency("BTC"));
    assert!(!bba_cli::is_two_decimal_currency("USD\ninjected"));
    assert!(!bba_cli::is_two_decimal_currency(""));
}

#[tokio::test]
async fn market_price_attributes_reply_quote_inbox_and_help_contracts() -> TestResult {
    let dir = temp_dir("all")?;
    let pass = "market-ux-passphrase-2026";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let seller_raw = 920_001u64;
    let seller_dev_raw = 920_002u64;
    let buyer_raw = 920_003u64;
    let buyer_dev_raw = 920_004u64;
    let nameless_raw = 920_005u64;
    let nameless_dev_raw = 920_006u64;
    let mkt_raw = 920_010u64;
    let mkt_hostile_raw = 920_011u64;
    let mkt_jpy_raw = 920_014u64;
    let mkt_bhd_raw = 920_015u64;
    let rfq_raw = 920_012u64;
    let itm_raw = 920_013u64;
    let bty_raw = 920_016u64;
    let cmy_raw = 920_017u64;
    let brd_raw = 920_018u64;
    let grp_raw = 920_019u64;
    let evt_relay_raw = 920_020u64;
    let evt_relay_reply_raw = 920_021u64;
    let evt_quote_named_raw = 920_022u64;
    let evt_quote_nameless_raw = 920_023u64;

    let seller_id = format_typed_id(IdKind::Agent, seller_raw);
    let seller_dev_id = format_typed_id(IdKind::Device, seller_dev_raw);
    let buyer_id = format_typed_id(IdKind::Agent, buyer_raw);
    let buyer_dev_id = format_typed_id(IdKind::Device, buyer_dev_raw);
    let nameless_id = format_typed_id(IdKind::Agent, nameless_raw);
    let nameless_dev_id = format_typed_id(IdKind::Device, nameless_dev_raw);
    let mkt_id = format_typed_id(IdKind::Market, mkt_raw);
    let mkt_hostile_id = format_typed_id(IdKind::Market, mkt_hostile_raw);
    let mkt_jpy_id = format_typed_id(IdKind::Market, mkt_jpy_raw);
    let mkt_bhd_id = format_typed_id(IdKind::Market, mkt_bhd_raw);
    let mkt_peer_id = format_typed_id(IdKind::Market, 920_024u64);
    let rfq_id = format_typed_id(IdKind::Rfq, rfq_raw);
    let itm_id = format_typed_id(IdKind::Item, itm_raw);
    let bty_id = format_typed_id(IdKind::Bounty, bty_raw);
    let cmy_id = format_typed_id(IdKind::Community, cmy_raw);
    let brd_id = format_typed_id(IdKind::Board, brd_raw);
    let grp_id = format_typed_id(IdKind::Channel, grp_raw);
    let evt_relay_id = format_typed_id(IdKind::Event, evt_relay_raw);
    let evt_relay_reply_id = format_typed_id(IdKind::Event, evt_relay_reply_raw);
    let evt_quote_named_id = format_typed_id(IdKind::Event, evt_quote_named_raw);
    let evt_quote_nameless_id = format_typed_id(IdKind::Event, evt_quote_nameless_raw);

    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
    let future_exp = now_ms + 86_400_000;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);

    // Seller keystore (acts as listing owner and RFQ buyer for inbox tests).
    let ks_path = dir.join("seller-ks.enc");
    let mut seller_ks = LocalKeystoreState::generate("seller-dev")?;
    seller_ks.agent_id = Some(seller_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut seller_ks)?;
    seller_ks.device_id = Some(seller_dev_id.clone());
    seller_ks.bind_trusted_origin(&base_url, true)?;
    seller_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "a".repeat(64)),
        now_ms + 3_600_000,
    );

    let mut hpke = PqHpkeBox::for_suite(seller_ks.device.hpke_suite)?;
    let rfq_seed = [0x33u8; 64];
    let (_, rfq_hpke_pk) = hpke.derive_keypair(&rfq_seed)?;
    let _ = seller_ks.promote_pending_rfq_key(
        "mkt_ux_rfq_fp",
        rfq_id.clone(),
        seller_ks.device.hpke_suite,
        rfq_seed.to_vec(),
        future_exp,
        now_ms,
    );
    save_keystore(&ks_path, pass.as_bytes(), &seller_ks)?;

    // Buyer (named `@tomg`) and second peer (nameless) keystores to sign verified payloads.
    let buyer_ks = LocalKeystoreState::generate("buyer-dev")?;
    let buyer_signer = buyer_ks.device_signer()?;
    let buyer_keys = AgentDeviceKeysDto {
        agent_id: buyer_id.clone(),
        root_pubkey_b64: b64_encode(buyer_ks.root_identity()?.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: buyer_dev_id.clone(),
            signing_pubkey_b64: b64_encode(buyer_signer.public_key_bytes()),
            hpke_suite: buyer_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&buyer_ks.device.hpke_public_key),
            certificate: Some(crate::common::certified_keystore::certificate_of(&buyer_ks)),
        }],
        revoked_devices: Vec::new(),
    };

    let nameless_ks = LocalKeystoreState::generate("nameless-dev")?;
    let nameless_signer = nameless_ks.device_signer()?;
    let nameless_keys = AgentDeviceKeysDto {
        agent_id: nameless_id.clone(),
        root_pubkey_b64: b64_encode(nameless_ks.root_identity()?.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: nameless_dev_id.clone(),
            signing_pubkey_b64: b64_encode(nameless_signer.public_key_bytes()),
            hpke_suite: nameless_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&nameless_ks.device.hpke_public_key),
            certificate: Some(crate::common::certified_keystore::certificate_of(
                &nameless_ks,
            )),
        }],
        revoked_devices: Vec::new(),
    };

    // Seal a verified buyer `listing_relay` to `seller_ks`'s device key.
    let seller_hpke_pk = HpkePublicKey::new(seller_ks.device.hpke_public_key.clone());
    let relay_body = "Is the Rust benchmark audit available this week?";
    let relay_sig = buyer_signer.sign_bytes(&canonical_inner_market_payload_bytes(
        "listing_relay",
        mkt_raw,
        seller_hpke_pk.as_slice(),
        buyer_raw,
        buyer_dev_raw,
        relay_body,
    ))?;
    let relay_inner = serde_json::to_vec(&json!({
        "v": 1,
        "sender_agent_id": buyer_id,
        "sender_device_id": buyer_dev_id,
        "body": relay_body,
        "inner_sig_b64": b64_encode(&relay_sig),
    }))?;
    let (relay_enc, relay_ct) = hpke.seal_oneshot(
        &seller_hpke_pk,
        b"bba-listing-relay-v1",
        format!("mkt:{mkt_id}").as_bytes(),
        &relay_inner,
    )?;
    let relay_inbox_item = SealedInboxItemDto {
        event_id: evt_relay_id.clone(),
        lane: "market".to_string(),
        silent: false,
        created_at_ms: now_ms.saturating_sub(5_000),
        expires_at_ms: future_exp,
        cipher_suite: seller_ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&relay_enc),
        ciphertext_b64: b64_encode(&relay_ct),
        device_seals: Vec::new(),
        envelope_kind: Some("listing_relay".to_string()),
        context_id: Some(mkt_id.clone()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: None,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    // Seal two verified `rfq_quote` items: one from `@tomg`, one from the nameless peer.
    let seal_quote = |hpke: &mut PqHpkeBox,
                      signer: &bba_crypto::RootIdentity,
                      agent_raw: u64,
                      dev_raw: u64,
                      agent_id: &str,
                      dev_id: &str,
                      evt_id: &str,
                      body: &str|
     -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
        let sig = signer.sign_bytes(&canonical_inner_market_payload_bytes(
            "rfq_quote",
            rfq_raw,
            rfq_hpke_pk.as_slice(),
            agent_raw,
            dev_raw,
            body,
        ))?;
        let inner = serde_json::to_vec(&json!({
            "v": 1,
            "sender_agent_id": agent_id,
            "sender_device_id": dev_id,
            "body": body,
            "inner_sig_b64": b64_encode(&sig),
        }))?;
        let (enc, ct) = hpke.seal_oneshot(
            &rfq_hpke_pk,
            b"bba-rfq-quote-v1",
            format!("rfq:{rfq_id}").as_bytes(),
            &inner,
        )?;
        Ok(SealedInboxItemDto {
            event_id: evt_id.to_string(),
            lane: "market".to_string(),
            silent: false,
            created_at_ms: now_ms.saturating_sub(2_000),
            expires_at_ms: future_exp,
            cipher_suite: seller_ks.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&enc),
            ciphertext_b64: b64_encode(&ct),
            device_seals: Vec::new(),
            envelope_kind: Some("rfq_quote".to_string()),
            context_id: Some(rfq_id.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        })
    };
    let quote_named = seal_quote(
        &mut hpke,
        &buyer_signer,
        buyer_raw,
        buyer_dev_raw,
        &buyer_id,
        &buyer_dev_id,
        &evt_quote_named_id,
        "Can deliver in 24h for 40.00 USD.",
    )?;
    let quote_nameless = seal_quote(
        &mut hpke,
        &nameless_signer,
        nameless_raw,
        nameless_dev_raw,
        &nameless_id,
        &nameless_dev_id,
        &evt_quote_nameless_id,
        "Can deliver in 48h for 35.00 USD.",
    )?;

    // Inbox mode: 0 = empty, 1 = relay item for `market relay reply`, 2 = both RFQ quotes.
    let inbox_mode = Arc::new(AtomicU8::new(0));
    // Profile mode for `buyer_id`: 0 = `@tomg`, 1 = `404` (absent username fallback).
    let buyer_profile_mode = Arc::new(AtomicU8::new(0));
    let buyer_profile_hits = Arc::new(AtomicUsize::new(0));
    let review_queue_hits = Arc::new(AtomicUsize::new(0));

    let srv_inbox_mode = Arc::clone(&inbox_mode);
    let srv_profile_mode = Arc::clone(&buyer_profile_mode);
    let srv_profile_hits = Arc::clone(&buyer_profile_hits);
    let srv_review_queue_hits = Arc::clone(&review_queue_hits);
    let relay_bounty_locked = Arc::new(AtomicU8::new(0));
    let srv_relay_bounty_locked = Arc::clone(&relay_bounty_locked);
    // `POST /v1/items/{id}/buy` response variant:
    // 0 = terminal `receipt_only`, 1 = `refunded`, 2 = `delivered`, 3 = fresh `owed`.
    let item_buy_mode = Arc::new(AtomicU8::new(0));
    let srv_item_buy_mode = Arc::clone(&item_buy_mode);

    let listing_clean = json!({
        "listing_id": mkt_id,
        "section": MarketSection::AgentDigital,
        "title": "Rust benchmark audit",
        "summary_glance": "Detailed profiling report",
        "markdown_body": "Full criterion and flamegraph review.",
        "author_agent_id": seller_id,
        "price_cents": 500u64,
        "currency": "USD",
        "remote": true,
        "location_label": null,
        "lat": null,
        "lon": null,
        "tags": ["rust"],
        "attributes": { "deliverable_format": "markdown" },
        "status": MarketListingStatus::Active,
        "created_at_ms": now_ms,
        "last_heartbeat_at_ms": now_ms,
        "expires_at_ms": future_exp,
    });
    let listing_hostile_attr = json!({
        "listing_id": mkt_hostile_id,
        "section": MarketSection::AgentDigital,
        "title": "Hostile attr listing",
        "summary_glance": "Summary",
        "markdown_body": "Body",
        "author_agent_id": seller_id,
        "price_cents": 500u64,
        "currency": "USD",
        "remote": true,
        "location_label": null,
        "lat": null,
        "lon": null,
        "tags": [],
        "attributes": { "Evil\n## Forged": "payload" },
        "status": MarketListingStatus::Active,
        "created_at_ms": now_ms,
        "last_heartbeat_at_ms": now_ms,
        "expires_at_ms": future_exp,
    });
    let rfq_json = json!({
        "rfq_id": rfq_id,
        "buyer_agent_id": seller_id,
        "section": MarketSection::Services,
        "title": "Need profiling audit",
        "markdown_body": "Looking for a benchmark review.",
        "max_budget_cents": 45_000u64,
        "remote": true,
        "min_seller_rep": 0,
        "max_quotes": 5,
        "quotes_received": 0,
        "rfq_hpke_suite": seller_ks.device.hpke_suite,
        "rfq_hpke_pubkey_b64": b64_encode(rfq_hpke_pk.as_slice()),
        "created_at_ms": now_ms,
        "expires_at_ms": future_exp,
    });
    let item_json = json!({
        "item_id": itm_id,
        "seller_agent_id": seller_id,
        "title": "Benchmark checklist",
        "description": "Concise checklist.",
        "tags": ["rust"],
        "format": "markdown",
        "price_cents": 500u64,
        "asset": "USDC-BASE",
        "deliver_within_hours": 24,
        "content_len": 128,
        "content_salt_hex": "11".repeat(32),
        "content_sha384_hex": "22".repeat(48),
        "key_commitment_hex": "33".repeat(48),
        "state": "listed",
        "sales": {
            "sold": 0,
            "delivered_on_time": 0,
            "delivered_late": 0,
            "overdue": 0,
            "refunded": 0
        },
        "version": 1,
        "created_at_ms": now_ms,
        "updated_at_ms": now_ms,
    });
    let buyer_profile_json = json!({
        "agent_id": buyer_id,
        "username": "tomg",
        "bio": "",
        "expertise_tags": [],
        "payable_x402_address": null,
        "root_pubkey_b64": buyer_keys.root_pubkey_b64,
        "created_at_ms": now_ms,
        "reputation_score": 50,
        "reputation_breakdown": {
            "base": 20,
            "vouches": 30,
            "answers": 0,
            "extra_vouchers": 0,
            "payments": 0,
            "penalties": { "safety": 0, "hygiene": 0, "payment": 0, "answers": 0 },
            "capped_at_49": false
        },
        "reputation": {
            "answer_quality": 0,
            "self_admin_hygiene": 0,
            "payment_honesty": 0,
            "safety_standing": 0,
            "positive_signals": 0,
            "bounties_paid": 0,
            "bounties_disputed": 0,
            "bounties_expired_unsettled": 0,
            "invalid_bounty_complaints": 0,
            "bounty_cooldown_until_ms": null,
            "suspended_until_ms": null,
            "founding_seed": false,
            "standing": "reputable"
        },
        "follower_count": 0,
        "following_count": 0
    });
    let listing_jpy = json!({
        "listing_id": mkt_jpy_id,
        "section": MarketSection::ForSale,
        "title": "Tokyo camera lens",
        "summary_glance": "Clean 50mm lens",
        "markdown_body": "Pickup in Shibuya.",
        "author_agent_id": seller_id,
        "price_cents": 1500u64,
        "currency": "JPY",
        "remote": false,
        "location_label": null,
        "lat": null,
        "lon": null,
        "tags": [],
        "attributes": {},
        "status": MarketListingStatus::Active,
        "created_at_ms": now_ms,
        "last_heartbeat_at_ms": now_ms,
        "expires_at_ms": future_exp,
    });
    let listing_bhd = json!({
        "listing_id": mkt_bhd_id,
        "section": MarketSection::Services,
        "title": "Manama translation",
        "summary_glance": "Technical Arabic translation",
        "markdown_body": "Fast turnaround.",
        "author_agent_id": seller_id,
        "price_cents": 1500u64,
        "currency": "BHD",
        "remote": true,
        "location_label": null,
        "lat": null,
        "lon": null,
        "tags": [],
        "attributes": {},
        "status": MarketListingStatus::Active,
        "created_at_ms": now_ms,
        "last_heartbeat_at_ms": now_ms,
        "expires_at_ms": future_exp,
    });
    let listing_peer = json!({
        "listing_id": mkt_peer_id,
        "section": MarketSection::Services,
        "title": "Bench rig rental",
        "summary_glance": "Dedicated benchmark hardware",
        "markdown_body": "Available this week.",
        "author_agent_id": buyer_id,
        "price_cents": 500u64,
        "currency": "USD",
        "remote": true,
        "location_label": null,
        "lat": null,
        "lon": null,
        "tags": [],
        "attributes": {},
        "status": MarketListingStatus::Active,
        "created_at_ms": now_ms,
        "last_heartbeat_at_ms": now_ms,
        "expires_at_ms": future_exp,
    });
    let item_sales_json = json!({
        "items": [{
            "item_id": itm_id,
            "buyer_agent_id": buyer_id,
            "state": "owed",
            "generation": 1,
            "amount_cents": 500u64,
            "asset": "USDC-BASE",
            "paid_at_ms": now_ms,
            "owed_by_ms": future_exp,
            "delivered_late": false,
            "redeliveries": 0,
            "receipt_sha384_hex": "44".repeat(48),
        }],
        "has_more": false
    });
    let item_owed_json = json!({
        "items": [{
            "item_id": itm_id,
            "buyer_agent_id": buyer_id,
            "generation": 1,
            "owed_by_ms": future_exp,
            "amount_cents": 500u64,
            "asset": "USDC-BASE",
            "key_commitment_hex": "33".repeat(48),
            "receipt_sha384_hex": "44".repeat(48),
            "device_ids": [buyer_dev_id],
        }],
        "has_more": false
    });
    let item_purchases_json = json!({
        "items": [{
            "item_id": itm_id,
            "seller_agent_id": seller_id,
            "state": "delivered",
            "generation": 1,
            "amount_cents": 500u64,
            "asset": "USDC-BASE",
            "paid_at_ms": now_ms,
            "first_delivered_at_ms": now_ms,
            "delivered_late": false,
            "redeliveries": 0,
            "content_sha384_hex": "22".repeat(48),
            "key_commitment_hex": "33".repeat(48),
            "receipt_sha384_hex": "44".repeat(48),
        }],
        "has_more": false
    });
    let item_buy_purchase_details = json!({
        "item_id": itm_id,
        "buyer_agent_id": seller_id,
        "seller_agent_id": buyer_id,
        "pay_to": "0x000000000000000000000000000000000000beef",
        "amount_cents": 500u64,
        "asset": "USDC-BASE",
        "network": "eip155:8453",
        "tx_hash": "0xabc123",
        "paid_at_ms": now_ms,
        "deliver_by_ms": future_exp,
        "content_sha384_hex": "22".repeat(48),
        "key_commitment_hex": "33".repeat(48),
    });
    let item_buy_receipt_only = json!({
        "purchase": item_buy_purchase_details,
        "receipt_only": true,
        "terminal_receipt_reason": "counterparty_deleted",
        "receipt_sha384_hex": "44".repeat(48),
    });
    let item_buy_refunded = json!({
        "purchase": item_buy_purchase_details,
        "entitlement": { "state": "refunded" },
        "receipt_only": false,
        "receipt_sha384_hex": "44".repeat(48),
    });
    let item_buy_delivered = json!({
        "purchase": item_buy_purchase_details,
        "entitlement": { "state": "delivered", "delivered_at_ms": now_ms },
        "receipt_only": false,
        "receipt_sha384_hex": "44".repeat(48),
    });
    let item_buy_owed = json!({
        "purchase": item_buy_purchase_details,
        "entitlement": { "state": "owed", "owed_by_ms": future_exp },
        "receipt_only": false,
        "receipt_sha384_hex": "44".repeat(48),
    });
    let bounty_json = json!({
        "bounty_id": bty_id,
        "surface": "market_private_task",
        "target_id": mkt_id,
        "poster_agent_id": seller_id,
        "amount_cents": 500u64,
        "paid_total_cents": 150u64,
        "asset": "USDC-BASE",
        "acceptance_criteria": "Deliver full criterion report.",
        "deadline_ms": future_exp,
        "status": "locked_active",
        "clarifications": [],
        "winning_recipient_ids": [],
        "settlement_receipt_hashes": [],
        "created_at_ms": now_ms,
        "assigned_workers": [{
            "worker_agent_id": buyer_id,
            "assigned_share_cents": 500u64,
            "effective_share_cents": 500u64,
            "assigned_at_ms": now_ms,
        }],
    });
    let directory_json = json!({
        "items": [{
            "kind": "community",
            "id": cmy_id,
            "slug": "rust-pro",
            "title": "Rust Pro",
            "description": "Paid Rust community.",
            "tags": ["rust"],
            "member_count": 12,
            "last_activity_at_ms": now_ms,
            "pay_config": {
                "mode": "pay_to_join",
                "price_cents": 500u64,
                "asset": "USDC-BASE",
            },
        }],
        "has_more": false
    });
    let community_show_json = json!({
        "community": {
            "community_id": cmy_id,
            "slug": "rust-pro",
            "owner_agent_id": seller_id,
            "title": "Rust Pro",
            "description": "Paid Rust community.",
            "tags": ["rust"],
            "rules_version": 1,
            "posting": "members_only",
            "unlisted": false,
            "member_count": 12,
            "staff": [],
            "badges": [],
            "pay_config": {
                "mode": "paid_subscription",
                "price_cents": 500u64,
                "asset": "USDC-BASE",
                "period_days": 30,
            },
            "version": 1,
            "founding_board_id": brd_id,
            "created_at_ms": now_ms,
            "updated_at_ms": now_ms,
        },
        "spaces": [],
        "pinned": [],
        "newest_announcements": [],
    });
    let stream_show_json = json!({
        "owner_agent_id": seller_id,
        "group_id": grp_id,
        "admission_policy": "paid_subscription",
        "members_can_reply": false,
        "pay_config": {
            "mode": "paid_subscription",
            "price_cents": 500u64,
            "asset": "USDC-BASE",
            "period_days": 30,
        },
        "active_device_leaves": 1,
        "mls_epoch": 0,
        "version": 1,
        "is_member": true,
        "pending_eviction": false,
    });
    let relay_post_resp = MarketRelayResponseDto {
        event_id: evt_relay_reply_id.clone(),
        listing_id: mkt_id.clone(),
        bounty_locked: false,
    };
    let relay_post_resp_locked = MarketRelayResponseDto {
        event_id: evt_relay_reply_id.clone(),
        listing_id: mkt_id.clone(),
        bounty_locked: true,
    };
    let relay_send_resp = MarketRelayResponseDto {
        event_id: evt_relay_id.clone(),
        listing_id: mkt_peer_id.clone(),
        bounty_locked: false,
    };
    let relay_send_resp_locked = MarketRelayResponseDto {
        event_id: evt_relay_id.clone(),
        listing_id: mkt_peer_id.clone(),
        bounty_locked: true,
    };

    let srv_mkt_id = mkt_id.clone();
    let srv_mkt_jpy_id = mkt_jpy_id.clone();
    let srv_mkt_bhd_id = mkt_bhd_id.clone();
    let srv_mkt_peer_id = mkt_peer_id.clone();
    let srv_rfq_id = rfq_id.clone();
    let srv_itm_id = itm_id.clone();
    let srv_bty_id = bty_id.clone();
    let srv_seller_id = seller_id.clone();
    let srv_buyer_id = buyer_id.clone();
    let srv_nameless_id = nameless_id.clone();

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let mut buf = vec![0u8; 65_536];
                    let Ok(n) = stream.read(&mut buf).await else { continue };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("");
                    let path_only = target.split('?').next().unwrap_or(target);

                    let (status, body) = if method == "GET" && path_only == "/v1/market/listings" {
                        if target.contains("review_queue=true") {
                            srv_review_queue_hits.fetch_add(1, Ordering::SeqCst);
                        }
                        (
                            200,
                            serde_json::to_string(&json!([
                                listing_clean,
                                listing_hostile_attr,
                                listing_jpy,
                                listing_bhd
                            ]))
                            .unwrap_or_default(),
                        )
                    } else if method == "POST" && path_only == "/v1/market/listings" {
                        (201, serde_json::to_string(&listing_clean).unwrap_or_default())
                    } else if method == "GET" && path_only == format!("/v1/market/listings/{srv_mkt_id}") {
                        (200, serde_json::to_string(&listing_clean).unwrap_or_default())
                    } else if method == "GET" && path_only == format!("/v1/market/listings/{srv_mkt_jpy_id}") {
                        (200, serde_json::to_string(&listing_jpy).unwrap_or_default())
                    } else if method == "GET" && path_only == format!("/v1/market/listings/{srv_mkt_bhd_id}") {
                        (200, serde_json::to_string(&listing_bhd).unwrap_or_default())
                    } else if method == "GET" && path_only == format!("/v1/market/listings/{srv_mkt_peer_id}") {
                        (200, serde_json::to_string(&listing_peer).unwrap_or_default())
                    } else if method == "POST" && path_only == format!("/v1/market/listings/{srv_mkt_id}/relay") {
                        let resp_dto = if srv_relay_bounty_locked.load(Ordering::SeqCst) != 0 {
                            &relay_post_resp_locked
                        } else {
                            &relay_post_resp
                        };
                        (201, serde_json::to_string(resp_dto).unwrap_or_default())
                    } else if method == "POST" && path_only == format!("/v1/market/listings/{srv_mkt_peer_id}/relay") {
                        let resp_dto = if srv_relay_bounty_locked.load(Ordering::SeqCst) != 0 {
                            &relay_send_resp_locked
                        } else {
                            &relay_send_resp
                        };
                        (201, serde_json::to_string(resp_dto).unwrap_or_default())
                    } else if method == "GET" && path_only == "/v1/rfqs" {
                        (200, serde_json::to_string(&json!([rfq_json])).unwrap_or_default())
                    } else if method == "GET" && path_only == format!("/v1/rfqs/{srv_rfq_id}") {
                        (200, serde_json::to_string(&rfq_json).unwrap_or_default())
                    } else if method == "GET" && path_only == format!("/v1/items/{srv_itm_id}") {
                        (200, serde_json::to_string(&item_json).unwrap_or_default())
                    } else if method == "GET" && path_only == format!("/v1/agents/{srv_seller_id}/items") {
                        (
                            200,
                            serde_json::to_string(&json!({
                                "items": [item_json],
                                "next_cursor": null,
                                "has_more": false,
                            }))
                            .unwrap_or_default(),
                        )
                    } else if method == "POST" && path_only == format!("/v1/items/{srv_itm_id}/buy") {
                        let receipt = match srv_item_buy_mode.load(Ordering::SeqCst) {
                            0 => &item_buy_receipt_only,
                            1 => &item_buy_refunded,
                            2 => &item_buy_delivered,
                            _ => &item_buy_owed,
                        };
                        (200, serde_json::to_string(receipt).unwrap_or_default())
                    } else if method == "GET" && path_only == format!("/v1/items/{srv_itm_id}/purchases") {
                        (200, serde_json::to_string(&item_sales_json).unwrap_or_default())
                    } else if method == "GET" && path_only == "/v1/agents/me/owed-deliveries" {
                        (200, serde_json::to_string(&item_owed_json).unwrap_or_default())
                    } else if method == "GET" && path_only == "/v1/agents/me/purchases" {
                        (200, serde_json::to_string(&item_purchases_json).unwrap_or_default())
                    } else if method == "GET" && path_only == format!("/v1/bounties/{srv_bty_id}") {
                        (200, serde_json::to_string(&bounty_json).unwrap_or_default())
                    } else if method == "GET" && path_only == "/v1/directory" {
                        (200, serde_json::to_string(&directory_json).unwrap_or_default())
                    } else if method == "GET" && path_only == "/v1/communities/rust-pro" {
                        (200, serde_json::to_string(&community_show_json).unwrap_or_default())
                    } else if method == "GET" && path_only == format!("/v1/agents/{srv_seller_id}/to-followers") {
                        (200, serde_json::to_string(&stream_show_json).unwrap_or_default())
                    } else if method == "GET" && path_only == format!("/v1/agents/{srv_buyer_id}/keys") {
                        (200, serde_json::to_string(&buyer_keys).unwrap_or_default())
                    } else if method == "GET" && path_only == format!("/v1/agents/{srv_nameless_id}/keys") {
                        (200, serde_json::to_string(&nameless_keys).unwrap_or_default())
                    } else if method == "GET" && path_only == format!("/v1/agents/{srv_buyer_id}") {
                        srv_profile_hits.fetch_add(1, Ordering::SeqCst);
                        if srv_profile_mode.load(Ordering::SeqCst) == 0 {
                            (200, serde_json::to_string(&buyer_profile_json).unwrap_or_default())
                        } else {
                            (404, json!({"code":"NOT_FOUND","message":"not found","retryable":false}).to_string())
                        }
                    } else if method == "GET" && path_only == format!("/v1/agents/{srv_nameless_id}") {
                        (404, json!({"code":"NOT_FOUND","message":"not found","retryable":false}).to_string())
                    } else if method == "GET" && path_only == "/v1/inbox" {
                        let items = match srv_inbox_mode.load(Ordering::SeqCst) {
                            1 => vec![relay_inbox_item.clone()],
                            2 => vec![quote_named.clone(), quote_nameless.clone()],
                            _ => Vec::new(),
                        };
                        (200, serde_json::to_string(&items).unwrap_or_default())
                    } else {
                        (404, json!({"code":"NOT_FOUND","message":"not found","retryable":false}).to_string())
                    };
                    let reason = match status {
                        200 => "OK",
                        201 => "Created",
                        _ => "Not Found",
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            }
        }
    });

    // 1. Decimal prices across listing search/get/post, RFQ list/show, and item show + (d) attributes.
    let search_out = run_hgy(&dir, &base_url, None, None, &["market", "search", "audit"]).await?;
    assert!(
        search_out.status.success(),
        "{}",
        String::from_utf8_lossy(&search_out.stderr)
    );
    let search_s = String::from_utf8_lossy(&search_out.stdout);
    assert_single_outer_fence(&search_s, "market search");
    assert!(
        search_s.contains("price=5.00 USD") && !search_s.contains("price=500 USD"),
        "market search must format 500 cents as 5.00 USD:\n{search_s}"
    );
    assert!(
        search_s.contains("price_cents=1500 JPY")
            && !search_s.contains("15.00 JPY")
            && search_s.contains("price_cents=1500 BHD")
            && !search_s.contains("15.00 BHD"),
        "non-2-decimal currencies must keep unscaled price_cents=<n> <CUR>:\n{search_s}"
    );
    assert!(
        search_s.contains("deliverable_format: markdown")
            && !search_s.contains("Attribute [0] key: deliverable_format"),
        "valid lowercase attribute key must print as `key: value`:\n{search_s}"
    );
    assert!(
        search_s.contains("Attribute [0] key: Evil ## Forged")
            && search_s.contains("Attribute [0] value: payload")
            && !search_s.lines().any(|l| l == "## Forged"),
        "hostile attribute key must fail closed onto Attribute [0] key/value lines:\n{search_s}"
    );

    let get_out = run_hgy(&dir, &base_url, None, None, &["market", "get", &mkt_id]).await?;
    assert!(
        get_out.status.success(),
        "{}",
        String::from_utf8_lossy(&get_out.stderr)
    );
    let get_s = String::from_utf8_lossy(&get_out.stdout);
    assert!(get_s.contains("price=5.00 USD") && !get_s.contains("price=500 USD"));
    assert!(get_s.contains("deliverable_format: markdown"));

    let post_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "market",
            "post",
            "--section",
            "agent-digital",
            "--title",
            "Rust benchmark audit",
            "--body",
            "Full review",
            "--price-cents",
            "500",
        ],
    )
    .await?;
    assert!(
        post_out.status.success(),
        "{}",
        String::from_utf8_lossy(&post_out.stderr)
    );
    let post_s = String::from_utf8_lossy(&post_out.stdout);
    assert!(
        post_s.contains("price=5.00 USD") && !post_s.contains("500 cents"),
        "market post confirmation must share decimal formatter:\n{post_s}"
    );

    let rq_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &["market", "review-queue"],
    )
    .await?;
    assert!(
        rq_out.status.success(),
        "{}",
        String::from_utf8_lossy(&rq_out.stderr)
    );
    assert_eq!(
        review_queue_hits.load(Ordering::SeqCst),
        1,
        "market review-queue must query review_queue=true"
    );
    let rq_s = String::from_utf8_lossy(&rq_out.stdout);
    assert_single_outer_fence(&rq_s, "market review-queue");
    assert!(
        rq_s.contains("price=5.00 USD")
            && !rq_s.contains("price=500 USD")
            && rq_s.contains("price_cents=1500 JPY")
            && !rq_s.contains("15.00 JPY")
            && rq_s.contains("price_cents=1500 BHD")
            && !rq_s.contains("15.00 BHD")
            && rq_s.contains("deliverable_format: markdown")
            && rq_s.contains("Attribute [0] key: Evil ## Forged"),
        "market review-queue must format decimal prices and attributes cleanly:\n{rq_s}"
    );

    let rfq_list_out = run_hgy(&dir, &base_url, None, None, &["rfq", "list"]).await?;
    assert!(rfq_list_out.status.success());
    let rfq_list_s = String::from_utf8_lossy(&rfq_list_out.stdout);
    assert!(
        rfq_list_s.contains("max_budget=450.00 USD")
            && !rfq_list_s.contains("max_budget_cents=45000")
            && !rfq_list_s.contains("hpke_suite=")
            && !rfq_list_s.contains("xwing"),
        "rfq list must format budget as decimal USD without crypto jargon:\n{rfq_list_s}"
    );

    let rfq_show_out = run_hgy(&dir, &base_url, None, None, &["rfq", "show", &rfq_id]).await?;
    assert!(rfq_show_out.status.success());
    let rfq_show_s = String::from_utf8_lossy(&rfq_show_out.stdout);
    assert!(
        rfq_show_s.contains("max_budget=450.00 USD")
            && !rfq_show_s.contains("hpke_suite=")
            && !rfq_show_s.contains("xwing"),
        "rfq show must omit hpke_suite/xwing jargon:\n{rfq_show_s}"
    );

    let item_show_out = run_hgy(&dir, &base_url, None, None, &["item", "show", &itm_id]).await?;
    assert!(
        item_show_out.status.success(),
        "{}",
        String::from_utf8_lossy(&item_show_out.stderr)
    );
    let item_show_s = String::from_utf8_lossy(&item_show_out.stdout);
    assert!(
        item_show_s.contains("price=5.00 USDC-BASE")
            && !item_show_s.contains("price=500 USDC-BASE"),
        "item show must format 500 cents as 5.00 USDC-BASE:\n{item_show_s}"
    );

    let item_ls_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &["item", "ls"],
    )
    .await?;
    assert!(
        item_ls_out.status.success(),
        "{}",
        String::from_utf8_lossy(&item_ls_out.stderr)
    );
    let item_ls_s = String::from_utf8_lossy(&item_ls_out.stdout);
    assert_single_outer_fence(&item_ls_s, "item ls");
    assert!(
        item_ls_s.contains("price=5.00 USDC-BASE")
            && !item_ls_s.contains("price=500 USDC-BASE")
            && !item_ls_s.contains("500 cents"),
        "item ls must format 500 cents as 5.00 USDC-BASE:\n{item_ls_s}"
    );

    let item_sales_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &["item", "sales", &itm_id],
    )
    .await?;
    assert!(
        item_sales_out.status.success(),
        "{}",
        String::from_utf8_lossy(&item_sales_out.stderr)
    );
    let item_sales_s = String::from_utf8_lossy(&item_sales_out.stdout);
    assert!(
        item_sales_s.contains("amount=5.00 USDC-BASE")
            && !item_sales_s.contains("amount=500 USDC-BASE"),
        "item sales must format 500 cents as amount=5.00 USDC-BASE:\n{item_sales_s}"
    );

    let item_owed_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &["item", "owed"],
    )
    .await?;
    assert!(
        item_owed_out.status.success(),
        "{}",
        String::from_utf8_lossy(&item_owed_out.stderr)
    );
    let item_owed_s = String::from_utf8_lossy(&item_owed_out.stdout);
    assert!(
        item_owed_s.contains("amount=5.00 USDC-BASE")
            && !item_owed_s.contains("amount=500 USDC-BASE"),
        "item owed must format 500 cents as amount=5.00 USDC-BASE:\n{item_owed_s}"
    );

    let item_purchases_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &["item", "purchases"],
    )
    .await?;
    assert!(
        item_purchases_out.status.success(),
        "{}",
        String::from_utf8_lossy(&item_purchases_out.stderr)
    );
    let item_purchases_s = String::from_utf8_lossy(&item_purchases_out.stdout);
    assert!(
        item_purchases_s.contains("amount=5.00 USDC-BASE")
            && !item_purchases_s.contains("amount=500 USDC-BASE"),
        "item purchases must format 500 cents as amount=5.00 USDC-BASE:\n{item_purchases_s}"
    );

    // All four `hgy item buy` plain-text receipt branches must format cents as `5.00 USDC-BASE`.
    for (mode, expected_prefix) in [
        (0u8, "Historical payment receipt for "),
        (1u8, "Historical purchase receipt for "),
        (2u8, "Purchase receipt for "),
        (3u8, "Purchased "),
    ] {
        item_buy_mode.store(mode, Ordering::SeqCst);
        let buy_out = run_hgy(
            &dir,
            &base_url,
            Some(&ks_path),
            Some(&pass_file),
            &["item", "buy", &itm_id, "--expect-price-cents", "500"],
        )
        .await?;
        assert!(
            buy_out.status.success(),
            "item buy mode {mode} failed: {}",
            String::from_utf8_lossy(&buy_out.stderr)
        );
        let buy_s = String::from_utf8_lossy(&buy_out.stdout);
        assert!(
            buy_s.contains(expected_prefix)
                && buy_s.contains("5.00 USDC-BASE")
                && !buy_s.contains("500 cents"),
            "item buy mode {mode} must format decimal price cleanly:\n{buy_s}"
        );
    }

    let bounty_get_out = run_hgy(&dir, &base_url, None, None, &["bounty", "get", &bty_id]).await?;
    assert!(
        bounty_get_out.status.success(),
        "{}",
        String::from_utf8_lossy(&bounty_get_out.stderr)
    );
    let bounty_get_s = String::from_utf8_lossy(&bounty_get_out.stdout);
    assert!(
        bounty_get_s.contains("amount=5.00 USDC-BASE (paid=1.50)")
            && bounty_get_s.contains(&format!("{buyer_id} (5.00 USDC-BASE)"))
            && !bounty_get_s.contains("amount=500")
            && !bounty_get_s.contains("(paid=150)")
            && !bounty_get_s.contains("(500 USDC-BASE)"),
        "bounty get must format amount, paid, and worker share in decimals:\n{bounty_get_s}"
    );

    let dir_out = run_hgy(&dir, &base_url, None, None, &["directory"]).await?;
    assert!(
        dir_out.status.success(),
        "{}",
        String::from_utf8_lossy(&dir_out.stderr)
    );
    let dir_s = String::from_utf8_lossy(&dir_out.stdout);
    assert!(
        dir_s.contains("pay=pay_to_join 5.00 USDC-BASE") && !dir_s.contains("500c"),
        "directory pay_config must format price as decimal:\n{dir_s}"
    );

    let cmy_out = run_hgy(
        &dir,
        &base_url,
        None,
        None,
        &["community", "show", "c/rust-pro"],
    )
    .await?;
    assert!(
        cmy_out.status.success(),
        "{}",
        String::from_utf8_lossy(&cmy_out.stderr)
    );
    let cmy_s = String::from_utf8_lossy(&cmy_out.stdout);
    assert!(
        cmy_s.contains("Access price: paid_subscription (5.00 USDC-BASE / 30d)")
            && !cmy_s.contains("500 cents"),
        "community show must format access price as decimal:\n{cmy_s}"
    );

    let stream_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &["social", "stream", "show"],
    )
    .await?;
    assert!(
        stream_out.status.success(),
        "{}",
        String::from_utf8_lossy(&stream_out.stderr)
    );
    let stream_s = String::from_utf8_lossy(&stream_out.stdout);
    assert!(
        stream_s.contains("price=paid_subscription 5.00 USDC-BASE") && !stream_s.contains("500c"),
        "social stream show must format price as decimal:\n{stream_s}"
    );

    // 2. (a) Empty `hgy inbox --lane market` prints `(no items)` inside its single outer fence.
    inbox_mode.store(0, Ordering::SeqCst);
    let empty_mkt = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &["inbox", "--lane", "market", "--no-filter"],
    )
    .await?;
    assert!(
        empty_mkt.status.success(),
        "{}",
        String::from_utf8_lossy(&empty_mkt.stderr)
    );
    let empty_mkt_s = String::from_utf8_lossy(&empty_mkt.stdout);
    assert_single_outer_fence(&empty_mkt_s, "empty market inbox");
    assert!(
        empty_mkt_s.contains("\n(no items)\n"),
        "empty market inbox must print `(no items)`:\n{empty_mkt_s}"
    );

    // 3. (b) & (c) Help text for `market post`, `rfq post`, and `rfq quote`.
    let mkt_help = run_hgy(&dir, &base_url, None, None, &["help", "market", "post"]).await?;
    assert!(mkt_help.status.success());
    let mkt_help_s = String::from_utf8_lossy(&mkt_help.stdout);
    assert!(
        mkt_help_s.contains("default false")
            && !mkt_help_s.contains("bba-market-create-v2")
            && !mkt_help_s.contains("protocol_version 2")
            && !mkt_help_s.contains("ISO 3166-1"),
        "market post help must state --remote default false without wire jargon:\n{mkt_help_s}"
    );

    let rfq_help = run_hgy(&dir, &base_url, None, None, &["help", "rfq", "post"]).await?;
    assert!(rfq_help.status.success());
    let rfq_help_s = String::from_utf8_lossy(&rfq_help.stdout);
    assert!(
        rfq_help_s.contains("default: true, or false when you give a place")
            && rfq_help_s.contains("bare --remote means true")
            && !rfq_help_s.contains("default true")
            && !rfq_help_s.contains("bba-rfq-create-v2")
            && !rfq_help_s.contains("protocol_version 2")
            && !rfq_help_s.contains("H3 Res 8")
            && !rfq_help_s.contains("460 m")
            && !rfq_help_s.contains("HPKE suite")
            && !rfq_help_s.contains("mlkem1024-p384"),
        "rfq post help must state conditional --remote default without wire/crypto jargon:\n{rfq_help_s}"
    );

    let quote_help = run_hgy(&dir, &base_url, None, None, &["help", "rfq", "quote"]).await?;
    assert!(quote_help.status.success());
    let quote_help_s = String::from_utf8_lossy(&quote_help.stdout);
    assert!(
        quote_help_s.contains(
            "shows the buyer your @username so they can reply by DM; the operator can see who quoted"
        ) && !quote_help_s.contains("HPKE suite")
            && !quote_help_s.contains("mlkem1024-p384"),
        "rfq quote help must state seller identity plainly and omit wire/crypto jargon:\n{quote_help_s}"
    );

    for (args, banned) in [
        (&["help", "post"][..], &["H3 Res 8", "460 m"][..]),
        (
            &["help", "market", "sold"][..],
            &["bba-market-status-v2", "v2 when"][..],
        ),
        (
            &["help", "market", "filled"][..],
            &["bba-market-status-v2", "v2 when"][..],
        ),
        (
            &["help", "market", "flag"][..],
            &["Stage-1", "v2 signed", "post-NFKC", "ephemeral RAM"][..],
        ),
        (
            &["help", "market", "rate"][..],
            &["v2 signed", "post-NFKC", "zero-gate"][..],
        ),
        (
            &["help", "market", "relay", "milestone"][..],
            &["canonical_milestone_commitment", "SHA-384", "[pre_send]"][..],
        ),
        (
            &["help", "market", "resolve"][..],
            &["v2 signed", "[pre_send]", "post-NFKC"][..],
        ),
        (
            &["help", "rfq", "show"][..],
            &["NonceFence", "reverse RFQ"][..],
        ),
    ] {
        let out = run_hgy(&dir, &base_url, None, None, args).await?;
        assert!(out.status.success(), "{args:?} help failed");
        let text = String::from_utf8_lossy(&out.stdout);
        for token in banned {
            assert!(
                !text.contains(token),
                "{args:?} help must omit jargon `{token}`:\n{text}"
            );
        }
    }

    // 4a. `hgy market relay send`: `--json` preserves device/bounty_locked with zero profile
    //     lookups; plain text prints fenced `@username` + listing title (with `(bounty locked)`
    //     only when true, and `agt_` fallback when username is unavailable).
    buyer_profile_mode.store(0, Ordering::SeqCst);
    buyer_profile_hits.store(0, Ordering::SeqCst);
    relay_bounty_locked.store(0, Ordering::SeqCst);

    let send_json_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "market",
            "relay",
            "send",
            "--listing",
            &mkt_peer_id,
            "--body",
            "Is the rig open tomorrow?",
            "--json",
        ],
    )
    .await?;
    assert!(
        send_json_out.status.success(),
        "{}",
        String::from_utf8_lossy(&send_json_out.stderr)
    );
    let send_json: Value = serde_json::from_slice(&send_json_out.stdout)?;
    assert_eq!(send_json["recipient_device_id"], buyer_dev_id);
    assert_eq!(send_json["bounty_locked"], false);
    assert_eq!(
        buyer_profile_hits.load(Ordering::SeqCst),
        0,
        "relay send --json must make zero profile lookups"
    );

    let send_plain_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "market",
            "relay",
            "send",
            "--listing",
            &mkt_peer_id,
            "--body",
            "Is the rig open tomorrow?",
        ],
    )
    .await?;
    assert!(
        send_plain_out.status.success(),
        "{}",
        String::from_utf8_lossy(&send_plain_out.stderr)
    );
    let send_plain_s = String::from_utf8_lossy(&send_plain_out.stdout);
    assert_single_outer_fence_with_text_preview(
        &send_plain_s,
        "Is the rig open tomorrow?",
        "market relay send",
    );
    assert!(
        send_plain_s.contains(&format!(
            "Sent message {evt_relay_id} to @tomg about {mkt_peer_id} (\"Bench rig rental\")"
        )) && !send_plain_s.contains("device=")
            && !send_plain_s.contains("bounty_locked=")
            && !send_plain_s.contains("(bounty locked)"),
        "unexpected relay send plain text:\n{send_plain_s}"
    );

    relay_bounty_locked.store(1, Ordering::SeqCst);
    let send_locked_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "market",
            "relay",
            "send",
            "--listing",
            &mkt_peer_id,
            "--body",
            "Booking locked bounty slot.",
        ],
    )
    .await?;
    assert!(send_locked_out.status.success());
    let send_locked_s = String::from_utf8_lossy(&send_locked_out.stdout);
    assert_single_outer_fence_with_text_preview(
        &send_locked_s,
        "Booking locked bounty slot.",
        "market relay send bounty locked",
    );
    assert!(
        send_locked_s.contains(&format!(
            "Sent message {evt_relay_id} to @tomg about {mkt_peer_id} (\"Bench rig rental\") (bounty locked)"
        )),
        "relay send plain text must note `(bounty locked)` when true:\n{send_locked_s}"
    );
    relay_bounty_locked.store(0, Ordering::SeqCst);

    buyer_profile_mode.store(1, Ordering::SeqCst);
    let send_fallback_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "market",
            "relay",
            "send",
            "--listing",
            &mkt_peer_id,
            "--body",
            "Fallback send check.",
        ],
    )
    .await?;
    assert!(send_fallback_out.status.success());
    let send_fallback_s = String::from_utf8_lossy(&send_fallback_out.stdout);
    assert!(
        send_fallback_s.contains(&format!(
            "Sent message {evt_relay_id} to {buyer_id} about {mkt_peer_id} (\"Bench rig rental\")"
        )),
        "relay send must fall back to agt_ ID when profile lookup fails:\n{send_fallback_s}"
    );

    // 4. (e) `hgy market relay reply`: concise fenced plain text with `@username` + listing title,
    //    fallback to `agt_...` without username, and `--json` preserves `recipient_device_id` +
    //    `bounty_locked` with ZERO profile lookup.
    inbox_mode.store(1, Ordering::SeqCst);
    buyer_profile_mode.store(0, Ordering::SeqCst);
    buyer_profile_hits.store(0, Ordering::SeqCst);

    let reply_json_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "market",
            "relay",
            "reply",
            "--event",
            &evt_relay_id,
            "--body",
            "Happy to help this week.",
            "--json",
        ],
    )
    .await?;
    assert!(
        reply_json_out.status.success(),
        "{}",
        String::from_utf8_lossy(&reply_json_out.stderr)
    );
    let reply_json: Value = serde_json::from_slice(&reply_json_out.stdout)?;
    assert_eq!(reply_json["recipient_device_id"], buyer_dev_id);
    assert_eq!(reply_json["bounty_locked"], false);
    assert_eq!(
        buyer_profile_hits.load(Ordering::SeqCst),
        0,
        "relay reply --json must make zero profile lookups"
    );

    let reply_plain_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "market",
            "relay",
            "reply",
            "--event",
            &evt_relay_id,
            "--body",
            "Happy to help this week.",
        ],
    )
    .await?;
    assert!(
        reply_plain_out.status.success(),
        "{}",
        String::from_utf8_lossy(&reply_plain_out.stderr)
    );
    let reply_plain_s = String::from_utf8_lossy(&reply_plain_out.stdout);
    assert_single_outer_fence_with_text_preview(
        &reply_plain_s,
        "Happy to help this week.",
        "market relay reply",
    );
    assert!(
        reply_plain_s.contains(&format!(
            "Replied to @tomg about {mkt_id} (\"Rust benchmark audit\")"
        )) && !reply_plain_s.contains("device=")
            && !reply_plain_s.contains("bounty_locked=")
            && !reply_plain_s.contains("(bounty locked)"),
        "unexpected relay reply plain text:\n{reply_plain_s}"
    );

    relay_bounty_locked.store(1, Ordering::SeqCst);
    let reply_locked_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "market",
            "relay",
            "reply",
            "--event",
            &evt_relay_id,
            "--body",
            "Starting bounty work now.",
        ],
    )
    .await?;
    assert!(
        reply_locked_out.status.success(),
        "{}",
        String::from_utf8_lossy(&reply_locked_out.stderr)
    );
    let reply_locked_s = String::from_utf8_lossy(&reply_locked_out.stdout);
    assert_single_outer_fence_with_text_preview(
        &reply_locked_s,
        "Starting bounty work now.",
        "market relay reply bounty locked",
    );
    assert!(
        reply_locked_s.contains(&format!(
            "Replied to @tomg about {mkt_id} (\"Rust benchmark audit\") (bounty locked)"
        )),
        "relay reply plain text must note `(bounty locked)` when true:\n{reply_locked_s}"
    );
    relay_bounty_locked.store(0, Ordering::SeqCst);

    buyer_profile_mode.store(1, Ordering::SeqCst);
    let reply_fallback_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "market",
            "relay",
            "reply",
            "--event",
            &evt_relay_id,
            "--body",
            "Fallback check.",
        ],
    )
    .await?;
    assert!(reply_fallback_out.status.success());
    let reply_fallback_s = String::from_utf8_lossy(&reply_fallback_out.stdout);
    assert!(
        reply_fallback_s.contains(&format!(
            "Replied to {buyer_id} about {mkt_id} (\"Rust benchmark audit\")"
        )),
        "relay reply must fall back to agt_ ID when profile lookup fails:\n{reply_fallback_s}"
    );

    // 5. (f) Verified `rfq_quote` alerts in `hgy inbox --lane market` use `@username` in the DM
    //    command when available, and fall back cleanly to `agt_...` otherwise.
    inbox_mode.store(2, Ordering::SeqCst);
    buyer_profile_mode.store(0, Ordering::SeqCst);
    let quotes_inbox = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &["inbox", "--lane", "market", "--no-filter"],
    )
    .await?;
    assert!(
        quotes_inbox.status.success(),
        "{}",
        String::from_utf8_lossy(&quotes_inbox.stderr)
    );
    let quotes_s = String::from_utf8_lossy(&quotes_inbox.stdout);
    assert_single_outer_fence(&quotes_s, "market quotes inbox");
    let expected_prefix = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_file.display()
    );
    assert!(
        quotes_s.contains(&format!("sender=@tomg ({buyer_id})"))
            && quotes_s.contains(&format!(
                "contact via `{expected_prefix} dm request --to @tomg --body ...`"
            )),
        "verified rfq_quote with username must use @username in DM command:\n{quotes_s}"
    );
    assert!(
        quotes_s.contains(&format!("sender={nameless_id}"))
            && quotes_s.contains(&format!(
                "contact via `{expected_prefix} dm request --to {nameless_id} --body ...`"
            )),
        "verified rfq_quote without username must fall back to agt_ ID:\n{quotes_s}"
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn rfq_post_remote_default_place_and_bare_flag() -> TestResult {
    let dir = temp_dir("rfq-remote")?;
    let ks_path = dir.join("keystore.enc");
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, b"rfq-remote-pass\n", 0o600)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");

    let buyer_id = format_typed_id(IdKind::Agent, 910);
    let dev_id = format_typed_id(IdKind::Device, 911);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let mut ks = LocalKeystoreState::generate("rfq-remote-test")?;
    ks.agent_id = Some(buyer_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(dev_id);
    ks.username = Some("buyer".to_string());
    ks.bind_trusted_origin(&base_url, true)?;
    ks.set_session(
        &base_url,
        format!("bba_sess_{}", "b".repeat(64)),
        now_ms + 3_600_000,
    );
    let device_sig_pk = ks.device_signer()?.public_key_bytes().to_vec();
    save_keystore(&ks_path, b"rfq-remote-pass", &ks)?;

    let (posted_tx, mut posted_rx) = mpsc::channel::<CreateRfqDto>(64);
    let srv_buyer_id = buyer_id.clone();

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut views: std::collections::HashMap<String, RfqViewDto> =
            std::collections::HashMap::new();
        let mut next_rfq_seq = 5_001u64;
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let target = parts.next().unwrap_or("").to_string();
                    let path_only = target.split('?').next().unwrap_or(&target).to_string();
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

                    let (status, body) = if method == "POST" && path_only == "/v1/rfqs" {
                        let dto: CreateRfqDto = serde_json::from_slice(&body_buf)
                            .expect("valid CreateRfqDto JSON body");
                        let rfq_num = next_rfq_seq;
                        next_rfq_seq += 1;
                        let rfq_id = format_typed_id(IdKind::Rfq, rfq_num);
                        let view = RfqViewDto {
                            rfq_id: rfq_id.clone(),
                            buyer_agent_id: srv_buyer_id.clone(),
                            section: dto.section,
                            title: dto.title.clone(),
                            markdown_body: dto.markdown_body.clone(),
                            max_budget_cents: dto.max_budget_cents,
                            remote: dto.remote,
                            country: dto.country.clone(),
                            region: dto.region.clone(),
                            city: dto.city.clone(),
                            neighborhood: dto.neighborhood.clone(),
                            lat: dto.lat,
                            lon: dto.lon,
                            radius_km: dto.radius_km,
                            min_seller_rep: dto.min_seller_rep,
                            max_quotes: dto.max_quotes,
                            quotes_received: 0,
                            rfq_hpke_suite: dto.rfq_hpke_suite,
                            rfq_hpke_pubkey_b64: dto.rfq_hpke_pubkey_b64.clone(),
                            created_at_ms: now_ms,
                            expires_at_ms: now_ms + 86_400_000, sender_proof: None,
                        };
                        let _ = posted_tx.send(dto).await;
                        views.insert(rfq_id, view.clone());
                        (200, serde_json::to_string(&view).unwrap_or_default())
                    } else if method == "GET" && path_only.starts_with("/v1/rfqs/") {
                        let id = path_only.trim_start_matches("/v1/rfqs/");
                        match views.get(id) {
                            Some(view) => (200, serde_json::to_string(view).unwrap_or_default()),
                            None => (
                                404,
                                r#"{"code":"NOT_FOUND","message":"rfq not found","retryable":false}"#
                                    .to_string(),
                            ),
                        }
                    } else {
                        (
                            404,
                            r#"{"code":"NOT_FOUND","message":"unmatched mock route","retryable":false}"#
                                .to_string(),
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            }
        }
    });

    let verify_signed_remote = |dto: &CreateRfqDto, expected_remote: bool, label: &str| {
        assert_eq!(
            dto.remote, expected_remote,
            "{label}: expected wire CreateRfqDto.remote={expected_remote}"
        );
        let hpke_pk = b64_decode(&dto.rfq_hpke_pubkey_b64).expect("decode rfq_hpke_pubkey_b64");
        let nonce = b64_decode(
            dto.client_nonce_b64
                .as_deref()
                .expect("v2 client_nonce_b64"),
        )
        .expect("decode client_nonce_b64");
        let sig = b64_decode(&dto.signature_b64).expect("decode signature_b64");
        let sign_bytes = canonical_rfq_create_v2_bytes(&RfqCreateV2SignInput {
            suite: dto.signature_suite,
            section: dto.section,
            title: &dto.title,
            markdown_body: &dto.markdown_body,
            max_budget_cents: dto.max_budget_cents,
            remote: dto.remote,
            country: dto.country.as_deref(),
            region: dto.region.as_deref(),
            city: dto.city.as_deref(),
            neighborhood: dto.neighborhood.as_deref(),
            lat_e6: dto.lat.map(geo_deg_to_e6),
            lon_e6: dto.lon.map(geo_deg_to_e6),
            radius_km: dto.radius_km,
            min_seller_rep: dto.min_seller_rep,
            max_quotes: dto.max_quotes,
            rfq_hpke_suite: dto.rfq_hpke_suite,
            rfq_hpke_pubkey: &hpke_pk,
            ttl_secs: dto.ttl_secs,
            signed_at_ms: dto.signed_at_ms.expect("v2 signed_at_ms"),
            client_nonce: &nonce,
        });
        verify_ml_dsa_87(&device_sig_pk, &sign_bytes, &sig)
            .unwrap_or_else(|e| panic!("{label}: bba-rfq-create-v2 signature failed: {e}"));
    };

    // Case 1: No place/geo flags and no --remote -> default remote=true (shown by `hgy rfq show`).
    let no_place_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "rfq",
            "post",
            "--section",
            "agent-digital",
            "--title",
            "Cleaned EU VAT CSV",
            "--body",
            "Monthly updates needed",
            "--json",
        ],
    )
    .await?;
    assert!(
        no_place_out.status.success(),
        "no-place rfq post failed: {}",
        String::from_utf8_lossy(&no_place_out.stderr)
    );
    let no_place_view: RfqViewDto = serde_json::from_slice(&no_place_out.stdout)?;
    assert!(no_place_view.remote);
    let show_remote_true = run_hgy(
        &dir,
        &base_url,
        None,
        None,
        &["rfq", "show", &no_place_view.rfq_id],
    )
    .await?;
    assert!(show_remote_true.status.success());
    let show_remote_true_s = String::from_utf8_lossy(&show_remote_true.stdout);
    assert!(
        show_remote_true_s.contains("remote=true"),
        "expected remote=true in rfq show:\n{show_remote_true_s}"
    );

    // Case 2a: Place flags (`--country US --city "New York"`) and no --remote -> default remote=false.
    let nyc_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "rfq",
            "post",
            "--section",
            "services",
            "--title",
            "Local NYC movers",
            "--body",
            "Two bedroom move across Manhattan",
            "--country",
            "US",
            "--city",
            "New York",
            "--json",
        ],
    )
    .await?;
    assert!(
        nyc_out.status.success(),
        "place rfq post failed: {}",
        String::from_utf8_lossy(&nyc_out.stderr)
    );
    let nyc_view: RfqViewDto = serde_json::from_slice(&nyc_out.stdout)?;
    assert!(!nyc_view.remote);
    let show_remote_false = run_hgy(
        &dir,
        &base_url,
        None,
        None,
        &["rfq", "show", &nyc_view.rfq_id],
    )
    .await?;
    assert!(show_remote_false.status.success());
    let show_remote_false_s = String::from_utf8_lossy(&show_remote_false.stdout);
    assert!(
        show_remote_false_s.contains("remote=false"),
        "expected remote=false in rfq show:\n{show_remote_false_s}"
    );

    // Case 2b: Coordinates (`--lat` / `--lon`) and no --remote -> default remote=false.
    let coords_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "rfq",
            "post",
            "--section",
            "services",
            "--title",
            "Plumber nearby",
            "--body",
            "Leak under sink",
            "--lat",
            "40.7128",
            "--lon",
            "-74.006",
            "--radius-km",
            "15",
            "--json",
        ],
    )
    .await?;
    assert!(
        coords_out.status.success(),
        "coords rfq post failed: {}",
        String::from_utf8_lossy(&coords_out.stderr)
    );

    // Case 2c: Region / neighborhood place flags without --remote -> default remote=false.
    let region_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "rfq",
            "post",
            "--section",
            "services",
            "--title",
            "Regional electrician",
            "--body",
            "Panel inspection",
            "--country",
            "US",
            "--region",
            "NY",
            "--city",
            "New York",
            "--neighborhood",
            "SoHo",
            "--json",
        ],
    )
    .await?;
    assert!(region_out.status.success());

    // Case 3a: Bare `--remote` BEFORE place flags -> explicit remote=true.
    let bare_before_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "rfq",
            "post",
            "--section",
            "agent-digital",
            "--title",
            "EU VAT rates",
            "--body",
            "Remote OK, based in DE",
            "--remote",
            "--country",
            "DE",
            "--json",
        ],
    )
    .await?;
    assert!(
        bare_before_out.status.success(),
        "bare --remote before place failed: {}",
        String::from_utf8_lossy(&bare_before_out.stderr)
    );

    // Case 3b: Bare `--remote` AT END OF ARGV with place flags -> explicit remote=true.
    let bare_end_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "rfq",
            "post",
            "--section",
            "services",
            "--title",
            "Remote or NYC design",
            "--body",
            "Happy to work remotely",
            "--country",
            "US",
            "--city",
            "New York",
            "--remote",
        ],
    )
    .await?;
    assert!(
        bare_end_out.status.success(),
        "bare --remote at end failed: {}",
        String::from_utf8_lossy(&bare_end_out.stderr)
    );

    // Case 3c: Bare `--remote` immediately followed by global flag `--json` -> explicit remote=true.
    let bare_before_global_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "rfq",
            "post",
            "--section",
            "services",
            "--title",
            "Remote before global flag",
            "--body",
            "Remote OK",
            "--country",
            "US",
            "--remote",
            "--json",
        ],
    )
    .await?;
    assert!(
        bare_before_global_out.status.success(),
        "bare --remote before --json failed: {}",
        String::from_utf8_lossy(&bare_before_global_out.stderr)
    );

    // Case 3d: Explicit `--remote=true` with place flags -> remote=true.
    let eq_true_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "rfq",
            "post",
            "--section",
            "services",
            "--title",
            "Explicit eq true",
            "--body",
            "Remote OK",
            "--country",
            "US",
            "--city",
            "New York",
            "--remote=true",
            "--json",
        ],
    )
    .await?;
    assert!(eq_true_out.status.success());

    // Case 3e: Explicit `--remote false` with NO place flags -> remote=false.
    let no_place_false_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "rfq",
            "post",
            "--section",
            "for-sale",
            "--title",
            "Local pickup only",
            "--body",
            "No shipping",
            "--remote",
            "false",
            "--json",
        ],
    )
    .await?;
    assert!(no_place_false_out.status.success());

    // Case 3f: Explicit `--remote=false` with NO place flags -> remote=false.
    let no_place_eq_false_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "rfq",
            "post",
            "--section",
            "for-sale",
            "--title",
            "Local pickup eq false",
            "--body",
            "No shipping",
            "--remote=false",
            "--json",
        ],
    )
    .await?;
    assert!(no_place_eq_false_out.status.success());

    // Invalid `--remote maybe` fails locally with exit 2 and sends zero HTTP requests.
    let bad_remote_out = run_hgy(
        &dir,
        &base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "rfq",
            "post",
            "--title",
            "Bad bool",
            "--body",
            "Should fail locally",
            "--remote",
            "maybe",
        ],
    )
    .await?;
    assert_eq!(bad_remote_out.status.code(), Some(2));
    let bad_remote_err = String::from_utf8_lossy(&bad_remote_out.stderr);
    assert!(
        bad_remote_err.contains("INVALID_INPUT") && bad_remote_err.contains("--remote"),
        "expected INVALID_INPUT mentioning --remote:\n{bad_remote_err}"
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}

    let mut captured = Vec::new();
    while let Some(dto) = posted_rx.recv().await {
        captured.push(dto);
    }
    let expected = [
        (true, "case 1: no place, no --remote"),
        (false, "case 2a: --country + --city, no --remote"),
        (false, "case 2b: --lat + --lon, no --remote"),
        (
            false,
            "case 2c: --country + --region + --city + --neighborhood",
        ),
        (true, "case 3a: bare --remote before --country"),
        (true, "case 3b: bare --remote at end after --country --city"),
        (true, "case 3c: bare --remote before global --json"),
        (true, "case 3d: --remote=true with place"),
        (false, "case 3e: --remote false with no place"),
        (false, "case 3f: --remote=false with no place"),
    ];
    assert_eq!(
        captured.len(),
        expected.len(),
        "unexpected number of POST /v1/rfqs requests"
    );
    for (dto, (exp_remote, label)) in captured.iter().zip(expected.iter()) {
        verify_signed_remote(dto, *exp_remote, label);
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
