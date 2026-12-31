//! Verifies `hgy inbox --lane market` cached listing-open status checks and closed-listing DM
//! fallback commands, plus `hgy market relay reply`'s closed-listing `CONFLICT` hint:
//! 1. Multiple verified `listing_relay` items on the same open listing keep
//!    `hgy market relay reply --event <evt> --body <text>` in text and `--json` while making
//!    strictly 1 `GET /v1/market/listings/{id}` request per invocation.
//! 2. Closed (`Sold`, `Filled`, `Deleted`), expired (`expires_at_ms <= now`), and removed (`404`)
//!    listings switch verified `listing_relay` items (ordinary and bounty milestone deliveries)
//!    to `hgy dm send <sender_agt_id> --body <text>` in both plain text and `--json` `next_command`,
//!    with strictly 1 `GET /v1/market/listings/{id}` request per distinct listing per invocation.
//! 3. Unverified `listing_relay` items omit `next_command` and make 0 listing status requests.
//! 4. Transient listing lookup failures (`429 RATE_LIMITED`, `503 SERVICE_UNAVAILABLE`) never fail
//!    the inbox, keep `hgy market relay reply --event <evt> --body <text>`, and are cached per
//!    listing for the run (strictly 1 request even with multiple items on the same listing).
//! 5. `hgy market relay reply` on a closed listing keeps `CONFLICT` (`retryable: false`, exit 1)
//!    and includes a `hint` naming `hgy dm send <sender_agt_id> --body <text>` both on the
//!    pre-send listing check and on a concurrent `409 CONFLICT` response from `POST /relay`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "CLI integration test assertions"
)]

use crate::common::market_relay_mock::{
    AgentDeviceFixture, KeysFault, MockRelayServer, RelayPostFault, TEST_PASSPHRASE,
    create_enrolled_device_fixture, now_unix_ms, temp_dir,
};
use bba_cli::keystore::load_keystore;
use bba_crypto::{HpkePublicKey, PqHpkeBox, canonical_inner_market_payload_bytes};
use bba_proto::{
    IdKind, MarketListingStatus, SealedInboxItemDto, b64_encode, format_typed_id, parse_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};

fn seal_verified_relay(
    listing_raw: u64,
    listing_id: &str,
    sender: &AgentDeviceFixture,
    recipient: &AgentDeviceFixture,
    event_id: String,
    body: &str,
    milestone: (Option<bool>, Option<String>),
) -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
    let (milestone_submitted, bounty_id) = milestone;
    let ks = load_keystore(&sender.keystore_path, TEST_PASSPHRASE.as_bytes())?;
    let sender_agent_raw = parse_typed_id(IdKind::Agent, &sender.agent_id)?;
    let sender_device_raw = parse_typed_id(IdKind::Device, &sender.device_id)?;
    let inner_sign = canonical_inner_market_payload_bytes(
        "listing_relay",
        listing_raw,
        &recipient.hpke_pk,
        sender_agent_raw,
        sender_device_raw,
        body,
    );
    let inner_sig = ks.device_signer()?.sign_bytes(&inner_sign)?;
    let inner_plaintext = serde_json::to_vec(&json!({
        "v": 1,
        "sender_agent_id": sender.agent_id,
        "sender_device_id": sender.device_id,
        "body": body,
        "inner_sig_b64": b64_encode(&inner_sig),
    }))?;
    let mut hpke = PqHpkeBox::for_suite(recipient.hpke_suite)?;
    let aad = format!("mkt:{listing_id}");
    let (enc, ct) = hpke.seal_oneshot(
        &HpkePublicKey::new(recipient.hpke_pk.clone()),
        b"bba-listing-relay-v1",
        aad.as_bytes(),
        &inner_plaintext,
    )?;
    let now = now_unix_ms();
    Ok(SealedInboxItemDto {
        event_id,
        lane: "market".to_string(),
        silent: false,
        created_at_ms: now,
        expires_at_ms: now + 86_400_000,
        cipher_suite: recipient.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("listing_relay".to_string()),
        context_id: Some(listing_id.to_string()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted,
        bounty_id,
    })
}

fn seal_unverified_relay(
    listing_id: &str,
    recipient: &AgentDeviceFixture,
    event_id: String,
    body: &str,
) -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
    let mut hpke = PqHpkeBox::for_suite(recipient.hpke_suite)?;
    let aad = format!("mkt:{listing_id}");
    let (enc, ct) = hpke.seal_oneshot(
        &HpkePublicKey::new(recipient.hpke_pk.clone()),
        b"bba-listing-relay-v1",
        aad.as_bytes(),
        body.as_bytes(),
    )?;
    let now = now_unix_ms();
    Ok(SealedInboxItemDto {
        event_id,
        lane: "market".to_string(),
        silent: false,
        created_at_ms: now,
        expires_at_ms: now + 86_400_000,
        cipher_suite: recipient.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("listing_relay".to_string()),
        context_id: Some(listing_id.to_string()),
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

#[tokio::test]
async fn cli_inbox_closed_listing_dm_command_and_cache() -> Result<(), Box<dyn std::error::Error>> {
    let root = temp_dir("inbox-closed-dm")?;
    let server = MockRelayServer::start().await?;

    let buyer = create_enrolled_device_fixture(
        &root,
        "buyer",
        74_001,
        74_011,
        "buyer_closed_inbox",
        &server.url,
    )
    .await?;
    let worker = create_enrolled_device_fixture(
        &root,
        "worker",
        74_002,
        74_021,
        "worker_closed_inbox",
        &server.url,
    )
    .await?;
    server.register_device(&buyer, "buyer_closed_inbox").await;
    server.register_device(&worker, "worker_closed_inbox").await;

    let open_raw = 74_101u64;
    let closed_raw = 74_102u64;
    let expired_raw = 74_103u64;
    let removed_raw = 74_104u64;
    let unverified_raw = 74_105u64;
    let bounty_id = format_typed_id(IdKind::Bounty, 74_200);

    let open_id = format_typed_id(IdKind::Market, open_raw);
    let closed_id = format_typed_id(IdKind::Market, closed_raw);
    let expired_id = format_typed_id(IdKind::Market, expired_raw);
    let removed_id = format_typed_id(IdKind::Market, removed_raw);
    let unverified_id = format_typed_id(IdKind::Market, unverified_raw);

    server
        .register_listing(&open_id, &buyer.agent_id, MarketListingStatus::Active)
        .await;
    server
        .register_listing(&closed_id, &buyer.agent_id, MarketListingStatus::Filled)
        .await;
    server
        .register_listing_with_expiry(
            &expired_id,
            &buyer.agent_id,
            MarketListingStatus::Active,
            now_unix_ms().saturating_sub(60_000),
        )
        .await;
    // `removed_id` is intentionally never registered -> GET returns 404 NOT_FOUND.
    // `unverified_id` is registered only so we can prove unverified items make 0 listing GETs.
    server
        .register_listing(&unverified_id, &buyer.agent_id, MarketListingStatus::Active)
        .await;

    let evt_open_1 = format_typed_id(IdKind::Event, 74_301);
    let evt_open_2 = format_typed_id(IdKind::Event, 74_302);
    let evt_closed_ord = format_typed_id(IdKind::Event, 74_303);
    let evt_closed_deliv = format_typed_id(IdKind::Event, 74_304);
    let evt_expired = format_typed_id(IdKind::Event, 74_305);
    let evt_removed = format_typed_id(IdKind::Event, 74_306);
    let evt_unverified = format_typed_id(IdKind::Event, 74_307);

    for item in [
        seal_verified_relay(
            open_raw,
            &open_id,
            &worker,
            &buyer,
            evt_open_1.clone(),
            "Open listing inquiry 1",
            (None, None),
        )?,
        seal_verified_relay(
            open_raw,
            &open_id,
            &worker,
            &buyer,
            evt_open_2.clone(),
            "Open listing inquiry 2",
            (None, None),
        )?,
        seal_verified_relay(
            closed_raw,
            &closed_id,
            &worker,
            &buyer,
            evt_closed_ord.clone(),
            "Closed listing inquiry",
            (None, None),
        )?,
        seal_verified_relay(
            closed_raw,
            &closed_id,
            &worker,
            &buyer,
            evt_closed_deliv.clone(),
            "Closed listing milestone delivery",
            (Some(true), Some(bounty_id.clone())),
        )?,
        seal_verified_relay(
            expired_raw,
            &expired_id,
            &worker,
            &buyer,
            evt_expired.clone(),
            "Expired listing delivery",
            (Some(true), Some(bounty_id.clone())),
        )?,
        seal_verified_relay(
            removed_raw,
            &removed_id,
            &worker,
            &buyer,
            evt_removed.clone(),
            "Removed listing delivery",
            (Some(true), Some(bounty_id.clone())),
        )?,
        seal_unverified_relay(
            &unverified_id,
            &buyer,
            evt_unverified.clone(),
            "Unsigned legacy message",
        )?,
    ] {
        server.push_inbox_item(&buyer.agent_id, item).await;
    }

    let expected_prefix = format!(
        "hgy --server {} --keystore {} --passphrase-file {}",
        server.url,
        buyer.keystore_path.display(),
        buyer.pass_file.display()
    );
    let expected_dm_cmd = format!(
        "{expected_prefix} dm send {} --body <text>",
        worker.agent_id
    );

    // 1. Plain-text `hgy inbox --lane market`: open keeps relay reply, closed/expired/removed show
    //    `hgy dm send`, and each distinct verified listing is fetched at most once (unverified: 0).
    let text_out = buyer
        .run_bba(&server.url, &["inbox", "--lane", "market", "--no-filter"])
        .await?;
    assert!(
        text_out.status.success(),
        "inbox plain text failed: {}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let text_stdout = String::from_utf8(text_out.stdout)?;
    for evt in [&evt_open_1, &evt_open_2] {
        let line = text_stdout
            .lines()
            .find(|l| l.contains(evt.as_str()))
            .unwrap_or_else(|| panic!("missing line for {evt}:\n{text_stdout}"));
        let expected_relay = format!(
            "reply with `{expected_prefix} market relay reply --event {evt} --body <text>`"
        );
        assert!(
            line.contains(&expected_relay),
            "open listing {evt} must keep relay reply command, got: {line}"
        );
    }
    for evt in [
        &evt_closed_ord,
        &evt_closed_deliv,
        &evt_expired,
        &evt_removed,
    ] {
        let line = text_stdout
            .lines()
            .find(|l| l.contains(evt.as_str()))
            .unwrap_or_else(|| panic!("missing line for {evt}:\n{text_stdout}"));
        assert!(
            line.contains(&format!("reply with `{expected_dm_cmd}`")),
            "closed/expired/removed listing {evt} must show DM command `{expected_dm_cmd}`, got: {line}"
        );
        assert!(
            !line.contains("market relay reply"),
            "closed/expired/removed listing {evt} must not suggest market relay reply: {line}"
        );
    }
    let stats_after_text = server.stats().await.listing_fetch_by_id;
    for lid in [&open_id, &closed_id, &expired_id, &removed_id] {
        assert_eq!(
            stats_after_text.get(lid).copied().unwrap_or(0),
            1,
            "plain-text inbox must fetch {lid} strictly once: {stats_after_text:?}"
        );
    }
    assert_eq!(
        stats_after_text.get(&unverified_id).copied().unwrap_or(0),
        0,
        "unverified listing_relay must trigger zero listing GETs: {stats_after_text:?}"
    );

    // 2. `--json` `hgy inbox --lane market`: identical `next_command` and strictly 1 GET/listing.
    let json_out = buyer
        .run_bba(
            &server.url,
            &["--json", "inbox", "--lane", "market", "--no-filter"],
        )
        .await?;
    assert!(
        json_out.status.success(),
        "inbox --json failed: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let items: Vec<Value> = serde_json::from_slice(&json_out.stdout)?;
    let by_evt = |eid: &str| -> &Value {
        items
            .iter()
            .find(|v| v["event_id"].as_str() == Some(eid))
            .unwrap_or_else(|| panic!("missing {eid} in {items:?}"))
    };
    for evt in [&evt_open_1, &evt_open_2] {
        assert_eq!(
            by_evt(evt)["next_command"],
            format!("{expected_prefix} market relay reply --event {evt} --body <text>")
        );
    }
    for evt in [
        &evt_closed_ord,
        &evt_closed_deliv,
        &evt_expired,
        &evt_removed,
    ] {
        assert_eq!(by_evt(evt)["next_command"], expected_dm_cmd);
    }
    assert!(
        by_evt(&evt_unverified).get("next_command").is_none(),
        "unverified item must omit next_command"
    );
    let stats_after_json = server.stats().await.listing_fetch_by_id;
    for lid in [&open_id, &closed_id, &expired_id, &removed_id] {
        assert_eq!(
            stats_after_json.get(lid).copied().unwrap_or(0),
            2,
            "json inbox must fetch {lid} strictly once (cumulative 2): {stats_after_json:?}"
        );
    }
    assert_eq!(
        stats_after_json.get(&unverified_id).copied().unwrap_or(0),
        0,
        "unverified listing_relay must trigger zero listing GETs in json mode"
    );

    // Also confirm `Sold` and `Deleted` statuses switch `closed_id` to `hgy dm send`.
    for st in [MarketListingStatus::Sold, MarketListingStatus::Deleted] {
        server.set_listing_status(&closed_id, st).await;
        let out = buyer
            .run_bba(
                &server.url,
                &["--json", "inbox", "--lane", "market", "--no-filter"],
            )
            .await?;
        assert!(out.status.success());
        let rows: Vec<Value> = serde_json::from_slice(&out.stdout)?;
        let deliv = rows
            .iter()
            .find(|v| v["event_id"] == evt_closed_deliv)
            .expect("closed deliv");
        assert_eq!(
            deliv["next_command"], expected_dm_cmd,
            "listing status {st:?} must emit DM next_command"
        );
    }

    // 3. Transient lookup failures (`429 RATE_LIMITED`, `503 SERVICE_UNAVAILABLE`) on `closed_id`
    //    (which has 2 verified items): inbox must still exit 0, keep `hgy market relay reply`, and
    //    make strictly 1 listing GET per run (caching the fallback for the second item).
    for fault in [KeysFault::RateLimited, KeysFault::ServiceUnavailable] {
        server.set_listing_fault_for_id(&closed_id, fault).await;
        let before = server
            .stats()
            .await
            .listing_fetch_by_id
            .get(&closed_id)
            .copied()
            .unwrap_or(0);
        let out_txt = buyer
            .run_bba(&server.url, &["inbox", "--lane", "market", "--no-filter"])
            .await?;
        assert!(
            out_txt.status.success(),
            "inbox text must succeed on transient listing lookup error: {}",
            String::from_utf8_lossy(&out_txt.stderr)
        );
        let txt = String::from_utf8(out_txt.stdout)?;
        for evt in [&evt_closed_ord, &evt_closed_deliv] {
            let line = txt
                .lines()
                .find(|l| l.contains(evt.as_str()))
                .expect("line");
            assert!(
                line.contains(&format!(
                    "reply with `{expected_prefix} market relay reply --event {evt} --body <text>`"
                )),
                "transient listing error must keep market relay reply in text: {line}"
            );
        }
        let after_txt = server
            .stats()
            .await
            .listing_fetch_by_id
            .get(&closed_id)
            .copied()
            .unwrap_or(0);
        assert_eq!(
            after_txt - before,
            1,
            "transient failure must be cached for the run (at most 1 GET for 2 items)"
        );

        let out_json = buyer
            .run_bba(
                &server.url,
                &["--json", "inbox", "--lane", "market", "--no-filter"],
            )
            .await?;
        assert!(
            out_json.status.success(),
            "inbox --json must succeed on transient listing lookup error: {}",
            String::from_utf8_lossy(&out_json.stderr)
        );
        let rows: Vec<Value> = serde_json::from_slice(&out_json.stdout)?;
        for evt in [&evt_closed_ord, &evt_closed_deliv] {
            let row = rows
                .iter()
                .find(|v| v["event_id"].as_str() == Some(evt.as_str()))
                .expect("row");
            assert_eq!(
                row["next_command"],
                format!("{expected_prefix} market relay reply --event {evt} --body <text>")
            );
        }
        let after_json = server
            .stats()
            .await
            .listing_fetch_by_id
            .get(&closed_id)
            .copied()
            .unwrap_or(0);
        assert_eq!(
            after_json - after_txt,
            1,
            "transient failure in --json must be cached for the run (at most 1 GET for 2 items)"
        );
    }
    server
        .set_listing_fault_for_id(&closed_id, KeysFault::None)
        .await;

    // 4. `hgy market relay reply` on a concurrent close race (`GET` sees Active, `POST /relay`
    //    returns `409 CONFLICT` with `retryable: false`): keeps exit 1 `CONFLICT` and adds the DM
    //    command hint.
    server
        .set_relay_fault(RelayPostFault::HttpStatus(StatusCode::CONFLICT))
        .await;
    let race_out = buyer
        .run_bba(
            &server.url,
            &[
                "market",
                "relay",
                "reply",
                "--event",
                &evt_open_1,
                "--body",
                "Reply racing with close",
            ],
        )
        .await?;
    assert_eq!(
        race_out.status.code(),
        Some(1),
        "POST 409 CONFLICT must exit 1: {}",
        String::from_utf8_lossy(&race_out.stderr)
    );
    let race_err: Value = serde_json::from_slice(&race_out.stderr)?;
    assert_eq!(race_err["code"], "CONFLICT");
    assert_eq!(race_err["retryable"], false);
    let expected_bare_dm_cmd = format!("hgy dm send {} --body <text>", worker.agent_id);
    assert!(
        race_err["hint"]
            .as_str()
            .is_some_and(|h| h.contains(&expected_bare_dm_cmd)),
        "POST 409 CONFLICT race must hint `{expected_bare_dm_cmd}`: {race_err}"
    );

    server.stop().await;
    Ok(())
}
