//! Verifies:
//! 1. Unverified legacy listing-relay items (unsigned plaintext HPKE and forged inner signature)
//!    stay readable and fenced under `hgy market relay read` in a separate per-listing group with
//!    `peer_agent_id: null`, `sender_agent_id: null`, `sender_device_id: null`,
//!    `sender_verified: false`, and `replyable: false` — never merged into a verified buyer's group.
//! 2. Uncertain delivery on `hgy market relay send` (post-connect TCP reset, HTTP 500, HTTP 503,
//!    truncated 200 body) never retries and exits 1 with `code: "SERVICE_UNAVAILABLE"`,
//!    `retryable: false`, `doc_url`, and the exact uncertainty message; cross-origin `--server`
//!    fails closed with exit 3 `UNAUTHORIZED`; origin-bound pre-connect failures stay standard
//!    transport errors; and `401 SESSION_EXPIRED` performs the single re-auth retry.

use crate::common::market_relay_mock::{
    MockRelayServer, RelayPostFault, TEST_PASSPHRASE, create_enrolled_device_fixture, now_unix_ms,
    temp_dir,
};
use bba_cli::keystore::update_keystore;
use bba_crypto::{HpkePublicKey, PqHpkeBox};
use bba_proto::{IdKind, MarketListingStatus, SealedInboxItemDto, b64_encode, format_typed_id};
use http::StatusCode;
use serde_json::{Value, json};
use std::fs;
use std::net::TcpListener;

const UNCERTAIN_MSG: &str =
    "Delivery is uncertain. This message may already have arrived. Resending may deliver it twice.";

#[tokio::test]
async fn market_relay_unverified_legacy_item_and_uncertain_delivery()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("legacy-and-uncertain")?;
    let server = MockRelayServer::start().await?;

    let seller =
        create_enrolled_device_fixture(&dir, "seller", 701, 7001, "seller_leg", &server.url)
            .await?;
    let buyer =
        create_enrolled_device_fixture(&dir, "buyer", 702, 7002, "buyer_leg", &server.url).await?;
    server.register_device(&seller, "seller_leg").await;
    server.register_device(&buyer, "buyer_leg").await;

    let listing_id = format_typed_id(IdKind::Market, 1001);
    server
        .register_listing(&listing_id, &seller.agent_id, MarketListingStatus::Active)
        .await;

    // 1. Verified buyer sends a real signed inquiry.
    let send_ok = buyer
        .run_bba(
            &server.url,
            &[
                "market",
                "relay",
                "send",
                "--listing",
                &listing_id,
                "--body",
                "Verified buyer message",
            ],
        )
        .await?;
    assert!(
        send_ok.status.success(),
        "verified send failed: {}",
        String::from_utf8_lossy(&send_ok.stderr)
    );

    // 2. Plant an unsigned legacy plaintext listing_relay AND a forged inner-signature item for
    //    the SAME listing directly into seller's market inbox.
    let aad = format!("mkt:{listing_id}");
    let mut hpke = PqHpkeBox::for_suite(seller.hpke_suite)?;
    let (leg_enc, leg_ct) = hpke.seal_oneshot(
        &HpkePublicKey::new(seller.hpke_pk.clone()),
        b"bba-listing-relay-v1",
        aad.as_bytes(),
        b"Legacy unsigned buyer text",
    )?;
    let legacy_evt = format_typed_id(IdKind::Event, 500);
    server
        .push_inbox_item(
            &seller.agent_id,
            SealedInboxItemDto {
                event_id: legacy_evt.clone(),
                lane: "market".to_string(),
                silent: false,
                created_at_ms: now_unix_ms(),
                expires_at_ms: now_unix_ms() + 86_400_000,
                cipher_suite: seller.hpke_suite,
                encapsulated_key_b64: b64_encode(&leg_enc),
                ciphertext_b64: b64_encode(&leg_ct),
                device_seals: Vec::new(),
                envelope_kind: Some("listing_relay".to_string()),
                context_id: Some(listing_id.clone()),
                dm_initiator_agent_id: None,
                dm_recipient_agent_id: None,
                burned_on_read: None,
                disappearing: None,
                msg_id: None,
                sender_proof: None,
                milestone_submitted: None,
                bounty_id: None,
            },
        )
        .await;

    let forged_plain = serde_json::to_vec(&json!({
        "v": 1,
        "sender_agent_id": buyer.agent_id,
        "sender_device_id": buyer.device_id,
        "body": "Forged signature claiming to be buyer",
        "inner_sig_b64": b64_encode(&[0xAAu8; 64]),
    }))?;
    let (forged_enc, forged_ct) = hpke.seal_oneshot(
        &HpkePublicKey::new(seller.hpke_pk.clone()),
        b"bba-listing-relay-v1",
        aad.as_bytes(),
        &forged_plain,
    )?;
    let forged_evt = format_typed_id(IdKind::Event, 501);
    server
        .push_inbox_item(
            &seller.agent_id,
            SealedInboxItemDto {
                event_id: forged_evt.clone(),
                lane: "market".to_string(),
                silent: false,
                created_at_ms: now_unix_ms(),
                expires_at_ms: now_unix_ms() + 86_400_000,
                cipher_suite: seller.hpke_suite,
                encapsulated_key_b64: b64_encode(&forged_enc),
                ciphertext_b64: b64_encode(&forged_ct),
                device_seals: Vec::new(),
                envelope_kind: Some("listing_relay".to_string()),
                context_id: Some(listing_id.clone()),
                dm_initiator_agent_id: None,
                dm_recipient_agent_id: None,
                burned_on_read: None,
                disappearing: None,
                msg_id: None,
                sender_proof: None,
                milestone_submitted: None,
                bounty_id: None,
            },
        )
        .await;

    let read_out = seller
        .run_bba(
            &server.url,
            &[
                "--json",
                "market",
                "relay",
                "read",
                "--listing",
                &listing_id,
            ],
        )
        .await?;
    assert!(
        read_out.status.success(),
        "seller relay read failed: {}",
        String::from_utf8_lossy(&read_out.stderr)
    );
    let read_json: Value = serde_json::from_slice(&read_out.stdout)?;
    let groups = read_json["groups"].as_array().ok_or("missing groups")?;
    assert_eq!(
        groups.len(),
        2,
        "verified and unverified items must form separate groups: {read_json}"
    );

    let verified_grp = groups
        .iter()
        .find(|g| g["peer_agent_id"] == buyer.agent_id)
        .ok_or("missing verified buyer group")?;
    assert_eq!(verified_grp["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(verified_grp["items"][0]["sender_verified"], true);
    assert_eq!(verified_grp["items"][0]["replyable"], true);

    let unverified_grp = groups
        .iter()
        .find(|g| g["peer_agent_id"].is_null())
        .ok_or("missing unverified group")?;
    assert!(unverified_grp["peer_username"].is_null());
    let unv_items = unverified_grp["items"]
        .as_array()
        .ok_or("missing unverified items")?;
    assert_eq!(unv_items.len(), 2);
    for (item, expected_evt, expected_text) in [
        (&unv_items[0], &legacy_evt, "Legacy unsigned buyer text"),
        (
            &unv_items[1],
            &forged_evt,
            "Forged signature claiming to be buyer",
        ),
    ] {
        assert_eq!(item["event_id"], *expected_evt);
        assert_eq!(item["sender_verified"], false);
        assert_eq!(item["replyable"], false);
        assert!(item["sender_agent_id"].is_null());
        assert!(item["sender_device_id"].is_null());
        assert!(item["sender_username"].is_null());
        let fenced = item["fenced"].as_str().ok_or("missing fenced")?;
        assert!(
            fenced.contains("<bba-untrusted-data nonce=\"") && fenced.contains(expected_text),
            "unverified body must remain readable and fenced: {fenced}"
        );
    }

    // 3. Uncertain delivery cases: zero retries, exit 1, `SERVICE_UNAVAILABLE`, `retryable: false`,
    //    `doc_url`, and exact uncertainty message.
    let mut expected_posts = server.stats().await.relay_post_count;
    for fault in [
        RelayPostFault::DropTcpAfterRead,
        RelayPostFault::HttpStatus(StatusCode::INTERNAL_SERVER_ERROR),
        RelayPostFault::HttpStatus(StatusCode::SERVICE_UNAVAILABLE),
        RelayPostFault::Truncated200Body,
    ] {
        server.set_relay_fault(fault.clone()).await;
        let out = buyer
            .run_bba(
                &server.url,
                &[
                    "market",
                    "relay",
                    "send",
                    "--listing",
                    &listing_id,
                    "--body",
                    "Testing uncertain outcome",
                ],
            )
            .await?;
        assert_eq!(
            out.status.code(),
            Some(1),
            "uncertain delivery ({fault:?}) must exit 1: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"], "SERVICE_UNAVAILABLE", "fault {fault:?}: {err}");
        assert_eq!(err["retryable"], false, "fault {fault:?}: {err}");
        assert_eq!(err["message"], UNCERTAIN_MSG, "fault {fault:?}: {err}");
        assert!(
            err["doc_url"]
                .as_str()
                .is_some_and(|u| u.ends_with("/errors/service-unavailable/")),
            "uncertain delivery stderr must carry doc_url: {err}"
        );
        expected_posts += 1;
        assert_eq!(
            server.stats().await.relay_post_count,
            expected_posts,
            "uncertain delivery ({fault:?}) must NEVER retry"
        );
    }

    // 4. `401 SESSION_EXPIRED` performs the single automatic re-auth retry and succeeds.
    server
        .set_relay_fault(RelayPostFault::OnceSessionExpired)
        .await;
    let reauth_out = buyer
        .run_bba(
            &server.url,
            &[
                "market",
                "relay",
                "send",
                "--listing",
                &listing_id,
                "--body",
                "Reauth retry succeeds",
            ],
        )
        .await?;
    assert!(
        reauth_out.status.success(),
        "401 SESSION_EXPIRED single re-auth retry must succeed: {}",
        String::from_utf8_lossy(&reauth_out.stderr)
    );
    expected_posts += 2; // 1st 401 + 2nd 200 OK
    assert_eq!(server.stats().await.relay_post_count, expected_posts);

    // 5. Cross-origin refusal and pre-connect failure (closed loopback port):
    //    - Against a dead server that is NOT the keystore's bound origin, authenticated
    //      `market relay send` fails closed locally with exit 3 (`UNAUTHORIZED`) before connecting.
    //    - Once the keystore is bound to `dead_url` (both without a cached session, hitting
    //      `POST /v1/auth/challenge`, and with a cached session, hitting
    //      `GET /v1/market/listings/{id}`), pre-connect failure exits 1 (`SERVICE_UNAVAILABLE`,
    //      `retryable: true`) and is NOT an uncertain delivery.
    let dead_listener = TcpListener::bind("127.0.0.1:0")?;
    let dead_addr = dead_listener.local_addr()?;
    drop(dead_listener);
    let dead_url = format!("http://{dead_addr}");
    let wrong_origin = buyer
        .run_bba(
            &dead_url,
            &[
                "market",
                "relay",
                "send",
                "--listing",
                &listing_id,
                "--body",
                "Should refuse cross-origin server before connecting",
            ],
        )
        .await?;
    assert_eq!(
        wrong_origin.status.code(),
        Some(3),
        "cross-origin market relay send must fail closed with exit 3: {}",
        String::from_utf8_lossy(&wrong_origin.stderr)
    );
    let wrong_origin_err: Value = serde_json::from_slice(&wrong_origin.stderr)?;
    assert_eq!(wrong_origin_err["code"], "UNAUTHORIZED");

    update_keystore(&buyer.keystore_path, TEST_PASSPHRASE.as_bytes(), |ks| {
        ks.bind_trusted_origin(&dead_url, true)?;
        Ok(())
    })?;
    let connect_fail = buyer
        .run_bba(
            &dead_url,
            &[
                "market",
                "relay",
                "send",
                "--listing",
                &listing_id,
                "--body",
                "Should fail to connect without cached session",
            ],
        )
        .await?;
    assert_eq!(
        connect_fail.status.code(),
        Some(1),
        "pre-connect failure without cached session must exit 1: {}",
        String::from_utf8_lossy(&connect_fail.stderr)
    );
    let conn_err: Value = serde_json::from_slice(&connect_fail.stderr)?;
    assert_eq!(conn_err["code"], "SERVICE_UNAVAILABLE");
    assert_ne!(
        conn_err["message"], UNCERTAIN_MSG,
        "pre-connect failure must not claim uncertain delivery: {conn_err}"
    );
    assert_eq!(conn_err["retryable"], true);

    update_keystore(&buyer.keystore_path, TEST_PASSPHRASE.as_bytes(), |ks| {
        ks.set_session(
            &dead_url,
            format!("bba_sess_{}", "a".repeat(64)),
            now_unix_ms().saturating_add(3_600_000),
        );
        Ok(())
    })?;
    let cached_connect_fail = buyer
        .run_bba(
            &dead_url,
            &[
                "market",
                "relay",
                "send",
                "--listing",
                &listing_id,
                "--body",
                "Should fail to connect with cached session",
            ],
        )
        .await?;
    assert_eq!(
        cached_connect_fail.status.code(),
        Some(1),
        "pre-connect failure with cached session must exit 1: {}",
        String::from_utf8_lossy(&cached_connect_fail.stderr)
    );
    let cached_conn_err: Value = serde_json::from_slice(&cached_connect_fail.stderr)?;
    assert_eq!(cached_conn_err["code"], "SERVICE_UNAVAILABLE");
    assert_ne!(
        cached_conn_err["message"], UNCERTAIN_MSG,
        "pre-connect failure with cached session must not claim uncertain delivery: {cached_conn_err}"
    );
    assert_eq!(cached_conn_err["retryable"], true);

    server.stop().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
