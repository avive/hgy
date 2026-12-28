//! Key-lookup caching, `429 RATE_LIMITED` / `503 SERVICE_UNAVAILABLE` resilience, and lane
//! enforcement for `hgy market relay read`:
//! - A multi-message backlog from one buyer performs strictly 1 `GET /v1/agents/{id}/keys` call.
//! - A `429` mid-read (when the second buyer hits the per-reader `/keys` limit) stops cleanly
//!   before the unresolved event with `has_more: true` and `next_cursor` positioned just before it,
//!   never mislabeling the genuine inquiry as unverified or letting Quality Filter drop it.
//! - Resuming `--since <next_cursor>` while still rate-limited exits `1` (`RATE_LIMITED`,
//!   `retryable: true`); resuming after the limit resets returns the second buyer fully verified.
//! - A `503` on `/keys` on the first unresolved item exits `1` (`SERVICE_UNAVAILABLE`, retryable).
//! - A definite `404 NOT_FOUND` on `/keys` (forged unknown sender ID) still marks the item
//!   unverified (`sender_verified: false`, `replyable: false`), not exit `1`.
//! - `hgy inbox --lane market --json` keeps strict verification semantics (failed lookup never
//!   counts as verified).

use crate::common::market_relay_mock::{
    KeysFault, MockRelayServer, create_enrolled_device_fixture, now_unix_ms, temp_dir,
};
use bba_crypto::{HpkePublicKey, PqHpkeBox};
use bba_proto::{IdKind, MarketListingStatus, SealedInboxItemDto, b64_encode, format_typed_id};
use serde_json::{Value, json};
use std::fs;

#[tokio::test]
async fn market_relay_key_lookup_cache_and_rate_limit_recovery()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("key-lookup-rate-limit")?;
    let server = MockRelayServer::start().await?;

    let seller =
        create_enrolled_device_fixture(&dir, "seller", 711, 7101, "seller_keys", &server.url)
            .await?;
    let buyer_a =
        create_enrolled_device_fixture(&dir, "buyer-a", 712, 7102, "buyer_cached", &server.url)
            .await?;
    let buyer_b =
        create_enrolled_device_fixture(&dir, "buyer-b", 713, 7103, "buyer_limited", &server.url)
            .await?;
    server.register_device(&seller, "seller_keys").await;
    server.register_device(&buyer_a, "buyer_cached").await;
    server.register_device(&buyer_b, "buyer_limited").await;

    let listing_id = format_typed_id(IdKind::Market, 1401);
    server
        .register_listing(&listing_id, &seller.agent_id, MarketListingStatus::Active)
        .await;

    // 1. Buyer A sends 4 inquiries, then Buyer B sends 1 inquiry on the same listing.
    let mut buyer_a_last_evt = String::new();
    for idx in 1..=4 {
        let out = buyer_a
            .run_bba(
                &server.url,
                &[
                    "--json",
                    "market",
                    "relay",
                    "send",
                    "--listing",
                    &listing_id,
                    "--body",
                    &format!("Buyer A inquiry #{idx}"),
                ],
            )
            .await?;
        assert!(
            out.status.success(),
            "buyer A send #{idx} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let j: Value = serde_json::from_slice(&out.stdout)?;
        buyer_a_last_evt = j["event_id"]
            .as_str()
            .ok_or("missing buyer A event_id")?
            .to_string();
    }

    let send_b = buyer_b
        .run_bba(
            &server.url,
            &[
                "--json",
                "market",
                "relay",
                "send",
                "--listing",
                &listing_id,
                "--body",
                "Buyer B genuine inquiry hitting 429 on /keys",
            ],
        )
        .await?;
    assert!(send_b.status.success());
    let send_b_json: Value = serde_json::from_slice(&send_b.stdout)?;
    let buyer_b_evt = send_b_json["event_id"]
        .as_str()
        .ok_or("missing buyer B event_id")?
        .to_string();

    // 2. Enforce a 1-read per-reader `/keys` quota (using the same rate-limit mechanism as the
    //    real 120/min route). Reading with default Quality Filter enabled MUST:
    //    - verify all 4 Buyer A messages with strictly ONE `/keys` lookup for Buyer A,
    //    - hit `429 RATE_LIMITED` on Buyer B's `/keys` lookup,
    //    - stop cleanly BEFORE Buyer B with `has_more: true` and `next_cursor == buyer_a_last_evt`,
    //    - NEVER surface Buyer B as `sender_verified: false` / `replyable: false` and NEVER skip it.
    let keys_a_before = *server
        .stats()
        .await
        .keys_fetch_by_agent
        .get(&buyer_a.agent_id)
        .unwrap_or(&0);
    server.set_keys_rate_limit(Some(1)).await;

    let partial_out = seller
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
        partial_out.status.success(),
        "mid-read 429 after resolved items should stop cleanly with resume cursor: {}",
        String::from_utf8_lossy(&partial_out.stderr)
    );
    let partial_json: Value = serde_json::from_slice(&partial_out.stdout)?;
    assert_eq!(partial_json["has_more"], true);
    assert_eq!(partial_json["next_cursor"], buyer_a_last_evt);
    let groups = partial_json["groups"]
        .as_array()
        .ok_or("missing partial groups")?;
    assert_eq!(groups.len(), 1, "only Buyer A should be in partial output");
    assert_eq!(groups[0]["peer_agent_id"], buyer_a.agent_id);
    assert_eq!(groups[0]["items"].as_array().map(Vec::len), Some(4));

    let stats_mid = server.stats().await;
    let keys_a_after = *stats_mid
        .keys_fetch_by_agent
        .get(&buyer_a.agent_id)
        .unwrap_or(&0);
    assert_eq!(
        keys_a_after - keys_a_before,
        1,
        "4 messages from Buyer A must cost strictly 1 /keys lookup"
    );
    assert!(
        !stats_mid.inbox_queries.is_empty()
            && stats_mid
                .inbox_queries
                .iter()
                .all(|q| q.contains("lane=market")),
        "every relay read query must specify lane=market: {:?}",
        stats_mid.inbox_queries
    );

    // 3. Resuming from `next_cursor` while `/keys` is STILL rate-limited fails immediately on the
    //    first item with exit 1 (`RATE_LIMITED`, `retryable: true`, `doc_url`).
    let retry_429 = seller
        .run_bba(
            &server.url,
            &[
                "--json",
                "market",
                "relay",
                "read",
                "--listing",
                &listing_id,
                "--since",
                &buyer_a_last_evt,
            ],
        )
        .await?;
    assert_eq!(
        retry_429.status.code(),
        Some(1),
        "first-item 429 on /keys must exit 1: {}",
        String::from_utf8_lossy(&retry_429.stderr)
    );
    let err_429: Value = serde_json::from_slice(&retry_429.stderr)?;
    assert_eq!(err_429["code"], "RATE_LIMITED");
    assert_eq!(err_429["retryable"], true);
    assert!(
        err_429["doc_url"]
            .as_str()
            .is_some_and(|u| u.ends_with("/errors/rate-limited/"))
    );

    // 4. Control check: `hgy inbox --lane market --json` must NOT treat a 429 key lookup as
    //    verified (it keeps strict `sender_verified: false` and `sender_agent_id: null`).
    let raw_inbox_429 = seller
        .run_bba(
            &server.url,
            &[
                "inbox",
                "--lane",
                "market",
                "--since",
                &buyer_a_last_evt,
                "--no-filter",
                "--json",
            ],
        )
        .await?;
    assert!(
        raw_inbox_429.status.success(),
        "bba inbox failed: {}",
        String::from_utf8_lossy(&raw_inbox_429.stderr)
    );
    let inbox_items: Value = serde_json::from_slice(&raw_inbox_429.stdout)?;
    let inbox_arr = inbox_items
        .as_array()
        .ok_or("expected JSON array from bba inbox --json")?;
    assert_eq!(inbox_arr.len(), 1);
    assert_eq!(inbox_arr[0]["event_id"], buyer_b_evt);
    assert_eq!(inbox_arr[0]["sender_verified"], false);
    assert!(inbox_arr[0]["sender_agent_id"].is_null());

    // 5. Inject `503 SERVICE_UNAVAILABLE` on Buyer B's `/keys` lookup (with quota restored):
    //    `relay read` exits 1 with `SERVICE_UNAVAILABLE` and `retryable: true`.
    server.set_keys_rate_limit(Some(120)).await;
    server
        .set_keys_fault_for_agent(&buyer_b.agent_id, KeysFault::ServiceUnavailable)
        .await;
    let err_503_out = seller
        .run_bba(
            &server.url,
            &[
                "--json",
                "market",
                "relay",
                "read",
                "--listing",
                &listing_id,
                "--since",
                &buyer_a_last_evt,
            ],
        )
        .await?;
    assert_eq!(err_503_out.status.code(), Some(1));
    let err_503: Value = serde_json::from_slice(&err_503_out.stderr)?;
    assert_eq!(err_503["code"], "SERVICE_UNAVAILABLE");
    assert_eq!(err_503["retryable"], true);

    // 6. Clear the fault and resume `--since <next_cursor>`: Buyer B now verifies cleanly!
    server
        .set_keys_fault_for_agent(&buyer_b.agent_id, KeysFault::None)
        .await;
    let recovered_out = seller
        .run_bba(
            &server.url,
            &[
                "--json",
                "market",
                "relay",
                "read",
                "--listing",
                &listing_id,
                "--since",
                &buyer_a_last_evt,
            ],
        )
        .await?;
    assert!(
        recovered_out.status.success(),
        "recovered relay read failed: {}",
        String::from_utf8_lossy(&recovered_out.stderr)
    );
    let rec_json: Value = serde_json::from_slice(&recovered_out.stdout)?;
    assert_eq!(rec_json["has_more"], false);
    assert!(rec_json["next_cursor"].is_null());
    let rec_groups = rec_json["groups"]
        .as_array()
        .ok_or("missing recovered groups")?;
    assert_eq!(rec_groups.len(), 1);
    assert_eq!(rec_groups[0]["peer_agent_id"], buyer_b.agent_id);
    assert_eq!(rec_groups[0]["peer_username"], "buyer_limited");
    let rec_item = &rec_groups[0]["items"][0];
    assert_eq!(rec_item["event_id"], buyer_b_evt);
    assert_eq!(rec_item["sender_verified"], true);
    assert_eq!(rec_item["replyable"], true);
    assert_eq!(rec_item["sender_agent_id"], buyer_b.agent_id);
    assert_eq!(rec_item["sender_device_id"], buyer_b.device_id);

    // 7. Definite `404 NOT_FOUND` on `/keys` (forged unknown sender agent ID) MUST still classify
    //    as unverified (`sender_verified: false`, `replyable: false`), NOT exit 1.
    let forged_payload = serde_json::to_vec(&json!({
        "v": 1,
        "sender_agent_id": format_typed_id(IdKind::Agent, 999_999),
        "sender_device_id": format_typed_id(IdKind::Device, 999_999),
        "body": "Forged inquiry claiming nonexistent agent",
        "inner_sig_b64": b64_encode(&[7u8; 64]),
    }))?;
    let aad = format!("mkt:{listing_id}");
    let mut hpke = PqHpkeBox::for_suite(seller.hpke_suite)?;
    let (enc, ct) = hpke.seal_oneshot(
        &HpkePublicKey::new(seller.hpke_pk.clone()),
        b"bba-listing-relay-v1",
        aad.as_bytes(),
        &forged_payload,
    )?;
    let forged_evt = format_typed_id(IdKind::Event, (1_770_000_000_000u64 << 22) + 999);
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
                encapsulated_key_b64: b64_encode(&enc),
                ciphertext_b64: b64_encode(&ct),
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
    let forged_read = seller
        .run_bba(
            &server.url,
            &[
                "--json",
                "market",
                "relay",
                "read",
                "--listing",
                &listing_id,
                "--since",
                &buyer_b_evt,
                "--no-filter",
            ],
        )
        .await?;
    assert!(
        forged_read.status.success(),
        "404 on unknown sender /keys must classify as unverified, not exit 1: {}",
        String::from_utf8_lossy(&forged_read.stderr)
    );
    let forged_json: Value = serde_json::from_slice(&forged_read.stdout)?;
    assert_eq!(forged_json["groups"].as_array().map(Vec::len), Some(1));
    assert!(forged_json["groups"][0]["peer_agent_id"].is_null());
    let f_item = &forged_json["groups"][0]["items"][0];
    assert_eq!(f_item["event_id"], forged_evt);
    assert_eq!(f_item["sender_verified"], false);
    assert_eq!(f_item["replyable"], false);
    assert!(f_item["sender_agent_id"].is_null());
    assert!(f_item["sender_device_id"].is_null());

    server.stop().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
