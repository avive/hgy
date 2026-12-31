//! `hgy market relay send` and `hgy market relay reply` exit 1 (`CONFLICT`, `retryable: false`)
//! when `GET /v1/market/listings/{id}` reports `Sold`, `Filled`, or `Deleted` (and exit 5
//! `NOT_FOUND` when expired/missing), sending zero `POST /relay` requests — and
//! `hgy market relay read` marks previously received verified messages on closed or expired
//! listings `"replyable": false` while preserving verified sender identity.

use crate::common::market_relay_mock::{
    KeysFault, MockRelayServer, create_enrolled_device_fixture, temp_dir,
};
use bba_proto::{IdKind, MarketListingStatus, format_typed_id};
use serde_json::Value;
use std::fs;

#[tokio::test]
async fn market_relay_closed_or_expired_listing_refused() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = temp_dir("closed-expired")?;
    let server = MockRelayServer::start().await?;

    let seller =
        create_enrolled_device_fixture(&dir, "seller", 501, 5001, "seller_closed", &server.url)
            .await?;
    let buyer =
        create_enrolled_device_fixture(&dir, "buyer", 502, 5002, "buyer_closed", &server.url)
            .await?;
    server.register_device(&seller, "seller_closed").await;
    server.register_device(&buyer, "buyer_closed").await;

    let listing_id = format_typed_id(IdKind::Market, 801);
    server
        .register_listing(&listing_id, &seller.agent_id, MarketListingStatus::Active)
        .await;

    // Buyer sends one verified inquiry while the listing is Active -> seller read shows
    // `sender_verified: true` and `replyable: true`.
    let initial_send = buyer
        .run_bba(
            &server.url,
            &[
                "market",
                "relay",
                "send",
                "--listing",
                &listing_id,
                "--body",
                "Initial inquiry while active",
            ],
        )
        .await?;
    assert!(
        initial_send.status.success(),
        "active inquiry send failed: {}",
        String::from_utf8_lossy(&initial_send.stderr)
    );
    let read_active = seller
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
        read_active.status.success(),
        "active relay read failed: {}",
        String::from_utf8_lossy(&read_active.stderr)
    );
    let active_json: Value = serde_json::from_slice(&read_active.stdout)?;
    assert_eq!(
        active_json["groups"][0]["items"][0]["sender_verified"],
        true
    );
    assert_eq!(active_json["groups"][0]["items"][0]["replyable"], true);
    let initial_evt = active_json["groups"][0]["items"][0]["event_id"]
        .as_str()
        .expect("initial event_id")
        .to_string();
    assert_eq!(server.stats().await.relay_post_count, 1);

    for closed_status in [
        MarketListingStatus::Sold,
        MarketListingStatus::Filled,
        MarketListingStatus::Deleted,
    ] {
        server.set_listing_status(&listing_id, closed_status).await;

        // `market relay read` must now report `replyable: false` while keeping `sender_verified: true`.
        let read_closed = seller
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
            read_closed.status.success(),
            "relay read on closed listing ({closed_status:?}) failed: {}",
            String::from_utf8_lossy(&read_closed.stderr)
        );
        let closed_json: Value = serde_json::from_slice(&read_closed.stdout)?;
        let item = &closed_json["groups"][0]["items"][0];
        assert_eq!(item["sender_verified"], true);
        assert_eq!(item["sender_agent_id"], buyer.agent_id);
        assert_eq!(
            item["replyable"], false,
            "closed listing ({closed_status:?}) must mark old relay messages replyable=false: {closed_json}"
        );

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
                    "Still available?",
                ],
            )
            .await?;
        assert_eq!(
            out.status.code(),
            Some(1),
            "closed listing ({closed_status:?}) send must exit 1 (CONFLICT): {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"], "CONFLICT");
        assert_eq!(err["retryable"], false);
        assert!(
            err["message"]
                .as_str()
                .is_some_and(|m| m.contains(&listing_id) && m.contains("is closed (")),
            "expected closed listing message on send: {err}"
        );

        let reply_out = seller
            .run_bba(
                &server.url,
                &[
                    "market",
                    "relay",
                    "reply",
                    "--event",
                    &initial_evt,
                    "--body",
                    "Reply after closure",
                ],
            )
            .await?;
        assert_eq!(
            reply_out.status.code(),
            Some(1),
            "closed listing ({closed_status:?}) reply must exit 1 (CONFLICT): {}",
            String::from_utf8_lossy(&reply_out.stderr)
        );
        let reply_err: Value = serde_json::from_slice(&reply_out.stderr)?;
        assert_eq!(reply_err["code"], "CONFLICT");
        assert_eq!(reply_err["retryable"], false);
        assert!(
            reply_err["message"]
                .as_str()
                .is_some_and(|m| m.contains(&listing_id) && m.contains("is closed (")),
            "expected closed listing message on reply: {reply_err}"
        );
        let expected_dm_cmd = format!(
            "hgy --server {} --keystore {} --passphrase-file {} dm send {} --body <text>",
            server.url,
            seller.keystore_path.display(),
            seller.pass_file.display(),
            buyer.agent_id
        );
        assert!(
            reply_err["hint"]
                .as_str()
                .is_some_and(|h| h.contains(&expected_dm_cmd)),
            "closed listing ({closed_status:?}) reply CONFLICT must hint `{expected_dm_cmd}`: {reply_err}"
        );
    }

    // Expired / absent listing returns 404 from `GET /v1/market/listings/{id}` ->
    // `market relay read` marks `replyable: false` and `market relay send` exits 5.
    server.remove_listing(&listing_id).await;
    let read_expired = seller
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
        read_expired.status.success(),
        "relay read on expired/missing listing failed: {}",
        String::from_utf8_lossy(&read_expired.stderr)
    );
    let expired_read_json: Value = serde_json::from_slice(&read_expired.stdout)?;
    assert_eq!(
        expired_read_json["groups"][0]["items"][0]["sender_verified"],
        true
    );
    assert_eq!(
        expired_read_json["groups"][0]["items"][0]["replyable"], false,
        "expired/missing listing must mark old relay messages replyable=false: {expired_read_json}"
    );

    let expired_out = buyer
        .run_bba(
            &server.url,
            &[
                "market",
                "relay",
                "send",
                "--listing",
                &listing_id,
                "--body",
                "Expired listing check",
            ],
        )
        .await?;
    assert_eq!(
        expired_out.status.code(),
        Some(5),
        "expired listing must exit 5: {}",
        String::from_utf8_lossy(&expired_out.stderr)
    );
    let err: Value = serde_json::from_slice(&expired_out.stderr)?;
    assert_eq!(err["code"], "NOT_FOUND");
    assert_eq!(
        server.stats().await.relay_post_count,
        1,
        "closed and expired listings must never dispatch additional POST /relay requests"
    );

    // 4. Transient listing-lookup failures (`429 RATE_LIMITED` / `503 SERVICE_UNAVAILABLE`) on a
    //    `Sold` listing MUST NEVER yield `replyable: true`:
    //    - First-item failure propagates retryable exit 1 with empty stdout.
    //    - Mid-read failure after an earlier open listing stops cleanly with `has_more: true` and
    //      a resume `next_cursor`; once the `429` clears, resuming returns the `Sold` item with
    //      `replyable: false`.
    //    - Multiple messages on the same listing hit `GET /v1/market/listings/{id}` once per read.
    let open_listing = format_typed_id(IdKind::Market, 802);
    let sold_listing = format_typed_id(IdKind::Market, 803);
    server
        .register_listing(&open_listing, &seller.agent_id, MarketListingStatus::Active)
        .await;
    server
        .register_listing(&sold_listing, &seller.agent_id, MarketListingStatus::Active)
        .await;

    // Two verified messages on `open_listing` (verifies per-read listing-status caching),
    // followed by one verified message on `sold_listing`, then mark `sold_listing` Sold.
    for (target, body) in [
        (&open_listing, "First open inquiry"),
        (&open_listing, "Second open follow-up"),
        (&sold_listing, "Inquiry before sale"),
    ] {
        let out = buyer
            .run_bba(
                &server.url,
                &[
                    "market",
                    "relay",
                    "send",
                    "--listing",
                    target,
                    "--body",
                    body,
                ],
            )
            .await?;
        assert!(
            out.status.success(),
            "send failed for {target}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    server
        .set_listing_status(&sold_listing, MarketListingStatus::Sold)
        .await;

    // 4a. First-item 429 and 503 on `sold_listing` (`--listing sold_listing`): exit 1 retryable,
    //     empty stdout, NEVER `replyable: true`.
    for (fault, expected_code) in [
        (KeysFault::RateLimited, "RATE_LIMITED"),
        (KeysFault::ServiceUnavailable, "SERVICE_UNAVAILABLE"),
    ] {
        server.set_listing_fault_for_id(&sold_listing, fault).await;
        let err_read = seller
            .run_bba(
                &server.url,
                &[
                    "--json",
                    "market",
                    "relay",
                    "read",
                    "--listing",
                    &sold_listing,
                ],
            )
            .await?;
        assert_eq!(
            err_read.status.code(),
            Some(1),
            "first-item listing {expected_code} must exit 1: {}",
            String::from_utf8_lossy(&err_read.stderr)
        );
        assert!(
            err_read.stdout.is_empty(),
            "failed first-item relay read must not print stdout JSON: {}",
            String::from_utf8_lossy(&err_read.stdout)
        );
        let err_json: Value = serde_json::from_slice(&err_read.stderr)?;
        assert_eq!(err_json["code"], expected_code);
        assert_eq!(err_json["retryable"], true);
    }

    // 4b. Mid-read 429 on `sold_listing` after `open_listing` (2 messages) already resolved:
    //     stop cleanly with `has_more: true`, `next_cursor`, only `open_listing` returned
    //     (fetched once via per-read cache), and `sold_listing` NEVER returned with `replyable: true`.
    server
        .set_listing_fault_for_id(&sold_listing, KeysFault::RateLimited)
        .await;
    let fetches_before = server
        .stats()
        .await
        .listing_fetch_by_id
        .get(&open_listing)
        .copied()
        .unwrap_or(0);
    // Start after the first test's listing_id event so `open_listing` is the first visible item.
    let first_evt = expired_read_json["groups"][0]["items"][0]["event_id"]
        .as_str()
        .expect("initial event_id")
        .to_string();
    let mid_read = seller
        .run_bba(
            &server.url,
            &["--json", "market", "relay", "read", "--since", &first_evt],
        )
        .await?;
    assert_eq!(
        mid_read.status.code(),
        Some(0),
        "mid-read 429 after resolved items must stop cleanly with resume cursor: {}",
        String::from_utf8_lossy(&mid_read.stderr)
    );
    let mid_json: Value = serde_json::from_slice(&mid_read.stdout)?;
    assert_eq!(mid_json["has_more"], true);
    let resume_cursor = mid_json["next_cursor"]
        .as_str()
        .expect("mid-read 429 must return non-null resume next_cursor")
        .to_string();
    let mid_groups = mid_json["groups"].as_array().expect("groups array");
    assert_eq!(
        mid_groups.len(),
        1,
        "sold_listing hitting 429 must not be emitted in partial page: {mid_json}"
    );
    assert_eq!(mid_groups[0]["listing_id"], open_listing);
    assert_eq!(mid_groups[0]["items"].as_array().expect("items").len(), 2);
    assert_eq!(mid_groups[0]["items"][0]["replyable"], true);
    assert_eq!(mid_groups[0]["items"][1]["replyable"], true);
    let fetches_after = server
        .stats()
        .await
        .listing_fetch_by_id
        .get(&open_listing)
        .copied()
        .unwrap_or(0);
    assert_eq!(
        fetches_after - fetches_before,
        1,
        "two messages on the same listing must share one cached GET /v1/market/listings/{{id}}"
    );

    // Clear the 429 and resume from `next_cursor` -> `sold_listing` arrives with `replyable: false`.
    server
        .set_listing_fault_for_id(&sold_listing, KeysFault::None)
        .await;
    let resumed = seller
        .run_bba(
            &server.url,
            &[
                "--json",
                "market",
                "relay",
                "read",
                "--since",
                &resume_cursor,
            ],
        )
        .await?;
    assert_eq!(
        resumed.status.code(),
        Some(0),
        "resumed relay read after 429 cleared failed: {}",
        String::from_utf8_lossy(&resumed.stderr)
    );
    let resumed_json: Value = serde_json::from_slice(&resumed.stdout)?;
    assert_eq!(resumed_json["has_more"], false);
    assert_eq!(resumed_json["groups"][0]["listing_id"], sold_listing);
    assert_eq!(
        resumed_json["groups"][0]["items"][0]["sender_verified"],
        true
    );
    assert_eq!(resumed_json["groups"][0]["items"][0]["replyable"], false);

    server.stop().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
