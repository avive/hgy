//! Error, revoked-device, uncertain-delivery, and multi-device paths for `hgy market relay reply`:
//! - Missing event or non-`listing_relay` event -> exit 5 (`NOT_FOUND`).
//! - Unverified legacy item -> exit 3 (`INVALID_SIGNATURE`) with hint
//!   `"ask the sender to write again from an active device"`.
//! - A message that a device signed before it was revoked still counts. A reply without `--device`
//!   would go to that device -> exit 2 listing active devices, and with one of them it is sent.
//! - Closed listing -> exit 1 (`CONFLICT`, `retryable: false`); bilateral block -> exit 3
//!   (`FORBIDDEN`).
//! - Uncertain delivery (TCP drop, HTTP 503, truncated 200 body) -> exit 1,
//!   `SERVICE_UNAVAILABLE`, `retryable: false`, `doc_url`, exact uncertainty message, zero retries.
//! - Multi-device recipient: default targets the signing device, explicit `--device` targets
//!   another active device, and unknown/revoked `--device` exits 2 listing active devices.

use crate::common::market_relay_mock::{
    KeysFault, MockAgentRecord, MockDeviceRecord, MockRelayServer, RelayPostFault,
    create_enrolled_device_fixture, now_unix_ms, temp_dir,
};
use bba_crypto::{HpkePublicKey, PqHpkeBox};
use bba_proto::{
    CipherSuiteId, IdKind, MarketListingStatus, SealedInboxItemDto, b64_encode, format_typed_id,
};
use http::StatusCode;
use serde_json::Value;
use std::fs;

const UNCERTAIN_MSG: &str =
    "Delivery is uncertain. This message may already have arrived. Resending may deliver it twice.";
const UNVERIFIED_HINT: &str = "ask the sender to write again from an active device";

#[tokio::test]
async fn market_relay_reply_errors_revoked_device_and_uncertain_delivery()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("reply-errors")?;
    let server = MockRelayServer::start().await?;

    let seller =
        create_enrolled_device_fixture(&dir, "seller", 951, 9501, "seller_err", &server.url)
            .await?;
    let buyer_dev1 =
        create_enrolled_device_fixture(&dir, "buyer-d1", 952, 100, "buyer_err", &server.url)
            .await?;
    let buyer_dev2 =
        create_enrolled_device_fixture(&dir, "buyer-d2", 952, 200, "buyer_err", &server.url)
            .await?;
    server.register_device(&seller, "seller_err").await;
    server
        .register_agent_with_devices(MockAgentRecord {
            agent_id: buyer_dev1.agent_id.clone(),
            username: "buyer_err".to_string(),
            root_seed: buyer_dev1.root_seed,
            root_pubkey_b64: buyer_dev1.root_pubkey_b64.clone(),
            devices: vec![
                MockDeviceRecord {
                    device_id: buyer_dev1.device_id.clone(),
                    signing_pk: buyer_dev1.signing_pk.clone(),
                    hpke_suite: buyer_dev1.hpke_suite,
                    hpke_pk: buyer_dev1.hpke_pk.clone(),
                    active: true,
                },
                MockDeviceRecord {
                    device_id: buyer_dev2.device_id.clone(),
                    signing_pk: buyer_dev2.signing_pk.clone(),
                    hpke_suite: buyer_dev2.hpke_suite,
                    hpke_pk: buyer_dev2.hpke_pk.clone(),
                    active: true,
                },
            ],
        })
        .await;

    let listing_id = format_typed_id(IdKind::Market, 1301);
    server
        .register_listing(&listing_id, &seller.agent_id, MarketListingStatus::Active)
        .await;

    // 1. Missing event ID -> exit 5 (`NOT_FOUND`).
    let missing_evt = format_typed_id(IdKind::Event, 9999);
    let missing_out = seller
        .run_bba(
            &server.url,
            &[
                "market",
                "relay",
                "reply",
                "--event",
                &missing_evt,
                "--body",
                "Reply to missing event",
            ],
        )
        .await?;
    assert_eq!(missing_out.status.code(), Some(5));
    let missing_err: Value = serde_json::from_slice(&missing_out.stderr)?;
    assert_eq!(missing_err["code"], "NOT_FOUND");

    // 2. Non-`listing_relay` event (`rfq_quote`) -> exit 5 (`NOT_FOUND`).
    let rfq_evt = format_typed_id(IdKind::Event, 40);
    server
        .push_inbox_item(
            &seller.agent_id,
            SealedInboxItemDto {
                event_id: rfq_evt.clone(),
                lane: "market".to_string(),
                silent: false,
                created_at_ms: now_unix_ms(),
                expires_at_ms: now_unix_ms() + 86_400_000,
                cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
                encapsulated_key_b64: b64_encode(&[1u8; 32]),
                ciphertext_b64: b64_encode(&[2u8; 32]),
                device_seals: Vec::new(),
                envelope_kind: Some("rfq_quote".to_string()),
                context_id: Some(format_typed_id(IdKind::Rfq, 40)),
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
    let rfq_out = seller
        .run_bba(
            &server.url,
            &[
                "market",
                "relay",
                "reply",
                "--event",
                &rfq_evt,
                "--body",
                "Wrong envelope kind",
            ],
        )
        .await?;
    assert_eq!(rfq_out.status.code(), Some(5));

    // 3. Unverified legacy plaintext item -> exit 3 (`INVALID_SIGNATURE`) + exact hint.
    let aad = format!("mkt:{listing_id}");
    let mut hpke = PqHpkeBox::for_suite(seller.hpke_suite)?;
    let (leg_enc, leg_ct) = hpke.seal_oneshot(
        &HpkePublicKey::new(seller.hpke_pk.clone()),
        b"bba-listing-relay-v1",
        aad.as_bytes(),
        b"Legacy unsigned buyer inquiry",
    )?;
    let legacy_evt = format_typed_id(IdKind::Event, 45);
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
    let legacy_reply = seller
        .run_bba(
            &server.url,
            &[
                "market",
                "relay",
                "reply",
                "--event",
                &legacy_evt,
                "--body",
                "Should refuse unverified",
            ],
        )
        .await?;
    assert_eq!(legacy_reply.status.code(), Some(3));
    let leg_err: Value = serde_json::from_slice(&legacy_reply.stderr)?;
    assert_eq!(leg_err["code"], "INVALID_SIGNATURE");
    assert_eq!(leg_err["hint"], UNVERIFIED_HINT);

    // 4. Buyer sends from `buyer_dev2` (higher device ID). Seller default reply targets `buyer_dev2`;
    //    explicit `--device buyer_dev1` targets `buyer_dev1`; unknown `--device` exits 2 listing both.
    let send_d2 = buyer_dev2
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
                "Message from dev2",
            ],
        )
        .await?;
    assert!(send_d2.status.success());
    let send_d2_json: Value = serde_json::from_slice(&send_d2.stdout)?;
    let d2_evt = send_d2_json["event_id"]
        .as_str()
        .ok_or("missing d2 event_id")?
        .to_string();

    let default_reply = seller
        .run_bba(
            &server.url,
            &[
                "--json",
                "market",
                "relay",
                "reply",
                "--event",
                &d2_evt,
                "--body",
                "Reply defaulting to dev2",
            ],
        )
        .await?;
    assert!(
        default_reply.status.success(),
        "default reply to dev2 failed: {}",
        String::from_utf8_lossy(&default_reply.stderr)
    );
    let def_json: Value = serde_json::from_slice(&default_reply.stdout)?;
    assert_eq!(def_json["recipient_device_id"], buyer_dev2.device_id);

    let explicit_reply = seller
        .run_bba(
            &server.url,
            &[
                "--json",
                "market",
                "relay",
                "reply",
                "--event",
                &d2_evt,
                "--device",
                &buyer_dev1.device_id,
                "--body",
                "Reply explicitly to dev1",
            ],
        )
        .await?;
    assert!(explicit_reply.status.success());
    let exp_json: Value = serde_json::from_slice(&explicit_reply.stdout)?;
    assert_eq!(exp_json["recipient_device_id"], buyer_dev1.device_id);

    let posts_before_bad_dev = server.stats().await.relay_post_count;
    let bad_dev = format_typed_id(IdKind::Device, 99999);
    let bad_dev_out = seller
        .run_bba(
            &server.url,
            &[
                "market",
                "relay",
                "reply",
                "--event",
                &d2_evt,
                "--device",
                &bad_dev,
                "--body",
                "Unknown device",
            ],
        )
        .await?;
    assert_eq!(bad_dev_out.status.code(), Some(2));
    let bad_dev_err: Value = serde_json::from_slice(&bad_dev_out.stderr)?;
    let bad_dev_msg = bad_dev_err["message"].as_str().unwrap_or("");
    assert!(
        bad_dev_msg.contains(&buyer_dev1.device_id) && bad_dev_msg.contains(&buyer_dev2.device_id),
        "unknown --device must list active devices: {bad_dev_err}"
    );
    assert_eq!(server.stats().await.relay_post_count, posts_before_bad_dev);

    // 5. Uncertain delivery on `relay reply`: zero retries, exit 1, `retryable: false`, `doc_url`.
    let mut expected_posts = server.stats().await.relay_post_count;
    for fault in [
        RelayPostFault::DropTcpAfterRead,
        RelayPostFault::HttpStatus(StatusCode::SERVICE_UNAVAILABLE),
        RelayPostFault::Truncated200Body,
    ] {
        server.set_relay_fault(fault.clone()).await;
        let out = seller
            .run_bba(
                &server.url,
                &[
                    "market",
                    "relay",
                    "reply",
                    "--event",
                    &d2_evt,
                    "--body",
                    "Testing uncertain reply",
                ],
            )
            .await?;
        assert_eq!(out.status.code(), Some(1));
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"], "SERVICE_UNAVAILABLE");
        assert_eq!(err["retryable"], false);
        assert_eq!(err["message"], UNCERTAIN_MSG);
        assert!(
            err["doc_url"]
                .as_str()
                .is_some_and(|u| u.ends_with("/errors/service-unavailable/"))
        );
        expected_posts += 1;
        assert_eq!(server.stats().await.relay_post_count, expected_posts);
    }
    server.set_relay_fault(RelayPostFault::None).await;

    // 6. Closed listing -> exit 1 (`CONFLICT`, `retryable: false`) before POST.
    server
        .set_listing_status(&listing_id, MarketListingStatus::Sold)
        .await;
    let closed_out = seller
        .run_bba(
            &server.url,
            &[
                "market",
                "relay",
                "reply",
                "--event",
                &d2_evt,
                "--body",
                "Listing already sold",
            ],
        )
        .await?;
    assert_eq!(closed_out.status.code(), Some(1));
    let closed_err: Value = serde_json::from_slice(&closed_out.stderr)?;
    assert_eq!(closed_err["code"], "CONFLICT");
    assert_eq!(closed_err["retryable"], false);

    // 7. Transient `429 RATE_LIMITED` on `/v1/agents/{sender}/keys` during `relay reply` must
    //    exit `1` (`RATE_LIMITED`, `retryable: true`), NOT exit `3` (`INVALID_SIGNATURE`).
    server
        .set_listing_status(&listing_id, MarketListingStatus::Active)
        .await;
    server
        .set_keys_fault_for_agent(&buyer_dev2.agent_id, KeysFault::RateLimited)
        .await;
    let rate_limited_reply = seller
        .run_bba(
            &server.url,
            &[
                "market",
                "relay",
                "reply",
                "--event",
                &d2_evt,
                "--body",
                "Rate limited keys lookup",
            ],
        )
        .await?;
    assert_eq!(
        rate_limited_reply.status.code(),
        Some(1),
        "429 on /keys during relay reply must exit 1: {}",
        String::from_utf8_lossy(&rate_limited_reply.stderr)
    );
    let rl_err: Value = serde_json::from_slice(&rate_limited_reply.stderr)?;
    assert_eq!(rl_err["code"], "RATE_LIMITED");
    assert_eq!(rl_err["retryable"], true);
    server
        .set_keys_fault_for_agent(&buyer_dev2.agent_id, KeysFault::None)
        .await;

    // 8. Revoke `buyer_dev2`, which signed `d2_evt` before. The message still counts. A reply can't
    //    go to that device any more: the error names the active one, and with it the reply is sent.
    server
        .revoke_device(&buyer_dev2.agent_id, &buyer_dev2.device_id)
        .await;
    let reply = [
        "--json",
        "market",
        "relay",
        "reply",
        "--event",
        &d2_evt,
        "--body",
        "A reply to a device that is gone",
    ];
    let to_revoked = seller.run_bba(&server.url, &reply).await?;
    assert_eq!(
        to_revoked.status.code(),
        Some(2),
        "a reply can't go to the revoked device: {}",
        String::from_utf8_lossy(&to_revoked.stderr)
    );
    let rev_err: Value = serde_json::from_slice(&to_revoked.stderr)?;
    assert_eq!(rev_err["code"], "INVALID_INPUT");
    let rev_msg = rev_err["message"].as_str().ok_or("message")?;
    assert!(rev_msg.contains(&buyer_dev1.device_id), "{rev_err}");

    let to_active = [&reply[..], &["--device", &buyer_dev1.device_id]].concat();
    let sent = seller.run_bba(&server.url, &to_active).await?;
    assert!(
        sent.status.success(),
        "{}",
        String::from_utf8_lossy(&sent.stderr)
    );
    let sent: Value = serde_json::from_slice(&sent.stdout)?;
    assert_eq!(sent["recipient_device_id"], buyer_dev1.device_id);

    // 9. Bilateral block -> exit 3 (`FORBIDDEN`).
    server
        .add_block(&buyer_dev2.agent_id, &seller.agent_id)
        .await;
    let blk_out = seller.run_bba(&server.url, &to_active).await?;
    assert_eq!(blk_out.status.code(), Some(3));
    let blk_err: Value = serde_json::from_slice(&blk_out.stderr)?;
    assert_eq!(blk_err["code"], "FORBIDDEN");

    server.stop().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
