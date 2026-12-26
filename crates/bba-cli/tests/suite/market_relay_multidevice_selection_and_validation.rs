//! Multi-device selection for `hgy market relay send`:
//! - Default picks the seller's lowest active `dev_` ID deterministically.
//! - Explicit `--device <dev_id>` seals strictly to that active device.
//! - Unknown or revoked `--device <dev_id>` exits 2 listing active devices with zero POST.

use crate::common::market_relay_mock::{
    MockAgentRecord, MockDeviceRecord, MockRelayServer, create_enrolled_device_fixture, temp_dir,
};
use bba_proto::{IdKind, MarketListingStatus, format_typed_id};
use serde_json::Value;
use std::fs;

#[tokio::test]
async fn market_relay_multidevice_selection_and_validation()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("multidevice")?;
    let server = MockRelayServer::start().await?;

    // Seller has two active devices (dev_low=10, dev_high=20) and one revoked device (dev_rev=5).
    let seller_high =
        create_enrolled_device_fixture(&dir, "seller-high", 801, 20, "seller_md", &server.url)
            .await?;
    let seller_low =
        create_enrolled_device_fixture(&dir, "seller-low", 801, 10, "seller_md", &server.url)
            .await?;
    let seller_revoked =
        create_enrolled_device_fixture(&dir, "seller-rev", 801, 5, "seller_md", &server.url)
            .await?;
    let buyer =
        create_enrolled_device_fixture(&dir, "buyer", 802, 8002, "buyer_md", &server.url).await?;

    // Deliberately register `seller_high` BEFORE `seller_low` to prove sorting by `dev_` ID.
    server
        .register_agent_with_devices(MockAgentRecord {
            agent_id: seller_high.agent_id.clone(),
            username: "seller_md".to_string(),
            root_seed: seller_high.root_seed,
            root_pubkey_b64: seller_high.root_pubkey_b64.clone(),
            devices: vec![
                MockDeviceRecord {
                    device_id: seller_high.device_id.clone(),
                    signing_pk: seller_high.signing_pk.clone(),
                    hpke_suite: seller_high.hpke_suite,
                    hpke_pk: seller_high.hpke_pk.clone(),
                    active: true,
                },
                MockDeviceRecord {
                    device_id: seller_low.device_id.clone(),
                    signing_pk: seller_low.signing_pk.clone(),
                    hpke_suite: seller_low.hpke_suite,
                    hpke_pk: seller_low.hpke_pk.clone(),
                    active: true,
                },
                MockDeviceRecord {
                    device_id: seller_revoked.device_id.clone(),
                    signing_pk: seller_revoked.signing_pk.clone(),
                    hpke_suite: seller_revoked.hpke_suite,
                    hpke_pk: seller_revoked.hpke_pk.clone(),
                    active: false,
                },
            ],
        })
        .await;
    server.register_device(&buyer, "buyer_md").await;

    let listing_id = format_typed_id(IdKind::Market, 1101);
    server
        .register_listing(
            &listing_id,
            &seller_high.agent_id,
            MarketListingStatus::Active,
        )
        .await;

    // 1. Default send selects the lowest active device (`seller_low`), skipping revoked `dev_rev=5`.
    let default_send = buyer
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
                "Default device message",
            ],
        )
        .await?;
    assert!(
        default_send.status.success(),
        "default send failed: {}",
        String::from_utf8_lossy(&default_send.stderr)
    );
    let default_json: Value = serde_json::from_slice(&default_send.stdout)?;
    assert_eq!(default_json["recipient_device_id"], seller_low.device_id);

    // `seller_low` decrypts and verifies it cleanly.
    let low_read = seller_low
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
    assert!(low_read.status.success());
    let low_json: Value = serde_json::from_slice(&low_read.stdout)?;
    assert_eq!(low_json["groups"][0]["items"][0]["sender_verified"], true);
    assert!(
        low_json["groups"][0]["items"][0]["fenced"]
            .as_str()
            .unwrap_or("")
            .contains("Default device message")
    );

    // 2. Explicit `--device` targeting `seller_high` seals to `seller_high`.
    let explicit_send = buyer
        .run_bba(
            &server.url,
            &[
                "--json",
                "market",
                "relay",
                "send",
                "--listing",
                &listing_id,
                "--device",
                &seller_high.device_id,
                "--body",
                "Targeted to high device",
            ],
        )
        .await?;
    assert!(
        explicit_send.status.success(),
        "explicit device send failed: {}",
        String::from_utf8_lossy(&explicit_send.stderr)
    );
    let explicit_json: Value = serde_json::from_slice(&explicit_send.stdout)?;
    assert_eq!(explicit_json["recipient_device_id"], seller_high.device_id);

    // 3. Revoked or unknown `--device` exits 2 listing active devices with ZERO extra POST.
    let posts_before = server.stats().await.relay_post_count;
    for bad_dev in [
        seller_revoked.device_id.as_str(),
        &format_typed_id(IdKind::Device, 99999),
    ] {
        let out = buyer
            .run_bba(
                &server.url,
                &[
                    "market",
                    "relay",
                    "send",
                    "--listing",
                    &listing_id,
                    "--device",
                    bad_dev,
                    "--body",
                    "Should be rejected",
                ],
            )
            .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "bad/revoked --device {bad_dev} must exit 2: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err: Value = serde_json::from_slice(&out.stderr)?;
        let msg = err["message"].as_str().unwrap_or("");
        assert!(
            msg.contains(&seller_low.device_id) && msg.contains(&seller_high.device_id),
            "error should list active devices: {err}"
        );
    }
    assert_eq!(server.stats().await.relay_post_count, posts_before);

    server.stop().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
