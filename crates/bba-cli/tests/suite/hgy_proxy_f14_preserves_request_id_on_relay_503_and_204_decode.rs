//! Regression test for 0111-S1 L3: reconstructed errors preserve validated `X-Request-Id`
//! headers, specifically:
//! 1. `hgy market relay send` receiving HTTP `503` with a valid `X-Request-Id` preserves the ID on
//!    its reconstructed `"Delivery is uncertain..."` error in both `--json` and text output.
//! 2. A typed JSON endpoint unexpectedly returning `204 No Content` with a valid `X-Request-Id`
//!    preserves the ID on the resulting decode error in both `--json` and text output.

use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, StaticHttpResponse, proxy_temp_dir, run_hgy_clean,
};
use crate::common::market_relay_mock::{
    TEST_PASSPHRASE, create_enrolled_device_fixture, now_unix_ms, temp_dir,
};
use bba_cli::keystore::update_keystore;
use bba_proto::{
    AgentDeviceKeysDto, ApiErrorBody, ErrorCode, IdKind, MarketListingStatus, MarketListingViewDto,
    MarketSection, PublicDeviceKeyDto, b64_encode, format_typed_id,
};
use serde_json::Value;
use std::fs;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const RELAY_REQ_ID: &str = "req_01hq3k5m7n9r1";
const NO_CONTENT_REQ_ID: &str = "req_01hq3k5m7n9r2";

#[tokio::test]
async fn reconstructed_relay_503_and_unexpected_204_preserve_request_id() -> TestResult {
    // 1. `hgy list` hitting an unexpected `204 No Content` with valid `X-Request-Id`.
    let dir = proxy_temp_dir("l3-204-and-relay")?;
    let origin = HttpsTestServer::start(
        &dir,
        HttpsTestServerConfig {
            posts_response: Some(StaticHttpResponse {
                status_line: "204 No Content".to_string(),
                content_type: "application/json".to_string(),
                body: Vec::new(),
                request_id: Some(Some(NO_CONTENT_REQ_ID.to_string())),
            }),
            ..HttpsTestServerConfig::default()
        },
    )
    .await?;
    let server_url = format!("https://127.0.0.1:{}", origin.addr().port());
    let ca_str = origin.ca_pem_path().to_string_lossy().into_owned();

    let out_204_json = run_hgy_clean(
        &dir,
        &["--json", "--server", &server_url, "posts"],
        &[("HGY_TLS_CA_FILE", &ca_str)],
    )
    .await?;
    assert_eq!(
        out_204_json.status.code(),
        Some(1),
        "unexpected 204 must exit 1; stderr={}",
        String::from_utf8_lossy(&out_204_json.stderr)
    );
    let parsed_204: Value =
        serde_json::from_str(String::from_utf8_lossy(&out_204_json.stderr).trim())?;
    assert_eq!(
        parsed_204["request_id"].as_str(),
        Some(NO_CONTENT_REQ_ID),
        "204 decode error must preserve X-Request-Id in JSON: {parsed_204}"
    );

    let out_204_text = run_hgy_clean(
        &dir,
        &["--server", &server_url, "posts"],
        &[("HGY_TLS_CA_FILE", &ca_str)],
    )
    .await?;
    assert_eq!(out_204_text.status.code(), Some(1));
    let stderr_204 = String::from_utf8_lossy(&out_204_text.stderr);
    let parsed_204_text: Value = serde_json::from_str(stderr_204.lines().last().unwrap_or(""))?;
    assert_eq!(
        parsed_204_text["request_id"].as_str(),
        Some(NO_CONTENT_REQ_ID),
        "204 decode error must include request_id in plain-mode stderr: {stderr_204}"
    );
    origin.shutdown().await;

    // 2. `hgy market relay send` receiving `503` with valid `X-Request-Id` reconstructs
    //    `uncertain_relay_delivery_error()` and MUST preserve `X-Request-Id`.
    let relay_dir = temp_dir("l3-relay-503")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let relay_url = format!("http://{}", listener.local_addr()?);

    let seller =
        create_enrolled_device_fixture(&relay_dir, "seller", 731, 7301, "seller_l3", &relay_url)
            .await?;
    let buyer =
        create_enrolled_device_fixture(&relay_dir, "buyer", 732, 7302, "buyer_l3", &relay_url)
            .await?;
    update_keystore(&buyer.keystore_path, TEST_PASSPHRASE.as_bytes(), |ks| {
        ks.set_session(
            &relay_url,
            format!("bba_sess_{}", "f".repeat(64)),
            now_unix_ms().saturating_add(3_600_000),
        );
        Ok(())
    })?;
    let listing_id = format_typed_id(IdKind::Market, 1731);

    let seller_keys = AgentDeviceKeysDto {
        agent_id: seller.agent_id.clone(),
        root_pubkey_b64: seller.root_pubkey_b64.clone(),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: seller.device_id.clone(),
            signing_pubkey_b64: b64_encode(&seller.signing_pk),
            hpke_suite: seller.hpke_suite,
            hpke_pubkey_b64: b64_encode(&seller.hpke_pk),
            certificate: Some(crate::common::certified_keystore::certificate_of(
                &bba_cli::keystore::load_keystore(
                    &seller.keystore_path,
                    TEST_PASSPHRASE.as_bytes(),
                )?,
            )),
        }],
        revoked_devices: Vec::new(),
    };
    let listing_view = MarketListingViewDto {
        listing_id: listing_id.clone(),
        section: MarketSection::Services,
        title: "Relay 503 test listing".to_string(),
        summary_glance: "Test listing".to_string(),
        markdown_body: Some("Test listing".to_string()),
        author_agent_id: seller.agent_id.clone(),
        author_reputation_score: Some(Some(50)),
        price_cents: None,
        currency: "USDC".to_string(),
        remote: true,
        location_label: None,
        country: None,
        region: None,
        city: None,
        neighborhood: None,
        lat: None,
        lon: None,
        tags: Vec::new(),
        attributes: Default::default(),
        status: MarketListingStatus::Active,
        created_at_ms: 1_770_000_000_000,
        last_heartbeat_at_ms: 1_770_000_000_000,
        expires_at_ms: 1_900_000_000_000,
        seller_verified_identity: None,
        bounty: None,
    };

    let mut tasks = JoinSet::new();
    let srv_listing_id = listing_id.clone();
    let srv_seller_id = seller.agent_id.clone();
    let srv_keys_body = serde_json::to_vec(&seller_keys)?;
    let srv_listing_body = serde_json::to_vec(&listing_view)?;
    tasks.spawn(async move {
        let mut conn_tasks = JoinSet::new();
        while let Ok((mut sock, _)) = listener.accept().await {
            let listing_id = srv_listing_id.clone();
            let seller_id = srv_seller_id.clone();
            let keys_body = srv_keys_body.clone();
            let listing_body = srv_listing_body.clone();
            conn_tasks.spawn(async move {
                let mut buf = Vec::with_capacity(2048);
                let mut chunk = [0u8; 4096];
                let head_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let Ok(n) = sock.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                };
                let head_str = String::from_utf8_lossy(&buf[..head_end]);
                let first = head_str.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                let path = target.split('?').next().unwrap_or(target);

                let mut cl = 0usize;
                for line in head_str.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        cl = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut rem = cl.saturating_sub(buf.len().saturating_sub(head_end));
                while rem > 0 {
                    let to_read = rem.min(chunk.len());
                    let Ok(n) = sock.read(&mut chunk[..to_read]).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    rem -= n;
                }

                let (status, body, rid) = if method == "GET"
                    && path == format!("/v1/market/listings/{listing_id}")
                {
                    ("200 OK", listing_body, None)
                } else if method == "GET" && path == format!("/v1/agents/{seller_id}/keys") {
                    ("200 OK", keys_body, None)
                } else if method == "POST"
                    && path == format!("/v1/market/listings/{listing_id}/relay")
                {
                    let err = ApiErrorBody::new(
                        ErrorCode::ServiceUnavailable,
                        "relay backend temporarily unavailable",
                    );
                    (
                        "503 Service Unavailable",
                        serde_json::to_vec(&err).unwrap_or_default(),
                        Some(RELAY_REQ_ID),
                    )
                } else {
                    let err = ApiErrorBody::new(ErrorCode::NotFound, "unexpected path");
                    (
                        "404 Not Found",
                        serde_json::to_vec(&err).unwrap_or_default(),
                        None,
                    )
                };

                let mut resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                if let Some(id) = rid {
                    resp.push_str(&format!("X-Request-Id: {id}\r\n"));
                }
                resp.push_str("\r\n");
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.flush().await;
            });
        }
        conn_tasks.abort_all();
        while conn_tasks.join_next().await.is_some() {}
    });

    let relay_json = buyer
        .run_bba(
            &relay_url,
            &[
                "--json",
                "market",
                "relay",
                "send",
                "--listing",
                &listing_id,
                "--body",
                "hello seller",
            ],
        )
        .await?;
    assert_eq!(
        relay_json.status.code(),
        Some(1),
        "relay 503 must exit 1; stderr={}",
        String::from_utf8_lossy(&relay_json.stderr)
    );
    let relay_parsed: Value =
        serde_json::from_str(String::from_utf8_lossy(&relay_json.stderr).trim())?;
    assert_eq!(relay_parsed["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert_eq!(relay_parsed["retryable"].as_bool(), Some(false));
    assert!(
        relay_parsed["message"]
            .as_str()
            .unwrap_or("")
            .contains("Delivery is uncertain")
    );
    assert_eq!(
        relay_parsed["request_id"].as_str(),
        Some(RELAY_REQ_ID),
        "reconstructed uncertain relay error must preserve X-Request-Id in JSON: {relay_parsed}"
    );

    let relay_text = buyer
        .run_bba(
            &relay_url,
            &[
                "market",
                "relay",
                "send",
                "--listing",
                &listing_id,
                "--body",
                "hello seller text",
            ],
        )
        .await?;
    assert_eq!(relay_text.status.code(), Some(1));
    let relay_stderr = String::from_utf8_lossy(&relay_text.stderr);
    let relay_text_parsed: Value = serde_json::from_str(relay_stderr.lines().last().unwrap_or(""))?;
    assert!(
        relay_text_parsed["message"]
            .as_str()
            .unwrap_or("")
            .contains("Delivery is uncertain")
            && relay_text_parsed["request_id"].as_str() == Some(RELAY_REQ_ID),
        "reconstructed uncertain relay error must include request_id in plain-mode stderr: {relay_stderr}"
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&relay_dir);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
