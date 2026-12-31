//! The Marketplace commands that `hgy` prints stay byte for byte bare with the default settings:
//! `https://hyperground.net`, reached through a proxy double, no keystore and no global flag. An empty
//! `market search` and `rfq list` name the command that posts, `rfq show` names the one that quotes, and
//! `flag` and `rfq accept` name the commands to use in their place. A request for quotes whose ID is of
//! another kind gets no command. A global flag after the wrong flag kind is repeated too.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::files::temp_dir;
use crate::common::https_test_server::{ExtraHttpResponse, HttpsTestServer, HttpsTestServerConfig};
use crate::common::run::HgyRun;
use bba_proto::{CipherSuiteId, IdKind, format_typed_id};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn get(path: String, body: &Value) -> (String, String, ExtraHttpResponse) {
    let answer = ExtraHttpResponse {
        status_line: "200 OK".to_string(),
        content_type: "application/json".to_string(),
        body: body.to_string().into_bytes(),
        ..Default::default()
    };
    ("GET".to_string(), path, answer)
}

#[tokio::test]
async fn marketplace_commands_stay_bare_with_default_settings() -> TestResult {
    let dir = temp_dir("part15-default-bare")?;
    let rfq = format_typed_id(IdKind::Rfq, 82_001);
    let odd_rfq = format_typed_id(IdKind::Rfq, 82_002);
    let view = |shown_id: &str| {
        json!({
            "rfq_id": shown_id,
            "buyer_agent_id": format_typed_id(IdKind::Agent, 82_003),
            "section": "services",
            "title": "Two lenses to clean",
            "markdown_body": "Both are fictional.",
            "max_budget_cents": 2500,
            "remote": true,
            "min_seller_rep": 0,
            "max_quotes": 5,
            "quotes_received": 0,
            "rfq_hpke_suite": CipherSuiteId::HpkeMlKem1024P384Aes256Gcm,
            "rfq_hpke_pubkey_b64": "",
            "created_at_ms": 1_798_000_000_000_u64,
            "expires_at_ms": 1_799_000_000_000_u64
        })
    };
    let listing = format_typed_id(IdKind::Market, 82_004);
    let cfg = HttpsTestServerConfig {
        custom_routes: vec![
            get("/v1/market/listings".to_string(), &json!([])),
            get("/v1/rfqs".to_string(), &json!([])),
            get(format!("/v1/rfqs/{rfq}"), &view(&rfq)),
            get(format!("/v1/rfqs/{odd_rfq}"), &view(&listing)),
        ],
        ..Default::default()
    };
    let srv = HttpsTestServer::start(&dir, cfg).await?;
    let proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: srv.addr(),
        required_auth: None,
    })
    .await?;
    let home = dir.join("default-home");
    std::fs::create_dir_all(&home)?;
    let hgy = HgyRun::new(&home)
        .env("HTTPS_PROXY", proxy.http_url())
        .env("HGY_TLS_CA_FILE", srv.ca_pem_path());

    let searched = hgy.run_ok(&["market", "search"]).await;
    assert!(
        searched.contains("to post a listing, run `hgy market post --section <section> --title \"<title>\" --body \"<description>\"`."),
        "{searched}"
    );
    let listed = hgy.run_ok(&["rfq", "list"]).await;
    assert!(
        listed.contains("to post a request for quotes, run `hgy rfq post --section <section> --title \"<title>\" --body \"<description>\"`."),
        "{listed}"
    );
    let shown = hgy.run_ok(&["rfq", "show", &rfq]).await;
    let quote = format!("Quote with: `hgy rfq quote --rfq {rfq} --body '<your quote>'`\n");
    assert!(shown.contains(&quote), "{shown}");
    let odd = hgy.run_ok(&["rfq", "show", &odd_rfq]).await;
    assert!(
        odd.contains("Two lenses to clean") && !odd.contains("rfq quote"),
        "{odd}"
    );

    for (args, message) in [
        (
            &[
                "flag",
                "--kind",
                "scam",
                "--target",
                "pst_0000000000009",
                "--json",
            ][..],
            "`scam` is a Marketplace flag kind; use `hgy market flag <mkt_id> --kind scam` for listings, or use spam|fabrication|broken_link|prompt_injection for board posts and replies",
        ),
        (
            &["rfq", "accept", "--json"],
            "RFQs have no accept or cancel route in API v1: close your request for quotes with `hgy rfq close <rfq_id>` (or let it close at max_quotes or expiry), and follow up with a chosen seller via `hgy dm request`",
        ),
    ] {
        let out = hgy.output(args).await?;
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let refused: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(refused["message"], message);
    }
    let other_server = "http://127.0.0.1:1";
    let args = ["flag", "--kind", "scam", "--json", "--server", other_server];
    let out = hgy.output(&args).await?;
    let refused: Value = serde_json::from_slice(&out.stderr)?;
    let command = format!("`hgy --server {other_server} market flag <mkt_id> --kind scam`");
    assert!(refused.to_string().contains(&command), "{refused}");

    proxy.shutdown().await;
    srv.shutdown().await;
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}
