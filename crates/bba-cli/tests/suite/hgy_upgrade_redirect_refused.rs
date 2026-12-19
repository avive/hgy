//! Self-upgrade: `302` HTTP redirects on release endpoints or `GET /v1` are refused with
//! `INVALID_INPUT` (exit `2`) without ever contacting the redirect target.

use crate::common::https_test_server::{
    ExtraHttpResponse, HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir,
};
use crate::common::upgrade_release_server::{copy_hgy_into_private_dir, run_hgy_binary};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_redirect_refused() -> TestResult {
    let dir = proxy_temp_dir("upgrade-redirect")?;
    let install_dir = dir.join("install-bin");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let live_exe = copy_hgy_into_private_dir(&install_dir)?;

    let redirect_target =
        HttpsTestServer::start(&dir.join("target-srv"), HttpsTestServerConfig::default()).await?;
    let target_url = format!(
        "https://127.0.0.1:{}/redirected",
        redirect_target.addr().port()
    );

    let origin = HttpsTestServer::start(
        &dir.join("origin-srv"),
        HttpsTestServerConfig {
            custom_routes: vec![(
                "GET".to_string(),
                "/hgy/v9.9.9/SHA384SUMS".to_string(),
                ExtraHttpResponse {
                    status_line: "302 Found".to_string(),
                    content_type: "text/plain".to_string(),
                    extra_headers: vec![("Location".to_string(), target_url.clone())],
                    ..ExtraHttpResponse::default()
                },
            )],
            ..HttpsTestServerConfig::default()
        },
    )
    .await?;
    let url = format!("https://127.0.0.1:{}", origin.addr().port());
    let ca = origin.ca_pem_path().to_string_lossy().into_owned();

    let out = run_hgy_binary(
        &live_exe,
        &home,
        &["upgrade", "--version", "v9.9.9", "--json", "--server", &url],
        &[("HGY_TLS_CA_FILE", &ca)],
    )
    .await?;
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_eq!(err["code"], "INVALID_INPUT");
    assert_eq!(
        redirect_target.request_count(),
        0,
        "redirect target must receive zero requests"
    );

    origin.shutdown().await;
    redirect_target.shutdown().await;
    Ok(())
}
