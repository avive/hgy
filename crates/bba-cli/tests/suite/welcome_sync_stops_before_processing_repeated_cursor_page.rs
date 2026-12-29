//! Verifies that `hgy group sync-mls` checks for a repeated Welcome page cursor BEFORE processing
//! the page, so a server that ignores `since` and re-sends the same Welcome page cannot process a
//! Welcome twice or double-count a transient verification failure toward
//! `WELCOME_TRANSIENT_ACK_THRESHOLD`.

use crate::common::files::now_unix_ms;
use crate::common::http1::SerialHttp1Server;
use crate::common::market_relay_mock::{TEST_PASSPHRASE, create_enrolled_device_fixture, temp_dir};
use crate::common::run::HgyRun;
use bba_cli::keystore::{load_keystore, update_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state, resolve_mls_state_path};
use bba_proto::{
    IdKind, MlsWelcomeViewDto, UploadKeyPackagesResponseDto, b64_encode, format_typed_id,
};
use serde_json::json;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[tokio::test]
async fn welcome_sync_stops_before_processing_repeated_cursor_page()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("welcome-repeated-cursor")?;
    let welcome_list_hits = Arc::new(AtomicUsize::new(0));
    let welcome_list_with_since_hits = Arc::new(AtomicUsize::new(0));
    let group_info_hits = Arc::new(AtomicUsize::new(0));
    let welcome_ack_hits = Arc::new(AtomicUsize::new(0));

    let bob_agent_raw = 812_001u64;
    let bob_device_raw = 812_101u64;
    let bob_device_id = format_typed_id(IdKind::Device, bob_device_raw);
    let sender_id = format_typed_id(IdKind::Agent, 812_002);
    let group_id = format_typed_id(IdKind::Channel, 812_901);
    let welcome_id = format_typed_id(IdKind::Event, 812_501);

    let welcome_dto = MlsWelcomeViewDto {
        welcome_id: welcome_id.clone(),
        group_id: group_id.clone(),
        epoch: 1,
        sender_agent_id: sender_id,
        recipient_device_id: bob_device_id.clone(),
        welcome_b64: b64_encode(b"stub-welcome-bytes"),
        created_at_ms: now_unix_ms(),
        expires_at_ms: now_unix_ms().saturating_add(3_600_000),
    };
    let group_info_prefix = format!("/v1/groups/{group_id}/mls/group-info");

    let w_hits = Arc::clone(&welcome_list_hits);
    let w_since_hits = Arc::clone(&welcome_list_with_since_hits);
    let gi_hits = Arc::clone(&group_info_hits);
    let ack_hits = Arc::clone(&welcome_ack_hits);
    let dev_id_for_mock = bob_device_id.clone();
    let welcome_for_mock = welcome_dto.clone();

    let server = SerialHttp1Server::spawn(Duration::from_secs(10), move |req| {
        let path = req.target.split('?').next().unwrap_or(&req.target);
        match (req.method.as_str(), path) {
            ("POST", "/v1/mls/key-packages") => (
                "200 OK",
                serde_json::to_string(&UploadKeyPackagesResponseDto {
                    device_id: dev_id_for_mock.clone(),
                    uploaded_ids: vec!["kp_bob_1".to_string()],
                    single_use_available: 4,
                    has_last_resort: true,
                })
                .unwrap_or_default(),
            ),
            ("GET", "/v1/mls/welcomes") => {
                w_hits.fetch_add(1, Ordering::Relaxed);
                if req.target.contains("since=") {
                    w_since_hits.fetch_add(1, Ordering::Relaxed);
                }
                // Intentionally ignore `since=` and repeat the exact same page.
                (
                    "200 OK",
                    serde_json::to_string(&vec![welcome_for_mock.clone()]).unwrap_or_default(),
                )
            }
            ("GET", p) if p == group_info_prefix => {
                gi_hits.fetch_add(1, Ordering::Relaxed);
                (
                    "403 Forbidden",
                    json!({
                        "code": "FORBIDDEN",
                        "message": "simulated transient group-info refusal",
                        "retryable": false,
                        "doc_url": "https://hyperground.net/docs/errors/forbidden/",
                    })
                    .to_string(),
                )
            }
            ("POST", p) if p.starts_with("/v1/mls/welcomes/") && p.ends_with("/ack") => {
                ack_hits.fetch_add(1, Ordering::Relaxed);
                (
                    "200 OK",
                    json!({ "welcome_id": welcome_for_mock.welcome_id, "acked": true }).to_string(),
                )
            }
            _ => (
                "404 Not Found",
                json!({
                    "code": "NOT_FOUND",
                    "message": format!("unhandled mock route {} {}", req.method, req.target),
                    "retryable": false,
                    "doc_url": "https://hyperground.net/docs/errors/not-found/",
                })
                .to_string(),
            ),
        }
    })
    .await?;

    let server_url = server.base_url().to_string();
    let bob = create_enrolled_device_fixture(
        &dir,
        "bob",
        bob_agent_raw,
        bob_device_raw,
        "bob_wlc",
        &server_url,
    )
    .await?;
    assert_eq!(bob.device_id, bob_device_id);

    let ks_path = bob.keystore_path.clone();
    let origin_for_session = server_url.clone();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        update_keystore(&ks_path, TEST_PASSPHRASE.as_bytes(), |ks| {
            ks.set_session(
                &origin_for_session,
                format!("bba_sess_{}", "b".repeat(64)),
                now_unix_ms().saturating_add(3_600_000),
            );
            Ok(())
        })
        .map(|_| ())
    })
    .await??;

    let out = HgyRun::new(&bob.home_dir)
        .server_env(&server_url)
        .keystore_env(&bob.keystore_path)
        .passphrase_file_env(&bob.pass_file)
        .output(&["--json", "group", "sync-mls"])
        .await?;
    assert!(
        out.status.success(),
        "bare group sync-mls must succeed while retaining the transient Welcome failure: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    server.shutdown().await?;

    assert_eq!(
        welcome_list_hits.load(Ordering::Relaxed),
        2,
        "must fetch page 0 and then observe the repeated cursor on page 1"
    );
    assert_eq!(
        welcome_list_with_since_hits.load(Ordering::Relaxed),
        1,
        "page 1 must pass the page-0 cursor via since="
    );
    assert_eq!(
        group_info_hits.load(Ordering::Relaxed),
        1,
        "repeated Welcome cursor page must stop BEFORE processing the page a second time"
    );
    assert_eq!(
        welcome_ack_hits.load(Ordering::Relaxed),
        0,
        "retained Welcome must not be acknowledged on first failure"
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("(1/3)") && !stderr.contains("(2/3)"),
        "stderr must record exactly 1/3 transient failure, never 2/3: {stderr}"
    );

    let ks_path = bob.keystore_path.clone();
    let expected_agent = bob.agent_id.clone();
    let expected_device = bob.device_id.clone();
    let expected_origin = server_url.clone();
    let expected_welcome = welcome_id.clone();
    let recorded_attempts = tokio::task::spawn_blocking(move || -> Result<Option<u8>, String> {
        let ks = load_keystore(&ks_path, TEST_PASSPHRASE.as_bytes())?;
        let signer = ks.device_signer()?;
        let mls_path = resolve_mls_state_path(None, &ks_path);
        let lock = acquire_mls_state_lock(&mls_path).map_err(|e| e.message)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            TEST_PASSPHRASE.as_bytes(),
            &expected_agent,
            &expected_device,
            &expected_origin,
            &signer,
            now_unix_ms(),
            &lock,
        )
        .map_err(|e| e.message)?;
        Ok(loaded
            .state
            .welcome_transient_failures
            .get(&expected_welcome)
            .copied())
    })
    .await??;
    assert_eq!(
        recorded_attempts,
        Some(1),
        "mls-state.enc must record 1 transient failure, not 2"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
