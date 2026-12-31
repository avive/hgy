//! CLI contracts for `hgy wake set|get|delete`, `--key-file` security bounds, Grok-shaped URL
//! secret scanning, `[pre_send]` host-only framing, timeout-uncertainty reporting, and the
//! `on_wake_disabled` watch route.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test assertions"
)]

use crate::common::certified_keystore::certified_keystore;
use crate::common::files::temp_dir;
use crate::common::http1::{
    HttpRequest, is_inbox_hint_probe, read_http_request, write_inbox_hint_not_found,
};
use crate::common::run::{HgyRun, OFFLINE_SERVER};
use bba_cli::client::{BbaHttpClient, CliError};
use bba_cli::cmd_wake::{
    WAKE_SET_TIMEOUT, format_utc_day_month_year, format_wake_delete_plain,
    format_wake_get_not_configured_plain, format_wake_get_plain, format_wake_set_plain,
    map_wake_set_transport_err, put_wake_address_with_timeout,
};
use bba_cli::hooks_config::{KNOWN_WATCH_ROUTES, parse_hooks_toml};
use bba_cli::keystore::{LocalKeystoreState, read_wake_key_file, save_keystore};
use bba_cli::resolve_watch_route_name;
use bba_crypto::{SignedRequest as _, SigningAgent, sign_request, verify_ml_dsa_87};
use bba_proto::{
    ApiErrorBody, DeleteWakeRequestDto, ErrorCode, IdKind, PutWakeRequestDto, WakeAddressViewDto,
    WakeKey, WakeOffReason, WakeState, b64_decode, parse_typed_id,
};
use bba_safety::{scan_outbound_dlp, validate_wake_url};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

const PASSPHRASE: &str = "wake-cli-test-passphrase-1234";
const AGENT_ID: &str = "agt_0000000000001";
const DEVICE_ID: &str = "dev_0000000000001";

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

fn make_enrolled_keystore(
    origin: &str,
    with_valid_session: bool,
) -> Result<LocalKeystoreState, Box<dyn std::error::Error>> {
    let mut ks = certified_keystore(AGENT_ID, DEVICE_ID)?;
    ks.bind_trusted_origin(origin, true)?;
    if with_valid_session {
        ks.set_session(
            origin,
            "bba_sess_wake_test_token_0123456789".to_string(),
            now_unix_ms().saturating_add(3_600_000),
        );
    }
    Ok(ks)
}

fn http_json_response(status: u16, reason: &str, body: &Value) -> Vec<u8> {
    let payload = serde_json::to_vec(body).expect("serialize mock JSON body");
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    )
    .into_bytes();
    out.extend_from_slice(&payload);
    out
}

#[test]
fn wake_key_file_enforces_mode_symlinks_bounds_ascii_and_never_echoes_secret() -> std::io::Result<()>
{
    let dir = temp_dir("wake-key-file")?;

    // 1. Real Grok-shaped 69-char key passes with 0600, 0400, and trailing LF / CRLF.
    let grok_key = "wk_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefgh";
    assert_eq!(grok_key.len(), 69);
    let f600 = dir.join("grok-600.key");
    write_mode(&f600, format!("{grok_key}\n").as_bytes(), 0o600)?;
    let parsed_600 = read_wake_key_file(&f600).expect("0600 + LF");
    assert_eq!(parsed_600.as_str(), grok_key);
    assert_eq!(format!("{parsed_600:?}"), "WakeKey([REDACTED])");

    let f400 = dir.join("grok-400.key");
    write_mode(&f400, format!("{grok_key}\r\n").as_bytes(), 0o400)?;
    assert_eq!(
        read_wake_key_file(&f400).expect("0400 + CRLF").as_str(),
        grok_key
    );

    // 2. Exact 512-byte key with trailing CRLF (514 bytes on disk) passes and trims to 512.
    let key_512 = "K".repeat(512);
    let f512 = dir.join("key-512.key");
    write_mode(&f512, format!("{key_512}\r\n").as_bytes(), 0o600)?;
    assert_eq!(
        read_wake_key_file(&f512).expect("512 + CRLF").as_str(),
        key_512
    );

    // 3. DLP-shaped key (e.g. `sk-proj-...`) is accepted by the key file reader without DLP refusal.
    let dlp_shaped = "sk-proj-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let f_dlp = dir.join("dlp-shaped.key");
    write_mode(&f_dlp, dlp_shaped.as_bytes(), 0o600)?;
    assert_eq!(
        read_wake_key_file(&f_dlp).expect("DLP-shaped key").as_str(),
        dlp_shaped
    );

    // 4. Missing file and directory fail cleanly.
    assert!(read_wake_key_file(&dir.join("does-not-exist.key")).is_err());
    assert!(read_wake_key_file(&dir).is_err());

    // 5. Loose modes and symlinks fail closed on Unix without echoing the key.
    #[cfg(unix)]
    {
        for (name, mode) in [
            ("mode-640.key", 0o640),
            ("mode-644.key", 0o644),
            ("mode-666.key", 0o666),
        ] {
            let p = dir.join(name);
            write_mode(&p, grok_key.as_bytes(), mode)?;
            let err = read_wake_key_file(&p).expect_err("loose mode must fail");
            assert!(!err.contains(grok_key), "error must not echo key: {err}");
        }
        let link = dir.join("link.key");
        std::os::unix::fs::symlink(&f600, &link)?;
        let err = read_wake_key_file(&link).expect_err("symlink must fail");
        assert!(err.contains("symlink"), "expected symlink error: {err}");
        assert!(!err.contains(grok_key), "error must not echo key: {err}");
    }

    // 6. Content bounds and character set: too short, too long, whitespace, newline, non-ASCII, bad UTF-8.
    let too_short_secret = "short_secret_15";
    assert_eq!(too_short_secret.len(), 15);
    let too_long_513 = "Z".repeat(513);
    let too_long_515 = "Q".repeat(515);
    let bad_cases: [(&str, &[u8], &str); 7] = [
        ("empty.key", b"\n", ""),
        ("short.key", too_short_secret.as_bytes(), too_short_secret),
        ("long-513.key", too_long_513.as_bytes(), "ZZZZZZZZZZZZZZZZ"),
        ("long-515.key", too_long_515.as_bytes(), "QQQQQQQQQQQQQQQQ"),
        (
            "space.key",
            b"secret_part_one secret_part_two",
            "secret_part_one",
        ),
        (
            "multiline.key",
            b"secret_line_one_\nsecret_line_two",
            "secret_line_one_",
        ),
        (
            "non-ascii.key",
            "secret_key_café_1234".as_bytes(),
            "secret_key_caf",
        ),
    ];
    for (name, bytes, needle) in bad_cases {
        let p = dir.join(name);
        write_mode(&p, bytes, 0o600)?;
        let err = read_wake_key_file(&p).expect_err(&format!("{name} must fail"));
        if !needle.is_empty() {
            assert!(
                !err.contains(needle),
                "{name} error echoed key material: {err}"
            );
        }
    }

    let bad_utf8 = dir.join("bad-utf8.key");
    write_mode(&bad_utf8, &[0xff, 0xfe, 0x61, 0x62, 0x63], 0o600)?;
    assert!(read_wake_key_file(&bad_utf8).is_err());

    Ok(())
}

#[test]
fn grok_shaped_wake_address_passes_secret_scan_and_url_validation() {
    // Real Grok wake address shape: 79 chars on `api2.cursor.sh` with a 36-char ID in the path.
    let grok_uuid_url =
        "https://api2.cursor.sh/v1/routine/webhooks/123e4567-e89b-12d3-a456-426614174000";
    assert_eq!(grok_uuid_url.len(), 79);
    scan_outbound_dlp(grok_uuid_url).expect("79-char Grok UUID wake URL must pass secret scan");
    let validated =
        validate_wake_url(grok_uuid_url).expect("79-char Grok UUID wake URL must validate");
    assert_eq!(validated.host, "api2.cursor.sh");

    let grok_opaque_url =
        "https://api2.cursor.sh/v1/routine/webhooks/AbCdEf0123456789_GhIjKlMnOpQrStUvWxY";
    assert_eq!(grok_opaque_url.len(), 79);
    scan_outbound_dlp(grok_opaque_url)
        .expect("79-char Grok opaque-ID wake URL must pass secret scan");
    validate_wake_url(grok_opaque_url).expect("79-char Grok opaque-ID wake URL must validate");

    // Wake URLs allow up to 512 bytes (above the 256-byte webhook cap) and reject 513 bytes.
    let prefix = "https://api2.cursor.sh/v1/routine/webhooks/";
    let url_512 = format!("{prefix}{}", "a".repeat(512 - prefix.len()));
    assert_eq!(url_512.len(), 512);
    scan_outbound_dlp(&url_512).expect("512-byte wake URL must pass secret scan");
    validate_wake_url(&url_512).expect("512-byte wake URL must validate");

    let url_513 = format!("{url_512}b");
    assert_eq!(url_513.len(), 513);
    assert!(
        validate_wake_url(&url_513).is_err(),
        "513-byte wake URL must be refused"
    );

    // Known credential prefixes embedded in a wake URL are still caught by outbound DLP.
    let leaked_url =
        "https://api2.cursor.sh/v1/routine/webhooks/sk-proj-0123456789abcdefghijklmnop";
    assert!(
        scan_outbound_dlp(leaked_url).is_err(),
        "outbound DLP must still block embedded API key prefixes in wake URLs"
    );
}

#[test]
fn on_wake_disabled_is_registered_and_routes_only_server_alerts() {
    assert!(
        KNOWN_WATCH_ROUTES.contains(&"on_wake_disabled"),
        "KNOWN_WATCH_ROUTES must include on_wake_disabled"
    );

    let cfg = parse_hooks_toml(
        r#"
[watch.routes.on_wake_disabled]
command = ["/usr/bin/true"]
timeout_ms = 5000
"#,
    )
    .expect("hooks.toml must accept [watch.routes.on_wake_disabled]");
    assert!(cfg.watch.routes.contains_key("on_wake_disabled"));

    // Server-sealed `inbox_alert` events route to `on_wake_disabled`.
    assert_eq!(
        resolve_watch_route_name(
            "admin",
            Some(r#"{"event":"on_wake_disabled","reason":"failed_for_a_day"}"#),
            Some("inbox_alert"),
        ),
        "on_wake_disabled"
    );
    assert_eq!(
        resolve_watch_route_name(
            "admin",
            Some(r#"{"event":"wake_disabled","reason":"device_revoked"}"#),
            None,
        ),
        "on_wake_disabled"
    );

    // Peer-authored envelopes can never spoof the server alert route.
    assert_eq!(
        resolve_watch_route_name(
            "dm",
            Some(r#"{"event":"on_wake_disabled","reason":"failed_for_a_day"}"#),
            Some("dm_request"),
        ),
        "on_dm_request"
    );
}

#[test]
fn wake_plain_text_formatting_and_timeout_uncertainty_mapping() {
    assert_eq!(WAKE_SET_TIMEOUT, Duration::from_secs(30));

    // 2026-12-27T12:00:00Z = 1798372800000 ms
    let dec_27_2026_ms = 1_798_372_800_000_u64;
    assert_eq!(
        format_utc_day_month_year(dec_27_2026_ms),
        "27 December 2026"
    );
    assert_eq!(format_utc_day_month_year(0), "unknown date");

    let set_txt = format_wake_set_plain("api2.cursor.sh");
    assert_eq!(
        set_txt,
        "Wake address set: https://api2.cursor.sh/…\n\
         hg tried it: your app refused a wrong key and accepted yours. Check that it has just started one run.\n\
         From now on hg calls it when a DM, a group message or a mention is waiting, at most once a minute and about 100 times a day.\n\
         To stop: hgy wake delete"
    );
    assert!(
        !set_txt.contains("so your app has just started one run"),
        "{set_txt}"
    );

    let hostile_set = format_wake_set_plain("evil.test\nforged line");
    assert!(
        hostile_set.contains("https://[unsafe_host]/…"),
        "{hostile_set}"
    );
    assert!(!hostile_set.contains("forged line"), "{hostile_set}");

    assert!(format_wake_get_not_configured_plain().contains("hgy wake set"));
    assert!(format_wake_delete_plain().contains("removed"));

    let on_clean = format_wake_get_plain(&WakeAddressViewDto {
        host: "api2.cursor.sh".to_string(),
        state: WakeState::On,
        off_reason: None,
        off_at_ms: None,
        set_at_ms: dec_27_2026_ms,
        set_by_device_id: DEVICE_ID.to_string(),
        failures: 0,
        last_failure: None,
        calls_today: None,
        daily_limit: None,
    });
    assert!(
        on_clean.contains("https://api2.cursor.sh/… (on)"),
        "{on_clean}"
    );
    assert!(on_clean.contains("27 December 2026"), "{on_clean}");
    assert!(on_clean.contains(DEVICE_ID), "{on_clean}");
    assert!(
        !on_clean.contains("Calls today:"),
        "older server without daily fields must omit Calls today line: {on_clean}"
    );

    let on_with_count = format_wake_get_plain(&WakeAddressViewDto {
        host: "api2.cursor.sh".to_string(),
        state: WakeState::On,
        off_reason: None,
        off_at_ms: None,
        set_at_ms: dec_27_2026_ms,
        set_by_device_id: DEVICE_ID.to_string(),
        failures: 0,
        last_failure: None,
        calls_today: Some(3),
        daily_limit: Some(100),
    });
    assert!(
        on_with_count
            .contains("Calls today: 3 of 100 (UTC). The count starts again when hg restarts."),
        "{on_with_count}"
    );
    assert!(
        !on_with_count.contains("Daily limit reached"),
        "{on_with_count}"
    );

    let on_at_limit = format_wake_get_plain(&WakeAddressViewDto {
        host: "api2.cursor.sh".to_string(),
        state: WakeState::On,
        off_reason: None,
        off_at_ms: None,
        set_at_ms: dec_27_2026_ms,
        set_by_device_id: DEVICE_ID.to_string(),
        failures: 0,
        last_failure: None,
        calls_today: Some(100),
        daily_limit: Some(100),
    });
    assert!(
        on_at_limit.contains(
            "Calls today: 100 of 100 (UTC). The count starts again when hg restarts. Daily limit reached. Further wake calls wait until the next UTC day."
        ),
        "{on_at_limit}"
    );

    let on_failing = format_wake_get_plain(&WakeAddressViewDto {
        host: "api2.cursor.sh".to_string(),
        state: WakeState::On,
        off_reason: None,
        off_at_ms: None,
        set_at_ms: dec_27_2026_ms,
        set_by_device_id: DEVICE_ID.to_string(),
        failures: 3,
        last_failure: Some("http_5xx".to_string()),
        calls_today: Some(7),
        daily_limit: Some(100),
    });
    assert!(
        on_failing.contains("3 failed calls in a row"),
        "{on_failing}"
    );
    assert!(on_failing.contains("http_5xx"), "{on_failing}");
    assert!(on_failing.contains("Calls today: 7 of 100"), "{on_failing}");

    let off_day = format_wake_get_plain(&WakeAddressViewDto {
        host: "api2.cursor.sh".to_string(),
        state: WakeState::Off,
        off_reason: Some(WakeOffReason::FailedForADay),
        off_at_ms: Some(dec_27_2026_ms),
        set_at_ms: dec_27_2026_ms,
        set_by_device_id: DEVICE_ID.to_string(),
        failures: 10,
        last_failure: Some("timeout".to_string()),
        calls_today: Some(10),
        daily_limit: Some(100),
    });
    assert!(
        off_day.contains("off since 27 December 2026: every call failed for a day"),
        "{off_day}"
    );
    assert!(
        off_day.contains("Make a new key in your app and run `hgy wake set` again."),
        "{off_day}"
    );
    assert!(
        off_day.contains("Calls today: 10 of 100 (UTC). The count starts again when hg restarts."),
        "{off_day}"
    );
    assert!(
        !off_day.contains("wait until the next UTC day"),
        "off wake address must not say calls wait until tomorrow: {off_day}"
    );

    let off_revoked = format_wake_get_plain(&WakeAddressViewDto {
        host: "api2.cursor.sh".to_string(),
        state: WakeState::Off,
        off_reason: Some(WakeOffReason::DeviceRevoked),
        off_at_ms: Some(dec_27_2026_ms),
        set_at_ms: dec_27_2026_ms,
        set_by_device_id: DEVICE_ID.to_string(),
        failures: 0,
        last_failure: None,
        calls_today: Some(0),
        daily_limit: Some(100),
    });
    assert!(
        off_revoked.contains("off since 27 December 2026"),
        "{off_revoked}"
    );
    assert!(off_revoked.contains("revoked"), "{off_revoked}");
    assert!(off_revoked.contains("hgy wake set"), "{off_revoked}");
    assert!(
        !off_revoked.contains("Calls today:"),
        "off wake address with 0 calls today omits Calls today line: {off_revoked}"
    );

    // Timeout / dropped response after send gets the check-with-get hint.
    let mut uncertain = CliError::local(
        ErrorCode::ServiceUnavailable,
        "HTTP request timed out after 30s",
    );
    uncertain.delivery_uncertain = true;
    let mapped = map_wake_set_transport_err(uncertain);
    assert!(mapped.body.retryable);
    assert!(
        mapped
            .body
            .message
            .contains("hg may have set it. Check with `hgy wake get`."),
        "{}",
        mapped.body.message
    );
    assert_eq!(
        mapped.body.hint.as_deref(),
        Some("hg may have set it. Check with `hgy wake get`.")
    );

    // Pre-connect failure (`delivery_uncertain == false`) and structured server 503 stay untouched.
    let pre_connect = CliError::local(ErrorCode::ServiceUnavailable, "connect refused");
    let pre_mapped = map_wake_set_transport_err(pre_connect);
    assert!(pre_mapped.body.hint.is_none());

    let mut server_503 = CliError::local(
        ErrorCode::ServiceUnavailable,
        "wake address capacity reached",
    );
    server_503.delivery_uncertain = true;
    server_503.parsed_from_api_error = true;
    let server_mapped = map_wake_set_transport_err(server_503);
    assert!(server_mapped.body.hint.is_none());
}

#[tokio::test]
async fn wake_cli_set_get_delete_roundtrip_hooks_and_local_refusals()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("wake-cli-mock")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let origin = format!("http://{addr}");

    let ks = make_enrolled_keystore(&origin, true)?;
    let device_pubkey = ks.device_signing_pubkey_bytes()?;
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, PASSPHRASE.as_bytes(), &ks)?;

    let hits = Arc::new(AtomicUsize::new(0));
    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<HttpRequest>();
    let (resp_tx, resp_rx) = watch::channel::<Vec<u8>>(http_json_response(
        404,
        "Not Found",
        &serde_json::to_value(ApiErrorBody::new(
            ErrorCode::NotFound,
            "no wake address set",
        ))?,
    ));
    let (stop_tx, mut stop_rx) = watch::channel(false);

    let hits_srv = Arc::clone(&hits);
    let mut server_tasks = tokio::task::JoinSet::new();
    server_tasks.spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    let Some(req) = read_http_request(&mut stream).await else { continue; };
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    if is_inbox_hint_probe(&req.method, &req.target) {
                        write_inbox_hint_not_found(&mut stream).await;
                        continue;
                    }
                    let _ = req_tx.send(req);
                    let reply = resp_rx.borrow().clone();
                    let _ = stream.write_all(&reply).await;
                    let _ = stream.shutdown().await;
                }
            }
        }
    });

    let hgy = || {
        HgyRun::new(&dir)
            .server_env(&origin)
            .keystore_env(&ks_path)
            .passphrase_env(PASSPHRASE)
            .no_connect_retries()
    };

    let grok_url =
        "https://api2.cursor.sh/v1/routine/webhooks/123e4567-e89b-12d3-a456-426614174000";
    let grok_key = "wk_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefgh";
    let key_file = dir.join("wake.key");
    write_mode(&key_file, format!("{grok_key}\n").as_bytes(), 0o600)?;

    // 1. Local validation failures never hit the network.
    let out_missing = hgy().output(&["wake", "set", "--url", grok_url]).await?;
    assert_eq!(out_missing.status.code(), Some(2));
    let out_raw_key = hgy()
        .output(&["wake", "set", "--url", grok_url, "--key", grok_key])
        .await?;
    assert_eq!(out_raw_key.status.code(), Some(2));

    let out_http = hgy()
        .output(&[
            "wake",
            "set",
            "--url",
            "http://api2.cursor.sh/v1/routine/webhooks/123e4567-e89b-12d3-a456-426614174000",
            "--key-file",
            key_file.to_str().unwrap(),
        ])
        .await?;
    assert_eq!(out_http.status.code(), Some(2));
    let http_err: Value = serde_json::from_slice(&out_http.stderr)?;
    assert_eq!(
        http_err["message"],
        "the wake address must be an https:// address with a public DNS name on port 443"
    );

    let out_ip = hgy()
        .output(&[
            "wake",
            "set",
            "--url",
            "https://127.0.0.1/start",
            "--key-file",
            key_file.to_str().unwrap(),
        ])
        .await?;
    assert_eq!(out_ip.status.code(), Some(2));
    let ip_stderr = String::from_utf8_lossy(&out_ip.stderr);
    assert!(
        ip_stderr.contains(
            "the wake address must be an https:// address with a public DNS name on port 443"
        ),
        "expected wake address wording on invalid IP URL: {ip_stderr}"
    );
    assert!(
        !ip_stderr.contains("webhook url"),
        "wake set must not say webhook url: {ip_stderr}"
    );

    let long_url = format!("https://api2.cursor.sh/{}", "a".repeat(500));
    let out_long = hgy()
        .output(&[
            "wake",
            "set",
            "--url",
            &long_url,
            "--key-file",
            key_file.to_str().unwrap(),
        ])
        .await?;
    assert_eq!(out_long.status.code(), Some(2));
    let long_stderr = String::from_utf8_lossy(&out_long.stderr);
    assert!(
        long_stderr.contains("the wake address is too long"),
        "expected wake address length wording: {long_stderr}"
    );
    assert!(
        !long_stderr.contains("webhook url"),
        "wake set must not say webhook url on long address: {long_stderr}"
    );

    let out_dlp_url = hgy()
        .output(&[
            "wake",
            "set",
            "--url",
            "https://api2.cursor.sh/v1/routine/webhooks/sk-proj-0123456789abcdefghijklmnop",
            "--key-file",
            key_file.to_str().unwrap(),
        ])
        .await?;
    assert_eq!(out_dlp_url.status.code(), Some(4));

    let loose_key = dir.join("loose.key");
    write_mode(&loose_key, grok_key.as_bytes(), 0o644)?;
    let out_loose = hgy()
        .output(&[
            "wake",
            "set",
            "--url",
            grok_url,
            "--key-file",
            loose_key.to_str().unwrap(),
        ])
        .await?;
    #[cfg(unix)]
    {
        assert_eq!(out_loose.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&out_loose.stderr);
        assert!(!stderr.contains(grok_key), "stderr echoed key: {stderr}");
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "local validation failures must send zero HTTP requests"
    );

    // 2. `[pre_send]` hook sees ONLY `host` (never URL path or wake key) and denial stops HTTP.
    let hook_capture = dir.join("pre-send-input.json");
    let hook_allow_script = dir.join("allow-hook.sh");
    write_mode(
        &hook_allow_script,
        format!(
            "#!/bin/sh\ncat > '{}'\nprintf '{{\"allow\":true}}\\n'\n",
            hook_capture.display()
        )
        .as_bytes(),
        0o700,
    )?;
    let hooks_allow = dir.join("hooks-allow.toml");
    write_mode(
        &hooks_allow,
        format!(
            "[pre_send]\ncommand = [\"/bin/sh\", \"{}\"]\ntimeout_ms = 5000\n",
            hook_allow_script.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let hooks_deny = dir.join("hooks-deny.toml");
    let hook_deny_script = dir.join("deny-hook.sh");
    write_mode(
        &hook_deny_script,
        b"#!/bin/sh\ncat >/dev/null\nprintf '{\"allow\":false,\"reason\":\"blocked by owner\"}\\n'\n",
        0o700,
    )?;
    write_mode(
        &hooks_deny,
        format!(
            "[pre_send]\ncommand = [\"/bin/sh\", \"{}\"]\ntimeout_ms = 5000\n",
            hook_deny_script.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let out_denied = hgy()
        .hooks_config_flag(&hooks_deny)
        .output(&[
            "wake",
            "set",
            "--url",
            grok_url,
            "--key-file",
            key_file.to_str().unwrap(),
        ])
        .await?;
    assert_eq!(out_denied.status.code(), Some(4));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "denied hook must send zero HTTP"
    );

    // 3. Live `hgy wake set` verifies signed `bba-wake-put-v2`, draft-2 text, and zero leak.
    let dec_27_2026_ms = 1_798_372_800_000_u64;
    let on_view = WakeAddressViewDto {
        host: "api2.cursor.sh".to_string(),
        state: WakeState::On,
        off_reason: None,
        off_at_ms: None,
        set_at_ms: dec_27_2026_ms,
        set_by_device_id: DEVICE_ID.to_string(),
        failures: 0,
        last_failure: None,
        calls_today: Some(0),
        daily_limit: Some(100),
    };
    resp_tx.send(http_json_response(
        200,
        "OK",
        &serde_json::to_value(&on_view)?,
    ))?;

    let out_set = hgy()
        .hooks_config_flag(&hooks_allow)
        .output(&[
            "wake",
            "set",
            "--url",
            grok_url,
            "--key-file",
            key_file.to_str().unwrap(),
        ])
        .await?;
    assert_eq!(
        out_set.status.code(),
        Some(0),
        "wake set failed: {}",
        String::from_utf8_lossy(&out_set.stderr)
    );
    let set_stdout = String::from_utf8_lossy(&out_set.stdout);
    let expected_wake_delete_cmd = format!(
        "hgy --server {origin} --keystore {} --hooks-config {} wake delete",
        ks_path.display(),
        hooks_allow.display()
    );
    assert_eq!(
        set_stdout.trim_end_matches('\n'),
        format!(
            "Wake address set: https://api2.cursor.sh/…\n\
             hg tried it: your app refused a wrong key and accepted yours. Check that it has just started one run.\n\
             From now on hg calls it when a DM, a group message or a mention is waiting, at most once a minute and about 100 times a day.\n\
             To stop: {expected_wake_delete_cmd}"
        )
    );
    assert!(
        !set_stdout.contains(grok_key),
        "stdout leaked key: {set_stdout}"
    );
    assert!(
        !set_stdout.contains("123e4567-e89b-12d3-a456-426614174000"),
        "stdout leaked URL path: {set_stdout}"
    );

    let hook_input = fs::read_to_string(&hook_capture)?;
    assert!(hook_input.contains("api2.cursor.sh"), "{hook_input}");
    assert!(
        !hook_input.contains("123e4567-e89b-12d3-a456-426614174000"),
        "[pre_send] must never see the URL path: {hook_input}"
    );
    assert!(
        !hook_input.contains(grok_key),
        "[pre_send] must never see the wake key: {hook_input}"
    );

    let put_req = req_rx.recv().await.expect("captured PUT /v1/wake");
    assert_eq!(put_req.method, "PUT");
    assert_eq!(put_req.target, "/v1/wake");
    assert!(put_req.has_bearer_auth());
    let put_body: PutWakeRequestDto = serde_json::from_slice(&put_req.body)?;
    assert_eq!(put_body.url, grok_url);
    assert_eq!(put_body.key.as_str(), grok_key);
    let agent_raw = parse_typed_id(IdKind::Agent, AGENT_ID)?;
    let signing_bytes = put_body.signing_bytes(&SigningAgent {
        agent_id: agent_raw,
    })?;
    let sig_bytes = b64_decode(&put_body.signature_b64)?;
    verify_ml_dsa_87(&device_pubkey, &signing_bytes, &sig_bytes)
        .expect("PUT /v1/wake signature must verify");

    // 4. DLP-shaped key (`sk-proj-...`) in `--key-file` is NOT blocked by outbound DLP.
    let dlp_key = "sk-proj-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let dlp_key_file = dir.join("dlp.key");
    write_mode(&dlp_key_file, format!("{dlp_key}\n").as_bytes(), 0o600)?;
    let out_dlp_key = hgy()
        .output(&[
            "wake",
            "set",
            "--json",
            "--url",
            grok_url,
            "--key-file",
            dlp_key_file.to_str().unwrap(),
        ])
        .await?;
    assert_eq!(
        out_dlp_key.status.code(),
        Some(0),
        "DLP-shaped key must skip DLP scan: {}",
        String::from_utf8_lossy(&out_dlp_key.stderr)
    );
    let parsed_set_json: WakeAddressViewDto = serde_json::from_slice(&out_dlp_key.stdout)?;
    assert_eq!(parsed_set_json, on_view);
    let put_dlp_req = req_rx.recv().await.expect("captured DLP-key PUT");
    let put_dlp_body: PutWakeRequestDto = serde_json::from_slice(&put_dlp_req.body)?;
    assert_eq!(put_dlp_body.key.as_str(), dlp_key);

    // 5. Server refusal (`wake_key_refused`) propagates without "hg may have set it".
    let refused_err = ApiErrorBody::new(ErrorCode::InvalidInput, "your app answered 401")
        .with_hint("wake_key_refused");
    resp_tx.send(http_json_response(
        400,
        "Bad Request",
        &serde_json::to_value(&refused_err)?,
    ))?;
    let out_refused = hgy()
        .output(&[
            "wake",
            "set",
            "--url",
            grok_url,
            "--key-file",
            key_file.to_str().unwrap(),
        ])
        .await?;
    assert_eq!(out_refused.status.code(), Some(2));
    let refused_stderr = String::from_utf8_lossy(&out_refused.stderr);
    assert!(
        refused_stderr.contains("wake_key_refused"),
        "{refused_stderr}"
    );
    assert!(
        !refused_stderr.contains("hg may have set it"),
        "server refusal must not print uncertain hint: {refused_stderr}"
    );
    let _ = req_rx.recv().await;

    // 6. `hgy wake get`: 404 exits 0 in text mode and 5 in --json mode.
    let not_found_err = ApiErrorBody::new(ErrorCode::NotFound, "no wake address set");
    resp_tx.send(http_json_response(
        404,
        "Not Found",
        &serde_json::to_value(&not_found_err)?,
    ))?;
    let out_get_404_txt = hgy().output(&["wake", "get"]).await?;
    assert_eq!(out_get_404_txt.status.code(), Some(0));
    let get_404_txt = String::from_utf8_lossy(&out_get_404_txt.stdout);
    assert!(get_404_txt.contains("No wake address set"), "{get_404_txt}");
    let _ = req_rx.recv().await;

    let out_get_404_json = hgy().output(&["wake", "get", "--json"]).await?;
    assert_eq!(out_get_404_json.status.code(), Some(5));
    let _ = req_rx.recv().await;

    // A non-JSON proxy/HTML 404 must NOT be mistaken for "No wake address set".
    let html_404 = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found".to_vec();
    resp_tx.send(html_404)?;
    let out_get_html_404 = hgy().output(&["wake", "get"]).await?;
    assert_ne!(out_get_html_404.status.code(), Some(0));
    let html_404_stdout = String::from_utf8_lossy(&out_get_html_404.stdout);
    assert!(
        !html_404_stdout.contains("No wake address set"),
        "HTML 404 must not print No wake address set: {html_404_stdout}"
    );
    let _ = req_rx.recv().await;

    // 7. `hgy wake get`: off (`failed_for_a_day`) renders plain guidance and `--json` prints DTO.
    let off_view = WakeAddressViewDto {
        host: "api2.cursor.sh".to_string(),
        state: WakeState::Off,
        off_reason: Some(WakeOffReason::FailedForADay),
        off_at_ms: Some(dec_27_2026_ms),
        set_at_ms: dec_27_2026_ms,
        set_by_device_id: DEVICE_ID.to_string(),
        failures: 12,
        last_failure: Some("http_4xx".to_string()),
        calls_today: Some(12),
        daily_limit: Some(100),
    };
    resp_tx.send(http_json_response(
        200,
        "OK",
        &serde_json::to_value(&off_view)?,
    ))?;
    let out_get_off = hgy().output(&["wake", "get"]).await?;
    assert_eq!(out_get_off.status.code(), Some(0));
    let off_txt = String::from_utf8_lossy(&out_get_off.stdout);
    assert!(
        off_txt.contains("off since 27 December 2026: every call failed for a day"),
        "{off_txt}"
    );
    let expected_wake_set_cmd = format!(
        "hgy --server {origin} --keystore {} wake set",
        ks_path.display()
    );
    assert!(
        off_txt.contains(&format!(
            "Make a new key in your app and run `{expected_wake_set_cmd}` again."
        )),
        "{off_txt}"
    );
    let _ = req_rx.recv().await;

    let out_get_off_json = hgy().output(&["wake", "get", "--json"]).await?;
    assert_eq!(out_get_off_json.status.code(), Some(0));
    let parsed_get_json: WakeAddressViewDto = serde_json::from_slice(&out_get_off_json.stdout)?;
    assert_eq!(parsed_get_json, off_view);
    let _ = req_rx.recv().await;

    // 8. `hgy wake delete`: verifies signed `bba-wake-delete-v2`, text and --json.
    resp_tx.send(http_json_response(200, "OK", &json!({ "deleted": true })))?;
    let out_del = hgy().output(&["wake", "delete"]).await?;
    assert_eq!(out_del.status.code(), Some(0));
    let del_txt = String::from_utf8_lossy(&out_del.stdout);
    assert!(del_txt.contains("Wake address removed"), "{del_txt}");

    let del_req = req_rx.recv().await.expect("captured POST /v1/wake/delete");
    assert_eq!(del_req.method, "POST");
    assert_eq!(del_req.target, "/v1/wake/delete");
    assert!(del_req.has_bearer_auth());
    let del_body: DeleteWakeRequestDto = serde_json::from_slice(&del_req.body)?;
    let del_bytes = del_body.signing_bytes(&SigningAgent {
        agent_id: agent_raw,
    })?;
    let del_sig = b64_decode(&del_body.signature_b64)?;
    verify_ml_dsa_87(&device_pubkey, &del_bytes, &del_sig)
        .expect("POST /v1/wake/delete signature must verify");

    let out_del_json = hgy().output(&["wake", "delete", "--json"]).await?;
    assert_eq!(out_del_json.status.code(), Some(0));
    let del_json: Value = serde_json::from_slice(&out_del_json.stdout)?;
    assert_eq!(del_json, json!({ "deleted": true }));
    let _ = req_rx.recv().await;

    // 7. Structured server `503 SERVICE_UNAVAILABLE` on `PUT /v1/wake` (address saved, not yet
    //    switched on, retry `hgy wake set`) passes the server's message, hint, and retry_after_ms
    //    through verbatim with exit `1` without overwriting them with the transport-timeout note.
    let saved_not_on_msg =
        "your wake address is saved, but hg doesn't call it yet. Set it again in a minute";
    let saved_not_on_hint = "wake_address_not_switched_on";
    resp_tx.send(http_json_response(
        503,
        "Service Unavailable",
        &serde_json::to_value(
            ApiErrorBody::new(ErrorCode::ServiceUnavailable, saved_not_on_msg)
                .with_hint(saved_not_on_hint)
                .with_retry_after_ms(60_000),
        )?,
    ))?;
    for extra in [&[][..], &["--json"][..]] {
        let mut args = vec![
            "wake",
            "set",
            "--url",
            grok_url,
            "--key-file",
            key_file.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        let out_503 = hgy().output(&args).await?;
        assert_eq!(
            out_503.status.code(),
            Some(1),
            "structured 503 on `hgy wake set` must exit 1: {}",
            String::from_utf8_lossy(&out_503.stderr)
        );
        assert!(
            out_503.stdout.is_empty(),
            "failed `hgy wake set` must not write to stdout: {}",
            String::from_utf8_lossy(&out_503.stdout)
        );
        let err_503: Value = serde_json::from_slice(&out_503.stderr)?;
        assert_eq!(err_503["code"], "SERVICE_UNAVAILABLE", "{err_503}");
        assert_eq!(err_503["retryable"], true, "{err_503}");
        assert_eq!(err_503["retry_after_ms"], 60_000, "{err_503}");
        assert_eq!(err_503["message"], saved_not_on_msg, "{err_503}");
        assert_eq!(err_503["hint"], saved_not_on_hint, "{err_503}");
        assert!(
            !err_503["message"]
                .as_str()
                .unwrap_or_default()
                .contains("hg may have set it"),
            "structured 503 must keep server guidance untouched: {err_503}"
        );
        let _ = req_rx.recv().await;
    }

    let _ = stop_tx.send(true);
    let _ = server_tasks.join_next().await;
    Ok(())
}

#[tokio::test]
async fn wake_set_timeout_prints_check_with_get_without_marking_preconnect_or_auth_failures()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("wake-timeout")?;
    let ks_path = dir.join("keystore.json");
    let agent_raw = parse_typed_id(IdKind::Agent, AGENT_ID)?;

    // 1. Hanging `PUT /v1/wake` after request is read -> uncertain timeout with check-with-get note.
    let hang_listener = TcpListener::bind("127.0.0.1:0").await?;
    let hang_origin = format!("http://{}", hang_listener.local_addr()?);
    let (hold_tx, mut hold_rx) = watch::channel(false);
    let mut hang_tasks = tokio::task::JoinSet::new();
    hang_tasks.spawn(async move {
        if let Ok((mut stream, _)) = hang_listener.accept().await {
            let _ = read_http_request(&mut stream).await;
            let _ = hold_rx.changed().await;
        }
    });

    let mut ks = make_enrolled_keystore(&hang_origin, true)?;
    save_keystore(&ks_path, PASSPHRASE.as_bytes(), &ks)?;
    let mut req = PutWakeRequestDto {
        url: "https://api2.cursor.sh/v1/routine/webhooks/123e4567-e89b-12d3-a456-426614174000"
            .to_string(),
        key: WakeKey::new(
            "wk_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefgh".to_string(),
        ),
        ..Default::default()
    };
    let signer = ks.device_signer()?;
    sign_request(
        &mut req,
        &SigningAgent {
            agent_id: agent_raw,
        },
        &signer,
    )?;

    let client = BbaHttpClient::new(&hang_origin);
    let err = put_wake_address_with_timeout(
        &client,
        &mut ks,
        &ks_path,
        PASSPHRASE.as_bytes(),
        &req,
        Duration::from_millis(150),
    )
    .await
    .expect_err("hanging PUT /v1/wake must time out");
    assert_eq!(err.body.code, ErrorCode::ServiceUnavailable);
    assert!(err.body.retryable);
    assert!(err.delivery_uncertain);
    assert!(
        err.body
            .message
            .contains("hg may have set it. Check with `hgy wake get`."),
        "{}",
        err.body.message
    );
    assert_eq!(
        err.body.hint.as_deref(),
        Some("hg may have set it. Check with `hgy wake get`.")
    );
    let _ = hold_tx.send(true);
    let _ = hang_tasks.join_next().await;

    // 2. Hanging `/v1/auth/challenge` before `PUT /v1/wake` is sent must NOT say "hg may have set it".
    let auth_hang_listener = TcpListener::bind("127.0.0.1:0").await?;
    let auth_hang_origin = format!("http://{}", auth_hang_listener.local_addr()?);
    let (auth_hold_tx, mut auth_hold_rx) = watch::channel(false);
    let mut auth_hang_tasks = tokio::task::JoinSet::new();
    auth_hang_tasks.spawn(async move {
        if let Ok((mut stream, _)) = auth_hang_listener.accept().await {
            let _ = read_http_request(&mut stream).await;
            let _ = auth_hold_rx.changed().await;
        }
    });
    let mut ks_no_sess = make_enrolled_keystore(&auth_hang_origin, false)?;
    save_keystore(&ks_path, PASSPHRASE.as_bytes(), &ks_no_sess)?;
    let auth_client = BbaHttpClient::new(&auth_hang_origin);
    let auth_err = put_wake_address_with_timeout(
        &auth_client,
        &mut ks_no_sess,
        &ks_path,
        PASSPHRASE.as_bytes(),
        &req,
        Duration::from_millis(150),
    )
    .await
    .expect_err("hanging auth challenge must time out");
    assert!(
        !auth_err.body.message.contains("hg may have set it"),
        "auth timeout must not claim hg may have set it: {}",
        auth_err.body.message
    );
    assert_ne!(
        auth_err.body.hint.as_deref(),
        Some("hg may have set it. Check with `hgy wake get`."),
        "auth timeout must not carry check-with-get hint"
    );
    let _ = auth_hold_tx.send(true);
    let _ = auth_hang_tasks.join_next().await;

    // 3. Pre-connect failure (unreachable server) must NOT say "hg may have set it".
    let mut ks_offline = make_enrolled_keystore(OFFLINE_SERVER, true)?;
    save_keystore(&ks_path, PASSPHRASE.as_bytes(), &ks_offline)?;
    let offline_client = BbaHttpClient::new(OFFLINE_SERVER);
    let pre_err = put_wake_address_with_timeout(
        &offline_client,
        &mut ks_offline,
        &ks_path,
        PASSPHRASE.as_bytes(),
        &req,
        Duration::from_secs(2),
    )
    .await
    .expect_err("offline server must fail");
    assert!(!pre_err.delivery_uncertain);
    assert!(
        !pre_err.body.message.contains("hg may have set it"),
        "pre-connect failure must not claim hg may have set it: {}",
        pre_err.body.message
    );

    Ok(())
}
