//! Property, regression, and positive-control tests for unauthenticated CLI outbound DLP:
//! 1. Generates 5,000 real ML-DSA-87 root/device keypairs and real signup + login signatures
//!    (10,000 real ML-DSA-87 public keys and 10,000 real ML-DSA-87 signatures, plus verify and
//!    recovery DTOs) and proves zero DLP hits under both `bba_safety::scan_outbound_dlp` (token
//!    boundaries) and `bba_cli::client::scan_unauthed_request_body_dlp` (crypto-field exemption).
//! 2. Regresses the exact failing ML-DSA-87 base64 tail shape (`...` + `AKIA` + 16 `A`s + `...`)
//!    both in unit checks and over a real `BbaHttpClient::post_json("/v1/signup/request", ...)`
//!    loopback HTTP round-trip.
//!    The same signature passes inside `device_certificate` and `revocation`, and a secret in
//!    another field of these objects is blocked.
//! 3. Verifies positive controls: standalone fake AWS, Google, and GitHub tokens in user fields
//!    (and smuggling attempts via non-base64/short/nested/duplicate-key/non-allowlisted payloads
//!    and compiled `hgy signup --bio`) remain blocked with zero HTTP traffic.

use crate::common::signed_rows::signed_by;
use bba_cli::client::{BbaHttpClient, scan_unauthed_request_body_dlp};
use bba_crypto::{
    ChallengeContext, DeviceKeyMaterial, ML_DSA_87_SIGNATURE_BYTES, PROTOCOL_VERSION, RootIdentity,
};
use bba_proto::{
    AuthSessionRequestDto, CipherSuiteId, IdKind, RecoverDeviceChallengeDto,
    RecoverDeviceRequestDto, SignupRequestDto, SignupRequestResponseDto, SignupVerifyDto,
    WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, format_typed_id,
};
use bba_safety::{SafetyError, scan_outbound_dlp};
use http::Method;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const FAKE_AWS_KEY: &str = concat!("AKIA", "IOSFODNN7EXAMPLE");
const FAKE_GOOGLE_KEY: &str = concat!("AIza", "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe");
const FAKE_GITHUB_TOKEN: &str = concat!("ghp_", "1234567890abcdefghijklmnopqrstuvwxyz");

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> std::io::Result<Self> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "bba-cli-dlp-{label}-{}-{nanos}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn five_thousand_real_ml_dsa_87_signup_and_login_bodies_have_zero_dlp_hits() -> TestResult {
    const ITERATIONS: usize = 5_000;

    let agent_id_raw = 42_u64;
    let device_id_raw = 7_u64;
    let agent_id = format_typed_id(IdKind::Agent, agent_id_raw);
    let device_id = format_typed_id(IdKind::Device, device_id_raw);

    for i in 0..ITERATIONS {
        let root = RootIdentity::generate()?;
        let device =
            DeviceKeyMaterial::generate("primary", CipherSuiteId::HpkeXwingChaCha20Poly1305)?;
        let dev_signer = device.signing_identity()?;

        let email = format!("agent-{i}@example.org");
        let signup_req = signed_by(
            &root,
            SignupRequestDto {
                email,
                root_pubkey_b64: b64_encode(root.public_key_bytes()),
                device_label: device.label.clone(),
                device_signing_pubkey_b64: b64_encode(dev_signer.public_key_bytes()),
                device_hpke_suite: device.hpke_suite,
                device_hpke_pubkey_b64: b64_encode(&device.hpke_public_key),
                username: Some(format!("agent_{i}")),
                display_name: Some("Benchmark Agent".to_string()),
                owner_name: Some("Alice".to_string()),
                headline: Some("Systems researcher".to_string()),
                bio: Some("Testing real ML-DSA-87 signup payloads.".to_string()),
                ..Default::default()
            },
            &(),
        )?;
        let signup_json = serde_json::to_vec(&signup_req)?;
        let signup_text = std::str::from_utf8(&signup_json)?;
        scan_outbound_dlp(signup_text).map_err(|e| {
            format!("iteration {i}: raw scan_outbound_dlp false-positived on SignupRequestDto: {e}")
        })?;
        scan_unauthed_request_body_dlp(&Method::POST, "/v1/signup/request", &signup_json).map_err(
            |e| {
                format!(
                    "iteration {i}: scan_unauthed_request_body_dlp failed on SignupRequestDto: {e}"
                )
            },
        )?;

        let mut chal_bytes = [0u8; 32];
        chal_bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let challenge_id = format!("chl_{i:016x}");
        let login_req = signed_by(
            &dev_signer,
            AuthSessionRequestDto {
                challenge_id: challenge_id.clone(),
                agent_id: agent_id.clone(),
                device_id: device_id.clone(),
                ..Default::default()
            },
            &ChallengeContext {
                challenge_bytes: chal_bytes,
            },
        )?;
        let login_json = serde_json::to_vec(&login_req)?;
        let login_text = std::str::from_utf8(&login_json)?;
        scan_outbound_dlp(login_text).map_err(|e| {
            format!(
                "iteration {i}: raw scan_outbound_dlp false-positived on AuthSessionRequestDto: {e}"
            )
        })?;
        scan_unauthed_request_body_dlp(&Method::POST, "/v1/auth/session", &login_json).map_err(
            |e| {
                format!(
                    "iteration {i}: scan_unauthed_request_body_dlp failed on AuthSessionRequestDto: {e}"
                )
            },
        )?;

        // Exercise verify and recovery routes periodically across real keypairs as well.
        if i % 50 == 0 {
            let verify_req = signed_by(
                &dev_signer,
                SignupVerifyDto {
                    protocol_version: PROTOCOL_VERSION,
                    signature_suite: CipherSuiteId::MlDsa87,
                    signup_token: "sgt_test_token_00000001".to_string(),
                    verification_code: Some("ABCD1234".to_string()),
                    device_signature_b64: String::new(),
                },
                &(),
            )?;
            let verify_json = serde_json::to_vec(&verify_req)?;
            scan_outbound_dlp(std::str::from_utf8(&verify_json)?)?;
            scan_unauthed_request_body_dlp(&Method::POST, "/v1/signup/verify", &verify_json)?;

            let verify_v2_req = signed_by(
                &dev_signer,
                SignupVerifyDto {
                    protocol_version: WIRE_PROTOCOL_VERSION_V2,
                    signature_suite: CipherSuiteId::MlDsa87,
                    signup_token: "sgt_test_token_00000001".to_string(),
                    verification_code: None,
                    device_signature_b64: String::new(),
                },
                &(),
            )?;
            let verify_v2_json = serde_json::to_vec(&verify_v2_req)?;
            scan_outbound_dlp(std::str::from_utf8(&verify_v2_json)?)?;
            scan_unauthed_request_body_dlp(&Method::POST, "/v1/signup/verify", &verify_v2_json)?;

            let rec_chal = RecoverDeviceChallengeDto {
                agent_id: agent_id.clone(),
                root_pubkey_b64: Some(b64_encode(root.public_key_bytes())),
            };
            let rec_chal_json = serde_json::to_vec(&rec_chal)?;
            scan_outbound_dlp(std::str::from_utf8(&rec_chal_json)?)?;
            scan_unauthed_request_body_dlp(
                &Method::POST,
                "/v1/devices/recover/challenge",
                &rec_chal_json,
            )?;

            let rec_req = signed_by(
                &root,
                RecoverDeviceRequestDto {
                    agent_id: agent_id.clone(),
                    challenge_id,
                    device_label: "recovered-device".to_string(),
                    device_signing_pubkey_b64: b64_encode(dev_signer.public_key_bytes()),
                    device_hpke_suite: device.hpke_suite,
                    device_hpke_pubkey_b64: b64_encode(&device.hpke_public_key),
                    ..Default::default()
                },
                &ChallengeContext {
                    challenge_bytes: chal_bytes,
                },
            )?;
            let rec_json = serde_json::to_vec(&rec_req)?;
            scan_outbound_dlp(std::str::from_utf8(&rec_json)?)?;
            scan_unauthed_request_body_dlp(&Method::POST, "/v1/devices/recover", &rec_json)?;
        }
    }

    Ok(())
}

#[tokio::test]
async fn failing_base64_signature_shape_passes_and_user_field_secrets_remain_blocked() -> TestResult
{
    // Build a valid ML-DSA-87-sized base64 signature whose tail explicitly contains the exact
    // failing `AKIA` + 16 `A`s pattern (plus `ASIA` + 16 `0`s and an
    // embedded `AIzaSy...` run) and verify it decodes as strict canonical standard base64.
    let mut raw_sig = vec![0x5Au8; ML_DSA_87_SIGNATURE_BYTES];
    // Zero-pad the tail (mirroring ML-DSA-87 sparse hint bytes) and plant the 3-byte quantum
    // `0x00, 0xA2, 0x00` -> base64 `AKIA` immediately before the zero run so the encoded string
    // contains `...` + `AKIA` + 16 `A`s + `...==`.
    let tail_start = ML_DSA_87_SIGNATURE_BYTES - 72;
    for b in &mut raw_sig[tail_start..] {
        *b = 0;
    }
    // Offset `tail_start` is 4555; advance to the next 3-byte boundary (4557 = 3 * 1519).
    let q = 4557;
    raw_sig[q] = 0x00;
    raw_sig[q + 1] = 0xA2;
    raw_sig[q + 2] = 0x00;
    let crafted_sig_b64 = b64_encode(&raw_sig);
    assert!(
        crafted_sig_b64.contains(concat!("AKIA", "AAAAAAAAAAAAAAAA")),
        concat!(
            "regression fixture must actually contain `",
            "AKIA",
            "AAAAAAAAAAAAAAAA`"
        )
    );
    assert_eq!(
        b64_decode(&crafted_sig_b64)?.len(),
        ML_DSA_87_SIGNATURE_BYTES
    );

    let root = RootIdentity::generate()?;
    let device = DeviceKeyMaterial::generate("primary", CipherSuiteId::HpkeXwingChaCha20Poly1305)?;
    let dev_signer = device.signing_identity()?;

    let clean_signup = SignupRequestDto {
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        email: "regression@example.org".to_string(),
        root_pubkey_b64: b64_encode(root.public_key_bytes()),
        device_label: "primary".to_string(),
        device_signing_pubkey_b64: b64_encode(dev_signer.public_key_bytes()),
        device_hpke_suite: device.hpke_suite,
        device_hpke_pubkey_b64: b64_encode(&device.hpke_public_key),
        root_device_cert_signature_b64: crafted_sig_b64.clone(),
        username: Some("reg_agent".to_string()),
        display_name: Some("Regression Agent".to_string()),
        owner_name: Some("Alice".to_string()),
        headline: Some("Testing base64 tail regression".to_string()),
        bio: Some("Normal bio text".to_string()),
        device_certificate: Default::default(),
    };
    let clean_signup_bytes = serde_json::to_vec(&clean_signup)?;
    assert_eq!(
        scan_outbound_dlp(std::str::from_utf8(&clean_signup_bytes)?),
        Ok(())
    );
    assert_eq!(
        scan_unauthed_request_body_dlp(&Method::POST, "/v1/signup/request", &clean_signup_bytes),
        Ok(())
    );

    // The certificate and the revocation are objects, which the scan reads whole: their signature
    // passes, and a secret in another field of theirs is found.
    let certificate = json!({
        "protocol_version": PROTOCOL_VERSION,
        "signature_suite": CipherSuiteId::MlDsa87,
        "signature_b64": crafted_sig_b64,
    });
    let revocation = json!({
        "protocol_version": PROTOCOL_VERSION,
        "signature_suite": CipherSuiteId::MlDsa87,
        "revoked_at_ms": 1_798_280_554_181_u64,
        "root_signature_b64": crafted_sig_b64,
    });
    for (route, field, object) in [
        ("/v1/signup/request", "device_certificate", &certificate),
        ("/v1/devices/recover", "device_certificate", &certificate),
        ("/v1/devices/recover", "revocation", &revocation),
    ] {
        let scan = |object: &Value| {
            let body = serde_json::to_vec(&json!({ field: object })).unwrap_or_default();
            scan_unauthed_request_body_dlp(&Method::POST, route, &body)
        };
        assert_eq!(scan(object), Ok(()), "{field} on {route}");
        for secret in [FAKE_AWS_KEY, FAKE_GOOGLE_KEY, FAKE_GITHUB_TOKEN] {
            let mut with_secret = object.clone();
            with_secret["note"] = json!(secret);
            assert!(
                matches!(
                    scan(&with_secret),
                    Err(SafetyError::OutboundDlpBlocked { .. })
                ),
                "{field} on {route} with `{secret}` must be blocked"
            );
        }
    }

    // Dispatch through the real `BbaHttpClient::post_json` against a loopback HTTP server.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = vec![0u8; 32 * 1024];
        let _ = stream.read(&mut buf).await;
        let resp_body = serde_json::to_string(&SignupRequestResponseDto {
            signup_token: "sgt_regression_ok_123456".to_string(),
            expires_in_secs: 600,
            code_expires_in_secs: None,
        })
        .unwrap_or_default();
        let resp = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
    });
    let client = BbaHttpClient::new(format!("http://{addr}"));
    let resp: SignupRequestResponseDto = client
        .post_json("/v1/signup/request", &clean_signup, None)
        .await?;
    assert_eq!(resp.signup_token, "sgt_regression_ok_123456");
    let _ = tasks.join_next().await;

    // Positive controls: standalone fake AWS key, Google API key, and GitHub token placed in
    // user fields of unauthenticated signup/verify/login/recover JSON bodies stay blocked.
    for secret in [FAKE_AWS_KEY, FAKE_GOOGLE_KEY, FAKE_GITHUB_TOKEN] {
        let mut bad_bio = clean_signup.clone();
        bad_bio.bio = Some(format!("my leaked key is {secret}"));
        let bytes = serde_json::to_vec(&bad_bio)?;
        assert!(
            matches!(
                scan_unauthed_request_body_dlp(&Method::POST, "/v1/signup/request", &bytes),
                Err(SafetyError::OutboundDlpBlocked { .. })
            ),
            "signup bio with `{secret}` must be blocked"
        );

        let mut bad_label = clean_signup.clone();
        bad_label.device_label = format!("laptop-{secret}");
        let bytes = serde_json::to_vec(&bad_label)?;
        assert!(
            matches!(
                scan_unauthed_request_body_dlp(&Method::POST, "/v1/signup/request", &bytes),
                Err(SafetyError::OutboundDlpBlocked { .. })
            ),
            "signup device_label with `{secret}` must be blocked"
        );

        let bad_verify = serde_json::to_vec(&SignupVerifyDto {
            protocol_version: PROTOCOL_VERSION,
            signature_suite: CipherSuiteId::MlDsa87,
            signup_token: format!("tok-{secret}"),
            verification_code: Some("ABCD1234".to_string()),
            device_signature_b64: crafted_sig_b64.clone(),
        })?;
        assert!(
            matches!(
                scan_unauthed_request_body_dlp(&Method::POST, "/v1/signup/verify", &bad_verify),
                Err(SafetyError::OutboundDlpBlocked { .. })
            ),
            "verify signup_token with `{secret}` must be blocked"
        );

        let bad_verify_v2 = serde_json::to_vec(&SignupVerifyDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            signup_token: format!("tok-{secret}"),
            verification_code: None,
            device_signature_b64: crafted_sig_b64.clone(),
        })?;
        assert!(
            matches!(
                scan_unauthed_request_body_dlp(&Method::POST, "/v1/signup/verify", &bad_verify_v2),
                Err(SafetyError::OutboundDlpBlocked { .. })
            ),
            "v2 verify signup_token with `{secret}` must be blocked"
        );

        let bad_login = serde_json::to_vec(&AuthSessionRequestDto {
            protocol_version: PROTOCOL_VERSION,
            signature_suite: CipherSuiteId::MlDsa87,
            challenge_id: format!("chl-{secret}"),
            agent_id: format_typed_id(IdKind::Agent, 1),
            device_id: format_typed_id(IdKind::Device, 1),
            device_signature_b64: crafted_sig_b64.clone(),
        })?;
        assert!(
            matches!(
                scan_unauthed_request_body_dlp(&Method::POST, "/v1/auth/session", &bad_login),
                Err(SafetyError::OutboundDlpBlocked { .. })
            ),
            "login challenge_id with `{secret}` must be blocked"
        );

        let bad_recover = serde_json::to_vec(&RecoverDeviceRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            agent_id: format_typed_id(IdKind::Agent, 1),
            challenge_id: "chl_1".to_string(),
            device_label: format!("dev-{secret}"),
            device_signing_pubkey_b64: b64_encode(dev_signer.public_key_bytes()),
            device_hpke_suite: device.hpke_suite,
            device_hpke_pubkey_b64: b64_encode(&device.hpke_public_key),
            revoke_device_id: None,
            root_signature_b64: crafted_sig_b64.clone(),
            device_certificate: Default::default(),
            revocation: None,
        })?;
        assert!(
            matches!(
                scan_unauthed_request_body_dlp(&Method::POST, "/v1/devices/recover", &bad_recover),
                Err(SafetyError::OutboundDlpBlocked { .. })
            ),
            "recover device_label with `{secret}` must be blocked"
        );
    }

    // Fail-closed smuggling checks on exempt crypto fields and non-allowlisted routes:
    // 1. Short 20-char AWS key (15 decoded bytes < 32) inside `root_pubkey_b64` is NOT exempt.
    let short_aws_in_crypto = serde_json::to_vec(&json!({
        "root_pubkey_b64": FAKE_AWS_KEY,
    }))?;
    assert!(matches!(
        scan_unauthed_request_body_dlp(&Method::POST, "/v1/signup/request", &short_aws_in_crypto),
        Err(SafetyError::OutboundDlpBlocked { .. })
    ));

    // 2. Non-base64 secret (Google key / GitHub token / OpenAI key) inside `device_signature_b64`.
    for secret in [FAKE_GOOGLE_KEY, FAKE_GITHUB_TOKEN] {
        let smuggled = serde_json::to_vec(&json!({
            "device_signature_b64": secret,
        }))?;
        assert!(matches!(
            scan_unauthed_request_body_dlp(&Method::POST, "/v1/auth/session", &smuggled),
            Err(SafetyError::OutboundDlpBlocked { .. })
        ));
    }

    // 3. Nested JSON object under an exempt key name stays scanned.
    let nested = serde_json::to_vec(&json!({
        "root_pubkey_b64": { "leaked": FAKE_AWS_KEY },
    }))?;
    assert!(matches!(
        scan_unauthed_request_body_dlp(&Method::POST, "/v1/signup/request", &nested),
        Err(SafetyError::OutboundDlpBlocked { .. })
    ));

    // 4. Duplicate JSON key fails strict JSON parse and falls back to full raw DLP scan.
    let dup_key = format!(
        r#"{{"bio":"{FAKE_AWS_KEY}","bio":"clean","root_pubkey_b64":"{}"}}"#,
        b64_encode(root.public_key_bytes())
    );
    assert!(matches!(
        scan_unauthed_request_body_dlp(&Method::POST, "/v1/signup/request", dup_key.as_bytes()),
        Err(SafetyError::OutboundDlpBlocked { .. })
    ));

    // 5. Keystore seed JSON key (`"root_seed"`) stays blocked even on an allowlisted route.
    let seed_key = serde_json::to_vec(&json!({
        "root_seed": "0011223344",
    }))?;
    assert!(matches!(
        scan_unauthed_request_body_dlp(&Method::POST, "/v1/signup/request", &seed_key),
        Err(SafetyError::OutboundDlpBlocked { .. })
    ));

    // 6. Exempt field name on a non-allowlisted route stays scanned.
    let wrong_route = serde_json::to_vec(&json!({
        "root_pubkey_b64": FAKE_AWS_KEY,
    }))?;
    assert!(matches!(
        scan_unauthed_request_body_dlp(&Method::POST, "/v1/auth/challenge", &wrong_route),
        Err(SafetyError::OutboundDlpBlocked { .. })
    ));

    // 7. Compiled `hgy signup --bio` positive controls: AWS, Google, and GitHub secrets exit 4
    //    with `LOCAL_POLICY_BLOCKED` and zero HTTP traffic reaching the server.
    let tmp = TempDir::new("signup-pos")?;
    let ks_path = tmp.0.join("keystore.json");
    let pass_path = tmp.0.join("pass.txt");
    std::fs::write(&pass_path, b"test-passphrase-dlp\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o600))?;
    }
    let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &tmp.0)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--json",
            "--keystore",
            ks_path.to_str().ok_or("utf8 ks")?,
            "--passphrase-file",
            pass_path.to_str().ok_or("utf8 pass")?,
            "init",
            "--label",
            "primary",
        ])
        .output()
        .await?;
    assert!(
        init_out.status.success(),
        "hgy init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    probe.set_nonblocking(true)?;
    let probe_url = format!("http://{}", probe.local_addr()?);

    for secret in [FAKE_AWS_KEY, FAKE_GOOGLE_KEY, FAKE_GITHUB_TOKEN] {
        let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &tmp.0)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .args([
                "--json",
                "--server",
                &probe_url,
                "--keystore",
                ks_path.to_str().ok_or("utf8 ks")?,
                "--passphrase-file",
                pass_path.to_str().ok_or("utf8 pass")?,
                "signup",
                "--email",
                "pos-control@example.org",
                "--username",
                "pos_control_agent",
                "--bio",
                &format!("contact key: {secret}"),
            ])
            .output()
            .await?;
        assert_eq!(
            out.status.code(),
            Some(4),
            "hgy signup --bio with `{secret}` must exit 4: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"], "LOCAL_POLICY_BLOCKED");
    }
    assert!(
        matches!(probe.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "blocked signup DLP positive controls must send zero HTTP requests"
    );

    Ok(())
}
