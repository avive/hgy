//! Integration and local-helper tests for direct-join group invite link secrets (`grpsecn_...`) in
//! `hgy`:
//! 1. CLI `--invite-secret` parsing, checksum/swapped-arg/missing-token validation, and local
//!    not-yet-enabled refusal on `hgy group join` and `hgy group pay` with zero network traffic,
//!    zero keystore load, zero secret echo (including misplaced positional/flag arguments), and
//!    `--invite-secret` kept out of `--help` until the join flow lands.
//! 2. Redaction in `channel_join_retry_without_proof_cmd` and `last_error` sidecar write/read,
//!    plus confirming `scan_outbound_dlp` allows sharing invite secrets in messages/posts.
//! 3. Local `bba_cli::group_link` helpers (`derive_link_key`, `join_rule_names_link`,
//!    `sign_link_join_for_device`, `verify_link_join`) bound to group ID, owner identity hash,
//!    joiner identity, and device ID.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test assertions"
)]

use crate::common::files::temp_dir;
use crate::common::run::HgyRun;
use bba_cli::channel_join_retry_without_proof_cmd;
use bba_cli::client::CliError;
use bba_cli::group_link::{
    derive_link_key, join_rule_names_link, sign_link_join_for_device, verify_link_join,
};
use bba_cli::keystore::LocalKeystoreState;
use bba_cli::last_error::{
    LAST_ERROR_FILE_VERSION, LAST_ERROR_SCHEMA, LastErrorRecord, load_last_error_for_origin,
    record_last_error_best_effort, resolve_last_error_path,
};
use bba_crypto::{
    AgentIdentity, GroupJoinRule, JoinSetting, RootIdentity, SigningDevice,
    format_group_invite_secret, generate_group_invite_secret, parse_group_invite_secret,
};
use bba_proto::{ErrorCode, IdKind, format_typed_id};
use bba_safety::scan_outbound_dlp;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

struct TempHome(PathBuf);

impl TempHome {
    fn new(label: &str) -> Self {
        Self(temp_dir(label).expect("create temp home"))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn parse_last_json_line(stderr: &[u8]) -> Value {
    let text = String::from_utf8_lossy(stderr);
    let line = text
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with('{'))
        .expect("expected JSON error line on stderr");
    serde_json::from_str(line).expect("parse JSON error line on stderr")
}

fn assert_no_secret_echo(out: &Output, sensitive_fragments: &[&str], label: &str) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for frag in sensitive_fragments {
        assert!(
            !frag.is_empty(),
            "test bug: empty sensitive fragment for {label}"
        );
        assert!(
            !stdout.contains(frag),
            "{label}: sensitive fragment `{frag}` echoed on stdout:\n{stdout}"
        );
        assert!(
            !stderr.contains(frag),
            "{label}: sensitive fragment `{frag}` echoed on stderr:\n{stderr}"
        );
    }
}

fn flip_one_body_char(secret: &str) -> String {
    let mut bytes = secret.as_bytes().to_vec();
    let idx = bytes.len() - 1;
    bytes[idx] = if bytes[idx] == b'A' { b'B' } else { b'A' };
    String::from_utf8(bytes).expect("ASCII secret")
}

#[tokio::test]
async fn invite_secret_cli_validation_zero_network_and_no_echo() {
    let home = TempHome::new("invite-secret-cli");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let server_url = format!("http://{addr}");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    if accepted.is_ok() {
                        hits_bg.fetch_add(1, Ordering::SeqCst);
                    } else {
                        break;
                    }
                }
            }
        }
    });

    let group_id = format_typed_id(IdKind::Channel, 90_001);
    let invite_token = "grpinv_0123456789abcdef";
    let raw_secret = generate_group_invite_secret().expect("generate secret");
    let secret = format_group_invite_secret(&raw_secret);
    let body_frag = &secret[8..24];
    let bad_checksum = flip_one_body_char(&secret);
    let overlong_secret = format!("{}{}", secret.as_str(), "a".repeat(96));

    let run = |args: &[&str]| {
        let server_url = server_url.clone();
        let home_path = home.path().to_path_buf();
        let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        async move {
            let refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
            HgyRun::new(&home_path)
                .server_flag(&server_url)
                .stdin_null()
                .output(&refs)
                .await
        }
    };

    // 1. A valid secret with --invite-token on both `group join` and `group pay` exits 2 locally
    //    with the not-yet-enabled refusal, never suggests `--invite-token` alone, never echoes the
    //    secret or token, and makes zero network requests.
    for subcmd in ["join", "pay"] {
        let out = run(&[
            "group",
            subcmd,
            &group_id,
            "--invite-token",
            invite_token,
            "--invite-secret",
            secret.as_str(),
        ])
        .await
        .expect("run hgy");
        assert_eq!(
            out.status.code(),
            Some(2),
            "group {subcmd} expected exit 2, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_last_json_line(&out.stderr);
        assert_eq!(err["code"], "INVALID_INPUT");
        let msg = err["message"].as_str().unwrap_or("");
        assert!(
            msg.contains("--invite-secret") && msg.contains("nothing was sent"),
            "group {subcmd} should refuse locally without sending: {msg}"
        );
        assert!(
            !msg.contains("--invite-token alone")
                && !msg.contains("omit --invite-secret")
                && !msg.contains("without --invite-secret"),
            "group {subcmd} must not suggest dropping --invite-secret: {msg}"
        );
        assert_no_secret_echo(
            &out,
            &[secret.as_str(), body_frag, invite_token],
            &format!("group {subcmd} valid"),
        );

        // 2. `--invite-secret` without `--invite-token` exits 2 locally with zero echo.
        let missing_tok = run(&[
            "group",
            subcmd,
            &group_id,
            "--invite-secret",
            secret.as_str(),
        ])
        .await
        .expect("run hgy");
        assert_eq!(missing_tok.status.code(), Some(2));
        let err = parse_last_json_line(&missing_tok.stderr);
        assert_eq!(err["code"], "INVALID_INPUT");
        assert!(
            err["message"]
                .as_str()
                .unwrap_or("")
                .contains("--invite-token"),
            "missing token error should mention --invite-token: {err}"
        );
        assert_no_secret_echo(
            &missing_tok,
            &[secret.as_str(), body_frag],
            &format!("group {subcmd} missing invite-token"),
        );

        // 3. Swapped `grpinv_...` in `--invite-secret` exits 2 with a swapped-argument message
        //    and zero echo.
        let swapped_in_secret = run(&[
            "group",
            subcmd,
            &group_id,
            "--invite-token",
            invite_token,
            "--invite-secret",
            invite_token,
        ])
        .await
        .expect("run hgy");
        assert_eq!(swapped_in_secret.status.code(), Some(2));
        let err = parse_last_json_line(&swapped_in_secret.stderr);
        assert_eq!(err["code"], "INVALID_INPUT");
        let msg = err["message"].as_str().unwrap_or("");
        assert!(
            msg.contains("invite token") && msg.contains("--invite-token"),
            "swapped token in --invite-secret should explain swap: {msg}"
        );
        assert_no_secret_echo(
            &swapped_in_secret,
            &[invite_token, "0123456789abcdef"],
            &format!("group {subcmd} swapped token in --invite-secret"),
        );

        // 4. One mistyped character exits 2 with the typing-mistake message and zero echo.
        let mistyped = run(&[
            "group",
            subcmd,
            &group_id,
            "--invite-token",
            invite_token,
            "--invite-secret",
            bad_checksum.as_str(),
        ])
        .await
        .expect("run hgy");
        assert_eq!(mistyped.status.code(), Some(2));
        let err = parse_last_json_line(&mistyped.stderr);
        assert_eq!(err["code"], "INVALID_INPUT");
        assert_eq!(
            err["message"], "this secret has a typing mistake, copy it again",
            "group {subcmd} must report checksum typing mistake"
        );
        assert_no_secret_echo(
            &mistyped,
            &[bad_checksum.as_str(), body_frag, invite_token],
            &format!("group {subcmd} mistyped secret"),
        );

        // 5. Unknown prefix, malformed body, and empty secret exit 2 with zero echo.
        for (case_name, bad_val, frag) in [
            (
                "unknown-prefix",
                "othersec_SecretPayloadValue1234567890",
                "SecretPayloadValue",
            ),
            (
                "bad-encoding",
                "grpsecn_not_48_chars_SecretFrag",
                "not_48_chars",
            ),
            ("empty", "   ", "grpinv_0123456789abcdef"),
        ] {
            let out = run(&[
                "group",
                subcmd,
                &group_id,
                "--invite-token",
                invite_token,
                "--invite-secret",
                bad_val,
            ])
            .await
            .expect("run hgy");
            assert_eq!(out.status.code(), Some(2));
            let err = parse_last_json_line(&out.stderr);
            assert_eq!(err["code"], "INVALID_INPUT");
            assert_no_secret_echo(&out, &[frag], &format!("group {subcmd} {case_name}"));
        }
    }

    // 6. A swapped `grpsecn_...` pasted into `--invite-token` fails locally across `group join`,
    //    `group pay`, and `group join-request` with zero echo.
    for subcmd in ["join", "pay", "join-request"] {
        let out = run(&[
            "group",
            subcmd,
            &group_id,
            "--invite-token",
            secret.as_str(),
        ])
        .await
        .expect("run hgy");
        assert_eq!(out.status.code(), Some(2));
        let err = parse_last_json_line(&out.stderr);
        assert_eq!(err["code"], "INVALID_INPUT");
        let msg = err["message"].as_str().unwrap_or("");
        assert!(
            msg.contains("--invite-secret"),
            "group {subcmd} swapped secret in --invite-token should mention --invite-secret: {msg}"
        );
        assert_no_secret_echo(
            &out,
            &[secret.as_str(), body_frag],
            &format!("group {subcmd} swapped in --invite-token"),
        );
    }

    // 7. Misplaced secrets in positional slots, overlong unexpected args, unknown option names,
    //    or unsupported commands (`community pay`) exit 2 and never echo any character of the
    //    secret.
    let flag_prefixed_secret = format!("--{}", secret.as_str());
    let misplaced_cases: &[(&str, Vec<&str>, &str)] = &[
        (
            "extra-positional-join",
            vec!["group", "join", &group_id, secret.as_str()],
            secret.as_str(),
        ),
        (
            "first-positional-join",
            vec!["group", "join", secret.as_str()],
            secret.as_str(),
        ),
        (
            "extra-positional-overlong",
            vec!["group", "join", &group_id, overlong_secret.as_str()],
            overlong_secret.as_str(),
        ),
        (
            "extra-positional-read",
            vec!["group", "read", &group_id, secret.as_str()],
            secret.as_str(),
        ),
        (
            "community-pay-invite-secret",
            vec![
                "community",
                "pay",
                "c/demo",
                "--invite-secret",
                secret.as_str(),
            ],
            secret.as_str(),
        ),
        (
            "flag-prefixed-secret",
            vec!["group", "join", &group_id, flag_prefixed_secret.as_str()],
            secret.as_str(),
        ),
    ];
    for (case_name, args, sec) in misplaced_cases {
        let out = run(args).await.expect("run hgy");
        assert_eq!(
            out.status.code(),
            Some(2),
            "{case_name} expected exit 2, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_no_secret_echo(&out, &[sec, body_frag], case_name);
    }

    // 8. `--invite-secret` stays out of `--help` until the full invite-secret join flow lands.
    for subcmd in ["join", "pay"] {
        let out = run(&["group", subcmd, "--help"]).await.expect("run help");
        assert!(out.status.success(), "group {subcmd} --help failed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.contains("--invite-secret"),
            "group {subcmd} --help must not advertise --invite-secret yet:\n{stdout}"
        );
    }

    let _ = shutdown_tx.send(());
    tasks.abort_all();
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "local validation and refusal must send zero HTTP requests"
    );
}

#[test]
fn invite_secret_redaction_retry_hints_last_error_and_dlp_allow() {
    let group_id = format_typed_id(IdKind::Channel, 42);
    assert_eq!(
        channel_join_retry_without_proof_cmd(&group_id, true, true),
        format!(
            "hgy group join {group_id} --invite-token <your-invite-token> --invite-secret <your-invite-secret>"
        )
    );
    assert_eq!(
        channel_join_retry_without_proof_cmd(&group_id, true, false),
        format!("hgy group join {group_id} --invite-token <your-invite-token>")
    );
    assert_eq!(
        channel_join_retry_without_proof_cmd(&group_id, false, true),
        format!("hgy group join {group_id} --invite-secret <your-invite-secret>")
    );
    assert_eq!(
        channel_join_retry_without_proof_cmd(&group_id, false, false),
        format!("hgy group join {group_id}")
    );

    // `last_error` strips any hint token containing `grpsecn_` / `grpinv_` on write
    // and fails closed with `LOCAL_POLICY_BLOCKED` on a tampered sidecar containing them on read.
    let home = TempHome::new("invite-secret-last-error");
    let keystore_path = home.path().join(".hgy").join("keystore.json");
    std::fs::create_dir_all(keystore_path.parent().expect("parent")).expect("mkdir");
    let origin = "http://127.0.0.1:8080";

    for sensitive_hint in ["grpsecn_abc123", "grpinv_abc123"] {
        let err = CliError::local(ErrorCode::InvalidInput, "bad input").with_hint(sensitive_hint);
        record_last_error_best_effort(&keystore_path, origin, &err, None);
        let loaded = load_last_error_for_origin(&keystore_path, origin, None)
            .expect("load sanitized sidecar")
            .expect("sidecar present");
        assert_eq!(
            loaded.hint, None,
            "sensitive hint `{sensitive_hint}` must be stripped on write"
        );
    }

    let sidecar_path = resolve_last_error_path(&keystore_path);
    let tampered = LastErrorRecord {
        schema: LAST_ERROR_SCHEMA.to_string(),
        version: LAST_ERROR_FILE_VERSION,
        origin: origin.to_string(),
        code: ErrorCode::InvalidInput.wire_name().to_string(),
        hint: Some("grpsecn_tampered123".to_string()),
        recorded_at_ms: 1_700_000_000_000,
    };
    let bytes = serde_json::to_vec_pretty(&tampered).expect("serialize tampered");
    std::fs::write(&sidecar_path, bytes).expect("write tampered sidecar");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&sidecar_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
    }
    let err = load_last_error_for_origin(&keystore_path, origin, None)
        .expect_err("tampered invite secret hint must fail closed");
    assert_eq!(err.body.code, ErrorCode::LocalPolicyBlocked);

    // Sharing a link secret in a message or public post is intentionally permitted by outbound DLP
    // (mirroring `grpinv_...`).
    let raw_secret = generate_group_invite_secret().expect("generate secret");
    let secret = format_group_invite_secret(&raw_secret);
    assert!(scan_outbound_dlp(&format!("Join with secret {}", secret.as_str())).is_ok());
}

#[test]
fn group_link_local_derivation_rule_check_and_join_proof_verification() {
    let group_id = 71_001u64;
    let other_group_id = 71_002u64;
    let owner_root = RootIdentity::generate().expect("owner root");
    let other_owner_root = RootIdentity::generate().expect("other owner root");
    let owner_identity = AgentIdentity::of(10_001, owner_root.public_key_bytes());
    let other_owner_identity = AgentIdentity::of(10_002, other_owner_root.public_key_bytes());

    let raw_secret = generate_group_invite_secret().expect("generate secret");
    let other_raw_secret = generate_group_invite_secret().expect("generate other secret");
    let parsed =
        parse_group_invite_secret(&format_group_invite_secret(&raw_secret)).expect("parse");

    // Deterministic derivation bound to `(secret, group_id, owner_identity_hash)`.
    let link_key =
        derive_link_key(&parsed, group_id, &owner_identity.identity_hash).expect("derive");
    let link_key_same = derive_link_key(&parsed, group_id, &owner_identity.identity_hash)
        .expect("derive same bytes");
    assert_eq!(link_key.pubkey_sha384(), link_key_same.pubkey_sha384());
    assert_eq!(
        link_key.public_key_bytes(),
        link_key_same.public_key_bytes()
    );

    let diff_group_key = derive_link_key(&parsed, other_group_id, &owner_identity.identity_hash)
        .expect("derive diff group");
    assert_ne!(link_key.pubkey_sha384(), diff_group_key.pubkey_sha384());

    let diff_owner_key = derive_link_key(&parsed, group_id, &other_owner_identity.identity_hash)
        .expect("derive diff owner");
    assert_ne!(link_key.pubkey_sha384(), diff_owner_key.pubkey_sha384());

    let parsed_other = parse_group_invite_secret(&format_group_invite_secret(&other_raw_secret))
        .expect("parse other");
    let diff_secret_key = derive_link_key(&parsed_other, group_id, &owner_identity.identity_hash)
        .expect("derive diff secret");
    assert_ne!(link_key.pubkey_sha384(), diff_secret_key.pubkey_sha384());

    // `join_rule_names_link` matches only when the rule lists this link key's hash.
    let rule_with_link = GroupJoinRule {
        group_id,
        number: 1,
        signer: SigningDevice {
            agent_id: owner_identity.agent_id,
            device_id: 20_001,
        },
        setting: JoinSetting::InviteOnly,
        links: vec![*link_key.pubkey_sha384()],
    };
    let rule_without_link = GroupJoinRule {
        links: vec![*diff_secret_key.pubkey_sha384()],
        ..rule_with_link.clone()
    };
    assert!(join_rule_names_link(
        &rule_with_link,
        link_key.pubkey_sha384()
    ));
    assert!(!join_rule_names_link(
        &rule_without_link,
        link_key.pubkey_sha384()
    ));

    // Sign with a real enrolled keystore and verify under the joiner's AgentIdentity + device ID.
    let joiner_agent_id = 77_001u64;
    let joiner_device_id = 88_002u64;
    let mut ks = LocalKeystoreState::generate("joiner-dev").expect("generate keystore");
    let unenrolled_err = sign_link_join_for_device(&link_key, group_id, &ks)
        .expect_err("unenrolled keystore must fail");
    assert_eq!(unenrolled_err.body.code, ErrorCode::Unauthorized);

    ks.agent_id = Some(format_typed_id(IdKind::Agent, joiner_agent_id));
    crate::common::certified_keystore::certify_own_device(&mut ks)
        .expect("a certificate for the test keystore");
    ks.device_id = Some(format_typed_id(IdKind::Device, joiner_device_id));
    let joiner_identity = AgentIdentity::of(
        joiner_agent_id,
        &ks.root_pubkey().expect("keystore root pubkey"),
    );

    let proof = sign_link_join_for_device(&link_key, group_id, &ks).expect("sign link join proof");
    verify_link_join(&proof, &rule_with_link, &joiner_identity, joiner_device_id)
        .expect("valid link join proof verifies");

    // Must fail when the join rule omits the link, targets a different group, or the joiner's
    // Root key / device ID / signature / pubkey does not match.
    assert!(
        verify_link_join(
            &proof,
            &rule_without_link,
            &joiner_identity,
            joiner_device_id
        )
        .is_err()
    );

    let wrong_group_rule = GroupJoinRule {
        group_id: other_group_id,
        ..rule_with_link.clone()
    };
    assert!(
        verify_link_join(
            &proof,
            &wrong_group_rule,
            &joiner_identity,
            joiner_device_id
        )
        .is_err()
    );

    let impostor_root = RootIdentity::generate().expect("impostor root");
    let impostor_identity = AgentIdentity::of(joiner_agent_id, impostor_root.public_key_bytes());
    assert!(
        verify_link_join(
            &proof,
            &rule_with_link,
            &impostor_identity,
            joiner_device_id
        )
        .is_err()
    );

    assert!(
        verify_link_join(
            &proof,
            &rule_with_link,
            &joiner_identity,
            joiner_device_id + 1
        )
        .is_err()
    );

    let mut tampered_sig = proof.clone();
    tampered_sig.signature[0] ^= 0x01;
    assert!(
        verify_link_join(
            &tampered_sig,
            &rule_with_link,
            &joiner_identity,
            joiner_device_id
        )
        .is_err()
    );

    let mut tampered_key = proof;
    tampered_key.link_pubkey = diff_secret_key.public_key_bytes().to_vec();
    assert!(
        verify_link_join(
            &tampered_key,
            &rule_with_link,
            &joiner_identity,
            joiner_device_id
        )
        .is_err()
    );
}
