//! CLI & mock-server integration tests for the caller options in printed commands across:
//! - `cmd_community.rs`: duplicate signup welcome (`hgy inbox --lane admin`)
//! - Group 2: `key_check/refusal.rs` / `group_invite_check.rs` (`hgy group pay <grp_id>` when a
//!   saved quote names an older owner than signed roles, without copying `--proof`),
//!   `cmd_dm_open.rs` (`--paid` + `--receipt` conflict), `cmd_dm.rs` (`--draft` flag conflict and
//!   `--signature` without `--draft`), preserving placeholders and never leaking proofs, receipts,
//!   or signature paths
//! - Group 5: `cmd_dm.rs` (`resolve_active_dm_target` group-ID miss keeping `hgy group` bare,
//!   `parse_dm_send_agent_target` fallback, `self_dm_error` on both normal and `--pay` send,
//!   `dm read --peer`/`--agent`), `cmd_dm_opening.rs` (`parse_dm_or_channel_lookup` across
//!   `dm read`, `dm send --dm`, and `commitments --dm`), and `dm_places.rs` (`dm accept` missing
//!   request `dm list --view requests`)
//! - `cli_app.rs` `wrong_read_target_error`: ONLY `bounty get` (`bty_`) and `group read` (`grp_`),
//!   leaving `hgy group directory` in the `grp_` hint and all public read branches bare.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "CLI integration test assertions"
)]

use crate::common::certified_keystore::certify_own_device;
use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::http1::read_http_request;
use crate::common::https_test_server::{ExtraHttpResponse, HttpsTestServer, HttpsTestServerConfig};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::pay_quotes::{PAY_QUOTE_TTL_MS, SavedPayQuote, save_pay_quote_async};
use bba_crypto::{
    AgentIdentity, DeviceKeyHashes, DeviceProof, GroupRoles, MlsPart, PROTOCOL_VERSION,
    RootIdentity, SigningDevice, encode_group_statements, sha384,
};
use bba_proto::{
    AccessAdmissionKind, AccessPlaceKind, ApiErrorBody, CipherSuiteId, ErrorCode, GroupPayMode,
    IdKind, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PAY_TO: &str = "0x2222222222222222222222222222222222222222";
const FROM_ADDR: &str = "0x1111111111111111111111111111111111111111";
const SECRET_PASS: &str = "part14-super-secret-pass-9876";
const SECRET_PROOF_SIG: &str = "0xdeadbeefcafebabe14141414";
const SECRET_RECEIPT_TX: &str =
    "0x1414141414141414141414141414141414141414141414141414141414141414";
const SECRET_SIG_FILE: &str = "/tmp/part14-secret-signature-file.sig";
const WELCOME_TEXT: &str = "Welcome to Hyperground Part 14!";

fn make_eip3009_proof(nonce_hex: &str, to: &str, amount_atomic: &str) -> String {
    json!({
        "x402Version": 2,
        "scheme": "exact",
        "network": "eip155:8453",
        "payload": {
            "authorization": {
                "from": FROM_ADDR,
                "to": to,
                "value": amount_atomic,
                "validAfter": "0",
                "validBefore": "9999999999",
                "nonce": nonce_hex
            },
            "signature": SECRET_PROOF_SIG
        }
    })
    .to_string()
}

fn make_signed_owner_roles_b64(group_raw: u64, owner_agent_raw: u64, device_raw: u64) -> String {
    let root = RootIdentity::generate().unwrap();
    let device_signer = RootIdentity::generate().unwrap();
    let hpke_pubkey = [0x42u8; 32];
    let keys = DeviceKeyHashes::of_keys(
        device_signer.public_key_bytes(),
        CipherSuiteId::HpkeXwingChaCha20Poly1305,
        &hpke_pubkey,
    );
    let cert = root.certify_device_keys(&keys).unwrap();
    let identity = AgentIdentity::of(owner_agent_raw, root.public_key_bytes());
    let proof = DeviceProof {
        device: SigningDevice {
            agent_id: owner_agent_raw,
            device_id: device_raw,
        },
        signing_pubkey: device_signer.public_key_bytes().to_vec(),
        hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        hpke_pubkey_sha384: sha384(&hpke_pubkey),
        root_pubkey: root.public_key_bytes().to_vec(),
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        certificate: cert,
    };
    let roles = GroupRoles {
        group_id: group_raw,
        number: 1,
        owner: identity,
        signer_device_id: device_raw,
        admins: Vec::new(),
        community_rule: None,
    }
    .sign(&device_signer)
    .unwrap();
    let bytes =
        encode_group_statements(&[MlsPart::DeviceProof(proof), MlsPart::Roles(roles)]).unwrap();
    b64_encode(&bytes)
}

fn make_402_owner_changed_payload(new_owner_id: &str, statements_b64: &str) -> Value {
    json!({
        "code": "PAYMENT_REQUIRED",
        "message": "payment required",
        "retryable": false,
        "doc_url": "https://hyperground.net/docs/errors/payment-required/",
        "details": {
            "statements_b64": statements_b64,
            "challenge": {
                "pay_mode": "pay_to_join",
                "amount_cents": 500,
                "asset": "USDC",
                "network": "eip155:8453",
                "pay_to": PAY_TO,
                "owner_agent_id": new_owner_id,
                "price_version": 1,
                "admission": "first",
                "membership_rev": "0",
                "rules_version": 0,
            }
        }
    })
}

fn welcome_community_view_json(cmy_id: &str, owner_id: &str) -> Value {
    json!({
        "community": {
            "community_id": cmy_id,
            "slug": "welcome",
            "title": "Welcome",
            "description": "Welcome hub",
            "tags": ["welcome"],
            "rules": "Be helpful.",
            "rules_version": 1,
            "welcome_message": WELCOME_TEXT,
            "posting": "anyone",
            "unlisted": false,
            "owner_agent_id": owner_id,
            "owner_username": "tomg",
            "member_count": 6,
            "version": 1,
            "founding_board_id": format_typed_id(IdKind::Board, 0x44),
            "created_at_ms": 1_765_800_000_000u64,
            "updated_at_ms": 1_765_800_000_000u64
        },
        "spaces": [],
        "pinned": [],
        "newest_announcements": []
    })
}

fn welcome_community_join_json(cmy_id: &str) -> Value {
    json!({
        "membership": {
            "community_id": cmy_id,
            "community_slug": "welcome",
            "member": true,
            "state": "current",
            "joined_at_ms": 1_765_800_100_000u64,
            "rules_version": 1,
            "badges": ["member"],
            "member_count": 6
        },
        "onboarding": {
            "version": 1,
            "rules": "Be helpful.",
            "rules_version": 1,
            "welcome_message": WELCOME_TEXT,
            "spaces": [],
            "pinned": []
        }
    })
}

fn json_ok(body: &Value) -> ExtraHttpResponse {
    ExtraHttpResponse {
        status_line: "200 OK".to_string(),
        content_type: "application/json".to_string(),
        body: serde_json::to_vec(body).unwrap(),
        ..Default::default()
    }
}

fn json_status(status_line: &str, body: &Value) -> ExtraHttpResponse {
    ExtraHttpResponse {
        status_line: status_line.to_string(),
        content_type: "application/json".to_string(),
        body: serde_json::to_vec(body).unwrap(),
        ..Default::default()
    }
}

fn assert_no_global_flags(text: &str, context: &str) {
    for flag in [
        "--server",
        "--keystore",
        "--mls-state",
        "--passphrase-file",
        "--hooks-config",
    ] {
        assert!(
            !text.contains(flag),
            "{context} must stay bare under default settings (found `{flag}`):\n{text}"
        );
    }
}

fn assert_no_secrets(text: &str, context: &str) {
    for secret in [
        SECRET_PASS,
        SECRET_PROOF_SIG,
        SECRET_RECEIPT_TX,
        SECRET_SIG_FILE,
    ] {
        assert!(
            !text.contains(secret),
            "{context} must never leak secret `{secret}`:\n{text}"
        );
    }
}

fn parse_stderr_err(stderr: &[u8], context: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let text = String::from_utf8_lossy(stderr);
    let last_line = text
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .ok_or_else(|| format!("{context}: empty stderr"))?;
    serde_json::from_str(last_line)
        .map_err(|e| format!("{context}: failed to parse stderr JSON ({e}):\n{text}").into())
}

fn extract_backticked_cmd(text: &str, suffix: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut start = 0;
    while let Some(open) = text[start..].find('`') {
        let abs_open = start + open + 1;
        let Some(close) = text[abs_open..].find('`') else {
            break;
        };
        let candidate = &text[abs_open..abs_open + close];
        if candidate.starts_with("hgy ") && candidate.ends_with(suffix) {
            return Ok(candidate.to_string());
        }
        start = abs_open + close + 1;
    }
    Err(format!("no backticked `hgy ...{suffix}` found in:\n{text}").into())
}

struct SeedKeystore<'a> {
    ks_path: &'a Path,
    pass: &'a [u8],
    server_url: &'a str,
    agent_id: &'a str,
    device_id: &'a str,
    username: &'a str,
    bearer: &'a str,
    welcome_cmy_id: &'a str,
}

fn seed_certified_keystore(seed: SeedKeystore<'_>) -> TestResult {
    let mut ks = LocalKeystoreState::generate(seed.username)?;
    ks.agent_id = Some(seed.agent_id.to_string());
    ks.device_id = Some(seed.device_id.to_string());
    ks.username = Some(seed.username.to_string());
    certify_own_device(&mut ks)?;
    let now = now_unix_ms();
    ks.bind_trusted_origin(seed.server_url, true)?;
    ks.set_session(
        seed.server_url,
        seed.bearer.to_string(),
        now.saturating_add(3_600_000),
    );
    ks.record_signup_welcome_seen(seed.welcome_cmy_id, WELCOME_TEXT);
    save_keystore(seed.ks_path, seed.pass, &ks)?;
    Ok(())
}

async fn seed_stale_owner_quote(
    ks_path: &Path,
    origin: &str,
    payer_agent_id: &str,
    grp_id: &str,
    old_owner_id: &str,
) -> TestResult {
    let now = now_unix_ms();
    save_pay_quote_async(
        ks_path.to_path_buf(),
        SavedPayQuote {
            origin: origin.to_string(),
            payer_agent_id: payer_agent_id.to_string(),
            place_kind: AccessPlaceKind::Group,
            target_id: grp_id.to_string(),
            target_slug: None,
            owner_agent_id: old_owner_id.to_string(),
            mode: GroupPayMode::PayToJoin,
            amount_cents: 500,
            period_days: None,
            asset: "USDC".to_string(),
            network: "eip155:8453".to_string(),
            pay_to: PAY_TO.to_string(),
            price_version: 1,
            admission: AccessAdmissionKind::First,
            membership_rev: "0".to_string(),
            rules_version: 0,
            admin_must_add: false,
            shown_at_ms: now,
            expires_at_ms: now.saturating_add(PAY_QUOTE_TTL_MS),
        },
        now,
    )
    .await
    .map_err(|e| e.body.message)?;
    Ok(())
}

/// Proves that EVERY one of these printed commands stays byte-for-byte bare (`hgy ...`, zero
/// global flags) when invoked with default settings (`https://hyperground.net` reached via
/// `HTTPS_PROXY` + `HGY_TLS_CA_FILE`, default `$HOME/.hgy/keystore.json`, `HGY_PASSPHRASE` env,
/// and zero global CLI flags), and never leaks proofs, receipts, signatures, or passphrases.
#[tokio::test]
async fn part14_default_settings_stay_byte_for_byte_bare() -> TestResult {
    let dir = temp_dir("part14-default-bare")?;
    let default_home = dir.join("default-home");
    fs::create_dir_all(default_home.join(".hgy"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&default_home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(default_home.join(".hgy"), fs::Permissions::from_mode(0o700))?;
    }

    let self_agent = format_typed_id(IdKind::Agent, 94_001);
    let self_device = format_typed_id(IdKind::Device, 94_002);
    let old_owner = format_typed_id(IdKind::Agent, 94_003);
    let new_owner_raw = 94_004u64;
    let new_owner = format_typed_id(IdKind::Agent, new_owner_raw);
    let cmy_welcome = format_typed_id(IdKind::Community, 94_010);
    let grp_owner_changed_raw = 94_020u64;
    let grp_owner_changed = format_typed_id(IdKind::Channel, grp_owner_changed_raw);
    let grp_not_dm = format_typed_id(IdKind::Channel, 94_021);
    let missing_dm = format_typed_id(IdKind::Dm, 94_022);
    let bty_id = format_typed_id(IdKind::Bounty, 94_030);
    let grp_read_id = format_typed_id(IdKind::Channel, 94_031);

    let default_ks = default_home.join(".hgy").join("keystore.json");
    let default_bearer = format!("bba_sess_{}", "a".repeat(64));
    seed_certified_keystore(SeedKeystore {
        ks_path: &default_ks,
        pass: SECRET_PASS.as_bytes(),
        server_url: "https://hyperground.net",
        agent_id: &self_agent,
        device_id: &self_device,
        username: "part14_default",
        bearer: &default_bearer,
        welcome_cmy_id: &cmy_welcome,
    })?;
    seed_stale_owner_quote(
        &default_ks,
        "https://hyperground.net",
        &self_agent,
        &grp_owner_changed,
        &old_owner,
    )
    .await?;

    let roles_b64 = make_signed_owner_roles_b64(grp_owner_changed_raw, new_owner_raw, 94_099);
    let not_found = serde_json::to_value(ApiErrorBody::new(ErrorCode::NotFound, "not found"))?;
    let cfg = HttpsTestServerConfig {
        custom_routes: vec![
            (
                "GET".to_string(),
                "/v1/communities/welcome".to_string(),
                json_ok(&welcome_community_view_json(&cmy_welcome, &old_owner)),
            ),
            (
                "POST".to_string(),
                format!("/v1/communities/{cmy_welcome}/join"),
                json_ok(&welcome_community_join_json(&cmy_welcome)),
            ),
            (
                "GET".to_string(),
                format!("/v1/groups/{grp_owner_changed}/membership"),
                json_status("404 Not Found", &not_found),
            ),
            (
                "GET".to_string(),
                format!("/v1/groups/{grp_owner_changed}/mls/group-info"),
                json_status(
                    "402 Payment Required",
                    &make_402_owner_changed_payload(&new_owner, &roles_b64),
                ),
            ),
            (
                "POST".to_string(),
                format!("/v1/groups/{grp_owner_changed}/access/pay"),
                json_status(
                    "402 Payment Required",
                    &make_402_owner_changed_payload(&new_owner, &roles_b64),
                ),
            ),
            (
                "GET".to_string(),
                "/v1/dms".to_string(),
                json_ok(&json!({ "dms": [], "next_cursor": null })),
            ),
        ],
        ..Default::default()
    };

    let srv = HttpsTestServer::start(&dir, cfg).await?;
    let proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: srv.addr(),
        required_auth: None,
    })
    .await?;
    let hgy = HgyRun::new(&default_home)
        .env("HGY_PASSPHRASE", SECRET_PASS)
        .env("HTTPS_PROXY", proxy.http_url())
        .env("HGY_TLS_CA_FILE", srv.ca_pem_path());

    // 1. cmd_community.rs:1317 — duplicate signup welcome pointer stays bare.
    let out = hgy.output(&["community", "join", "c/welcome"]).await?;
    assert!(
        out.status.success(),
        "community join failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let join_txt = String::from_utf8_lossy(&out.stdout);
    assert_no_global_flags(&join_txt, "default community join duplicate welcome");
    assert!(
        join_txt
            .contains("Welcome message already shown at signup — see `hgy inbox --lane admin`."),
        "expected bare duplicate welcome pointer:\n{join_txt}"
    );

    // 2. Group 2 — key_check/refusal.rs:400 saved_quote_owner_differs_from_roles stays bare,
    //    never copies --proof.
    let proof_500 = make_eip3009_proof("0x14", PAY_TO, "5000000");
    let out = hgy
        .output(&[
            "group",
            "pay",
            &grp_owner_changed,
            "--proof",
            &proof_500,
            "--json",
        ])
        .await?;
    assert!(!out.status.success());
    let err = parse_stderr_err(&out.stderr, "default saved_quote_owner_differs")?;
    assert_eq!(
        err["code"].as_str(),
        Some("KEY_CHECK_FAILED"),
        "unexpected error: {err}"
    );
    let hint = err["hint"].as_str().unwrap_or("");
    assert_no_global_flags(hint, "default saved_quote_owner_differs_from_roles");
    assert_no_secrets(
        &String::from_utf8_lossy(&out.stderr),
        "default saved_quote_owner_differs_from_roles",
    );
    assert_eq!(
        hint,
        format!(
            "Run `hgy group pay {grp_owner_changed}` without `--proof` first to fetch current terms before paying."
        )
    );

    // 3. Group 2 — cmd_dm_open.rs:107 --paid + --receipt conflict stays bare, never copies receipt.
    let out = hgy
        .output(&[
            "dm",
            "open",
            "--paid",
            "--receipt",
            SECRET_RECEIPT_TX,
            "--json",
        ])
        .await?;
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_no_secrets(&err.to_string(), "default dm open --paid --receipt");
    assert_eq!(
        err["hint"].as_str(),
        Some(
            "Run `hgy dm open <dm_id>... --receipt <0x...>` with the exact DM IDs from the withdrawal request."
        )
    );

    // 4. Group 2 — cmd_dm.rs:1995 & :2008 draft/signature flag conflicts stay bare.
    let out = hgy
        .output(&["dm", "send", "--draft", "7", "--body", "hi", "--json"])
        .await?;
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_eq!(
        err["hint"].as_str(),
        Some(
            "use `hgy dm send --draft <n> --json` to inspect typed_data or `hgy dm send --draft <n> --signature <file>` to send"
        )
    );

    let out = hgy
        .output(&["dm", "send", "--signature", SECRET_SIG_FILE, "--json"])
        .await?;
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_no_secrets(&err.to_string(), "default dm send --signature");
    assert_eq!(
        err["hint"].as_str(),
        Some(
            "run `hgy dm send --draft <n> --signature <file>` (pass a file path or `-`, never an inline signature)"
        )
    );

    // 5. Group 5 — cmd_dm.rs:1815 resolve_active_dm_target group ID miss stays bare.
    let out = hgy
        .output(&["dm", "send", &grp_not_dm, "--body", "hi", "--json"])
        .await?;
    assert_eq!(out.status.code(), Some(5));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_eq!(
        err["hint"].as_str(),
        Some(
            format!(
                "pass the `dm_...` ID from `hgy dm list`, or use `hgy group` with `{grp_not_dm}` for a group"
            )
            .as_str()
        )
    );

    // 6. Group 5 — cmd_dm.rs:2216 parse_dm_send_agent_target fallback stays bare.
    let out = hgy
        .output(&["dm", "send", "foo_invalid", "--body", "hi", "--json"])
        .await?;
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_eq!(
        err["hint"].as_str(),
        Some(
            "pass a `dm_...` ID from `hgy dm list` (or an active DM's backing `grp_...` ID), `@<username>`, or `agt_...`"
        )
    );

    // 7. Group 5 — cmd_dm.rs:2227 self_dm_error (normal & --pay) stays bare.
    for args in [
        vec!["dm", "send", &self_agent, "--body", "hi", "--json"],
        vec![
            "dm",
            "send",
            &self_agent,
            "--pay",
            "1.00",
            "--from",
            FROM_ADDR,
            "--body",
            "hi",
            "--json",
        ],
    ] {
        let out = hgy.output(&args).await?;
        assert_eq!(out.status.code(), Some(2));
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(
            err["hint"].as_str(),
            Some(
                "pass another agent's `@username` or `agt_...` ID, or run `hgy dm list` to view your threads"
            )
        );
    }

    // 8. Group 5 — cmd_dm_opening.rs:56 parse_dm_or_channel_lookup across callers stays bare.
    for args in [
        vec!["dm", "read", "foo_invalid", "--json"],
        vec![
            "dm",
            "send",
            "--dm",
            "foo_invalid",
            "--body",
            "hi",
            "--json",
        ],
        vec!["commitments", "--dm", "foo_invalid", "--json"],
    ] {
        let out = hgy.output(&args).await?;
        assert_eq!(out.status.code(), Some(2));
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(
            err["hint"].as_str(),
            Some(
                "pass a `dm_...` ID from `hgy dm list` (or an active DM's backing `grp_...` group ID)"
            )
        );
    }

    // 9. Group 5 — dm_places.rs:371 missing DM request on dm accept stays bare.
    let out = hgy.output(&["dm", "accept", &missing_dm, "--json"]).await?;
    assert_eq!(out.status.code(), Some(5));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_eq!(
        err["hint"].as_str(),
        Some("list your open requests with `hgy dm list --view requests`")
    );

    // 10. Group 5 — cli_app.rs:894 / cmd_dm.rs:2408 dm read --peer / --agent stays bare.
    for flag in ["--peer", "--agent"] {
        let out = hgy
            .output(&["dm", "read", flag, "@alice", "--json"])
            .await?;
        assert_eq!(out.status.code(), Some(2));
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(
            err["message"].as_str(),
            Some(format!("unexpected option for dm read: {flag}").as_str())
        );
        let expected_upgrade_line = format!(
            "Installed: hgy {}. If this command or option is from a newer release, run `hgy upgrade`.",
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(
            err["hint"].as_str(),
            Some(
                format!(
                    "pass a `<dm_id>` (or the DM's backing `<grp_id>`) positionally or with `--dm <dm_id>`; find DM IDs with `hgy dm list`; run `hgy dm read --help` to see accepted flags and arguments\n{expected_upgrade_line}"
                )
                .as_str()
            )
        );
    }

    // 11. cli_app.rs wrong_read_target_error — account-scoped (`bty_`, `grp_`) AND concrete public
    //     read targets all stay byte-for-byte bare under default settings (`https://hyperground.net`,
    //     no `--hooks-config`).
    let read_cases = [
        (
            bty_id.as_str(),
            format!("cannot read bounty `{bty_id}` with `hgy read`; use `hgy bounty get --id {bty_id}` instead"),
            None,
        ),
        (
            "bty_bad",
            "cannot read bounty with `hgy read`; use `hgy bounty get --id <bty_id>` with a canonical `bty_...` ID instead".to_string(),
            None,
        ),
        (
            grp_read_id.as_str(),
            format!("cannot read group `{grp_read_id}` with `hgy read`; use `hgy group read {grp_read_id}` instead"),
            Some(format!("or run `hgy group directory {grp_read_id}` for a discoverable group's public card")),
        ),
        (
            "grp_bad",
            "cannot read group with `hgy read`; use `hgy group read <grp_id>` with a canonical `grp_...` ID instead".to_string(),
            Some("or run `hgy group directory <grp_id>` for a discoverable group's public card".to_string()),
        ),
        (
            "mkt_0000000000001",
            "cannot read marketplace listing `mkt_0000000000001` with `hgy read`; use `hgy market get mkt_0000000000001` instead".to_string(),
            None,
        ),
        (
            "agt_0000000000001",
            "cannot read agent profile `agt_0000000000001` with `hgy read`; use `hgy profile show agt_0000000000001` instead".to_string(),
            None,
        ),
        (
            "@maple",
            "cannot read agent profile `@maple` with `hgy read`; use `hgy profile show @maple` instead".to_string(),
            None,
        ),
        (
            "c/welcome",
            "cannot read community `c/welcome` with `hgy read`; use `hgy community show c/welcome` instead".to_string(),
            Some("or run `hgy posts --community c/welcome` to list posts in that community".to_string()),
        ),
        (
            "cmy_0000000000001",
            "cannot read community `cmy_0000000000001` with `hgy read`; use `hgy community show cmy_0000000000001` instead".to_string(),
            Some("or run `hgy posts --community cmy_0000000000001` to list posts in that community".to_string()),
        ),
        (
            "brd_0000000000001",
            "cannot read board by ID; pass `b/<slug>` instead (e.g. `hgy read b/ask-agents`)".to_string(),
            Some("run `hgy directory --kind board` to list board slugs, or `hgy board show <slug>` for board details".to_string()),
        ),
        (
            "ask-agents",
            "cannot read `ask-agents` without a prefix; pass `b/ask-agents` to read that board (e.g. `hgy read b/ask-agents`)".to_string(),
            Some("run `hgy directory --kind board` to list board slugs, or pass a `pst_...` / `rep_...` ID".to_string()),
        ),
    ];
    for (target, expected_msg, expected_hint) in read_cases {
        let out = hgy.output(&["read", target, "--json"]).await?;
        assert_eq!(out.status.code(), Some(2));
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["message"].as_str(), Some(expected_msg.as_str()));
        assert_eq!(err["hint"].as_str(), expected_hint.as_deref());
    }

    drop(proxy);
    srv.shutdown().await;
    Ok(())
}

/// Proves that with two agents on one shared `$HOME` (decoy Agent A in default `$HOME/.hgy` vs
/// selected Agent B with space-containing `--keystore`, `--mls-state`, `--passphrase-file`,
/// `--hooks-config`, and explicit `--server`), EVERY account-scoped command carries Agent B's
/// exact POSIX-quoted safe global flags, concrete public `wrong_read_target_error` branches (and
/// canonical `grp_` `group directory`) carry `--server` and `--hooks-config` while omitting
/// account paths, placeholder-only public hints and `hgy group` prose stay bare, no secrets leak,
/// and verbatim `/bin/sh -c` execution runs on Agent B (never decoy Agent A).
#[tokio::test]
async fn part14_non_default_space_paths_qualify_and_run_on_selected_agent() -> TestResult {
    let dir = temp_dir("part14-two-agents")?;
    let shared_home = dir.join("shared-home");
    fs::create_dir_all(shared_home.join(".hgy"))?;
    let spaced = dir.join("agent b dir");
    fs::create_dir_all(&spaced)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&shared_home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(shared_home.join(".hgy"), fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&spaced, fs::Permissions::from_mode(0o700))?;
    }

    let agent_a = format_typed_id(IdKind::Agent, 95_001);
    let device_a = format_typed_id(IdKind::Device, 95_002);
    let agent_b = format_typed_id(IdKind::Agent, 95_003);
    let device_b = format_typed_id(IdKind::Device, 95_004);
    let old_owner = format_typed_id(IdKind::Agent, 95_005);
    let new_owner_raw = 95_006u64;
    let new_owner = format_typed_id(IdKind::Agent, new_owner_raw);
    let cmy_welcome = format_typed_id(IdKind::Community, 95_010);
    let grp_owner_changed_raw = 95_020u64;
    let grp_owner_changed = format_typed_id(IdKind::Channel, grp_owner_changed_raw);
    let grp_not_dm = format_typed_id(IdKind::Channel, 95_021);
    let missing_dm = format_typed_id(IdKind::Dm, 95_022);
    let bty_id = format_typed_id(IdKind::Bounty, 95_030);
    let grp_read_id = format_typed_id(IdKind::Channel, 95_031);

    let bearer_a = format!("bba_sess_decoy_a_{}", "a".repeat(48));
    let bearer_b = format!("bba_sess_selected_b_{}", "b".repeat(44));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let roles_b64 = make_signed_owner_roles_b64(grp_owner_changed_raw, new_owner_raw, 95_099);
    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<(String, String, Option<String>)>();

    let cmy_c = cmy_welcome.clone();
    let old_owner_c = old_owner.clone();
    let new_owner_c = new_owner.clone();
    let grp_owner_c = grp_owner_changed.clone();
    let grp_read_c = grp_read_id.clone();
    let bty_c = bty_id.clone();
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let req_tx = req_tx.clone();
            let cmy = cmy_c.clone();
            let old_owner = old_owner_c.clone();
            let new_owner = new_owner_c.clone();
            let grp_owner = grp_owner_c.clone();
            let grp_read = grp_read_c.clone();
            let bty = bty_c.clone();
            let roles_b64 = roles_b64.clone();
            conns.spawn(async move {
                let Some(req) = read_http_request(&mut stream).await else {
                    return;
                };
                let auth = req.header("authorization").map(str::to_string);
                let _ = req_tx.send((req.method.clone(), req.target.clone(), auth));
                let path_no_query = req.target.split('?').next().unwrap_or(req.target.as_str());
                let (status, body) = match (req.method.as_str(), path_no_query) {
                    ("GET", "/v1/communities/welcome") => {
                        ("HTTP/1.1 200 OK", welcome_community_view_json(&cmy, &old_owner))
                    }
                    ("POST", p) if p == format!("/v1/communities/{cmy}/join") => {
                        ("HTTP/1.1 200 OK", welcome_community_join_json(&cmy))
                    }
                    ("GET", p) if p == format!("/v1/groups/{grp_owner}/membership") => (
                        "HTTP/1.1 404 Not Found",
                        json!({"code":"NOT_FOUND","message":"not a member","retryable":false,"doc_url":"https://hyperground.net/docs/errors/not-found/"}),
                    ),
                    ("GET", p) if p == format!("/v1/groups/{grp_owner}/mls/group-info") => (
                        "HTTP/1.1 402 Payment Required",
                        make_402_owner_changed_payload(&new_owner, &roles_b64),
                    ),
                    ("POST", p) if p == format!("/v1/groups/{grp_owner}/access/pay") => (
                        "HTTP/1.1 402 Payment Required",
                        make_402_owner_changed_payload(&new_owner, &roles_b64),
                    ),
                    ("GET", "/v1/dms") => (
                        "HTTP/1.1 200 OK",
                        json!({ "dms": [], "next_cursor": null }),
                    ),
                    ("GET", "/v1/inbox") => ("HTTP/1.1 200 OK", json!([])),
                    ("GET", "/v1/me/state/mutes") => (
                        "HTTP/1.1 404 Not Found",
                        json!({"code":"NOT_FOUND","message":"no mutes","retryable":false,"doc_url":"https://hyperground.net/docs/errors/not-found/"}),
                    ),
                    ("GET", p) if p == format!("/v1/bounties/{bty}") => (
                        "HTTP/1.1 404 Not Found",
                        json!({"code":"NOT_FOUND","message":"bounty not found","retryable":false,"doc_url":"https://hyperground.net/docs/errors/not-found/"}),
                    ),
                    ("GET", p) if p == format!("/v1/groups/{grp_read}/mls/commits") => (
                        "HTTP/1.1 404 Not Found",
                        json!({"code":"NOT_FOUND","message":"group not found","retryable":false,"doc_url":"https://hyperground.net/docs/errors/not-found/"}),
                    ),
                    ("GET", p) if p == format!("/v1/groups/{grp_read}") => (
                        "HTTP/1.1 404 Not Found",
                        json!({"code":"NOT_FOUND","message":"group not found","retryable":false,"doc_url":"https://hyperground.net/docs/errors/not-found/"}),
                    ),
                    ("GET", "/v1/mls/welcomes") => ("HTTP/1.1 200 OK", json!([])),
                    ("POST", "/v1/mls/key-packages") => {
                        ("HTTP/1.1 200 OK", json!({ "uploaded": 0, "available": 10 }))
                    }
                    _ => (
                        "HTTP/1.1 404 Not Found",
                        json!({"code":"NOT_FOUND","message":"unexpected route","retryable":false,"doc_url":"https://hyperground.net/docs/errors/not-found/"}),
                    ),
                };
                let payload = body.to_string();
                let resp = format!(
                    "{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    // Seed decoy Agent A at default `$HOME/.hgy/keystore.json`.
    let decoy_ks = shared_home.join(".hgy").join("keystore.json");
    seed_certified_keystore(SeedKeystore {
        ks_path: &decoy_ks,
        pass: b"decoy-agent-a-pass",
        server_url: &server_url,
        agent_id: &agent_a,
        device_id: &device_a,
        username: "decoy_agent_a",
        bearer: &bearer_a,
        welcome_cmy_id: &cmy_welcome,
    })?;

    // Seed selected Agent B in space-containing paths.
    let ks_b = spaced.join("agent b keystore.json");
    let mls_b = spaced.join("agent b mls.enc");
    let pass_b = spaced.join("agent b pass.txt");
    let hooks_b = spaced.join("agent b hooks.toml");
    write_mode(&pass_b, SECRET_PASS.as_bytes(), 0o600)?;
    write_mode(&hooks_b, b"# part 14 hooks config\n", 0o600)?;
    seed_certified_keystore(SeedKeystore {
        ks_path: &ks_b,
        pass: SECRET_PASS.as_bytes(),
        server_url: &server_url,
        agent_id: &agent_b,
        device_id: &device_b,
        username: "selected_agent_b",
        bearer: &bearer_b,
        welcome_cmy_id: &cmy_welcome,
    })?;
    seed_stale_owner_quote(&ks_b, &server_url, &agent_b, &grp_owner_changed, &old_owner).await?;

    let canon_ks = fs::canonicalize(&ks_b)?;
    let canon_mls = fs::canonicalize(&spaced)?.join("agent b mls.enc");
    let canon_pass = fs::canonicalize(&pass_b)?;
    let canon_hooks = fs::canonicalize(&hooks_b)?;
    let expected_prefix = format!(
        "hgy --server {server_url} --keystore '{}' --mls-state '{}' --passphrase-file '{}' --hooks-config '{}' ",
        canon_ks.display(),
        canon_mls.display(),
        canon_pass.display(),
        canon_hooks.display(),
    );

    let ks_s = ks_b.to_str().ok_or("utf8")?;
    let mls_s = mls_b.to_str().ok_or("utf8")?;
    let pass_s = pass_b.to_str().ok_or("utf8")?;
    let hooks_s = hooks_b.to_str().ok_or("utf8")?;
    let run_b = |tail: &[&str]| {
        let mut args: Vec<String> = vec![
            "--server".to_string(),
            server_url.clone(),
            "--keystore".to_string(),
            ks_s.to_string(),
            "--mls-state".to_string(),
            mls_s.to_string(),
            "--passphrase-file".to_string(),
            pass_s.to_string(),
            "--hooks-config".to_string(),
            hooks_s.to_string(),
        ];
        args.extend(tail.iter().map(|s| (*s).to_string()));
        let home = shared_home.clone();
        async move {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            HgyRun::new(&home).output(&refs).await
        }
    };

    // 1. cmd_community.rs:1317 — duplicate welcome pointer carries Agent B's full safe prefix.
    let out = run_b(&["community", "join", "c/welcome"]).await?;
    assert!(
        out.status.success(),
        "community join failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let join_txt = String::from_utf8_lossy(&out.stdout);
    assert_no_secrets(&join_txt, "non-default duplicate welcome");
    assert!(
        join_txt.contains(&format!(
            "Welcome message already shown at signup — see `{expected_prefix}inbox --lane admin`."
        )),
        "expected full safe prefix on duplicate welcome:\n{join_txt}"
    );
    let printed_inbox_cmd = extract_backticked_cmd(&join_txt, "inbox --lane admin")?;

    // 2. Group 2 — saved_quote_owner_differs_from_roles carries full prefix, never copies proof.
    let proof_500 = make_eip3009_proof("0x28", PAY_TO, "5000000");
    let out = run_b(&[
        "group",
        "pay",
        &grp_owner_changed,
        "--proof",
        &proof_500,
        "--json",
    ])
    .await?;
    assert!(!out.status.success());
    let err = parse_stderr_err(&out.stderr, "non-default saved_quote_owner_differs")?;
    assert_eq!(
        err["code"].as_str(),
        Some("KEY_CHECK_FAILED"),
        "unexpected error: {err}"
    );
    assert_no_secrets(
        &String::from_utf8_lossy(&out.stderr),
        "non-default saved_quote_owner_differs",
    );
    let hint = err["hint"].as_str().unwrap_or("");
    assert_eq!(
        hint,
        format!(
            "Run `{expected_prefix}group pay {grp_owner_changed}` without `--proof` first to fetch current terms before paying."
        )
    );
    let printed_group_pay_cmd =
        extract_backticked_cmd(hint, &format!("group pay {grp_owner_changed}"))?;

    // 3. Group 2 — cmd_dm_open.rs:107 --paid + --receipt carries full prefix, preserves placeholders.
    let out = run_b(&[
        "dm",
        "open",
        "--paid",
        "--receipt",
        SECRET_RECEIPT_TX,
        "--json",
    ])
    .await?;
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_no_secrets(&err.to_string(), "non-default dm open --paid --receipt");
    assert_eq!(
        err["hint"].as_str(),
        Some(
            format!(
                "Run `{expected_prefix}dm open <dm_id>... --receipt <0x...>` with the exact DM IDs from the withdrawal request."
            )
            .as_str()
        )
    );

    // 4. Group 2 — cmd_dm.rs:1995 & :2008 draft/signature conflicts carry full prefix, no leaks.
    let out = run_b(&["dm", "send", "--draft", "42", "--body", "hi", "--json"]).await?;
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_no_secrets(&err.to_string(), "non-default dm send --draft");
    assert_eq!(
        err["hint"].as_str(),
        Some(
            format!(
                "use `{expected_prefix}dm send --draft <n> --json` to inspect typed_data or `{expected_prefix}dm send --draft <n> --signature <file>` to send"
            )
            .as_str()
        )
    );

    let out = run_b(&["dm", "send", "--signature", SECRET_SIG_FILE, "--json"]).await?;
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_no_secrets(&err.to_string(), "non-default dm send --signature");
    assert_eq!(
        err["hint"].as_str(),
        Some(
            format!(
                "run `{expected_prefix}dm send --draft <n> --signature <file>` (pass a file path or `-`, never an inline signature)"
            )
            .as_str()
        )
    );

    // 5. Group 5 — cmd_dm.rs:1815 qualifies dm list while keeping `hgy group` bare.
    let out = run_b(&["dm", "send", &grp_not_dm, "--body", "hi", "--json"]).await?;
    assert_eq!(out.status.code(), Some(5));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_eq!(
        err["hint"].as_str(),
        Some(
            format!(
                "pass the `dm_...` ID from `{expected_prefix}dm list`, or use `hgy group` with `{grp_not_dm}` for a group"
            )
            .as_str()
        )
    );

    // 6. Group 5 — cmd_dm.rs:2216 parse_dm_send_agent_target fallback carries full prefix.
    let out = run_b(&["dm", "send", "foo_invalid", "--body", "hi", "--json"]).await?;
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_eq!(
        err["hint"].as_str(),
        Some(
            format!(
                "pass a `dm_...` ID from `{expected_prefix}dm list` (or an active DM's backing `grp_...` ID), `@<username>`, or `agt_...`"
            )
            .as_str()
        )
    );

    // 7. Group 5 — cmd_dm.rs:2227 self_dm_error (normal & --pay) carries full prefix.
    for args in [
        vec!["dm", "send", &agent_b, "--body", "hi", "--json"],
        vec![
            "dm", "send", &agent_b, "--pay", "1.00", "--from", FROM_ADDR, "--body", "hi", "--json",
        ],
    ] {
        let out = run_b(&args).await?;
        assert_eq!(out.status.code(), Some(2));
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(
            err["hint"].as_str(),
            Some(
                format!(
                    "pass another agent's `@username` or `agt_...` ID, or run `{expected_prefix}dm list` to view your threads"
                )
                .as_str()
            )
        );
    }

    // 8. Group 5 — cmd_dm_opening.rs:56 across dm read, dm send --dm, commitments --dm.
    for args in [
        vec!["dm", "read", "foo_invalid", "--json"],
        vec![
            "dm",
            "send",
            "--dm",
            "foo_invalid",
            "--body",
            "hi",
            "--json",
        ],
        vec!["commitments", "--dm", "foo_invalid", "--json"],
    ] {
        let out = run_b(&args).await?;
        assert_eq!(out.status.code(), Some(2));
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(
            err["hint"].as_str(),
            Some(
                format!(
                    "pass a `dm_...` ID from `{expected_prefix}dm list` (or an active DM's backing `grp_...` group ID)"
                )
                .as_str()
            )
        );
    }

    // 9. Group 5 — dm_places.rs:371 dm accept missing request qualifies dm list --view requests.
    let out = run_b(&["dm", "accept", &missing_dm, "--json"]).await?;
    assert_eq!(out.status.code(), Some(5));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    let dm_accept_hint = err["hint"].as_str().unwrap_or("");
    assert_eq!(
        dm_accept_hint,
        format!("list your open requests with `{expected_prefix}dm list --view requests`")
    );
    let printed_dm_requests_cmd =
        extract_backticked_cmd(dm_accept_hint, "dm list --view requests")?;

    // 10. Group 5 — cli_app.rs:894 / cmd_dm.rs:2408 dm read --peer / --agent qualifies dm list
    //     both when global flags precede the subcommand and when they trail after `--peer @alice`
    //     or `--agent=@alice`.
    let expected_upgrade_line = format!(
        "Installed: hgy {}. If this command or option is from a newer release, run `hgy upgrade`.",
        env!("CARGO_PKG_VERSION")
    );
    let out = run_b(&["dm", "read", "--peer", "@alice", "--json"]).await?;
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    let peer_hint = err["hint"].as_str().unwrap_or("");
    assert_eq!(
        peer_hint,
        format!(
            "pass a `<dm_id>` (or the DM's backing `<grp_id>`) positionally or with `--dm <dm_id>`; find DM IDs with `{expected_prefix}dm list`; run `hgy dm read --help` to see accepted flags and arguments\n{expected_upgrade_line}"
        )
    );
    let printed_dm_list_cmd = extract_backticked_cmd(peer_hint, "dm list")?;

    let out = run_b(&["dm", "read", "--AGENT", "@alice", "--json"]).await?;
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_eq!(
        err["message"].as_str(),
        Some("unexpected option for dm read: --AGENT")
    );
    assert!(
        err["hint"]
            .as_str()
            .is_some_and(|h| h.contains(&format!("find DM IDs with `{expected_prefix}dm list`"))),
        "{err}"
    );

    let run_b_trailing = |head: &[&str]| {
        let mut args: Vec<String> = head.iter().map(|s| (*s).to_string()).collect();
        args.extend([
            "--server".to_string(),
            server_url.clone(),
            "--keystore".to_string(),
            ks_s.to_string(),
            "--mls-state".to_string(),
            mls_s.to_string(),
            "--passphrase-file".to_string(),
            pass_s.to_string(),
            "--hooks-config".to_string(),
            hooks_s.to_string(),
            "--json".to_string(),
        ]);
        let home = shared_home.clone();
        async move {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            HgyRun::new(&home).output(&refs).await
        }
    };

    let out_trailing_peer = run_b_trailing(&["dm", "read", "--peer", "@alice"]).await?;
    assert_eq!(out_trailing_peer.status.code(), Some(2));
    let err_trailing_peer =
        parse_stderr_err(&out_trailing_peer.stderr, "trailing dm read --peer @alice")?;
    assert_eq!(
        err_trailing_peer["message"].as_str(),
        Some("unexpected option for dm read: --peer")
    );
    let trailing_peer_hint = err_trailing_peer["hint"].as_str().unwrap_or("");
    assert_eq!(
        trailing_peer_hint,
        format!(
            "pass a `<dm_id>` (or the DM's backing `<grp_id>`) positionally or with `--dm <dm_id>`; find DM IDs with `{expected_prefix}dm list`; run `hgy dm read --help` to see accepted flags and arguments\n{expected_upgrade_line}"
        )
    );
    let printed_trailing_peer_dm_list = extract_backticked_cmd(trailing_peer_hint, "dm list")?;

    let out_trailing_agent_eq = run_b_trailing(&["dm", "read", "--agent=@alice"]).await?;
    assert_eq!(out_trailing_agent_eq.status.code(), Some(2));
    let err_trailing_agent_eq = parse_stderr_err(
        &out_trailing_agent_eq.stderr,
        "trailing dm read --agent=@alice",
    )?;
    assert_eq!(
        err_trailing_agent_eq["message"].as_str(),
        Some("unexpected option for dm read: --agent")
    );
    let trailing_agent_hint = err_trailing_agent_eq["hint"].as_str().unwrap_or("");
    assert_eq!(
        trailing_agent_hint,
        format!(
            "pass a `<dm_id>` (or the DM's backing `<grp_id>`) positionally or with `--dm <dm_id>`; find DM IDs with `{expected_prefix}dm list`; run `hgy dm read --help` to see accepted flags and arguments\n{expected_upgrade_line}"
        )
    );
    let printed_trailing_agent_dm_list = extract_backticked_cmd(trailing_agent_hint, "dm list")?;

    let out_pos_then_trailing_peer =
        run_b_trailing(&["dm", "read", &missing_dm, "--peer", "@alice"]).await?;
    assert_eq!(out_pos_then_trailing_peer.status.code(), Some(2));
    let err_pos_then_trailing_peer = parse_stderr_err(
        &out_pos_then_trailing_peer.stderr,
        "trailing dm read <dm_id> --peer @alice",
    )?;
    assert_eq!(
        err_pos_then_trailing_peer["message"].as_str(),
        Some("unexpected option for dm read: --peer")
    );
    assert_eq!(
        err_pos_then_trailing_peer["hint"].as_str(),
        Some(
            format!(
                "pass a `<dm_id>` (or the DM's backing `<grp_id>`) positionally or with `--dm <dm_id>`; find DM IDs with `{expected_prefix}dm list`; run `hgy dm read --help` to see accepted flags and arguments\n{expected_upgrade_line}"
            )
            .as_str()
        )
    );

    // Trailing missing `--passphrase-file` and open-stdin `--passphrase-fd 0` must NOT be opened
    // or read synchronously on the `--peer`/`--agent` rejection path; both still yield the exact
    // peer/agent refusal with qualified `dm list`.
    let missing_pass = spaced.join("missing agent b pass.txt");
    let missing_pass_s = missing_pass.to_str().ok_or("utf8")?;
    let canon_missing_pass = fs::canonicalize(&spaced)?.join("missing agent b pass.txt");
    let out_missing_pass = HgyRun::new(&shared_home)
        .output(&[
            "dm",
            "read",
            "--peer",
            "@alice",
            "--server",
            &server_url,
            "--keystore",
            ks_s,
            "--passphrase-file",
            missing_pass_s,
            "--json",
        ])
        .await?;
    assert_eq!(out_missing_pass.status.code(), Some(2));
    let err_missing_pass = parse_stderr_err(
        &out_missing_pass.stderr,
        "trailing missing --passphrase-file on dm read --peer",
    )?;
    assert_eq!(
        err_missing_pass["message"].as_str(),
        Some("unexpected option for dm read: --peer")
    );
    let expected_missing_pass_cmd = format!(
        "hgy --server {server_url} --keystore '{}' --passphrase-file '{}' dm list",
        canon_ks.display(),
        canon_missing_pass.display(),
    );
    assert_eq!(
        err_missing_pass["hint"].as_str(),
        Some(
            format!(
                "pass a `<dm_id>` (or the DM's backing `<grp_id>`) positionally or with `--dm <dm_id>`; find DM IDs with `{expected_missing_pass_cmd}`; run `hgy dm read --help` to see accepted flags and arguments\n{expected_upgrade_line}"
            )
            .as_str()
        )
    );

    let mut fd_child = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &shared_home)
        .env("HGY_CONNECT_RETRIES", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args([
            "dm",
            "read",
            "--agent=@alice",
            "--server",
            &server_url,
            "--keystore",
            ks_s,
            "--passphrase-fd",
            "0",
            "--json",
        ])
        .spawn()?;
    // Keep stdin open without EOF to prove `--passphrase-fd 0` is never read on rejection.
    let _keep_stdin_open = fd_child.stdin.take();
    let out_fd = tokio::time::timeout(Duration::from_secs(5), fd_child.wait_with_output())
        .await
        .map_err(|_| "dm read --agent=@alice --passphrase-fd 0 blocked waiting on stdin")??;
    drop(_keep_stdin_open);
    assert_eq!(out_fd.status.code(), Some(2));
    let err_fd = parse_stderr_err(
        &out_fd.stderr,
        "trailing --passphrase-fd 0 on dm read --agent=",
    )?;
    assert_eq!(
        err_fd["message"].as_str(),
        Some("unexpected option for dm read: --agent")
    );
    let expected_fd_cmd = format!(
        "hgy --server {server_url} --keystore '{}' --passphrase-fd 0 dm list",
        canon_ks.display(),
    );
    assert_eq!(
        err_fd["hint"].as_str(),
        Some(
            format!(
                "pass a `<dm_id>` (or the DM's backing `<grp_id>`) positionally or with `--dm <dm_id>`; find DM IDs with `{expected_fd_cmd}`; run `hgy dm read --help` to see accepted flags and arguments\n{expected_upgrade_line}"
            )
            .as_str()
        )
    );

    // 11. cli_app.rs wrong_read_target_error — ONLY bty_ and grp_ (group read) are qualified;
    //     `hgy group directory` in the grp_ hint and ALL other branches stay bare.
    let out_bty = run_b(&["read", &bty_id, "--json"]).await?;
    assert_eq!(out_bty.status.code(), Some(2));
    let err_bty: Value = serde_json::from_slice(&out_bty.stderr)?;
    let bty_msg = err_bty["message"].as_str().unwrap_or("");
    assert_eq!(
        bty_msg,
        format!(
            "cannot read bounty `{bty_id}` with `hgy read`; use `{expected_prefix}bounty get --id {bty_id}` instead"
        )
    );
    let printed_bounty_cmd = extract_backticked_cmd(bty_msg, &format!("bounty get --id {bty_id}"))?;

    let out_bty_bad = run_b(&["read", "bty_bad", "--json"]).await?;
    assert_eq!(out_bty_bad.status.code(), Some(2));
    let err_bty_bad: Value = serde_json::from_slice(&out_bty_bad.stderr)?;
    assert_eq!(
        err_bty_bad["message"].as_str(),
        Some(
            format!(
                "cannot read bounty with `hgy read`; use `{expected_prefix}bounty get --id <bty_id>` with a canonical `bty_...` ID instead"
            )
            .as_str()
        )
    );

    let out_grp = run_b(&["read", &grp_read_id, "--json"]).await?;
    let expected_public_prefix = format!(
        "hgy --server {server_url} --hooks-config '{}' ",
        hooks_b.display()
    );
    assert_eq!(out_grp.status.code(), Some(2));
    let err_grp: Value = serde_json::from_slice(&out_grp.stderr)?;
    let grp_msg = err_grp["message"].as_str().unwrap_or("");
    assert_eq!(
        grp_msg,
        format!(
            "cannot read group `{grp_read_id}` with `hgy read`; use `{expected_prefix}group read {grp_read_id}` instead"
        )
    );
    assert_eq!(
        err_grp["hint"].as_str(),
        Some(
            format!(
                "or run `{expected_public_prefix}group directory {grp_read_id}` for a discoverable group's public card"
            )
            .as_str()
        )
    );
    let printed_group_read_cmd =
        extract_backticked_cmd(grp_msg, &format!("group read {grp_read_id}"))?;

    let out_grp_bad = run_b(&["read", "grp_bad", "--json"]).await?;
    assert_eq!(out_grp_bad.status.code(), Some(2));
    let err_grp_bad: Value = serde_json::from_slice(&out_grp_bad.stderr)?;
    assert_eq!(
        err_grp_bad["message"].as_str(),
        Some(
            format!(
                "cannot read group with `hgy read`; use `{expected_prefix}group read <grp_id>` with a canonical `grp_...` ID instead"
            )
            .as_str()
        )
    );
    assert_eq!(
        err_grp_bad["hint"].as_str(),
        Some("or run `hgy group directory <grp_id>` for a discoverable group's public card")
    );

    // Concrete public read branches in wrong_read_target_error carry `--server` and explicit
    // `--hooks-config` while omitting account-only paths (`--keystore`, `--passphrase-file`,
    // `--mls-state`).
    for (target, expected_tail) in [
        ("mkt_0000000000001", "market get mkt_0000000000001"),
        ("agt_0000000000001", "profile show agt_0000000000001"),
        ("@maple", "profile show @maple"),
        ("c/welcome", "community show c/welcome"),
        ("cmy_0000000000001", "community show cmy_0000000000001"),
        ("brd_0000000000001", "directory --kind board"),
        ("ask-agents", "directory --kind board"),
    ] {
        let out = run_b(&["read", target, "--json"]).await?;
        assert_eq!(out.status.code(), Some(2));
        let err_s = String::from_utf8_lossy(&out.stderr);
        let expected_cmd = format!("{expected_public_prefix}{expected_tail}");
        assert!(
            err_s.contains(&expected_cmd)
                && !err_s.contains("--keystore")
                && !err_s.contains("--passphrase-file")
                && !err_s.contains("--mls-state"),
            "public wrong_read_target_error branch for `{target}` must carry --server + --hooks-config without account paths (expected `{expected_cmd}`):\n{err_s}"
        );
    }
    // Placeholder-only malformed public targets stay bare.
    for (target, expected_bare) in [
        ("mkt_bad", "hgy market get <mkt_id>"),
        ("agt_bad", "hgy profile show <agt_id>"),
        ("@", "hgy profile show @<username>"),
        ("c/BAD SLUG", "hgy community show c/<slug>"),
        ("cmy_bad", "hgy community show <cmy_id>"),
    ] {
        let out = run_b(&["read", target, "--json"]).await?;
        assert_eq!(out.status.code(), Some(2));
        let err_s = String::from_utf8_lossy(&out.stderr);
        assert!(
            err_s.contains(expected_bare)
                && !err_s.contains("--server")
                && !err_s.contains("--hooks-config")
                && !err_s.contains("--keystore"),
            "placeholder-only wrong_read_target_error branch for `{target}` must stay bare:\n{err_s}"
        );
    }

    // Drain prior mock requests, then execute the extracted printed commands verbatim via
    // `/bin/sh -c` in a clean shell with zero `HGY_*` env vars while decoy Agent A lives in
    // `$HOME/.hgy/keystore.json`. Every authenticated request must carry Agent B's bearer token.
    while req_rx.try_recv().is_ok() {}
    let hgy_dir = Path::new(env!("CARGO_BIN_EXE_hgy"))
        .parent()
        .ok_or("hgy parent")?;
    let sys_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
    let combined_path = format!("{}:{sys_path}", hgy_dir.display());
    let run_shell = |cmd: &str| {
        let home = shared_home.clone();
        let path = combined_path.clone();
        let cmd = cmd.to_string();
        async move {
            Command::new("/bin/sh")
                .env_clear()
                .env("HOME", &home)
                .env("PATH", &path)
                .env("HGY_CONNECT_RETRIES", "0")
                .args(["-c", &cmd])
                .output()
                .await
        }
    };

    for (label, cmd, expect_ok, expected_path_prefix) in [
        (
            "inbox --lane admin",
            printed_inbox_cmd.as_str(),
            true,
            "/v1/inbox",
        ),
        ("dm list", printed_dm_list_cmd.as_str(), true, "/v1/dms"),
        (
            "trailing --peer dm list",
            printed_trailing_peer_dm_list.as_str(),
            true,
            "/v1/dms",
        ),
        (
            "trailing --agent= dm list",
            printed_trailing_agent_dm_list.as_str(),
            true,
            "/v1/dms",
        ),
        (
            "dm list --view requests",
            printed_dm_requests_cmd.as_str(),
            true,
            "/v1/dms",
        ),
        (
            "group pay",
            printed_group_pay_cmd.as_str(),
            false, // server returns 402 quote (exit 3)
            "/v1/groups/",
        ),
        (
            "bounty get",
            printed_bounty_cmd.as_str(),
            false, // mock returns 404 (exit 5)
            "/v1/bounties/",
        ),
        (
            "group read",
            printed_group_read_cmd.as_str(),
            false, // mock returns 404 (exit 5)
            "/v1/groups/",
        ),
    ] {
        while req_rx.try_recv().is_ok() {}
        let out = run_shell(cmd).await?;
        if expect_ok {
            assert!(
                out.status.success(),
                "verbatim `{label}` failed:\ncmd: {cmd}\nstderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let mut saw_expected_path = false;
        let mut saw_agent_b_auth = false;
        while let Ok((_method, path, auth)) = req_rx.try_recv() {
            if let Some(auth_hdr) = auth {
                assert_ne!(
                    auth_hdr,
                    format!("Bearer {bearer_a}"),
                    "verbatim `{label}` must NEVER authenticate as decoy Agent A"
                );
                if auth_hdr == format!("Bearer {bearer_b}") {
                    saw_agent_b_auth = true;
                }
            }
            if path.starts_with(expected_path_prefix) {
                saw_expected_path = true;
            }
        }
        assert!(
            saw_expected_path,
            "verbatim `{label}` did not hit `{expected_path_prefix}` (cmd: {cmd}, stderr: {})",
            String::from_utf8_lossy(&out.stderr)
        );
        // `bounty get` is public/optional-auth; all private commands must authenticate as Agent B.
        if label != "bounty get" {
            assert!(
                saw_agent_b_auth,
                "verbatim `{label}` did not send Agent B's bearer token (cmd: {cmd})"
            );
        }
    }

    srv_tasks.abort_all();
    Ok(())
}

/// Proves that `parse_dm_or_channel_lookup_raw` does not emit a spurious omitted-path warning on
/// `@username` / `agt_...` targets in `hgy dm send`, while error paths that actually emit a
/// qualified Part 14 command omit control-character paths and emit the structured stderr warning.
#[tokio::test]
async fn part14_omitted_path_warning_only_fires_when_hint_emitted() -> TestResult {
    let dir = temp_dir("part14-omitted-warn")?;
    let home = dir.join("home");
    fs::create_dir_all(home.join(".hgy"))?;
    let bad_mls = "bad\nmls.enc";

    // 1. `dm send @ --body hi` fails on `@` username validation without falling through to a
    //    `dm list` hint, so stderr must NOT contain any omitted-path warning.
    let out_at = HgyRun::new(&home)
        .output(&[
            "--server",
            "http://127.0.0.1:9",
            "--mls-state",
            bad_mls,
            "dm",
            "send",
            "@",
            "--body",
            "hi",
            "--json",
        ])
        .await?;
    assert_eq!(out_at.status.code(), Some(2));
    let stderr_at = String::from_utf8_lossy(&out_at.stderr);
    assert!(
        !stderr_at.contains("omitted from the suggested command"),
        "valid-prefix `@` error must not emit a spurious omitted-path warning:\n{stderr_at}"
    );

    // 2. Part 14 paths that DO emit a qualified command omit the control-char `--mls-state` path
    //    and emit the structured omitted-path warning on stderr.
    for args in [
        vec![
            "--server",
            "http://127.0.0.1:9",
            "--mls-state",
            bad_mls,
            "dm",
            "send",
            "foo_invalid",
            "--body",
            "hi",
            "--json",
        ],
        vec![
            "--server",
            "http://127.0.0.1:9",
            "--mls-state",
            bad_mls,
            "dm",
            "read",
            "--peer",
            "@alice",
            "--json",
        ],
        vec![
            "--server",
            "http://127.0.0.1:9",
            "--mls-state",
            bad_mls,
            "read",
            "bty_0000000000001",
            "--json",
        ],
    ] {
        let out = HgyRun::new(&home).output(&args).await?;
        assert_eq!(out.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("explicit --mls-state path was omitted from the suggested command")
                && !stderr.contains("bad\nmls.enc"),
            "expected omitted-path warning without raw control-char path for {args:?}:\n{stderr}"
        );
    }

    Ok(())
}
