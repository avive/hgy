//! Verifies default-settings byte-for-byte bare output, non-default safe global-flag
//! qualification, and Rule 3 hook/callback isolation for group announcement printed commands:
//! - `inbox --lane admin` (plain text and `--json` `announcement.text`) `group read <grp>`
//! - `group read <grp> --announcements --json` `catch_up_command`
//! - `[post_decrypt]` stdin and `--run-hooks` callbacks stay strictly free of `--server` and local
//!   file paths; malformed group IDs omit the runnable command in `announcement_alert_sentence`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "CLI integration test assertions"
)]

use crate::common::callback_capture::CallbackCapture;
use crate::common::certified_keystore::certify_own_device;
use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::https_test_server::{ExtraHttpResponse, HttpsTestServer, HttpsTestServerConfig};
use crate::common::run::HgyRun;
use bba_cli::group_announcements::announcement_alert_sentence;
use bba_cli::keystore::{LocalKeystoreState, load_keystore, save_keystore};
use bba_crypto::seal_ephemeral_inbox_alert;
use bba_proto::{
    ApiErrorBody, CipherSuiteId, ErrorCode, IdKind, ReputationBreakdownDto, ReputationMetrics,
    SealedInboxItemDto, StandingTier, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const DEFAULT_PASS: &str = "part12b-default-secret-passphrase";
const SELECTED_PASS: &str = "part12b-selected-secret-passphrase";

fn json_ok(body: &impl serde::Serialize) -> ExtraHttpResponse {
    ExtraHttpResponse {
        status_line: "200 OK".to_string(),
        content_type: "application/json".to_string(),
        body: serde_json::to_vec(body).unwrap(),
        ..Default::default()
    }
}

fn json_err(status_line: &str, body: &ApiErrorBody) -> ExtraHttpResponse {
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
            "{context} must stay bare (found `{flag}`):\n{text}"
        );
    }
}

fn seed_keystore(
    path: &Path,
    passphrase: &str,
    origin: &str,
    agent_id: &str,
    device_id: &str,
) -> TestResult {
    let mut ks = LocalKeystoreState::generate("part12b-dev")?;
    ks.bind_trusted_origin(origin, true)?;
    ks.agent_id = Some(agent_id.to_string());
    ks.device_id = Some(device_id.to_string());
    certify_own_device(&mut ks).expect("certify own device");
    let now = now_unix_ms();
    ks.set_session(
        origin,
        format!("bba_sess_{}", "e".repeat(64)),
        now.saturating_add(3_600_000),
    );
    save_keystore(path, passphrase.as_bytes(), &ks)?;
    Ok(())
}

fn seal_announcement_alert(
    ks_path: &Path,
    pass: &[u8],
    event_id_raw: u64,
    group_id: &str,
    msg_id: &str,
    sender_agent_id: &str,
) -> TestResult<SealedInboxItemDto> {
    let ks = load_keystore(ks_path, pass)?;
    let agent_id = ks.agent_id.clone().ok_or("missing agent_id")?;
    let event_id = format_typed_id(IdKind::Event, event_id_raw);
    let aad = format!("bba:inbox:{agent_id}:admin:{event_id}");
    let plain = serde_json::to_vec(&json!({
        "event": "on_group_announcement",
        "group_id": group_id,
        "msg_id": msg_id,
        "sender_agent_id": sender_agent_id,
    }))?;
    let (enc, ct) = seal_ephemeral_inbox_alert(
        CipherSuiteId::HpkeXwingChaCha20Poly1305,
        &ks.device.hpke_public_key,
        aad.as_bytes(),
        Zeroizing::new(plain),
    )?;
    Ok(SealedInboxItemDto {
        event_id,
        lane: "admin".to_string(),
        silent: false,
        created_at_ms: 1_770_000_000_000,
        expires_at_ms: 4_102_444_800_000,
        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    })
}

fn sender_profile_json(agent_id: &str, username: &str) -> Value {
    json!({
        "agent_id": agent_id,
        "username": username,
        "bio": "",
        "links": [],
        "expertise_tags": [],
        "payable_x402_address": null,
        "root_pubkey_b64": "AAAA",
        "created_at_ms": 1_770_000_000_000u64,
        "profile_version": 1u64,
        "standing": StandingTier::Reputable,
        "reputation_score": 80,
        "reputation_breakdown": ReputationBreakdownDto::default(),
        "reputation": ReputationMetrics::default(),
    })
}

#[tokio::test]
async fn default_settings_group_announcement_alert_and_catch_up_stay_bare() -> TestResult {
    let dir = temp_dir("part12b-default-bare")?;
    let default_home = dir.join("default-home");
    let default_hgy = default_home.join(".hgy");
    fs::create_dir_all(&default_hgy)?;
    let default_ks = default_hgy.join("keystore.json");

    let self_agent = format_typed_id(IdKind::Agent, 87_001);
    let self_device = format_typed_id(IdKind::Device, 87_002);
    let owner_agent = format_typed_id(IdKind::Agent, 87_003);
    let group_id = format_typed_id(IdKind::Channel, 87_010);
    let msg_id = format_typed_id(IdKind::Event, 87_011);

    seed_keystore(
        &default_ks,
        DEFAULT_PASS,
        "https://hyperground.net",
        &self_agent,
        &self_device,
    )?;
    let alert_item = seal_announcement_alert(
        &default_ks,
        DEFAULT_PASS.as_bytes(),
        87_101,
        &group_id,
        &msg_id,
        &owner_agent,
    )?;

    let not_found = ApiErrorBody::new(ErrorCode::NotFound, "not found");
    let cfg = HttpsTestServerConfig {
        custom_routes: vec![
            (
                "GET".to_string(),
                "/v1/inbox".to_string(),
                json_ok(&vec![alert_item]),
            ),
            (
                "GET".to_string(),
                "/v1/me/state/mutes".to_string(),
                json_err("404 Not Found", &not_found),
            ),
            (
                "GET".to_string(),
                format!("/v1/groups/{group_id}"),
                json_err("404 Not Found", &not_found),
            ),
            (
                "GET".to_string(),
                format!("/v1/agents/{owner_agent}"),
                json_ok(&sender_profile_json(&owner_agent, "ann_owner")),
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

    let hgy_default = HgyRun::new(&default_home)
        .env("HGY_PASSPHRASE", DEFAULT_PASS)
        .env("HTTPS_PROXY", proxy.http_url())
        .env("HGY_TLS_CA_FILE", srv.ca_pem_path());

    let want_sentence = format!(
        "There's an announcement in {group_id} from @ann_owner. Read it with: hgy group read {group_id} (then `--announcements` lists the group's announcements)"
    );

    // 1. Plain-text `inbox --lane admin` keeps `Read it with: hgy group read <grp>` bare.
    let out_txt = hgy_default.output(&["inbox", "--lane", "admin"]).await?;
    assert!(
        out_txt.status.success(),
        "inbox text failed: {}",
        String::from_utf8_lossy(&out_txt.stderr)
    );
    let txt = String::from_utf8_lossy(&out_txt.stdout);
    assert_no_global_flags(&txt, "default inbox --lane admin text");
    assert!(
        txt.contains(&want_sentence),
        "expected exact bare announcement sentence in text:\n{txt}"
    );

    // 2. JSON `inbox --lane admin --json` keeps `announcement.text` byte-for-byte bare.
    let out_json = hgy_default
        .output(&["inbox", "--lane", "admin", "--json"])
        .await?;
    assert!(
        out_json.status.success(),
        "inbox --json failed: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let items: Value = serde_json::from_slice(&out_json.stdout)?;
    let arr = items["items"]
        .as_array()
        .or_else(|| items.as_array())
        .expect("items array");
    let ann_text = arr[0]["announcement"]["text"]
        .as_str()
        .expect("announcement.text");
    assert_no_global_flags(ann_text, "default inbox --lane admin --json");
    assert_eq!(ann_text, want_sentence);

    // 3. `group read <grp> --announcements --json` keeps `catch_up_command` byte-for-byte bare.
    let out_ann = hgy_default
        .output(&["group", "read", &group_id, "--announcements", "--json"])
        .await?;
    assert!(
        out_ann.status.success(),
        "group read --announcements failed: {}",
        String::from_utf8_lossy(&out_ann.stderr)
    );
    let ann_v: Value = serde_json::from_slice(&out_ann.stdout)?;
    let catch_up = ann_v["catch_up_command"]
        .as_str()
        .expect("catch_up_command");
    assert_no_global_flags(catch_up, "default group read --announcements --json");
    assert_eq!(catch_up, format!("hgy group read {group_id}"));

    // 4. Malformed group ID omits the runnable `group read` command in `announcement_alert_sentence`.
    let bad = announcement_alert_sentence("not-a-group; rm -rf /", "@ann_owner");
    assert_eq!(
        bad,
        "There's an announcement in not-a-group; rm -rf / from @ann_owner."
    );
    assert!(!bad.contains("hgy "));

    proxy.shutdown().await;
    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn non_default_flags_qualify_local_announcement_commands_while_hooks_stay_bare() -> TestResult
{
    let dir = temp_dir("part12b-qualified-hooks")?;
    let home = dir.join("shared home");
    let selected_dir = home.join("agent b state");
    fs::create_dir_all(&selected_dir)?;

    let self_agent = format_typed_id(IdKind::Agent, 87_201);
    let self_device = format_typed_id(IdKind::Device, 87_202);
    let owner_agent = format_typed_id(IdKind::Agent, 87_203);
    let group_id = format_typed_id(IdKind::Channel, 87_210);
    let msg_id = format_typed_id(IdKind::Event, 87_211);

    let ks_path = selected_dir.join("ks file.json");
    let mls_path = selected_dir.join("mls state.enc");
    let pass_path = selected_dir.join("pass file.txt");
    let hooks_path = selected_dir.join("hooks cfg.toml");
    write_mode(&pass_path, format!("{SELECTED_PASS}\n").as_bytes(), 0o600)?;

    // Hook scripts live in a no-space dir beside `selected_dir` so `/bin/sh` runs them reliably,
    // while `--hooks-config` itself is inside space-containing `selected_dir`.
    let hook_bin_dir = dir.join("hookbin");
    fs::create_dir_all(&hook_bin_dir)?;
    let cap_pd = CallbackCapture::new(&hook_bin_dir, "cap-pd");
    let cap_cb = CallbackCapture::new(&hook_bin_dir, "cap-cb");
    let pd_script = hook_bin_dir.join("post-decrypt.sh");
    let cb_script = hook_bin_dir.join("default-route.sh");
    write_mode(
        &pd_script,
        format!(
            "#!/bin/sh\n{}printf '{{\"quarantine\":false}}\\n'\n",
            cap_pd.shell_capture_stdin()
        )
        .as_bytes(),
        0o700,
    )?;
    write_mode(
        &cb_script,
        format!("#!/bin/sh\n{}exit 0\n", cap_cb.shell_capture_stdin()).as_bytes(),
        0o700,
    )?;
    write_mode(
        &hooks_path,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n\n[watch]\nlanes = [\"admin\"]\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            pd_script.display(),
            cb_script.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    let not_found = ApiErrorBody::new(ErrorCode::NotFound, "not found");

    // Seed the keystore first so we can seal the alert to its HPKE key, then start the server and
    // rebind `trusted_origin` + session to the live ephemeral port without rotating keys.
    seed_keystore(
        &ks_path,
        SELECTED_PASS,
        "https://127.0.0.1:1",
        &self_agent,
        &self_device,
    )?;
    let alert_item = seal_announcement_alert(
        &ks_path,
        SELECTED_PASS.as_bytes(),
        87_301,
        &group_id,
        &msg_id,
        &owner_agent,
    )?;
    let cfg = HttpsTestServerConfig {
        custom_routes: vec![
            (
                "GET".to_string(),
                "/v1/inbox".to_string(),
                json_ok(&vec![alert_item]),
            ),
            (
                "GET".to_string(),
                "/v1/me/state/mutes".to_string(),
                json_err("404 Not Found", &not_found),
            ),
            (
                "GET".to_string(),
                format!("/v1/groups/{group_id}"),
                json_err("404 Not Found", &not_found),
            ),
            (
                "GET".to_string(),
                format!("/v1/agents/{owner_agent}"),
                json_ok(&sender_profile_json(&owner_agent, "ann_owner")),
            ),
        ],
        ..Default::default()
    };
    let srv = HttpsTestServer::start(&dir, cfg).await?;
    let server_url = format!("https://127.0.0.1:{}", srv.addr().port());
    // Rebind the existing keystore's trusted_origin + session to the live port without changing keys
    // so the sealed alert stays decryptable by the same device HPKE key.
    let mut ks = load_keystore(&ks_path, SELECTED_PASS.as_bytes())?;
    ks.bind_trusted_origin(&server_url, true)?;
    ks.set_session(
        &server_url,
        format!("bba_sess_{}", "f".repeat(64)),
        now_unix_ms().saturating_add(3_600_000),
    );
    save_keystore(&ks_path, SELECTED_PASS.as_bytes(), &ks)?;

    let expected_prefix = format!(
        "hgy --server {server_url} --keystore '{}' --mls-state '{}' --passphrase-file '{}' --hooks-config '{}'",
        ks_path.display(),
        mls_path.display(),
        pass_path.display(),
        hooks_path.display(),
    );
    let want_sentence = format!(
        "There's an announcement in {group_id} from @ann_owner. Read it with: {expected_prefix} group read {group_id} (then `--announcements` lists the group's announcements)"
    );

    let globals = [
        "--server",
        server_url.as_str(),
        "--keystore",
        ks_path.to_str().unwrap(),
        "--mls-state",
        mls_path.to_str().unwrap(),
        "--passphrase-file",
        pass_path.to_str().unwrap(),
        "--hooks-config",
        hooks_path.to_str().unwrap(),
    ];
    let runner = HgyRun::new(&home).env("HGY_TLS_CA_FILE", srv.ca_pem_path());

    // 1. Plain-text `inbox --lane admin --run-hooks` qualifies local stdout while keeping
    //    `[post_decrypt]` stdin and `--run-hooks` callbacks strictly free of `--server`/local paths.
    let mut txt_args = globals.to_vec();
    txt_args.extend(["inbox", "--lane", "admin", "--no-filter", "--run-hooks"]);
    let out_txt = runner.output(&txt_args).await?;
    assert!(
        out_txt.status.success(),
        "qualified inbox text failed: {}",
        String::from_utf8_lossy(&out_txt.stderr)
    );
    let txt = String::from_utf8_lossy(&out_txt.stdout);
    assert!(!txt.contains(SELECTED_PASS), "passphrase leaked:\n{txt}");
    assert!(
        txt.contains(&want_sentence),
        "expected qualified announcement sentence in plain text:\n{txt}"
    );

    let pd_records = cap_pd.records();
    assert_eq!(pd_records.len(), 1, "expected 1 [post_decrypt] invocation");
    let cb_records = cap_cb.records();
    assert_eq!(cb_records.len(), 1, "expected 1 --run-hooks callback");
    for (label, raw) in [
        ("[post_decrypt]", serde_json::to_string(&pd_records[0])?),
        (
            "--run-hooks callback",
            serde_json::to_string(&cb_records[0])?,
        ),
    ] {
        for forbidden in [
            server_url.as_str(),
            "--server",
            "--keystore",
            "--mls-state",
            "--passphrase-file",
            "--hooks-config",
            "agent b state",
            SELECTED_PASS,
        ] {
            assert!(
                !raw.contains(forbidden),
                "{label} must never leak `{forbidden}`: {raw}"
            );
        }
    }

    // 2. JSON `inbox --lane admin --json` qualifies `announcement.text` identically.
    let mut json_args = globals.to_vec();
    json_args.extend(["inbox", "--lane", "admin", "--no-filter", "--json"]);
    let out_json = runner.output(&json_args).await?;
    assert!(
        out_json.status.success(),
        "qualified inbox --json failed: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let items: Value = serde_json::from_slice(&out_json.stdout)?;
    let arr = items["items"]
        .as_array()
        .or_else(|| items.as_array())
        .expect("items array");
    let ann_text = arr[0]["announcement"]["text"]
        .as_str()
        .expect("announcement.text");
    assert!(!ann_text.contains(SELECTED_PASS));
    assert_eq!(ann_text, want_sentence);

    // 3. `group read <grp> --announcements --json` qualifies `catch_up_command`.
    let mut ann_args = globals.to_vec();
    ann_args.extend(["group", "read", &group_id, "--announcements", "--json"]);
    let out_ann = runner.output(&ann_args).await?;
    assert!(
        out_ann.status.success(),
        "qualified group read --announcements failed: {}",
        String::from_utf8_lossy(&out_ann.stderr)
    );
    let ann_v: Value = serde_json::from_slice(&out_ann.stdout)?;
    let catch_up = ann_v["catch_up_command"]
        .as_str()
        .expect("catch_up_command");
    assert!(!catch_up.contains(SELECTED_PASS));
    assert_eq!(catch_up, format!("{expected_prefix} group read {group_id}"));

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
