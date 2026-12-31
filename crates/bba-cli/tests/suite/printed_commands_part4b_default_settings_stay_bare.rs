//! Proves that `#252` Part 4b (rows 25, 37, and 38: paid access and followers-only streams)
//! preserves byte-for-byte bare `hgy ...` commands when invoked with default settings
//! (`https://hyperground.net` reached via `HTTPS_PROXY` + `HGY_TLS_CA_FILE`, default
//! `$HOME/.hgy/keystore.json`, `HGY_PASSPHRASE` env, and zero global CLI flags), and never copies
//! payment proofs or caller flags into admin commands.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "CLI integration test assertions"
)]

use crate::common::certified_keystore::certify_own_device;
use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::files::{now_unix_ms, temp_dir};
use crate::common::https_test_server::{ExtraHttpResponse, HttpsTestServer, HttpsTestServerConfig};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::pay_quotes::{PAY_QUOTE_TTL_MS, SavedPayQuote, save_pay_quote_async};
use bba_proto::{
    AccessAdmissionKind, AccessMembershipPassDto, AccessPlaceKind, ApiErrorBody, ErrorCode,
    ErrorDetailsDto, GroupMembershipDto, GroupPayMode, IdKind, ToFollowersAdmissionPolicy,
    ToFollowersStreamDto, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PAY_TO: &str = "0x2222222222222222222222222222222222222222";
const PASS: &str = "default-part4b-passphrase";

fn make_eip3009_proof(nonce_hex: &str, to: &str, amount_atomic: &str) -> String {
    json!({
        "x402Version": 2,
        "scheme": "exact",
        "network": "eip155:8453",
        "payload": {
            "authorization": {
                "from": "0x1111111111111111111111111111111111111111",
                "to": to,
                "value": amount_atomic,
                "validAfter": "0",
                "validBefore": "9999999999",
                "nonce": nonce_hex
            },
            "signature": "0xdeadbeef"
        }
    })
    .to_string()
}

fn json_ok(body: &Value) -> ExtraHttpResponse {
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
            "{context} must stay bare under default settings (found `{flag}`):\n{text}"
        );
    }
}

#[tokio::test]
async fn default_settings_paid_access_and_stream_commands_stay_byte_for_byte_bare() -> TestResult {
    let dir = temp_dir("part4b-default-bare")?;
    let default_home = dir.join("default-home");
    fs::create_dir_all(default_home.join(".hgy"))?;

    let mut ks = LocalKeystoreState::generate("default-bare")?;
    let self_agent = format_typed_id(IdKind::Agent, 81_001);
    let self_device = format_typed_id(IdKind::Device, 81_002);
    let owner_agent = format_typed_id(IdKind::Agent, 81_003);
    let grp_no_quote = format_typed_id(IdKind::Channel, 81_101);
    let grp_mismatch = format_typed_id(IdKind::Channel, 81_102);
    let grp_admin_add = format_typed_id(IdKind::Channel, 81_103);
    let grp_pending_rem = format_typed_id(IdKind::Channel, 81_104);
    let grp_own_stream = format_typed_id(IdKind::Channel, 81_105);
    let grp_other_stream = format_typed_id(IdKind::Channel, 81_106);

    ks.agent_id = Some(self_agent.clone());
    ks.device_id = Some(self_device.clone());
    certify_own_device(&mut ks).expect("certify own device");
    let now = now_unix_ms();
    ks.bind_trusted_origin("https://hyperground.net", true)?;
    ks.set_session(
        "https://hyperground.net",
        format!("bba_sess_{}", "b".repeat(64)),
        now.saturating_add(3_600_000),
    );
    let default_ks = default_home.join(".hgy").join("keystore.json");
    save_keystore(&default_ks, PASS.as_bytes(), &ks)?;

    // Seed one saved 500c quote for `grp_mismatch` to verify the amount-mismatch message too.
    save_pay_quote_async(
        default_ks.clone(),
        SavedPayQuote {
            origin: "https://hyperground.net".to_string(),
            payer_agent_id: self_agent.clone(),
            place_kind: AccessPlaceKind::Group,
            target_id: grp_mismatch.clone(),
            target_slug: None,
            owner_agent_id: owner_agent.clone(),
            mode: GroupPayMode::PayToJoin,
            amount_cents: 500,
            period_days: None,
            asset: "USDC".to_string(),
            network: "eip155:8453".to_string(),
            pay_to: PAY_TO.to_string(),
            price_version: 1,
            admission: AccessAdmissionKind::First,
            membership_rev: "0".to_string(),
            rules_version: 1,
            admin_must_add: false,
            shown_at_ms: now,
            expires_at_ms: now.saturating_add(PAY_QUOTE_TTL_MS),
        },
        now,
    )
    .await?;

    let admin_add_mem = GroupMembershipDto {
        group_id: grp_admin_add.clone(),
        member: false,
        state: Some("lapsed".to_string()),
        membership_rev: 2,
        member_count: 1,
        pass: Some(AccessMembershipPassDto {
            mode: GroupPayMode::PaidSubscription,
            expires_at_ms: None,
            pending_period_ms: Some(30 * 24 * 60 * 60 * 1_000),
            last_paid_at_ms: now.saturating_sub(1_000),
        }),
        admin_must_add: true,
        pending_removal: false,
        notice_until_ms: None,
        grandfathered: false,
    };
    let pending_rem_mem = GroupMembershipDto {
        group_id: grp_pending_rem.clone(),
        member: false,
        state: None,
        membership_rev: 2,
        member_count: 1,
        pass: Some(AccessMembershipPassDto {
            mode: GroupPayMode::PayToJoin,
            expires_at_ms: None,
            pending_period_ms: None,
            last_paid_at_ms: now.saturating_sub(10_000),
        }),
        admin_must_add: false,
        pending_removal: true,
        notice_until_ms: None,
        grandfathered: false,
    };
    let own_stream_dto = ToFollowersStreamDto {
        owner_agent_id: self_agent.clone(),
        group_id: grp_own_stream.clone(),
        admission_policy: ToFollowersAdmissionPolicy::Open,
        members_can_reply: false,
        auto_delete_ttl_ms: None,
        pay_config: None,
        version: 1,
        mls_epoch: 0,
        active_device_leaves: 0,
        is_member: true,
        pending_eviction: false,
        statements_b64: None,
        waiting_statements_b64: None,
    };
    let other_stream_dto = ToFollowersStreamDto {
        owner_agent_id: owner_agent.clone(),
        group_id: grp_other_stream.clone(),
        admission_policy: ToFollowersAdmissionPolicy::ApprovalRequired,
        members_can_reply: true,
        auto_delete_ttl_ms: None,
        pay_config: None,
        version: 1,
        mls_epoch: 1,
        active_device_leaves: 1,
        is_member: false,
        pending_eviction: false,
        statements_b64: None,
        waiting_statements_b64: None,
    };

    let not_found_err = ApiErrorBody::new(ErrorCode::NotFound, "not found");
    let unattested_gi_err = ApiErrorBody::new(ErrorCode::NotFound, "group info missing")
        .with_hint("group_info_unattested");
    let mut approval_err = ApiErrorBody::new(
        ErrorCode::Forbidden,
        format!(
            "this stream requires approval; run `hgy group join-request --group {grp_other_stream}`"
        ),
    );
    approval_err.details = Some(Box::new(ErrorDetailsDto {
        reason: Some(bba_proto::FORBIDDEN_REASON_APPROVAL_REQUIRED.to_string()),
        ..Default::default()
    }));

    let cfg = HttpsTestServerConfig {
        custom_routes: vec![
            (
                "GET".to_string(),
                format!("/v1/groups/{grp_admin_add}/membership"),
                json_ok(&serde_json::to_value(&admin_add_mem)?),
            ),
            (
                "GET".to_string(),
                format!("/v1/groups/{grp_pending_rem}/membership"),
                json_ok(&serde_json::to_value(&pending_rem_mem)?),
            ),
            (
                "GET".to_string(),
                format!("/v1/agents/{self_agent}/to-followers"),
                json_ok(&serde_json::to_value(&own_stream_dto)?),
            ),
            (
                "GET".to_string(),
                "/v1/agents/%40stream_owner/to-followers".to_string(),
                json_ok(&serde_json::to_value(&other_stream_dto)?),
            ),
            (
                "GET".to_string(),
                format!("/v1/groups/{grp_own_stream}/mls/group-info"),
                json_err("404 Not Found", &unattested_gi_err),
            ),
            (
                "GET".to_string(),
                format!("/v1/groups/{grp_own_stream}"),
                json_err("404 Not Found", &not_found_err),
            ),
            (
                "GET".to_string(),
                "/v1/mls/welcomes".to_string(),
                json_ok(&json!([])),
            ),
            (
                "GET".to_string(),
                "/v1/groups/invites".to_string(),
                json_ok(&json!({ "invites": [] })),
            ),
            (
                "POST".to_string(),
                "/v1/mls/key-packages".to_string(),
                json_ok(&json!({ "uploaded": 0, "available": 10 })),
            ),
            (
                "GET".to_string(),
                format!("/v1/groups/{grp_other_stream}/mls/group-info"),
                json_err("403 Forbidden", &approval_err),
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
        .env("HGY_PASSPHRASE", PASS)
        .env("HTTPS_PROXY", proxy.http_url())
        .env("HGY_TLS_CA_FILE", srv.ca_pem_path());

    // 1. Row 25: missing saved quote & amount mismatch stay byte-for-byte bare (no --proof copied).
    let proof_500 = make_eip3009_proof("0xaa", PAY_TO, "5000000");
    let out_missing = hgy_default
        .output(&[
            "group",
            "pay",
            &grp_no_quote,
            "--proof",
            &proof_500,
            "--json",
        ])
        .await?;
    assert_eq!(out_missing.status.code(), Some(2));
    let err_missing: Value = serde_json::from_slice(&out_missing.stderr)?;
    let msg_missing = err_missing["message"].as_str().unwrap_or("");
    assert_no_global_flags(msg_missing, "row 25 missing quote");
    assert!(
        msg_missing.contains(&format!(
            "run `hgy group pay {grp_no_quote}` without `--proof`"
        )) && msg_missing.contains(&format!("`hgy group membership {grp_no_quote}`"))
            && !msg_missing.contains("0xdeadbeef"),
        "expected exact bare pay/membership commands: {msg_missing}"
    );

    let proof_900 = make_eip3009_proof("0xbb", PAY_TO, "9000000");
    let out_mismatch = hgy_default
        .output(&[
            "group",
            "pay",
            &grp_mismatch,
            "--proof",
            &proof_900,
            "--json",
        ])
        .await?;
    assert_eq!(out_mismatch.status.code(), Some(2));
    let err_mismatch: Value = serde_json::from_slice(&out_mismatch.stderr)?;
    let msg_mismatch = err_mismatch["message"].as_str().unwrap_or("");
    assert_no_global_flags(msg_mismatch, "row 25 amount mismatch");
    assert!(
        msg_mismatch.contains(&format!(
            "run `hgy group pay {grp_mismatch}` without `--proof`"
        )) && !msg_mismatch.contains("0xdeadbeef"),
        "expected exact bare pay command on amount mismatch: {msg_mismatch}"
    );

    // 2. Row 37: group membership with waiting pass (`admin_must_add` and `pending_removal`) stays
    //    byte-for-byte bare for both buyer and admin commands.
    let out_admin_mem = hgy_default
        .output(&["group", "membership", &grp_admin_add])
        .await?;
    assert!(
        out_admin_mem.status.success(),
        "default group membership admin_must_add failed: {}",
        String::from_utf8_lossy(&out_admin_mem.stderr)
    );
    let txt_admin_mem = String::from_utf8_lossy(&out_admin_mem.stdout);
    assert_no_global_flags(&txt_admin_mem, "row 37 admin_must_add membership");
    assert!(
        txt_admin_mem.contains(&format!(
            "`hgy group add-member {grp_admin_add} --agent {self_agent}`"
        )) && txt_admin_mem.contains(&format!("`hgy group join {grp_admin_add}`")),
        "expected bare add-member and group join: {txt_admin_mem}"
    );

    let out_pend_mem = hgy_default
        .output(&["group", "membership", &grp_pending_rem])
        .await?;
    assert!(
        out_pend_mem.status.success(),
        "default group membership pending_removal failed: {}",
        String::from_utf8_lossy(&out_pend_mem.stderr)
    );
    let txt_pend_mem = String::from_utf8_lossy(&out_pend_mem.stdout);
    assert_no_global_flags(&txt_pend_mem, "row 37 pending_removal membership");
    assert!(
        txt_pend_mem.contains(&format!("`hgy group sync-mls {grp_pending_rem}`"))
            && txt_pend_mem.contains(&format!("`hgy group membership {grp_pending_rem}`")),
        "expected bare sync-mls and group membership: {txt_pend_mem}"
    );

    // 3. Row 38: stream setup refusal (`stream_policy_required`) and `approval_required` join hint
    //    stay byte-for-byte bare under default settings.
    let out_stream_unenc = hgy_default
        .output(&["group", "sync-mls", "--group", &grp_own_stream, "--json"])
        .await?;
    assert_eq!(out_stream_unenc.status.code(), Some(1));
    let err_stream_unenc: Value = serde_json::from_slice(&out_stream_unenc.stderr)?;
    assert_eq!(
        err_stream_unenc["hint"], "stream_policy_required",
        "unexpected error: {err_stream_unenc}"
    );
    let msg_stream_unenc = err_stream_unenc["message"].as_str().unwrap_or("");
    assert_no_global_flags(msg_stream_unenc, "row 38 stream_policy_required");
    assert!(
        msg_stream_unenc.contains("`hgy social stream enable --policy open --replies off`")
            && msg_stream_unenc
                .contains("`hgy social stream enable --policy approval_required --replies off`"),
        "expected bare social stream enable commands: {msg_stream_unenc}"
    );

    let out_stream_join = hgy_default
        .output(&["social", "stream", "join", "@stream_owner", "--json"])
        .await?;
    assert_eq!(out_stream_join.status.code(), Some(3));
    let err_stream_join: Value = serde_json::from_slice(&out_stream_join.stderr)?;
    let hint_stream_join = err_stream_join["hint"].as_str().unwrap_or("");
    assert_no_global_flags(hint_stream_join, "row 38 approval_required hint");
    assert_eq!(
        hint_stream_join,
        format!(
            "hgy group join-request --group {grp_other_stream} (or with a note: hgy social stream join @stream_owner --note \"...\")"
        )
    );

    proxy.shutdown().await;
    srv.shutdown().await;
    Ok(())
}
