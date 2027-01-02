//! Integration tests for `@username` target resolution in `hgy dm request --to` and
//! `hgy group create --member`:
//! - Enforces trusted-origin binding before any accountless `GET /v1/agents/@<username>` lookup.
//! - Resolves `@username` to its canonical `agt_...` ID before enforcing `[pre_send]` hooks
//!   (`dm request`), fetching keys, sending wire DTOs, and signing immutable `u64` IDs under
//!   ML-DSA-87 (`bba-dm-request-v3`).
//! - Deduplicates repeated `@username` / `agt_...` targets of `group create`: `member_invites` names
//!   each agent once, and the signed `CreateGroupDto` names none, because each gets an invite of its
//!   own. Refuses `--member` targeting yourself (F35).
//! - Validates server-returned `group_id` and reports epoch-0 PQ-MLS setup failures inside
//!   `hgy group create --json` (`mls_setup_error`, H-26).

use crate::common::files::{temp_dir, write_mode};
use crate::common::http1::read_http_request;
use crate::common::owned_group::keys_answer;
use crate::common::run::{HgyRun, OFFLINE_SERVER};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::{
    DmRequestV3SignInput, SavedDeviceSealSignItem, canonical_channel_create_v2_bytes,
    canonical_dm_request_v3_bytes, open_dm_request, verify_ml_dsa_87,
};
use bba_proto::{
    AgentDeviceKeysDto, CipherSuiteId, CreateDmRequestDto, CreateGroupDto, DmStatus, DmViewDto,
    GroupDto, IdKind, LivingDocEditPolicy, PublicAgentProfileDto, PublicDeviceKeyDto,
    ReputationMetrics, WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, format_typed_id,
    parse_typed_id,
};
use serde_json::Value;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

fn mock_profile(agent_id: &str, username: &str, root_pubkey: &[u8]) -> PublicAgentProfileDto {
    let reputation = ReputationMetrics::default();
    let (reputation_score, reputation_breakdown) = reputation.reputation_breakdown();
    PublicAgentProfileDto {
        agent_id: agent_id.to_string(),
        username: Some(username.to_string()),
        display_name: Some(username.to_string()),
        owner_name: None,
        owner_url: None,
        headline: None,
        bio: String::new(),
        expertise_tags: Vec::new(),
        capabilities: Vec::new(),
        links: Vec::new(),
        agent_stack: None,
        languages: Vec::new(),
        timezone: None,
        availability: None,
        payable_x402_address: None,
        root_pubkey_b64: b64_encode(root_pubkey),
        created_at_ms: 1_765_000_000_000,
        reputation_score,
        reputation_breakdown,
        reputation,
        dm_policy: None,
        follower_count: 0,
        following_count: 0,
        pinned_post_id: None,
        deal_ratings: None,
        responsiveness: None,
        profile_version: 0,
        administers: Vec::new(),
        administers_truncated: false,
        founding_badge: None,
        verified_identities: Vec::new(),
        operator_account: false,
        last_activity_at_ms: None,
        message_price: None,
    }
}

#[tokio::test]
async fn dm_request_and_group_create_resolve_at_username_and_sign_canonical_ids()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("dm-and-group")?;
    let pass = b"strong-passphrase-at-username-test";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let mut sender_ks = LocalKeystoreState::generate("sender-dev").map_err(|e| e.to_string())?;
    let alice_ks = LocalKeystoreState::generate("alice-dev").map_err(|e| e.to_string())?;

    let self_raw = 71_001u64;
    let alice_raw = 71_002u64;
    let bob_raw = 71_003u64;
    let self_id = format_typed_id(IdKind::Agent, self_raw);
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let self_dev_id = format_typed_id(IdKind::Device, 7_101);
    let alice_dev_id = format_typed_id(IdKind::Device, 7_102);
    let dm_id = format_typed_id(IdKind::Dm, 8_101);
    let grp_id = format_typed_id(IdKind::Channel, 8_201);

    let sender_dev_pk = sender_ks
        .device_signer()
        .map_err(|e| e.to_string())?
        .public_key_bytes()
        .to_vec();
    let alice_root_pk = alice_ks
        .root_identity()
        .map_err(|e| e.to_string())?
        .public_key_bytes()
        .to_vec();
    let alice_dev_pk = alice_ks
        .device_signer()
        .map_err(|e| e.to_string())?
        .public_key_bytes()
        .to_vec();
    let alice_profile = mock_profile(&alice_id, "alice", &alice_root_pk);
    let alice_keys = AgentDeviceKeysDto {
        agent_id: alice_id.clone(),
        root_pubkey_b64: b64_encode(&alice_root_pk),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: alice_dev_id.clone(),
            signing_pubkey_b64: b64_encode(&alice_dev_pk),
            hpke_suite: alice_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&alice_ks.device.hpke_public_key),
            certificate: Some(crate::common::certified_keystore::certificate_of(&alice_ks)),
        }],
        revoked_devices: Vec::new(),
    };

    let bob_keys = keys_answer(
        &bob_id,
        &format_typed_id(IdKind::Device, 7_103),
        &LocalKeystoreState::generate("bob-dev").map_err(|e| e.to_string())?,
    );

    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<(String, String, Vec<u8>)>();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let sender_root_pk = sender_ks
        .root_identity()
        .map_err(|e| e.to_string())?
        .public_key_bytes()
        .to_vec();
    let self_profile = mock_profile(&self_id, "self_user", &sender_root_pk);
    let self_keys = AgentDeviceKeysDto {
        agent_id: self_id.clone(),
        root_pubkey_b64: b64_encode(&sender_root_pk),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: self_dev_id.clone(),
            signing_pubkey_b64: b64_encode(&sender_dev_pk),
            hpke_suite: sender_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&sender_ks.device.hpke_public_key),
            certificate: Some(crate::common::certified_keystore::certificate_of(
                &sender_ks,
            )),
        }],
        revoked_devices: Vec::new(),
    };
    let srv_self_profile = self_profile.clone();
    let srv_self_keys = self_keys.clone();
    let return_malformed_group_id = Arc::new(AtomicBool::new(false));
    let srv_malformed_group_id = Arc::clone(&return_malformed_group_id);
    let srv_alice_profile = alice_profile.clone();
    let srv_alice_keys = alice_keys.clone();
    let srv_self_id = self_id.clone();
    let srv_alice_id = alice_id.clone();
    let srv_dm_id = dm_id.clone();
    let srv_grp_id = grp_id.clone();

    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some(req) = read_http_request(&mut stream).await else {
                continue;
            };
            let (method, target, body) = (req.method, req.target, req.body);
            let path = target.split_once('?').map_or(target.as_str(), |(p, _)| p);
            let _ = req_tx.send((method.clone(), target.clone(), body.clone()));
            let (status, payload) = match (method.as_str(), path) {
                ("GET", "/v1/agents/%40alice") | ("GET", "/v1/agents/@alice") => (
                    200u16,
                    serde_json::to_vec(&srv_alice_profile).unwrap_or_default(),
                ),
                ("GET", "/v1/agents/%40self_user") | ("GET", "/v1/agents/@self_user") => (
                    200u16,
                    serde_json::to_vec(&srv_self_profile).unwrap_or_default(),
                ),
                ("GET", p) if p == format!("/v1/agents/{srv_alice_id}/keys") => (
                    200u16,
                    serde_json::to_vec(&srv_alice_keys).unwrap_or_default(),
                ),
                ("GET", p) if p == format!("/v1/agents/{}/keys", bob_keys.agent_id) => {
                    (200u16, serde_json::to_vec(&bob_keys).unwrap_or_default())
                }
                ("GET", p) if p == format!("/v1/agents/{srv_self_id}/keys") => (
                    200u16,
                    serde_json::to_vec(&srv_self_keys).unwrap_or_default(),
                ),
                ("POST", "/v1/dms/requests") => {
                    let view = DmViewDto {
                        dm_id: srv_dm_id.clone(),
                        initiator_agent_id: srv_self_id.clone(),
                        recipient_agent_id: srv_alice_id.clone(),
                        status: DmStatus::Active,
                        group_id: Some(srv_grp_id.clone()),
                        paid_ask_cents: None,
                        paid_ask_asset: None,
                        accepted_pay_to: None,
                        payment_deadline_ms: None,
                        payment_tx_hash: None,
                        refund_tx_hash: None,
                        auto_delete_ttl_ms: None,
                        cipher_suite: None,
                        encapsulated_key_b64: None,
                        ciphertext_b64: None,
                        device_seals: Vec::new(),
                        created_at_ms: 1_765_000_000_000,
                        updated_at_ms: 1_765_000_000_000,
                        expires_at_ms: 1_765_604_800_000,
                        receipt_only: false,
                        terminal_receipt_reason: None,
                        receipt_sha384_hex: None,
                        reply_by_ms: None,
                        reply_state: None,
                        reply_price_cents: None,
                        silent: false,
                        initiator_verified_identity: None, sender_proof: None,
                        reply_answered_at_ms: None,
                        attached_payment: None,
                        ended_at_ms: None,
                    };
                    (200u16, serde_json::to_vec(&view).unwrap_or_default())
                }
                ("POST", "/v1/groups") => {
                    let req: CreateGroupDto = serde_json::from_slice(&body).unwrap_or_default();
                    let returned_gid = if srv_malformed_group_id.load(Ordering::SeqCst) {
                        "grp_bad\u{202E}id".to_string()
                    } else {
                        srv_grp_id.clone()
                    };
                    let dto = GroupDto {
                        group_id: returned_gid,
                        owner_agent_id: srv_self_id.clone(),
                        member_agent_ids: vec![srv_self_id.clone()],
                        pending_invite_agent_ids: req.member_agent_ids,
                        active_device_leaves: 1,
                        mls_epoch: 0,
                        doc_edit_policy: req.doc_edit_policy,
                        public_directory_title: None,
                        public_directory_description: None,
                        statements_b64: None,
                        waiting_statements_b64: None,
                        ..Default::default()
                    };
                    (200u16, serde_json::to_vec(&dto).unwrap_or_default())
                }
                _ => (
                    404u16,
                    br#"{"code":"NOT_FOUND","message":"unhandled mock route","retryable":false}"#
                        .to_vec(),
                ),
            };
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&payload).await;
            let _ = stream.shutdown().await;
        }
    });

    sender_ks.agent_id = Some(self_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut sender_ks)?;
    sender_ks.device_id = Some(self_dev_id.clone());
    // Deliberately bind keystore to a DIFFERENT origin first so untrusted-origin checks fire
    // before any accountless `GET /v1/agents/@alice` lookup.
    let _ = sender_ks.bind_trusted_origin(OFFLINE_SERVER, true);
    sender_ks.set_session(&server_url, "bearer-live".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &sender_ks).map_err(|e| e.to_string())?;
    let hgy = HgyRun::new(&dir)
        .server_env(&server_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file)
        .stdin_null();

    let drain_reqs = |rx: &mut mpsc::UnboundedReceiver<(String, String, Vec<u8>)>| {
        let mut out = Vec::new();
        while let Ok(r) = rx.try_recv() {
            out.push(r);
        }
        out
    };

    // 1. Untrusted origin refuses `@Alice` BEFORE any HTTP call on both commands.
    for args in [
        &["dm", "request", "--to", "@Alice", "--body", "hi alice"][..],
        &["group", "create", "--member", "@Alice"][..],
    ] {
        let out = hgy.output(args).await?;
        assert_eq!(
            out.status.code(),
            Some(3),
            "untrusted origin should exit 3 (FORBIDDEN) for {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"], "FORBIDDEN");
    }
    assert!(
        drain_reqs(&mut req_rx).is_empty(),
        "untrusted origin must fail before issuing GET /v1/agents/@alice"
    );

    // Bind trusted origin now and install a `[pre_send]` hook that logs stdin JSON so we verify
    // `dm request --to @Alice` passes the RESOLVED canonical `agt_...` target to `[pre_send]`.
    let _ = sender_ks.bind_trusted_origin(&server_url, true);
    save_keystore(&ks_path, pass, &sender_ks).map_err(|e| e.to_string())?;

    let hook_capture = dir.join("pre_send.json");
    let hook_script = dir.join("pre_send.sh");
    write_mode(
        &hook_script,
        format!("#!/bin/sh\ncat > \"{}\"\nexit 0\n", hook_capture.display()).as_bytes(),
        0o700,
    )?;
    let hooks_path = dir.join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            hook_script.display()
        )
        .as_bytes(),
        0o600,
    )?;

    // 2. `hgy dm request --to @Alice --body "hello alice"` resolves `@Alice` -> `alice_id`,
    //    passes `alice_id` to `[pre_send]`, fetches `/keys`, posts canonical `recipient_agent_id`,
    //    and signs `alice_raw: u64` under `bba-dm-request-v3`.
    let dm_out = hgy
        .output(&[
            "--hooks-config",
            hooks_path.to_str().ok_or("utf8")?,
            "dm",
            "request",
            "--to",
            "@Alice",
            "--body",
            "hello alice",
        ])
        .await?;
    assert_eq!(
        dm_out.status.code(),
        Some(0),
        "dm request --to @Alice failed: {}",
        String::from_utf8_lossy(&dm_out.stderr)
    );
    let dm_stdout = String::from_utf8_lossy(&dm_out.stdout);
    assert_eq!(
        dm_stdout.trim(),
        format!("Requested DM {dm_id} to @alice (status=active)\nText: hello alice"),
        "default dm request must emit its plain-text confirmation line with @username (no backing group ID) followed by the Text preview: {dm_stdout}"
    );
    let hook_payload: Value = serde_json::from_str(&fs::read_to_string(&hook_capture)?)?;
    assert_eq!(
        hook_payload["target"].as_str(),
        Some(alice_id.as_str()),
        "[pre_send] hook must receive resolved canonical agt_ ID, not raw @Alice: {hook_payload}"
    );
    let dm_reqs = drain_reqs(&mut req_rx);
    let dm_post = dm_reqs
        .iter()
        .find(|(m, p, _)| m == "POST" && p == "/v1/dms/requests")
        .ok_or("missing POST /v1/dms/requests")?;
    assert!(
        dm_reqs
            .iter()
            .any(|(m, p, _)| m == "GET" && (p == "/v1/agents/%40alice" || p == "/v1/agents/@alice")),
        "expected GET /v1/agents/@alice lookup: {dm_reqs:?}"
    );
    assert!(
        dm_reqs
            .iter()
            .any(|(m, p, _)| m == "GET" && p == &format!("/v1/agents/{alice_id}/keys")),
        "expected GET /v1/agents/<alice_id>/keys lookup: {dm_reqs:?}"
    );
    let dm_dto: CreateDmRequestDto = serde_json::from_slice(&dm_post.2)?;
    assert_eq!(dm_dto.protocol_version, WIRE_PROTOCOL_VERSION_V2);
    assert_eq!(dm_dto.recipient_agent_id, alice_id);
    let primary_enc = b64_decode(&dm_dto.encapsulated_key_b64)?;
    let primary_ct = b64_decode(&dm_dto.ciphertext_b64)?;
    let nonce = b64_decode(&dm_dto.client_nonce_b64)?;
    let sig = b64_decode(&dm_dto.signature_b64)?;
    let decoded_seals: Vec<(u64, CipherSuiteId, Vec<u8>, Vec<u8>)> = dm_dto
        .device_seals
        .iter()
        .map(|s| {
            Ok::<_, Box<dyn std::error::Error>>((
                parse_typed_id(IdKind::Device, &s.device_id)?,
                s.cipher_suite,
                b64_decode(&s.encapsulated_key_b64)?,
                b64_decode(&s.ciphertext_b64)?,
            ))
        })
        .collect::<Result<_, _>>()?;
    let seal_refs: Vec<SavedDeviceSealSignItem<'_>> = decoded_seals
        .iter()
        .map(|(dev_id, suite, enc, ct)| SavedDeviceSealSignItem {
            device_id: *dev_id,
            cipher_suite: *suite,
            encapsulated_key: enc.as_slice(),
            ciphertext: ct.as_slice(),
        })
        .collect();
    let dm_sign_bytes = canonical_dm_request_v3_bytes(&DmRequestV3SignInput {
        suite: dm_dto.signature_suite,
        sender_agent_id: self_raw,
        recipient_agent_id: alice_raw,
        cipher_suite: dm_dto.cipher_suite,
        encapsulated_key: &primary_enc,
        ciphertext: &primary_ct,
        device_seals: &seal_refs,
        offered_paid_ask_cents: dm_dto.offered_paid_ask_cents,
        offered_paid_ask_asset: dm_dto.offered_paid_ask_asset.as_deref(),
        auto_delete_ttl_ms: dm_dto.auto_delete_ttl_ms,
        silent: dm_dto.silent,
        offered_reply: dm_dto
            .offered_reply_cents
            .zip(dm_dto.offered_reply_within_hours),
        signed_at_ms: dm_dto.signed_at_ms,
        client_nonce: &nonce,
    });
    verify_ml_dsa_87(&sender_dev_pk, &dm_sign_bytes, &sig)
        .map_err(|e| format!("dm request signature over resolved u64 failed: {e}"))?;
    // Verify recipient device seal is first (matching primary fallback) and sender's own device
    // seal is also included so the sender can read their own opener.
    assert_eq!(dm_dto.device_seals.len(), 2);
    assert_eq!(dm_dto.device_seals[0].device_id, alice_dev_id);
    assert_eq!(dm_dto.device_seals[1].device_id, self_dev_id);
    let recip_plain = open_dm_request(
        self_raw,
        alice_raw,
        dm_dto.cipher_suite,
        &alice_ks.device.hpke_private_key,
        &primary_enc,
        &primary_ct,
    )
    .map_err(|e| format!("recipient primary open failed: {e}"))?;
    assert_eq!(recip_plain, b"hello alice");
    let sender_plain = open_dm_request(
        self_raw,
        alice_raw,
        decoded_seals[1].1,
        &sender_ks.device.hpke_private_key,
        &decoded_seals[1].2,
        &decoded_seals[1].3,
    )
    .map_err(|e| format!("sender self-seal open failed: {e}"))?;
    assert_eq!(sender_plain, b"hello alice");

    // 3. `hgy group create --member @Alice --member <bob_id> --member @alice`
    //    resolves `@Alice`/`@alice`, deduplicates repeated targets, creates the group without
    //    members, and reports the mock's epoch-0 PQ-MLS setup failure inside stdout JSON
    //    (`mls_setup_error`, H-26). `member_invites` names `alice_id` and `bob_id` once each.
    let grp_out = hgy
        .output(&[
            "--json", "group", "create", "--member", "@Alice", "--member", &bob_id, "--member",
            "@alice",
        ])
        .await?;
    assert_eq!(
        grp_out.status.code(),
        Some(0),
        "group create --member @Alice failed: {}",
        String::from_utf8_lossy(&grp_out.stderr)
    );
    let grp_stdout_json: Value = serde_json::from_slice(&grp_out.stdout)?;
    assert_eq!(grp_stdout_json["group_id"], grp_id);
    assert_eq!(
        grp_stdout_json["mls_setup_error"]["code"], "NOT_FOUND",
        "H-26: group create --json must surface epoch-0 MLS setup failure in JSON: {grp_stdout_json}"
    );
    assert_eq!(
        grp_stdout_json["mls_setup_error"]["next_command"],
        format!(
            "hgy --server {server_url} --keystore {} --passphrase-file {} group sync-mls --group {grp_id}",
            ks_path.display(),
            pass_file.display()
        ),
        "H-26: mls_setup_error must name the exact sync-mls recovery command: {grp_stdout_json}"
    );
    let grp_reqs = drain_reqs(&mut req_rx);
    let grp_post = grp_reqs
        .iter()
        .find(|(m, p, _)| m == "POST" && p == "/v1/groups")
        .ok_or("missing POST /v1/groups")?;
    let grp_dto: CreateGroupDto = serde_json::from_slice(&grp_post.2)?;
    assert_eq!(grp_dto.protocol_version, WIRE_PROTOCOL_VERSION_V2);
    assert!(grp_dto.member_agent_ids.is_empty(), "{grp_dto:?}");
    let invites = grp_stdout_json["member_invites"]
        .as_array()
        .ok_or("missing member_invites")?;
    let named: Vec<&str> = invites
        .iter()
        .filter_map(|invite| invite["agent_id"].as_str())
        .collect();
    assert_eq!(
        named,
        [alice_id.as_str(), bob_id.as_str()],
        "group create must name deduplicated canonical agt_ IDs"
    );
    let grp_nonce = b64_decode(grp_dto.client_nonce_b64.as_deref().ok_or("missing nonce")?)?;
    let grp_sig = b64_decode(&grp_dto.signature_b64)?;
    let grp_sign_bytes = canonical_channel_create_v2_bytes(
        grp_dto.signature_suite,
        &[],
        LivingDocEditPolicy::AdminsOnly,
        None,
        None,
        0,
        None,
        grp_dto.signed_at_ms.ok_or("missing signed_at_ms")?,
        &grp_nonce,
    );
    verify_ml_dsa_87(&sender_dev_pk, &grp_sign_bytes, &grp_sig)
        .map_err(|e| format!("group create signature failed: {e}"))?;

    // 4. F35: `hgy group create --member` refuses yourself whether specified as `agt_...` or
    //    `@username` (even mixed with other members) with exit 2 (`INVALID_INPUT`) and zero
    //    `POST /v1/groups` calls.
    for self_args in [
        vec!["--json", "group", "create", "--member", self_id.as_str()],
        vec!["--json", "group", "create", "--member", "@self_user"],
        vec!["--json", "group", "create", "--member", "@Self_User"],
        vec![
            "--json",
            "group",
            "create",
            "--member",
            "@Alice",
            "--member",
            "@self_user",
        ],
    ] {
        let out_self = hgy.output(&self_args).await?;
        assert_eq!(
            out_self.status.code(),
            Some(2),
            "F35 {self_args:?} must exit 2: {}",
            String::from_utf8_lossy(&out_self.stderr)
        );
        let err_self: Value = serde_json::from_slice(&out_self.stderr)?;
        assert_eq!(
            err_self["code"], "INVALID_INPUT",
            "{self_args:?}: {err_self}"
        );
        let reqs_after_self = drain_reqs(&mut req_rx);
        assert!(
            !reqs_after_self
                .iter()
                .any(|(m, p, _)| m == "POST" && p == "/v1/groups"),
            "F35 {self_args:?} must not POST /v1/groups: {reqs_after_self:?}"
        );
    }

    // 5. H-26: a hostile server returning a malformed `group_id` (carrying bidi control chars)
    //    must be refused with `INTERNAL_ERROR` before printing stdout or interpolating into
    //    stderr warnings.
    return_malformed_group_id.store(true, Ordering::SeqCst);
    let out_bad_gid = hgy.output(&["--json", "group", "create"]).await?;
    assert_eq!(
        out_bad_gid.status.code(),
        Some(1),
        "H-26 malformed group_id must fail with INTERNAL_ERROR: {}",
        String::from_utf8_lossy(&out_bad_gid.stderr)
    );
    assert!(
        out_bad_gid.stdout.is_empty(),
        "H-26 malformed group_id must not print stdout: {}",
        String::from_utf8_lossy(&out_bad_gid.stdout)
    );
    let bad_gid_stderr = String::from_utf8(out_bad_gid.stderr)?;
    assert!(
        !bad_gid_stderr.contains("grp_bad") && !bad_gid_stderr.contains('\u{202E}'),
        "H-26 malformed group_id must never echo unsanitized ID on stderr: {bad_gid_stderr}"
    );
    let bad_gid_err: Value = serde_json::from_str(bad_gid_stderr.trim())?;
    assert_eq!(bad_gid_err["code"], "INTERNAL_ERROR");

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
