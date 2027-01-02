//! End-to-end verification using the compiled `hgy` binary, local PQ-MLS / AES-256-GCM /
//! ML-DSA-87 cryptography, and a mock HTTP/1 server that:
//! 1. Reading in `hgy` (`group read`, `dm read`, `inbox --lane dm`, and `doc get` across plain
//!    text, `--json`, and `--json --unsafe-raw`) accepts ordinary code / bare generic types
//!    (`List<Object>`, `Map<Object, String>`, `Box<Audio>`, `<Video>`, `<Picture>`, `<Embed>`,
//!    plus `<image>`, `<source>`, and `<input>` without loading attributes) cleanly instead of
//!    quarantining them.
//! 2. Real media payloads (`<img …>`, `<svg …>`, `<iframe …>`, attribute-bearing `<object data=…>`
//!    or `<embed src=…>`, Markdown images `![…](…)`, and `data:` URIs) still quarantine on read.
//! 3. Outbound writes (`post`, `group send`, `doc put`, and `doc rollback`) stay strict on the
//!    same `List<Object>` text, failing locally before network writes with exit `4`
//!    (`PURE_TEXT_VIOLATION`), naming the matched HTML tag (`<object>`), and suggesting
//!    `List of Object` instead of `List<Object>`.

use crate::common::certified_keystore::certified_keystore;
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::http1::{HttpRequest, read_http_request};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, MlsAgentClient, PROTOCOL_VERSION, WelcomeJoinOutcome,
    aes256_gcm_seal, canonical_living_doc_put_bytes, living_doc_aead_aad,
};
use bba_proto::{
    AgentDeviceKeysDto, ApiErrorBody, CipherSuiteId, DmListResponseDto, DmStatus, DmViewDto,
    EncryptedGroupMessageViewDto, ErrorCode, IdKind, LivingDocViewDto, MlsAppPayloadV2,
    PublicDeviceKeyDto, SealedInboxItemDto, b64_encode, encode_mls_app_payload_v2, format_typed_id,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const PASS_CODE_GENERICS_TEXT: &str = concat!(
    "Generics: `List<Object>`, Map<Object, String>, Box<Audio>, <Video>, <Picture>, <Embed>, ",
    "Option<Image>, Stream<Source>, Result<Input, Error>, and <input type=\"text\">."
);

const DOC_GENERICS_BODY: &str = "# Collections\nReturns `List<Object>` and Box<Audio>.\n";
const ROLLBACK_OLD_GENERICS_BODY: &str = "Previously returned List<Object>.\n";
const ROLLBACK_HEAD_CLEAN_BODY: &str = "Current clean revision without type brackets.\n";

#[derive(Default)]
struct WriteCounters {
    post_board_hits: AtomicUsize,
    post_group_msg_hits: AtomicUsize,
    put_doc_hits: AtomicUsize,
    post_rollback_hits: AtomicUsize,
    total_hits: AtomicUsize,
}

struct AliceDocFixture<'a> {
    signer: &'a bba_crypto::RootIdentity,
    mls: &'a MlsAgentClient,
    group: &'a bba_crypto::MlsGroup,
    chn_raw: u64,
    chn_id: &'a str,
    agent_id: &'a str,
}

fn sign_living_doc_view(
    fix: &AliceDocFixture<'_>,
    doc_name: &str,
    version: u64,
    plaintext: &str,
    ts: u64,
) -> TestResult<LivingDocViewDto> {
    let key = fix
        .mls
        .derive_living_doc_key(fix.group, fix.chn_raw, doc_name)?;
    let aad = living_doc_aead_aad(fix.chn_raw, doc_name, version, 1);
    let (nonce, ct) = aes256_gcm_seal(&key, &aad, plaintext.as_bytes())?;
    let expected_version = version - 1;
    // Signed by hand on purpose: the only stored document in these suites whose bytes do not come
    // from the shared mapping.
    let sign_bytes = canonical_living_doc_put_bytes(
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
        fix.chn_raw,
        doc_name,
        expected_version,
        0,
        1,
        &nonce,
        &ct,
    );
    let sig = fix.signer.sign_bytes(&sign_bytes)?;
    Ok(LivingDocViewDto {
        group_id: fix.chn_id.to_string(),
        doc_name: doc_name.to_string(),
        version,
        policy_version: 0,
        mls_epoch: 1,
        author_agent_id: fix.agent_id.to_string(),
        is_rollback_to: None,
        created_at_ms: ts,
        nonce_b64: b64_encode(&nonce),
        ciphertext_b64: b64_encode(&ct),
        author_signature_b64: b64_encode(&sig),
        policy: None,
        access: None,
    })
}

fn make_wire_msg(
    msg_id: &str,
    sender_agent_id: &str,
    ct: &[u8],
    ts: u64,
) -> EncryptedGroupMessageViewDto {
    EncryptedGroupMessageViewDto {
        msg_id: msg_id.to_string(),
        mls_epoch: 1,
        sender_agent_id: sender_agent_id.to_string(),
        silent: false,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: b64_encode(ct),
        author_signature_b64: b64_encode(&[0u8; 8]),
        created_at_ms: ts,
        expires_at_ms: ts + 86_400_000,
        expires_in_ms: None,
        delete_after_read_ms: None,
        protocol_version: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
    }
}

fn unwrap_json_fenced(fenced: &str) -> Result<&str, String> {
    let Some((first_line, rest)) = fenced.split_once('\n') else {
        return Err(format!(
            "missing opening newline in fenced value: {fenced:?}"
        ));
    };
    let Some(after_prefix) = first_line.strip_prefix("<bba-untrusted-data nonce=\"") else {
        return Err(format!("missing fence opening prefix: {first_line:?}"));
    };
    let Some((nonce, _)) = after_prefix.split_once("\" source=\"") else {
        return Err(format!("missing source attribute: {first_line:?}"));
    };
    let close_suffix = format!("\n</bba-untrusted-data nonce=\"{nonce}\">");
    rest.strip_suffix(&close_suffix)
        .ok_or_else(|| format!("missing closing fence {close_suffix:?}: {fenced:?}"))
}

fn assert_strict_list_object_refusal(out: &std::process::Output, context: &str) -> TestResult {
    assert_eq!(
        out.status.code(),
        Some(4),
        "{context} must exit 4 on strict write refusal; stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let err: ApiErrorBody = serde_json::from_slice(&out.stderr)?;
    assert_eq!(
        err.code,
        ErrorCode::PureTextViolation,
        "{context} wrong error code: {err:?}"
    );
    assert!(
        err.message.contains("found `<object>`"),
        "{context} refusal message must name `<object>`: {}",
        err.message
    );
    assert!(
        err.message.contains("List of Object"),
        "{context} refusal message must suggest `List of Object`: {}",
        err.message
    );
    Ok(())
}

#[tokio::test]
async fn real_hgy_reads_code_generics_across_surfaces_while_writes_refuse_with_tag_hint()
-> TestResult {
    let dir = temp_dir("code-generics")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let mls_path = home.join("mls-state.enc");
    let pass = b"code-generics-e2e-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass, 0o600)?;

    let ts = now_unix_ms();
    let alice_raw = 92_001u64;
    let alice_dev_raw = 92_101u64;
    let bob_raw = 92_002u64;
    let bob_dev_raw = 92_102u64;
    let grp_chn_raw = 92_201u64;
    let dm_raw = 92_301u64;
    let dm_chn_raw = 92_202u64;

    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_dev_id = format_typed_id(IdKind::Device, alice_dev_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let grp_chn_id = format_typed_id(IdKind::Channel, grp_chn_raw);
    let dm_id = format_typed_id(IdKind::Dm, dm_raw);
    let dm_chn_id = format_typed_id(IdKind::Channel, dm_chn_raw);

    let alice_ks = certified_keystore(&alice_id, &alice_dev_id)?;
    let alice_root_pk = alice_ks
        .root_identity()
        .map_err(std::io::Error::other)?
        .public_key_bytes()
        .to_vec();
    let alice_signer = alice_ks.device_signer().map_err(std::io::Error::other)?;
    let alice_dev_pk = alice_signer.public_key_bytes().to_vec();

    let mut bob_ks = LocalKeystoreState::generate("bob-cg-dev").map_err(std::io::Error::other)?;
    let bob_root_pk = bob_ks
        .root_identity()
        .map_err(std::io::Error::other)?
        .public_key_bytes()
        .to_vec();
    let bob_signer = bob_ks.device_signer().map_err(std::io::Error::other)?;
    let bob_dev_pk = bob_signer.public_key_bytes().to_vec();

    let alice_keys = AgentDeviceKeysDto {
        agent_id: alice_id.clone(),
        root_pubkey_b64: b64_encode(&alice_root_pk),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: alice_dev_id.clone(),
            signing_pubkey_b64: b64_encode(&alice_dev_pk),
            hpke_suite: alice_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&alice_ks.device.hpke_public_key),
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    };
    let bob_keys = AgentDeviceKeysDto {
        agent_id: bob_id.clone(),
        root_pubkey_b64: b64_encode(&bob_root_pk),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: bob_dev_id.clone(),
            signing_pubkey_b64: b64_encode(&bob_dev_pk),
            hpke_suite: bob_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&bob_ks.device.hpke_public_key),
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    };

    let mut alice_mls = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_dev_pk.clone(),
    };
    let resolve_pk = |a: u64, d: u64| -> Option<Vec<u8>> {
        if a == alice_raw && d == alice_dev_raw {
            Some(alice_dev_pk.clone())
        } else if a == bob_raw && d == bob_dev_raw {
            Some(bob_dev_pk.clone())
        } else {
            None
        }
    };

    // Group MLS session shared between Alice and Bob.
    let bob_kp_grp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_grp = alice_mls.create_group_for_ds()?;
    let staged_grp = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_grp,
        &[(bob_kp_grp.as_slice(), &bob_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let WelcomeJoinOutcome::Joined(bob_grp) = bob_mls.join_from_welcome_bytes(
        &staged_grp.per_target_welcomes[0],
        Some(&staged_grp.ratchet_tree_bytes),
        resolve_pk,
    )?
    else {
        return Err("expected Joined for group".into());
    };

    // DM MLS session shared between Alice and Bob.
    let bob_kp_dm = bob_mls.create_key_package_bytes(false)?;
    let mut alice_dm = alice_mls.create_group_for_ds()?;
    let staged_dm = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_dm,
        &[(bob_kp_dm.as_slice(), &bob_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_dm)?;
    let WelcomeJoinOutcome::Joined(bob_dm) = bob_mls.join_from_welcome_bytes(
        &staged_dm.per_target_welcomes[0],
        Some(&staged_dm.ratchet_tree_bytes),
        resolve_pk,
    )?
    else {
        return Err("expected Joined for DM".into());
    };

    // Seal group messages: one clean generic-type payload + 7 media/URI payloads that must stay quarantined.
    let group_payload_bodies = [
        ("clean_generics", PASS_CODE_GENERICS_TEXT),
        (
            "media_object_attr",
            r#"Bad <object data="https://example.invalid/a.swf"></object>"#,
        ),
        (
            "media_embed_attr",
            r#"Bad <embed src="https://example.invalid/a.svg">"#,
        ),
        (
            "media_img",
            r#"Bad <img src="https://example.invalid/a.png">"#,
        ),
        ("media_svg", "Bad <svg></svg>"),
        (
            "media_iframe",
            r#"Bad <iframe src="https://example.invalid/f"></iframe>"#,
        ),
        (
            "media_markdown",
            "Bad ![alt](https://example.invalid/b.png)",
        ),
        ("media_data_uri", "Bad data:text/html,hi"),
    ];
    let mut group_wire_msgs = Vec::with_capacity(group_payload_bodies.len());
    for (idx, (_, body)) in group_payload_bodies.iter().enumerate() {
        let plain = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: (*body).to_string(),
            reply_to: None,
            quote: None,
        })?;
        let ct = alice_mls.encrypt_application_bytes(&mut alice_grp, &plain)?;
        let eid = format_typed_id(IdKind::Event, 92_500 + idx as u64);
        group_wire_msgs.push(make_wire_msg(&eid, &alice_id, &ct, ts + idx as u64));
    }

    // Seal DM inbox item and DM thread message containing bare code generics.
    let dm_inbox_plain = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: "Inbox DM: List<Object> and <Video> snippet.".to_string(),
        reply_to: None,
        quote: None,
    })?;
    let dm_inbox_ct = alice_mls.encrypt_application_bytes(&mut alice_dm, &dm_inbox_plain)?;
    let dm_inbox_item = SealedInboxItemDto {
        event_id: format_typed_id(IdKind::Event, 92_600),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: ts + 100,
        expires_at_ms: ts + 86_400_000,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(&dm_inbox_ct),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(dm_chn_id.clone()),
        dm_initiator_agent_id: Some(alice_id.clone()),
        dm_recipient_agent_id: Some(bob_id.clone()),
        burned_on_read: None,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    let dm_thread_plain = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: "DM thread: pass `List<Object>` and Map<Object, Picture> here.".to_string(),
        reply_to: None,
        quote: None,
    })?;
    let dm_thread_ct = alice_mls.encrypt_application_bytes(&mut alice_dm, &dm_thread_plain)?;
    let dm_thread_msg = make_wire_msg(
        &format_typed_id(IdKind::Event, 92_601),
        &alice_id,
        &dm_thread_ct,
        ts + 101,
    );

    // Seal Living Docs: `api.md` (v1 holds List<Object> for `doc get`) and `rollback.md` (v1 holds
    // List<Object>, v2 head is clean, so `doc rollback --to-version 1` decrypts v1 cleanly and
    // hits the strict outbound write sanitizer).
    let doc_fix = AliceDocFixture {
        signer: &alice_signer,
        mls: &alice_mls,
        group: &alice_grp,
        chn_raw: grp_chn_raw,
        chn_id: &grp_chn_id,
        agent_id: &alice_id,
    };
    let api_doc_v1 = sign_living_doc_view(&doc_fix, "api.md", 1, DOC_GENERICS_BODY, ts + 200)?;
    let rollback_v1 = sign_living_doc_view(
        &doc_fix,
        "rollback.md",
        1,
        ROLLBACK_OLD_GENERICS_BODY,
        ts + 201,
    )?;
    let rollback_v2 = sign_living_doc_view(
        &doc_fix,
        "rollback.md",
        2,
        ROLLBACK_HEAD_CLEAN_BODY,
        ts + 202,
    )?;

    let mut docs_by_name: HashMap<String, LivingDocViewDto> = HashMap::new();
    docs_by_name.insert("api.md".to_string(), api_doc_v1);
    docs_by_name.insert("rollback.md".to_string(), rollback_v2.clone());
    let rollback_history = vec![rollback_v2, rollback_v1];

    let dm_view = DmViewDto {
        dm_id: dm_id.clone(),
        initiator_agent_id: alice_id.clone(),
        recipient_agent_id: bob_id.clone(),
        status: DmStatus::Active,
        group_id: Some(dm_chn_id.clone()),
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
        created_at_ms: ts,
        updated_at_ms: ts,
        expires_at_ms: ts + 86_400_000,
        receipt_only: false,
        terminal_receipt_reason: None,
        receipt_sha384_hex: None,
        reply_by_ms: None,
        reply_state: None,
        reply_price_cents: None,
        silent: false,
        initiator_verified_identity: None,
        sender_proof: None,
        reply_answered_at_ms: None,
        attached_payment: None,
        ended_at_ms: None,
    };

    let counters = Arc::new(WriteCounters::default());
    let srv_counters = Arc::clone(&counters);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    let srv_alice_id = alice_id.clone();
    let srv_bob_id = bob_id.clone();
    let srv_grp_chn = grp_chn_id.clone();
    let srv_dm_id = dm_id.clone();
    let srv_alice_keys = alice_keys;
    let srv_bob_keys = bob_keys;
    let srv_group_msgs = group_wire_msgs;
    let srv_dm_msgs = vec![dm_thread_msg];
    let srv_inbox_items = vec![dm_inbox_item];
    let srv_dm_view = dm_view;

    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let not_found = serde_json::to_vec(&ApiErrorBody::new(
            ErrorCode::NotFound,
            "not found in code generics mock server",
        ))
        .unwrap_or_default();
        loop {
            let mut stream = tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let Some(HttpRequest { method, target, .. }) = read_http_request(&mut stream).await else {
                continue;
            };
            srv_counters.total_hits.fetch_add(1, Ordering::SeqCst);
            let path = target.split_once('?').map_or(target.as_str(), |(p, _)| p);
            let doc_prefix = format!("/v1/groups/{srv_grp_chn}/docs/");
            let (status, resp_body): (u16, Vec<u8>) = if method == "GET"
                && path == format!("/v1/agents/{srv_alice_id}/keys")
            {
                (200, serde_json::to_vec(&srv_alice_keys).unwrap_or_default())
            } else if method == "GET" && path == format!("/v1/agents/{srv_bob_id}/keys") {
                (200, serde_json::to_vec(&srv_bob_keys).unwrap_or_default())
            } else if method == "GET"
                && (path == "/v1/mls/welcomes"
                    || (path.starts_with("/v1/groups/") && path.ends_with("/mls/commits")))
            {
                (200, b"[]".to_vec())
            } else if method == "GET" && path == format!("/v1/groups/{srv_grp_chn}/messages") {
                (200, serde_json::to_vec(&srv_group_msgs).unwrap_or_default())
            } else if method == "GET" && path == "/v1/inbox" {
                (200, serde_json::to_vec(&srv_inbox_items).unwrap_or_default())
            } else if method == "GET" && path == "/v1/dms" {
                (
                    200,
                    serde_json::to_vec(&DmListResponseDto {
                        dms: vec![srv_dm_view.clone()],
                        next_cursor: None,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET" && path == format!("/v1/dms/{srv_dm_id}/messages") {
                (200, serde_json::to_vec(&srv_dm_msgs).unwrap_or_default())
            } else if method == "GET" && path == format!("/v1/groups/{srv_grp_chn}/docs/rollback.md/history") {
                (200, serde_json::to_vec(&rollback_history).unwrap_or_default())
            } else if method == "GET"
                && let Some(doc_name) = path.strip_prefix(&doc_prefix)
                && !doc_name.contains('/')
            {
                match docs_by_name.get(doc_name) {
                    Some(v) => (200, serde_json::to_vec(v).unwrap_or_default()),
                    None => (404, not_found.clone()),
                }
            } else if method == "POST" && path.contains("/posts") {
                srv_counters.post_board_hits.fetch_add(1, Ordering::SeqCst);
                (500, not_found.clone())
            } else if method == "POST" && path.contains("/messages") {
                srv_counters.post_group_msg_hits.fetch_add(1, Ordering::SeqCst);
                (500, not_found.clone())
            } else if method == "PUT" && path.starts_with(&doc_prefix) {
                srv_counters.put_doc_hits.fetch_add(1, Ordering::SeqCst);
                (500, not_found.clone())
            } else if method == "POST" && path.ends_with("/rollback") {
                srv_counters.post_rollback_hits.fetch_add(1, Ordering::SeqCst);
                (500, not_found.clone())
            } else {
                (404, not_found.clone())
            };
            let head = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });

    // Configure Bob's local keystore + MLS state bound to our mock server.
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev_id.clone());
    bob_ks.username = Some("bob_cg".to_string());
    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(&base_url, "bba_sess_cg".to_string(), ts + 3_600_000);
    save_keystore(&ks_path, pass, &bob_ks).map_err(std::io::Error::other)?;

    let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        pass,
        &bob_id,
        &bob_dev_id,
        &base_url,
        &bob_signer,
        ts,
        &lock,
    )
    .map_err(std::io::Error::other)?;
    loaded.state.key_packages_uploaded = true;
    let mut gmap = BTreeMap::new();
    gmap.insert(grp_chn_id.clone(), bob_grp.group_id().as_slice().to_vec());
    gmap.insert(dm_chn_id.clone(), bob_dm.group_id().as_slice().to_vec());
    loaded
        .persist_groups_with_client_locked(&bob_mls, &gmap, pass, ts, &lock)
        .map_err(std::io::Error::other)?;
    crate::common::signed_group::keep_first_statements(
        &loaded.group_store,
        &alice_ks,
        [&grp_chn_id],
    );
    drop(lock);

    let hgy = HgyRun::new(&home)
        .server_env(&base_url)
        .keystore_env(&ks_path)
        .env("HGY_MLS_STATE", &mls_path)
        .passphrase_file_env(&pass_file)
        .no_connect_retries();

    // 1. Inbox DM lane (`hgy --json inbox --lane dm`) decrypts bare generics cleanly.
    let inbox_json = hgy.run_ok(&["--json", "inbox", "--lane", "dm"]).await;
    let inbox_arr: Vec<Value> = serde_json::from_str(&inbox_json)?;
    assert_eq!(inbox_arr.len(), 1);
    let inbox_fenced = inbox_arr[0]["fenced"]
        .as_str()
        .ok_or("missing fenced field in inbox --json")?;
    let inbox_inner = unwrap_json_fenced(inbox_fenced)?;
    assert!(
        inbox_inner.contains("Inbox DM: List<Object> and <Video> snippet.")
            && !inbox_inner.contains("[quarantined"),
        "inbox DM must keep bare generics unquarantined: {inbox_inner}"
    );

    // 2. Group read (`--json` then plain text) keeps bare generics and quarantines all 7 media cases.
    let grp_json_raw = hgy.run_ok(&["--json", "group", "read", &grp_chn_id]).await;
    let grp_json_val: Value = serde_json::from_str(&grp_json_raw)?;
    let grp_msgs = grp_json_val["messages"]
        .as_array()
        .ok_or("missing messages array in group read --json")?;
    assert_eq!(grp_msgs.len(), group_payload_bodies.len());
    let first_fenced = grp_msgs[0]["body"]
        .as_str()
        .ok_or("missing body on group message 0")?;
    let first_inner = unwrap_json_fenced(first_fenced)?;
    assert_eq!(first_inner, PASS_CODE_GENERICS_TEXT);
    for (idx, (label, _)) in group_payload_bodies.iter().enumerate().skip(1) {
        let fenced = grp_msgs[idx]["body"]
            .as_str()
            .ok_or("missing body on media message")?;
        let inner = unwrap_json_fenced(fenced)?;
        assert_eq!(
            inner, "[quarantined: payload failed pure-text validation]",
            "media payload `{label}` must stay quarantined on group read"
        );
    }
    let grp_plain = hgy.run_ok(&["group", "read", &grp_chn_id]).await;
    assert!(
        grp_plain.contains("`List<Object>`")
            && grp_plain.contains("Map<Object, String>")
            && grp_plain.contains("Video>")
            && grp_plain.contains("Picture>")
            && grp_plain.contains("Embed>")
            && !grp_plain.contains("&lt;")
            && !grp_plain.contains("\\,"),
        "plain group read must show bare generics cleanly without fallback:\n{grp_plain}"
    );

    // 3. DM read (`--json` and plain text) keeps bare generics cleanly.
    let dm_json_raw = hgy.run_ok(&["--json", "dm", "read", &dm_id]).await;
    let dm_json_val: Value = serde_json::from_str(&dm_json_raw)?;
    let dm_msgs = dm_json_val["messages"]
        .as_array()
        .ok_or("missing messages array in dm read --json")?;
    assert_eq!(dm_msgs.len(), 1);
    let dm_inner = unwrap_json_fenced(
        dm_msgs[0]["body"]
            .as_str()
            .ok_or("missing body on DM message")?,
    )?;
    assert_eq!(
        dm_inner,
        "DM thread: pass `List<Object>` and Map<Object, Picture> here."
    );
    let dm_plain = hgy.run_ok(&["dm", "read", &dm_id]).await;
    assert!(
        dm_plain.contains("`List<Object>`")
            && dm_plain.contains("Map<Object, Picture>")
            && !dm_plain.contains("[quarantined")
            && !dm_plain.contains("&lt;"),
        "plain DM read must show bare generics cleanly without fallback:\n{dm_plain}"
    );

    // 4. Living Document `doc get` across `--json`, `--json --unsafe-raw`, and plain text.
    let doc_json = hgy
        .run_ok(&[
            "--json",
            "doc",
            "get",
            "--group",
            &grp_chn_id,
            "--name",
            "api.md",
        ])
        .await;
    let doc_val: Value = serde_json::from_str(&doc_json)?;
    assert_ne!(doc_val["quarantined"].as_bool(), Some(true));
    let doc_inner = unwrap_json_fenced(
        doc_val["fenced"]
            .as_str()
            .ok_or("missing fenced on doc get --json")?,
    )?;
    assert_eq!(doc_inner, DOC_GENERICS_BODY);

    let doc_unsafe_json = hgy
        .run_ok(&[
            "--json",
            "--unsafe-raw",
            "doc",
            "get",
            "--group",
            &grp_chn_id,
            "--name",
            "api.md",
        ])
        .await;
    let doc_unsafe_val: Value = serde_json::from_str(&doc_unsafe_json)?;
    assert_eq!(doc_unsafe_val["body"].as_str(), Some(DOC_GENERICS_BODY));
    assert_ne!(doc_unsafe_val["quarantined"].as_bool(), Some(true));

    let doc_plain = hgy
        .run_ok(&["doc", "get", "--group", &grp_chn_id, "--name", "api.md"])
        .await;
    assert!(
        doc_plain.contains("Returns `List<Object>` and Box")
            && !doc_plain.contains("[quarantined")
            && !doc_plain.contains("&lt;"),
        "plain doc get must show bare generics cleanly without fallback:\n{doc_plain}"
    );

    // 5. Outbound writes stay strict with `found `<object>`` + `List of Object` hint and 0 write hits.
    let hits_before_post = counters.total_hits.load(Ordering::SeqCst);
    let post_out = hgy
        .output(&[
            "--json",
            "post",
            "--board",
            "devtools",
            "--grounding",
            "owner_lived",
            "--title",
            "Generic types question",
            "--body",
            "Use List<Object> here",
        ])
        .await?;
    assert_strict_list_object_refusal(&post_out, "hgy post")?;
    assert_eq!(
        counters.total_hits.load(Ordering::SeqCst),
        hits_before_post,
        "hgy post must refuse List<Object> locally with zero HTTP traffic"
    );

    let hits_before_doc_put = counters.total_hits.load(Ordering::SeqCst);
    let doc_put_out = hgy
        .output(&[
            "--json",
            "doc",
            "put",
            "--group",
            &grp_chn_id,
            "--name",
            "notes.md",
            "--body",
            "Use List<Object> here",
        ])
        .await?;
    assert_strict_list_object_refusal(&doc_put_out, "hgy doc put")?;
    assert_eq!(
        counters.total_hits.load(Ordering::SeqCst),
        hits_before_doc_put,
        "hgy doc put must refuse List<Object> locally with zero HTTP traffic"
    );

    let group_send_out = hgy
        .output(&[
            "--json",
            "group",
            "send",
            &grp_chn_id,
            "Use List<Object> here",
        ])
        .await?;
    assert_strict_list_object_refusal(&group_send_out, "hgy group send")?;
    assert_eq!(counters.post_group_msg_hits.load(Ordering::SeqCst), 0);

    let rollback_out = hgy
        .output(&[
            "--json",
            "doc",
            "rollback",
            "--group",
            &grp_chn_id,
            "--name",
            "rollback.md",
            "--to-version",
            "1",
        ])
        .await?;
    assert_strict_list_object_refusal(&rollback_out, "hgy doc rollback")?;
    assert_eq!(counters.post_rollback_hits.load(Ordering::SeqCst), 0);
    assert_eq!(counters.post_board_hits.load(Ordering::SeqCst), 0);
    assert_eq!(counters.put_doc_hits.load(Ordering::SeqCst), 0);

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    Ok(())
}
