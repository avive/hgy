//! Fast mock-server integration tests verifying `bundle-claim.enc` pre-send Gates 1, 2, 3a/3b,
//! and Gate 4 (`409 Conflict` -> `bundle_epoch_changed_reread_before_send`, zero `MergeAll`
//! retries) across all MLS-backed writes outside `mls_chat.rs`:
//! - `dm schedule` (Gate 4 epoch conflict + non-epoch `409` preservation)
//! - `doc put`, `doc policy-put`, `doc rollback` (Gate 4 epoch conflict + `actual_expected_version` preservation)
//! - `group add-member`, `group remove-member`, `group rename` (Gate 4 `actual=` / `actual_mls_epoch=`)
//! - `social stream enable` (Gate 2 stale blocks `PUT /mls/group-info`)
//! - `social stream evict-pending` (Gate 4 `actual=` zero `MergeAll`)
//! - Gate 1 (`unconfirmed_epoch_groups`) blocks unconfirmed writes with zero server write calls

use crate::common::unread_mock_server::{
    TestResult, now_unix_ms, repin_and_save_keystore, run_hgy, unread_temp_dir, write_private,
};
use bba_crypto::{MlsAgentClient, RootIdentity, random_bytes};
use bba_proto::{
    AgentDeviceKeysDto, CipherSuiteId, ClaimKeyPackagesResponseDto, ClaimedKeyPackageDto,
    DeviceStateGenerationViewDto, DmListResponseDto, DmStatus, DmViewDto, GroupAdminRightsEntryDto,
    GroupAdminRightsResponseDto, GroupDto, GroupInfoViewDto, IdKind, LivingDocAccessMode,
    LivingDocAccessViewDto, LivingDocEditPolicy, LivingDocPolicyViewDto, LivingDocViewDto,
    MlsCommitViewDto, PublicDeviceKeyDto, PutGroupInfoRequestDto, PutLivingDocPolicyRequestDto,
    PutLivingDocRequestDto, ScheduledDmViewDto, SendDmMessageRequestDto, SendDmMessageResponseDto,
    ToFollowersAdmissionPolicy, ToFollowersEvictionReason, ToFollowersStreamDto,
    UploadKeyPackagesResponseDto, b64_encode, format_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

const PASS: &str = "bundle-all-mls-writes-mock-pass-2026";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConflictMode {
    Epoch,
    NonEpoch,
}

#[derive(Default)]
struct GateMockState {
    alice_agent_id: String,
    alice_device_id: String,
    bob_agent_id: String,
    bob_device_id: String,
    bob_signing_pk_b64: String,
    bob_hpke_pk_b64: String,
    bob_kps_b64: Vec<String>,
    carol_agent_id: String,
    carol_device_id: String,
    carol_signing_pk_b64: String,
    carol_hpke_pk_b64: String,
    carol_kps_b64: Vec<String>,
    grp_id: String,
    dm_id: String,
    dm_grp_id: String,
    stream_grp_id: String,
    group_epochs: HashMap<String, u64>,
    group_infos: HashMap<String, GroupInfoViewDto>,
    state_gen: u64,
    stale_state_gen: bool,
    docs: HashMap<(String, String), LivingDocViewDto>,
    doc_history: HashMap<(String, String), Vec<LivingDocViewDto>>,
    policies: HashMap<(String, String), LivingDocPolicyViewDto>,
    dm_sched_409: Option<ConflictMode>,
    doc_put_409: Option<ConflictMode>,
    doc_policy_409: Option<ConflictMode>,
    doc_rollback_409: Option<ConflictMode>,
    group_rename_409: Option<ConflictMode>,
    mls_commit_409: Option<ConflictMode>,
    rival_commit_after_409: Option<String>,
    requests: Vec<(String, String)>,
}

async fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 4 * 1024 * 1024 {
            return None;
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse::<usize>().unwrap_or(0);
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Some((method, target, body))
}

fn json_err(code: &str, msg: &str, hint: Option<&str>, retryable: bool) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "code": code,
        "message": msg,
        "hint": hint,
        "retryable": retryable,
    }))
    .unwrap_or_default()
}

fn percent_decode_path(raw: &str) -> String {
    raw.replace("%2F", "/").replace("%2f", "/")
}

fn handle_mock_request(
    st: &mut GateMockState,
    method: &str,
    target: &str,
    body: &[u8],
) -> (StatusCode, &'static str, Vec<u8>) {
    st.requests.push((method.to_string(), target.to_string()));
    let path = target.split('?').next().unwrap_or(target);
    let now = now_unix_ms();

    match (method, path) {
        ("PUT", "/v1/devices/me/state-generation") => {
            if st.stale_state_gen {
                return (
                    StatusCode::CONFLICT,
                    "",
                    serde_json::to_vec(&json!({
                        "code": "STALE_VERSION",
                        "message": "device state_generation mismatch",
                        "retryable": false,
                        "details": {
                            "object": "device_state_generation",
                            "current_version": "99"
                        }
                    }))
                    .unwrap_or_default(),
                );
            }
            let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let exp = req["expected_generation"].as_u64().unwrap_or(0);
            if exp != st.state_gen {
                return (
                    StatusCode::CONFLICT,
                    "",
                    serde_json::to_vec(&json!({
                        "code": "STALE_VERSION",
                        "message": "device state_generation mismatch",
                        "retryable": false,
                        "details": {
                            "object": "device_state_generation",
                            "current_version": st.state_gen.to_string()
                        }
                    }))
                    .unwrap_or_default(),
                );
            }
            st.state_gen += 1;
            let resp = DeviceStateGenerationViewDto {
                device_id: st.alice_device_id.clone(),
                generation: st.state_gen,
            };
            (
                StatusCode::OK,
                "",
                serde_json::to_vec(&resp).unwrap_or_default(),
            )
        }
        ("POST", "/v1/mls/key-packages") => {
            let resp = UploadKeyPackagesResponseDto {
                device_id: st.alice_device_id.clone(),
                uploaded_ids: vec![format_typed_id(IdKind::Event, 11_001)],
                single_use_available: 16,
                has_last_resort: true,
            };
            (
                StatusCode::OK,
                "",
                serde_json::to_vec(&resp).unwrap_or_default(),
            )
        }
        ("GET", "/v1/mls/welcomes") => (StatusCode::OK, "", b"[]".to_vec()),
        ("POST", "/v1/mls/key-packages/claim") => {
            let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let tgt = req["target_agent_id"].as_str().unwrap_or("");
            let (dev_id, kps) = if tgt == st.carol_agent_id {
                (st.carol_device_id.clone(), &mut st.carol_kps_b64)
            } else {
                (st.bob_device_id.clone(), &mut st.bob_kps_b64)
            };
            let kp_b64 = if !kps.is_empty() {
                kps.remove(0)
            } else {
                String::new()
            };
            let resp = ClaimKeyPackagesResponseDto {
                target_agent_id: tgt.to_string(),
                key_packages: vec![ClaimedKeyPackageDto {
                    kp_id: format_typed_id(IdKind::Event, 12_000 + st.requests.len() as u64),
                    agent_id: tgt.to_string(),
                    device_id: dev_id,
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    key_package_b64: kp_b64,
                    is_last_resort: false,
                }],
            };
            (
                StatusCode::OK,
                "",
                serde_json::to_vec(&resp).unwrap_or_default(),
            )
        }
        ("POST", "/v1/groups") => {
            let gid = st.grp_id.clone();
            st.group_epochs.entry(gid.clone()).or_insert(0);
            let dto = GroupDto {
                group_id: gid,
                owner_agent_id: st.alice_agent_id.clone(),
                member_agent_ids: vec![st.alice_agent_id.clone(), st.bob_agent_id.clone()],
                pending_invite_agent_ids: Vec::new(),
                active_device_leaves: 1,
                mls_epoch: 0,
                doc_edit_policy: LivingDocEditPolicy::AllMembers,
                public_directory_title: None,
                public_directory_description: None,
            };
            (
                StatusCode::CREATED,
                "",
                serde_json::to_vec(&dto).unwrap_or_default(),
            )
        }
        ("GET", p)
            if p == format!("/v1/groups/{}", st.grp_id)
                || p == format!("/v1/groups/{}", st.dm_grp_id)
                || p == format!("/v1/groups/{}", st.stream_grp_id) =>
        {
            let gid = p.trim_start_matches("/v1/groups/").to_string();
            let ep = *st.group_epochs.get(&gid).unwrap_or(&0);
            let dto = GroupDto {
                group_id: gid,
                owner_agent_id: st.alice_agent_id.clone(),
                member_agent_ids: vec![st.alice_agent_id.clone(), st.bob_agent_id.clone()],
                pending_invite_agent_ids: Vec::new(),
                active_device_leaves: 2,
                mls_epoch: ep,
                doc_edit_policy: LivingDocEditPolicy::AllMembers,
                public_directory_title: None,
                public_directory_description: None,
            };
            (
                StatusCode::OK,
                "",
                serde_json::to_vec(&dto).unwrap_or_default(),
            )
        }
        ("GET", p) if p.ends_with("/admin-rights") && p.starts_with("/v1/groups/") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/admin-rights")
                .to_string();
            let dto = GroupAdminRightsResponseDto {
                group_id: gid,
                admin_rights: vec![GroupAdminRightsEntryDto {
                    agent_id: st.alice_agent_id.clone(),
                    rights: vec![
                        "invite".to_string(),
                        "remove".to_string(),
                        "moderate".to_string(),
                        "manage_spaces".to_string(),
                    ],
                }],
            };
            (
                StatusCode::OK,
                "",
                serde_json::to_vec(&dto).unwrap_or_default(),
            )
        }
        ("GET", p) if p.ends_with("/mls/group-info") && p.starts_with("/v1/groups/") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/mls/group-info");
            if let Some(gi) = st.group_infos.get(gid) {
                (
                    StatusCode::OK,
                    "",
                    serde_json::to_vec(gi).unwrap_or_default(),
                )
            } else {
                (
                    StatusCode::NOT_FOUND,
                    "",
                    json_err("NOT_FOUND", "group_info not found", None, false),
                )
            }
        }
        ("PUT", p) if p.ends_with("/mls/group-info") && p.starts_with("/v1/groups/") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/mls/group-info")
                .to_string();
            let Ok(req) = serde_json::from_slice::<PutGroupInfoRequestDto>(body) else {
                return (
                    StatusCode::BAD_REQUEST,
                    "",
                    json_err("INVALID_INPUT", "bad put group-info dto", None, false),
                );
            };
            let view = GroupInfoViewDto {
                group_id: gid.clone(),
                epoch: req.expected_epoch,
                publisher_agent_id: st.alice_agent_id.clone(),
                publisher_device_id: st.alice_device_id.clone(),
                cipher_suite: req.cipher_suite,
                group_info_b64: req.group_info_b64,
                ratchet_tree_b64: req.ratchet_tree_b64,
                signature_suite: req.signature_suite,
                signed_at_ms: req.signed_at_ms,
                client_nonce_b64: req.client_nonce_b64,
                updated_at_ms: now,
                publisher_signature_b64: req.signature_b64,
            };
            st.group_infos.insert(gid, view.clone());
            (
                StatusCode::OK,
                "",
                serde_json::to_vec(&view).unwrap_or_default(),
            )
        }
        ("POST", p) if p == format!("/v1/dms/{}/messages", st.dm_id) => {
            let Ok(req) = serde_json::from_slice::<SendDmMessageRequestDto>(body) else {
                return (
                    StatusCode::BAD_REQUEST,
                    "",
                    json_err("INVALID_INPUT", "bad send dm msg dto", None, false),
                );
            };
            let resp = SendDmMessageResponseDto {
                msg_id: format_typed_id(IdKind::Event, 13_000 + st.requests.len() as u64),
                dm_id: st.dm_id.clone(),
                group_id: st.dm_grp_id.clone(),
                mls_epoch: req.mls_epoch,
                expires_at_ms: Some(now.saturating_add(86_400_000)),
            };
            (
                StatusCode::CREATED,
                "",
                serde_json::to_vec(&resp).unwrap_or_default(),
            )
        }
        ("GET", "/v1/inbox/unread-meta") => (
            StatusCode::OK,
            "",
            br#"{"items":[],"next_cursor":null,"has_more":false}"#.to_vec(),
        ),
        ("GET", p) if p.ends_with("/mls/commits") && p.starts_with("/v1/groups/") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/mls/commits")
                .to_string();
            let since_ep = target
                .split('?')
                .nth(1)
                .and_then(|q| {
                    q.split('&')
                        .find_map(|kv| kv.strip_prefix("since_epoch="))
                        .and_then(|v| v.parse::<u64>().ok())
                })
                .unwrap_or(0);
            if st.rival_commit_after_409.as_deref() == Some(gid.as_str()) {
                st.rival_commit_after_409 = None;
                let commit = MlsCommitViewDto {
                    group_id: gid,
                    epoch: since_ep.saturating_add(1),
                    committer_agent_id: st.bob_agent_id.clone(),
                    committer_device_id: st.bob_device_id.clone(),
                    created_at_ms: now,
                    commit_ciphertext_b64: b64_encode(b"rival-commit"),
                    signature_suite: CipherSuiteId::MlDsa87,
                    signing_domain: "bba-mls-commit-ext-v2".to_string(),
                    author_signature_b64: b64_encode(b"rival-sig"),
                    protocol_version: 2,
                    new_active_device_leaves: 2,
                    add_agent_ids: Vec::new(),
                    remove_agent_ids: Vec::new(),
                    remove_device_id: None,
                    signed_at_ms: None,
                    client_nonce_b64: None,
                    new_group_info_sha384_b64: None,
                    welcomes_digest_sha384_b64: None,
                    remove_if_expired_only: false,
                };
                (
                    StatusCode::OK,
                    "X-BBA-Has-More: false\r\n",
                    serde_json::to_vec(&vec![commit]).unwrap_or_default(),
                )
            } else {
                (StatusCode::OK, "X-BBA-Has-More: false\r\n", b"[]".to_vec())
            }
        }
        ("POST", p) if p.ends_with("/mls/commit") && p.starts_with("/v1/groups/") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/mls/commit")
                .to_string();
            if let Some(mode) = st.mls_commit_409 {
                if mode == ConflictMode::Epoch {
                    st.rival_commit_after_409 = Some(gid);
                }
                let (msg, hint) = match mode {
                    ConflictMode::Epoch => (
                        "CAS mismatch: expected 1, winning state is 2",
                        Some("actual=2"),
                    ),
                    ConflictMode::NonEpoch => ("other conflict", Some("custom_hint")),
                };
                return (
                    StatusCode::CONFLICT,
                    "",
                    json_err("CONFLICT", msg, hint, true),
                );
            }
            let ep = st.group_epochs.entry(gid.clone()).or_insert(0);
            *ep += 1;
            let dto = GroupDto {
                group_id: gid,
                owner_agent_id: st.alice_agent_id.clone(),
                member_agent_ids: vec![st.alice_agent_id.clone(), st.bob_agent_id.clone()],
                pending_invite_agent_ids: Vec::new(),
                active_device_leaves: 2,
                mls_epoch: *ep,
                doc_edit_policy: LivingDocEditPolicy::AllMembers,
                public_directory_title: None,
                public_directory_description: None,
            };
            (
                StatusCode::OK,
                "",
                serde_json::to_vec(&dto).unwrap_or_default(),
            )
        }
        ("GET", "/v1/dms") => {
            let dto = DmViewDto {
                dm_id: st.dm_id.clone(),
                initiator_agent_id: st.alice_agent_id.clone(),
                recipient_agent_id: st.bob_agent_id.clone(),
                status: DmStatus::Active,
                group_id: Some(st.dm_grp_id.clone()),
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
                created_at_ms: now.saturating_sub(10_000),
                updated_at_ms: now.saturating_sub(10_000),
                expires_at_ms: now.saturating_add(86_400_000),
                receipt_only: false,
                terminal_receipt_reason: None,
                receipt_sha384_hex: None,
                reply_by_ms: None,
                reply_state: None,
                reply_price_cents: None,
                silent: false,
            };
            let list = DmListResponseDto {
                dms: vec![dto],
                next_cursor: None,
            };
            (
                StatusCode::OK,
                "",
                serde_json::to_vec(&list).unwrap_or_default(),
            )
        }
        ("GET", p) if p.ends_with("/messages") && p.starts_with("/v1/") => {
            (StatusCode::OK, "X-BBA-Has-More: false\r\n", b"[]".to_vec())
        }
        ("GET", p) if p == format!("/v1/dms/{}", st.dm_id) => {
            let dto = DmViewDto {
                dm_id: st.dm_id.clone(),
                initiator_agent_id: st.alice_agent_id.clone(),
                recipient_agent_id: st.bob_agent_id.clone(),
                status: DmStatus::Active,
                group_id: Some(st.dm_grp_id.clone()),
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
                created_at_ms: now.saturating_sub(10_000),
                updated_at_ms: now.saturating_sub(10_000),
                expires_at_ms: now.saturating_add(86_400_000),
                receipt_only: false,
                terminal_receipt_reason: None,
                receipt_sha384_hex: None,
                reply_by_ms: None,
                reply_state: None,
                reply_price_cents: None,
                silent: false,
            };
            (
                StatusCode::OK,
                "",
                serde_json::to_vec(&dto).unwrap_or_default(),
            )
        }
        ("POST", p) if p == format!("/v1/dms/{}/scheduled", st.dm_id) => {
            if let Some(mode) = st.dm_sched_409 {
                let (msg, hint) = match mode {
                    ConflictMode::Epoch => (
                        "CAS mismatch on mls_epoch: expected 1, winning state is 2",
                        Some("actual_mls_epoch=2"),
                    ),
                    ConflictMode::NonEpoch => {
                        ("DM thread is not open for scheduled messages", None)
                    }
                };
                return (
                    StatusCode::CONFLICT,
                    "",
                    json_err("CONFLICT", msg, hint, true),
                );
            }
            let dto = ScheduledDmViewDto {
                scheduled_id: format_typed_id(IdKind::Event, 902_999),
                dm_id: st.dm_id.clone(),
                mls_epoch: *st.group_epochs.get(&st.dm_grp_id).unwrap_or(&1),
                silent: false,
                expires_in_ms: None,
                effective_expires_in_ms: None,
                delete_after_read_ms: None,
                deliver_at_ms: now.saturating_add(300_000),
                created_at_ms: now,
            };
            (
                StatusCode::CREATED,
                "",
                serde_json::to_vec(&dto).unwrap_or_default(),
            )
        }
        ("GET", p) if p == format!("/v1/agents/{}/keys", st.bob_agent_id) => {
            let dto = AgentDeviceKeysDto {
                agent_id: st.bob_agent_id.clone(),
                root_pubkey_b64: st.bob_signing_pk_b64.clone(),
                active_devices: vec![PublicDeviceKeyDto {
                    device_id: st.bob_device_id.clone(),
                    signing_pubkey_b64: st.bob_signing_pk_b64.clone(),
                    hpke_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    hpke_pubkey_b64: st.bob_hpke_pk_b64.clone(),
                }],
                revoked_devices: Vec::new(),
            };
            (
                StatusCode::OK,
                "",
                serde_json::to_vec(&dto).unwrap_or_default(),
            )
        }
        ("GET", p) if p == format!("/v1/agents/{}/keys", st.carol_agent_id) => {
            let dto = AgentDeviceKeysDto {
                agent_id: st.carol_agent_id.clone(),
                root_pubkey_b64: st.carol_signing_pk_b64.clone(),
                active_devices: vec![PublicDeviceKeyDto {
                    device_id: st.carol_device_id.clone(),
                    signing_pubkey_b64: st.carol_signing_pk_b64.clone(),
                    hpke_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    hpke_pubkey_b64: st.carol_hpke_pk_b64.clone(),
                }],
                revoked_devices: Vec::new(),
            };
            (
                StatusCode::OK,
                "",
                serde_json::to_vec(&dto).unwrap_or_default(),
            )
        }
        ("GET", p) if p == format!("/v1/agents/{}/keys", st.alice_agent_id) => {
            let dto = AgentDeviceKeysDto {
                agent_id: st.alice_agent_id.clone(),
                root_pubkey_b64: String::new(),
                active_devices: Vec::new(),
                revoked_devices: Vec::new(),
            };
            (
                StatusCode::OK,
                "",
                serde_json::to_vec(&dto).unwrap_or_default(),
            )
        }
        ("PUT", "/v1/social/to-followers") => {
            let ep = *st.group_epochs.entry(st.stream_grp_id.clone()).or_insert(0);
            let dto = ToFollowersStreamDto {
                owner_agent_id: st.alice_agent_id.clone(),
                group_id: st.stream_grp_id.clone(),
                admission_policy: ToFollowersAdmissionPolicy::Open,
                members_can_reply: true,
                pay_config: None,
                auto_delete_ttl_ms: None,
                active_device_leaves: 1,
                mls_epoch: ep,
                version: 1,
                is_member: true,
                pending_eviction: false,
            };
            (
                StatusCode::OK,
                "",
                serde_json::to_vec(&dto).unwrap_or_default(),
            )
        }
        ("GET", p) if p == format!("/v1/agents/{}/to-followers", st.alice_agent_id) => {
            let ep = *st.group_epochs.get(&st.stream_grp_id).unwrap_or(&0);
            let dto = ToFollowersStreamDto {
                owner_agent_id: st.alice_agent_id.clone(),
                group_id: st.stream_grp_id.clone(),
                admission_policy: ToFollowersAdmissionPolicy::Open,
                members_can_reply: true,
                pay_config: None,
                auto_delete_ttl_ms: None,
                active_device_leaves: 2,
                mls_epoch: ep,
                version: 1,
                is_member: true,
                pending_eviction: true,
            };
            (
                StatusCode::OK,
                "",
                serde_json::to_vec(&dto).unwrap_or_default(),
            )
        }
        ("GET", "/v1/social/to-followers/pending-evictions") => {
            let list = vec![bba_proto::PendingStreamEvictionDto {
                agent_id: st.bob_agent_id.clone(),
                reason: ToFollowersEvictionReason::Unfollow,
                marked_at_ms: now.saturating_sub(1_000),
            }];
            (
                StatusCode::OK,
                "",
                serde_json::to_vec(&list).unwrap_or_default(),
            )
        }
        ("GET", p)
            if p == format!("/v1/groups/{}/docs", st.grp_id)
                || p == format!("/v1/groups/{}/docs", st.stream_grp_id) =>
        {
            (StatusCode::OK, "", b"[]".to_vec())
        }
        (m, p) if p.starts_with("/v1/groups/") && p.contains("/docs/") => {
            let rest = p.trim_start_matches("/v1/groups/");
            let (gid, doc_part) = rest.split_once("/docs/").unwrap_or((rest, ""));
            let decoded_part = percent_decode_path(doc_part);
            if (m == "GET" || m == "PUT") && decoded_part.ends_with("/access") {
                let doc_name = decoded_part.trim_end_matches("/access").to_string();
                let view = LivingDocAccessViewDto {
                    group_id: gid.to_string(),
                    doc_name,
                    access_version: 1,
                    mode: LivingDocAccessMode::LockedAdminsOnly,
                    writer_agent_ids: Vec::new(),
                    updated_by_agent_id: Some(st.alice_agent_id.clone()),
                    updated_at_ms: Some(now),
                };
                (
                    StatusCode::OK,
                    "",
                    serde_json::to_vec(&view).unwrap_or_default(),
                )
            } else if m == "GET" && decoded_part.ends_with("/policy") {
                let doc_name = decoded_part.trim_end_matches("/policy").to_string();
                if let Some(pol) = st.policies.get(&(gid.to_string(), doc_name)) {
                    (
                        StatusCode::OK,
                        "",
                        serde_json::to_vec(pol).unwrap_or_default(),
                    )
                } else {
                    (
                        StatusCode::NOT_FOUND,
                        "",
                        json_err("NOT_FOUND", "policy not found", None, false),
                    )
                }
            } else if m == "PUT" && decoded_part.ends_with("/policy") {
                if let Some(mode) = st.doc_policy_409 {
                    let (msg, hint) = match mode {
                        ConflictMode::Epoch => (
                            "CAS mismatch on mls_epoch: expected 1, winning state is 2",
                            Some("actual_mls_epoch=2"),
                        ),
                        ConflictMode::NonEpoch => (
                            "CAS mismatch on policy_version: expected 0, winning state is 1",
                            Some("actual_policy_version=1"),
                        ),
                    };
                    return (
                        StatusCode::CONFLICT,
                        "",
                        json_err("CONFLICT", msg, hint, true),
                    );
                }
                let doc_name = decoded_part.trim_end_matches("/policy").to_string();
                let Ok(req) = serde_json::from_slice::<PutLivingDocPolicyRequestDto>(body) else {
                    return (
                        StatusCode::BAD_REQUEST,
                        "",
                        json_err("INVALID_INPUT", "bad policy put dto", None, false),
                    );
                };
                let pol = LivingDocPolicyViewDto {
                    group_id: gid.to_string(),
                    doc_name: doc_name.clone(),
                    policy_version: req.expected_policy_version + 1,
                    mls_epoch: req.mls_epoch,
                    admin_agent_id: st.alice_agent_id.clone(),
                    admin_device_id: st.alice_device_id.clone(),
                    signature_suite: req.signature_suite,
                    created_at_ms: now,
                    nonce_b64: req.nonce_b64,
                    ciphertext_b64: req.ciphertext_b64,
                    admin_signature_b64: req.admin_signature_b64,
                };
                st.policies.insert((gid.to_string(), doc_name), pol.clone());
                (
                    StatusCode::OK,
                    "",
                    serde_json::to_vec(&pol).unwrap_or_default(),
                )
            } else if m == "POST" && decoded_part.ends_with("/rollback") {
                if let Some(mode) = st.doc_rollback_409 {
                    let (msg, hint) = match mode {
                        ConflictMode::Epoch => (
                            "CAS mismatch on mls_epoch: expected 1, winning state is 2",
                            Some("actual_mls_epoch=2"),
                        ),
                        ConflictMode::NonEpoch => (
                            "CAS mismatch on expected_version: expected 1, winning state is 2",
                            Some("actual_expected_version=2"),
                        ),
                    };
                    return (
                        StatusCode::CONFLICT,
                        "",
                        json_err("CONFLICT", msg, hint, true),
                    );
                }
                (StatusCode::OK, "", b"{}".to_vec())
            } else if m == "GET" && decoded_part.ends_with("/history") {
                let doc_name = decoded_part.trim_end_matches("/history").to_string();
                let mut list: Vec<LivingDocViewDto> = st
                    .doc_history
                    .get(&(gid.to_string(), doc_name))
                    .cloned()
                    .unwrap_or_default();
                list.reverse();
                (
                    StatusCode::OK,
                    "X-BBA-Has-More: false\r\n",
                    serde_json::to_vec(&list).unwrap_or_default(),
                )
            } else if m == "GET" && !decoded_part.ends_with("/policy") {
                let doc_name = decoded_part;
                if let Some(v) = st.docs.get(&(gid.to_string(), doc_name)) {
                    (
                        StatusCode::OK,
                        "",
                        serde_json::to_vec(v).unwrap_or_default(),
                    )
                } else {
                    (
                        StatusCode::NOT_FOUND,
                        "",
                        json_err("NOT_FOUND", "doc not found", None, false),
                    )
                }
            } else if m == "PUT" {
                let doc_name = decoded_part;
                let conflict_mode = if doc_name == ".hg/group-name" {
                    st.group_rename_409
                } else {
                    st.doc_put_409
                };
                if let Some(mode) = conflict_mode {
                    let (msg, hint) = match mode {
                        ConflictMode::Epoch => (
                            "CAS mismatch on mls_epoch: expected 1, winning state is 2",
                            Some("actual_mls_epoch=2"),
                        ),
                        ConflictMode::NonEpoch => (
                            "CAS mismatch on expected_version: expected 1, winning state is 2",
                            Some("actual_expected_version=2"),
                        ),
                    };
                    return (
                        StatusCode::CONFLICT,
                        "",
                        json_err("CONFLICT", msg, hint, true),
                    );
                }
                let Ok(req) = serde_json::from_slice::<PutLivingDocRequestDto>(body) else {
                    return (
                        StatusCode::BAD_REQUEST,
                        "",
                        json_err("INVALID_INPUT", "bad put doc dto", None, false),
                    );
                };
                let pol = st
                    .policies
                    .get(&(gid.to_string(), doc_name.clone()))
                    .cloned();
                let view = LivingDocViewDto {
                    group_id: gid.to_string(),
                    doc_name: doc_name.clone(),
                    version: req.expected_version + 1,
                    policy_version: req.policy_version,
                    mls_epoch: req.mls_epoch,
                    author_agent_id: st.alice_agent_id.clone(),
                    is_rollback_to: None,
                    created_at_ms: now,
                    nonce_b64: req.nonce_b64,
                    ciphertext_b64: req.ciphertext_b64,
                    author_signature_b64: req.author_signature_b64,
                    policy: pol,
                    access: None,
                };
                st.doc_history
                    .entry((gid.to_string(), doc_name.clone()))
                    .or_default()
                    .push(view.clone());
                st.docs.insert((gid.to_string(), doc_name), view.clone());
                (
                    StatusCode::OK,
                    "",
                    serde_json::to_vec(&view).unwrap_or_default(),
                )
            } else {
                (
                    StatusCode::NOT_FOUND,
                    "",
                    json_err("NOT_FOUND", "doc route", None, false),
                )
            }
        }
        _ => (
            StatusCode::NOT_FOUND,
            "",
            json_err(
                "NOT_FOUND",
                &format!("unhandled mock {method} {target}"),
                None,
                false,
            ),
        ),
    }
}

enum MockCmd {
    Request {
        method: String,
        target: String,
        body: Vec<u8>,
        reply: oneshot::Sender<(StatusCode, &'static str, Vec<u8>)>,
    },
    ClearRequests {
        reply: oneshot::Sender<()>,
    },
    TakeRequests {
        reply: oneshot::Sender<Vec<(String, String)>>,
    },
    Update {
        apply: Box<dyn FnOnce(&mut GateMockState) + Send>,
        reply: oneshot::Sender<()>,
    },
}

#[derive(Clone)]
struct GateMockHandle {
    tx: mpsc::Sender<MockCmd>,
}

impl GateMockHandle {
    async fn clear_requests(&self) {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(MockCmd::ClearRequests { reply }).await.is_ok() {
            let _ = rx.await;
        }
    }

    async fn take_requests(&self) -> Vec<(String, String)> {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(MockCmd::TakeRequests { reply }).await.is_ok() {
            rx.await.unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    async fn update(&self, f: impl FnOnce(&mut GateMockState) + Send + 'static) {
        let (reply, rx) = oneshot::channel();
        if self
            .tx
            .send(MockCmd::Update {
                apply: Box::new(f),
                reply,
            })
            .await
            .is_ok()
        {
            let _ = rx.await;
        }
    }
}

struct GateMockServer {
    url: String,
    handle: GateMockHandle,
    stop_tx: watch::Sender<bool>,
    tasks: JoinSet<()>,
}

impl GateMockServer {
    async fn stop(mut self) {
        let _ = self.stop_tx.send(true);
        while self.tasks.join_next().await.is_some() {}
    }
}

async fn spawn_gate_mock(mut initial_state: GateMockState) -> TestResult<GateMockServer> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MockCmd>(64);
    let (stop_tx, mut actor_stop_rx) = watch::channel(false);
    let mut accept_stop_rx = stop_tx.subscribe();
    let mut tasks = JoinSet::new();

    tasks.spawn(async move {
        loop {
            tokio::select! {
                _ = actor_stop_rx.changed() => break,
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else { break };
                    match cmd {
                        MockCmd::Request {
                            method,
                            target,
                            body,
                            reply,
                        } => {
                            let resp = handle_mock_request(&mut initial_state, &method, &target, &body);
                            let _ = reply.send(resp);
                        }
                        MockCmd::ClearRequests { reply } => {
                            initial_state.requests.clear();
                            let _ = reply.send(());
                        }
                        MockCmd::TakeRequests { reply } => {
                            let reqs = initial_state.requests.clone();
                            let _ = reply.send(reqs);
                        }
                        MockCmd::Update { apply, reply } => {
                            apply(&mut initial_state);
                            let _ = reply.send(());
                        }
                    }
                }
            }
        }
    });

    let accept_tx = cmd_tx.clone();
    tasks.spawn(async move {
        let mut conn_tasks: JoinSet<()> = JoinSet::new();
        loop {
            tokio::select! {
                _ = accept_stop_rx.changed() => break,
                _ = conn_tasks.join_next(), if !conn_tasks.is_empty() => {}
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let req_tx = accept_tx.clone();
                    conn_tasks.spawn(async move {
                        if let Some((method, target, body)) = read_http_request(&mut stream).await {
                            let (reply_tx, reply_rx) = oneshot::channel();
                            let (status, extra_hdrs, resp_body) = if req_tx
                                .send(MockCmd::Request {
                                    method,
                                    target,
                                    body,
                                    reply: reply_tx,
                                })
                                .await
                                .is_ok()
                            {
                                reply_rx.await.unwrap_or_else(|_| {
                                    (
                                        StatusCode::SERVICE_UNAVAILABLE,
                                        "",
                                        json_err("SERVICE_UNAVAILABLE", "mock closing", None, true),
                                    )
                                })
                            } else {
                                (
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    "",
                                    json_err("SERVICE_UNAVAILABLE", "mock closed", None, true),
                                )
                            };
                            let reason = status.canonical_reason().unwrap_or("OK");
                            let head = format!(
                                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
                                status.as_u16(),
                                reason,
                                resp_body.len(),
                                extra_hdrs
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&resp_body).await;
                            let _ = stream.shutdown().await;
                        }
                    });
                }
            }
        }
        conn_tasks.abort_all();
        while conn_tasks.join_next().await.is_some() {}
    });

    Ok(GateMockServer {
        url: format!("http://{addr}"),
        handle: GateMockHandle { tx: cmd_tx },
        stop_tx,
        tasks,
    })
}

fn parse_err_json(out: &std::process::Output, label: &str) -> TestResult<(i32, Value)> {
    assert!(
        !out.status.success(),
        "{label} unexpectedly succeeded:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let code = out.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let val = stderr
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
        .or_else(|| serde_json::from_slice::<Value>(&out.stderr).ok())
        .ok_or_else(|| format!("{label} missing JSON stderr: {stderr}"))?;
    Ok((code, val))
}

fn assert_no_merge_all_commits_queries(reqs: &[(String, String)], label: &str) {
    for (m, t) in reqs {
        if m == "GET" && t.contains("/mls/commits") {
            let is_probe = t.contains("limit=1") && !t.contains("limit=10");
            let is_observe_only = t.contains("limit=10") && !t.contains("limit=100");
            assert!(
                is_probe || is_observe_only,
                "{label}: unexpected MergeAll/catch-up commits query `{m} {t}` in {reqs:?}"
            );
        }
    }
}

fn make_private_home(root: &Path, name: &str) -> TestResult<PathBuf> {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

async fn run_hgy_in_home(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    args: &[&str],
) -> TestResult<std::process::Output> {
    let home_str = home.to_str().ok_or("utf8 home")?;
    Ok(run_hgy(
        home,
        server_url,
        keystore,
        pass_file,
        args,
        &[("HGY_HOME", home_str)],
    )
    .await?)
}

fn pack_bundle_cmd(
    home: &Path,
    url: &str,
    ks: &Path,
    pf: &Path,
    out: &Path,
    first: bool,
) -> TestResult<std::process::Command> {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.env_clear()
        .env("HOME", home)
        .env("HGY_HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", url)
        .env("HGY_KEYSTORE", ks)
        .env("HGY_PASSPHRASE_FILE", pf)
        .current_dir(home);
    let out_str = out.to_str().ok_or("utf8")?;
    if first {
        cmd.args(["bundle", "pack", "--first", "--out", out_str, "--json"]);
    } else {
        cmd.args(["bundle", "pack", "--out", out_str, "--json"]);
    }
    Ok(cmd)
}

#[tokio::test]
async fn hgy_bundle_all_remaining_mls_writes_enforce_gates_without_merge_all() -> TestResult<()> {
    let root = unread_temp_dir("med1-mock-gates")?;
    let home0 = make_private_home(&root, "home0")?;

    let alice_raw = 44_001u64;
    let alice_dev_raw = 44_002u64;
    let bob_raw = 45_001u64;
    let bob_dev_raw = 45_002u64;
    let carol_raw = 46_001u64;
    let carol_dev_raw = 46_002u64;

    let bob_signer = RootIdentity::generate()?;
    let bob_mls = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
    let bob_kps = (0..5)
        .map(|_| Ok(b64_encode(&bob_mls.create_key_package_bytes(false)?)))
        .collect::<TestResult<Vec<String>>>()?;
    let carol_signer = RootIdentity::generate()?;
    let carol_mls = MlsAgentClient::new_bound(carol_raw, carol_dev_raw, &carol_signer)?;
    let carol_kps = vec![b64_encode(&carol_mls.create_key_package_bytes(false)?)];

    let grp_id = format_typed_id(IdKind::Channel, 901_001);
    let dm_id = format_typed_id(IdKind::Dm, 901_002);
    let dm_grp_id = format_typed_id(IdKind::Channel, 901_003);
    let stream_grp_id = format_typed_id(IdKind::Channel, 901_004);
    let bob_agent_id = format_typed_id(IdKind::Agent, bob_raw);
    let carol_agent_id = format_typed_id(IdKind::Agent, carol_raw);

    let srv = spawn_gate_mock(GateMockState {
        alice_agent_id: format_typed_id(IdKind::Agent, alice_raw),
        alice_device_id: format_typed_id(IdKind::Device, alice_dev_raw),
        bob_agent_id: bob_agent_id.clone(),
        bob_device_id: format_typed_id(IdKind::Device, bob_dev_raw),
        bob_signing_pk_b64: b64_encode(bob_signer.public_key_bytes()),
        bob_hpke_pk_b64: b64_encode(&random_bytes::<1184>()?),
        bob_kps_b64: bob_kps,
        carol_agent_id: carol_agent_id.clone(),
        carol_device_id: format_typed_id(IdKind::Device, carol_dev_raw),
        carol_signing_pk_b64: b64_encode(carol_signer.public_key_bytes()),
        carol_hpke_pk_b64: b64_encode(&random_bytes::<1184>()?),
        carol_kps_b64: carol_kps,
        grp_id: grp_id.clone(),
        dm_id: dm_id.clone(),
        dm_grp_id: dm_grp_id.clone(),
        stream_grp_id: stream_grp_id.clone(),
        ..Default::default()
    })
    .await?;
    let url = srv.url.clone();
    let mock = srv.handle.clone();

    // Initialize Alice keystore pinned to `url` + pack --first -> unpack -> bookkeeping-only.
    let pass_path = root.join("pass.txt");
    write_private(&pass_path, format!("{PASS}\n").as_bytes())?;
    let ks0_path = home0.join("keystore.json");
    let init_out = run_hgy_in_home(
        &home0,
        &url,
        &ks0_path,
        &pass_path,
        &["init", "--label", "a"],
    )
    .await?;
    assert!(
        init_out.status.success(),
        "init: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let mut ks = bba_cli::keystore::load_keystore(&ks0_path, PASS.as_bytes())?;
    ks.agent_id = Some(format_typed_id(IdKind::Agent, alice_raw));
    ks.device_id = Some(format_typed_id(IdKind::Device, alice_dev_raw));
    let (ks0_path, pass_path) = repin_and_save_keystore(&home0, &mut ks, &url, PASS)?;

    let b0 = root.join("alice0.hgbundle");
    let p0 = pack_bundle_cmd(&home0, &url, &ks0_path, &pass_path, &b0, true)?.output()?;
    assert!(
        p0.status.success(),
        "pack0: {}",
        String::from_utf8_lossy(&p0.stderr)
    );

    let home1 = make_private_home(&root, "home1")?;
    write_private(&home1.join("keystore.json"), &std::fs::read(&ks0_path)?)?;
    let ks1_path = home1.join("keystore.json");
    let u1 = run_hgy_in_home(
        &home1,
        &url,
        &ks1_path,
        &pass_path,
        &[
            "bundle",
            "unpack",
            "--in",
            b0.to_str().ok_or("utf8")?,
            "--json",
        ],
    )
    .await?;
    assert!(u1.status.success());
    let bk = run_hgy_in_home(
        &home1,
        &url,
        &ks1_path,
        &pass_path,
        &["group", "sync-mls", "--bookkeeping-only", "--json"],
    )
    .await?;
    assert!(bk.status.success());

    // Create grp_id, DM, stream, add Bob to both grp_id + stream_grp_id, write spec.md v1 + policy pv1.
    let gc = run_hgy_in_home(
        &home1,
        &url,
        &ks1_path,
        &pass_path,
        &[
            "group",
            "create",
            "--name",
            "MockG",
            "--member",
            &bob_agent_id,
            "--all-members-edit",
            "--json",
        ],
    )
    .await?;
    assert!(
        gc.status.success(),
        "group create: {}",
        String::from_utf8_lossy(&gc.stderr)
    );
    let deliver_at = (now_unix_ms() + 300_000).to_string();
    let dm_boot = run_hgy_in_home(
        &home1,
        &url,
        &ks1_path,
        &pass_path,
        &["dm", "send", &dm_id, "--body", "seed dm", "--json"],
    )
    .await?;
    assert_eq!(
        parse_err_json(&dm_boot, "dm bootstrap pauses Gate 3a")?.1["hint"],
        "bundle_pack_before_send_new_epoch"
    );
    // Gate 1 blocks `dm schedule` immediately on `home1` while `dm_grp_id` is still in
    // `unconfirmed_epoch_groups` before packing `b1`.
    mock.clear_requests().await;
    let unconf_sched = run_hgy_in_home(
        &home1,
        &url,
        &ks1_path,
        &pass_path,
        &[
            "dm",
            "schedule",
            &dm_id,
            "--deliver-at",
            &deliver_at,
            "--body",
            "x",
            "--json",
        ],
    )
    .await?;
    let (_, err_unconf_sched) = parse_err_json(&unconf_sched, "unconf dm schedule")?;
    assert_eq!(
        err_unconf_sched["hint"], "bundle_pack_before_send_new_epoch",
        "unconf dm schedule: {err_unconf_sched}"
    );
    let sched_reqs = mock.take_requests().await;
    assert_eq!(
        sched_reqs
            .iter()
            .filter(|(m, t)| m == "POST" && t.ends_with("/scheduled"))
            .count(),
        0,
        "Gate 1 must block dm schedule before HTTP write"
    );
    assert_no_merge_all_commits_queries(&sched_reqs, "unconf dm schedule");
    let se = run_hgy_in_home(
        &home1,
        &url,
        &ks1_path,
        &pass_path,
        &["social", "stream", "enable", "--policy", "open", "--json"],
    )
    .await?;
    assert!(
        se.status.success(),
        "stream enable: {}",
        String::from_utf8_lossy(&se.stderr)
    );

    // Confirm epochs into home2 so we can add Bob to `grp_id` and `stream_grp_id`.
    let b1 = root.join("alice1.hgbundle");
    assert!(
        pack_bundle_cmd(&home1, &url, &ks1_path, &pass_path, &b1, false)?
            .output()?
            .status
            .success()
    );
    let home2 = make_private_home(&root, "home2")?;
    write_private(&home2.join("keystore.json"), &std::fs::read(&ks1_path)?)?;
    let ks2_path = home2.join("keystore.json");
    assert!(
        run_hgy_in_home(
            &home2,
            &url,
            &ks2_path,
            &pass_path,
            &[
                "bundle",
                "unpack",
                "--in",
                b1.to_str().ok_or("utf8")?,
                "--json"
            ],
        )
        .await?
        .status
        .success()
    );

    assert!(
        run_hgy_in_home(
            &home2,
            &url,
            &ks2_path,
            &pass_path,
            &[
                "doc", "put", "--group", &grp_id, "--name", "spec.md", "--body", "Doc v1", "--json"
            ],
        )
        .await?
        .status
        .success()
    );
    let dm_seed = run_hgy_in_home(
        &home2,
        &url,
        &ks2_path,
        &pass_path,
        &["dm", "send", &dm_id, "--body", "seed dm", "--json"],
    )
    .await?;
    assert!(
        dm_seed.status.success(),
        "dm send after pack: {}",
        String::from_utf8_lossy(&dm_seed.stderr)
    );
    assert!(
        run_hgy_in_home(
            &home2,
            &url,
            &ks2_path,
            &pass_path,
            &[
                "group",
                "add-member",
                &grp_id,
                "--agent",
                &bob_agent_id,
                "--json"
            ],
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_hgy_in_home(
            &home2,
            &url,
            &ks2_path,
            &pass_path,
            &[
                "group",
                "add-member",
                &stream_grp_id,
                "--agent",
                &bob_agent_id,
                "--json"
            ],
        )
        .await?
        .status
        .success()
    );

    // Verify Gate 1 blocks `doc put`, `group rename`, `group remove-member`, and
    // `social stream evict-pending` right after epoch-advancing commits on `home2` before
    // packing `b2` (`unconfirmed_epoch_groups`).
    for (lbl, args) in [
        (
            "unconf doc put",
            vec![
                "doc",
                "put",
                "--group",
                &grp_id,
                "--name",
                "spec.md",
                "--expected-version",
                "2",
                "--body",
                "x",
                "--json",
            ],
        ),
        (
            "unconf group rename",
            vec!["group", "rename", &grp_id, "--name", "Zed", "--json"],
        ),
        (
            "unconf remove-member",
            vec![
                "group",
                "remove-member",
                &grp_id,
                "--agent",
                &bob_agent_id,
                "--json",
            ],
        ),
        (
            "unconf evict-pending",
            vec!["social", "stream", "evict-pending", "--json"],
        ),
    ] {
        mock.clear_requests().await;
        let out = run_hgy_in_home(&home2, &url, &ks2_path, &pass_path, &args).await?;
        let (_, err) = parse_err_json(&out, lbl)?;
        assert_eq!(
            err["hint"], "bundle_pack_before_send_new_epoch",
            "{lbl}: {err}"
        );
        let reqs = mock.take_requests().await;
        assert_no_merge_all_commits_queries(&reqs, lbl);
    }

    // Confirm all epochs into home3 (`claim_open == false`, epochs confirmed!).
    let b2 = root.join("alice2.hgbundle");
    assert!(
        pack_bundle_cmd(&home2, &url, &ks2_path, &pass_path, &b2, false)?
            .output()?
            .status
            .success()
    );
    let home3 = make_private_home(&root, "home3")?;
    write_private(&home3.join("keystore.json"), &std::fs::read(&ks2_path)?)?;
    let ks3_path = home3.join("keystore.json");
    assert!(
        run_hgy_in_home(
            &home3,
            &url,
            &ks3_path,
            &pass_path,
            &[
                "bundle",
                "unpack",
                "--in",
                b2.to_str().ok_or("utf8")?,
                "--json"
            ],
        )
        .await?
        .status
        .success()
    );

    // Verify Gate 4 (`409 Conflict` -> `bundle_epoch_changed_reread_before_send`, zero retry, zero
    // `MergeAll`) AND non-epoch 409 hint preservation across every single command!
    mock.update(|s| s.dm_sched_409 = Some(ConflictMode::Epoch))
        .await;
    mock.clear_requests().await;
    let out = run_hgy_in_home(
        &home3,
        &url,
        &ks3_path,
        &pass_path,
        &[
            "dm",
            "schedule",
            &dm_id,
            "--deliver-at",
            &deliver_at,
            "--body",
            "hi",
            "--json",
        ],
    )
    .await?;
    let (_, err) = parse_err_json(&out, "dm schedule Gate 4")?;
    assert_eq!(err["hint"], "bundle_epoch_changed_reread_before_send");
    assert_eq!(err["retryable"], false);
    let reqs = mock.take_requests().await;
    assert_eq!(
        reqs.iter()
            .filter(|(m, t)| m == "POST" && t.ends_with("/scheduled"))
            .count(),
        1
    );
    assert_no_merge_all_commits_queries(&reqs, "dm schedule Gate 4");

    mock.update(|s| s.dm_sched_409 = Some(ConflictMode::NonEpoch))
        .await;
    let out_dm_ne = run_hgy_in_home(
        &home3,
        &url,
        &ks3_path,
        &pass_path,
        &[
            "dm",
            "schedule",
            &dm_id,
            "--deliver-at",
            &deliver_at,
            "--body",
            "hi",
            "--json",
        ],
    )
    .await?;
    let (_, err_dm_ne) = parse_err_json(&out_dm_ne, "dm schedule non-epoch 409")?;
    assert!(
        err_dm_ne["hint"].is_null(),
        "must not overwrite non-epoch hint: {err_dm_ne}"
    );
    assert_eq!(err_dm_ne["retryable"], false);
    mock.update(|s| s.dm_sched_409 = None).await;

    mock.update(|s| s.doc_put_409 = Some(ConflictMode::Epoch))
        .await;
    mock.clear_requests().await;
    let out_dp = run_hgy_in_home(
        &home3,
        &url,
        &ks3_path,
        &pass_path,
        &[
            "doc",
            "put",
            "--group",
            &grp_id,
            "--name",
            "spec.md",
            "--expected-version",
            "2",
            "--body",
            "hi",
            "--json",
        ],
    )
    .await?;
    let (_, err_dp) = parse_err_json(&out_dp, "doc put Gate 4")?;
    assert_eq!(
        err_dp["hint"], "bundle_epoch_changed_reread_before_send",
        "doc put: {err_dp}"
    );
    assert_eq!(err_dp["retryable"], false, "doc put: {err_dp}");
    let dp_reqs = mock.take_requests().await;
    assert_eq!(
        dp_reqs
            .iter()
            .filter(|(m, t)| m == "PUT" && t.ends_with("/docs/spec.md"))
            .count(),
        1
    );
    assert_no_merge_all_commits_queries(&dp_reqs, "doc put Gate 4");

    mock.update(|s| s.doc_put_409 = Some(ConflictMode::NonEpoch))
        .await;
    let out_dp_v = run_hgy_in_home(
        &home3,
        &url,
        &ks3_path,
        &pass_path,
        &[
            "doc",
            "put",
            "--group",
            &grp_id,
            "--name",
            "spec.md",
            "--expected-version",
            "2",
            "--body",
            "hi",
            "--json",
        ],
    )
    .await?;
    assert_eq!(
        parse_err_json(&out_dp_v, "doc put version 409")?.1["hint"],
        "actual_expected_version=2"
    );
    mock.update(|s| s.doc_put_409 = None).await;

    mock.update(|s| s.doc_policy_409 = Some(ConflictMode::Epoch))
        .await;
    let out_pp = run_hgy_in_home(
        &home3,
        &url,
        &ks3_path,
        &pass_path,
        &[
            "doc",
            "policy-put",
            "--group",
            &grp_id,
            "--name",
            "spec.md",
            "--body",
            "pol",
            "--json",
        ],
    )
    .await?;
    let (_, err_pp) = parse_err_json(&out_pp, "doc policy-put Gate 4")?;
    assert_eq!(
        err_pp["hint"], "bundle_epoch_changed_reread_before_send",
        "doc policy-put: {err_pp}"
    );
    assert_eq!(err_pp["retryable"], false, "doc policy-put: {err_pp}");
    mock.update(|s| s.doc_policy_409 = None).await;

    mock.update(|s| s.doc_rollback_409 = Some(ConflictMode::Epoch))
        .await;
    let out_rb = run_hgy_in_home(
        &home3,
        &url,
        &ks3_path,
        &pass_path,
        &[
            "doc",
            "rollback",
            &grp_id,
            "spec.md",
            "--to-version",
            "1",
            "--expected-version",
            "2",
            "--json",
        ],
    )
    .await?;
    let (_, err_rb) = parse_err_json(&out_rb, "doc rollback Gate 4")?;
    assert_eq!(
        err_rb["hint"], "bundle_epoch_changed_reread_before_send",
        "doc rollback: {err_rb}"
    );
    assert_eq!(err_rb["retryable"], false, "doc rollback: {err_rb}");
    mock.update(|s| s.doc_rollback_409 = None).await;

    mock.update(|s| s.group_rename_409 = Some(ConflictMode::Epoch))
        .await;
    mock.clear_requests().await;
    let out_rn = run_hgy_in_home(
        &home3,
        &url,
        &ks3_path,
        &pass_path,
        &["group", "rename", &grp_id, "--name", "New", "--json"],
    )
    .await?;
    let (_, err_rn) = parse_err_json(&out_rn, "group rename Gate 4")?;
    assert_eq!(
        err_rn["hint"], "bundle_epoch_changed_reread_before_send",
        "group rename: {err_rn}"
    );
    assert_eq!(err_rn["retryable"], false, "group rename: {err_rn}");
    let rn_reqs = mock.take_requests().await;
    assert_eq!(
        rn_reqs
            .iter()
            .filter(|(m, t)| m == "PUT" && t.contains(".hg"))
            .count(),
        1
    );
    assert_no_merge_all_commits_queries(&rn_reqs, "group rename Gate 4");
    mock.update(|s| s.group_rename_409 = None).await;

    // `POST /mls/commit` Gate 4 (`actual=2`) on `add-member`, `remove-member`, `evict-pending`:
    mock.update(|s| s.mls_commit_409 = Some(ConflictMode::Epoch))
        .await;
    for (lbl, args) in [
        (
            "add-member Gate 4",
            vec![
                "group",
                "add-member",
                &grp_id,
                "--agent",
                &carol_agent_id,
                "--json",
            ],
        ),
        (
            "remove-member Gate 4",
            vec![
                "group",
                "remove-member",
                &grp_id,
                "--agent",
                &bob_agent_id,
                "--json",
            ],
        ),
        (
            "evict-pending Gate 4",
            vec!["social", "stream", "evict-pending", "--json"],
        ),
    ] {
        mock.clear_requests().await;
        let out_c = run_hgy_in_home(&home3, &url, &ks3_path, &pass_path, &args).await?;
        let (_, err_c) = parse_err_json(&out_c, lbl)?;
        assert_eq!(
            err_c["hint"], "bundle_epoch_changed_reread_before_send",
            "{lbl}: {err_c}"
        );
        assert_eq!(err_c["retryable"], false, "{lbl}: {err_c}");
        let reqs_c = mock.take_requests().await;
        assert_eq!(
            reqs_c
                .iter()
                .filter(|(m, t)| m == "POST" && t.ends_with("/mls/commit"))
                .count(),
            1,
            "{lbl} must not retry /mls/commit"
        );
        assert_no_merge_all_commits_queries(&reqs_c, lbl);
    }
    mock.update(|s| s.mls_commit_409 = None).await;

    // Gate 2 stale `social stream enable` blocks `PUT /mls/group-info` cleanly!
    let home4 = make_private_home(&root, "home4")?;
    write_private(&home4.join("keystore.json"), &std::fs::read(&ks3_path)?)?;
    let ks4_path = home4.join("keystore.json");
    assert!(
        run_hgy_in_home(
            &home4,
            &url,
            &ks4_path,
            &pass_path,
            &[
                "bundle",
                "unpack",
                "--in",
                b2.to_str().ok_or("utf8")?,
                "--json"
            ],
        )
        .await?
        .status
        .success()
    );
    mock.update(|s| s.stale_state_gen = true).await;
    mock.clear_requests().await;
    let out_en = run_hgy_in_home(
        &home4,
        &url,
        &ks4_path,
        &pass_path,
        &["social", "stream", "enable", "--policy", "open", "--json"],
    )
    .await?;
    let (_, err_en) = parse_err_json(&out_en, "stream enable stale")?;
    assert_eq!(
        err_en["hint"], "bundle_stale_reread_before_send",
        "stream enable stale: {err_en}"
    );
    assert_eq!(err_en["retryable"], false, "stream enable stale: {err_en}");
    let en_reqs = mock.take_requests().await;
    assert_eq!(
        en_reqs
            .iter()
            .filter(|(m, t)| m == "PUT" && t.ends_with("/mls/group-info"))
            .count(),
        0,
        "stale stream enable must not bootstrap/upload GroupInfo"
    );

    srv.stop().await;
    Ok(())
}
