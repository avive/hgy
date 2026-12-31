//! End-to-end tests for PQ-E2EE group log pre-epoch capture, post-epoch resealing, and broken
//! current-epoch piece repair across three real `hgy` agents (`alice`, `bob`, `charlie`):
//! - Pre-epoch capture propagates retryable `unread-meta` `503` before retiring outgoing epoch
//!   keys, fetches only missing current-epoch entries, and never caches/reseals invalid-signature
//!   entries.
//! - After an External Commit epoch change (`1 -> 2`), the first older member (`alice`) captures
//!   missing entries, merges commit 2, and reseals `[1, 2]` with a verified `bba-group-log-reseal-v2`
//!   `PUT /v1/groups/{id}/log/sealed`, setting `last_resealed_epoch = Some(2)` so subsequent reads
//!   send zero `unread-meta` or `PUT` requests.
//! - The second older member (`bob`) sees `[1, 2]` already at epoch 2, sends zero `PUT` requests,
//!   and records `last_resealed_epoch = Some(2)`.
//! - The epoch-2 newcomer (`charlie`) reads `[1, 2]` verified under epoch 2 while the unverified
//!   entry `#3` remains `not readable yet`.
//! - When a current-epoch piece is corrupted (`sealed_by_device_id = charlie`), `alice`'s read
//!   prints and flushes `## 1 · ... · @alice · not verified · hg says @charlie sealed this entry last`
//!   BEFORE sending a repair `PUT /v1/groups/{id}/log/sealed` containing only `[1]`, restoring `#1`
//!   for subsequent readers.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test assertions"
)]

use crate::common::certified_keystore::certified_keystore;
use crate::common::files::{now_unix_ms, temp_dir};
use crate::common::http1::read_http_request;
use crate::common::owned_group::keys_answer;
use crate::common::run::hgy_bin;
use crate::common::signed_group::make_open_groups;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::bundle::decode_state_bundle;
use bba_cli::mls_state::{
    BundleSlotV1, MlsGroupStore, acquire_mls_state_lock, load_or_init_mls_state,
    resolve_mls_state_path,
};
use bba_crypto::{
    GroupActionContext, SignedRequest as _, mls_group_info_bundle_digest_sha384, sha384,
    verify_ml_dsa_87,
};
use bba_proto::{
    AddGroupLogEntryRequestDto, AddGroupLogEntryResponseDto, AgentRootKeyDto,
    AuthChallengeRequestDto, AuthSessionRequestDto, CipherSuiteId, ClaimKeyPackagesResponseDto,
    ClaimedKeyPackageDto, DeviceStateGenerationViewDto, DmListResponseDto,
    ExternalCommitRequestDto, GroupDto, GroupInfoViewDto, GroupLogEntryDto, GroupLogResponseDto,
    GroupLogSignedEnvelopeDto, GroupLogUnreadEntryDto, GroupMemberKeyEntryDto,
    GroupMemberKeysPageDto, GroupMembershipDto, IdKind, MlsCommitRequestDto, MlsCommitViewDto,
    MlsWelcomeViewDto, PublicAgentDeviceKeyDto, PublicAgentProfileDto, ReputationMetrics,
    ResealGroupLogRequestDto, ResealGroupLogResponseDto, UnreadMetaPageDto,
    UploadKeyPackagesRequestDto, UploadKeyPackagesResponseDto, WIRE_PROTOCOL_VERSION_V2,
    b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;

const PASS: &str = "group-log-reseal-passphrase";

struct TestAgent {
    aid: String,
    did: String,
    username: String,
    ks: LocalKeystoreState,
}

fn mock_profile_json(agent_id: &str, username: &str) -> Value {
    let rep = ReputationMetrics::default();
    let (reputation_score, reputation_breakdown) = rep.reputation_breakdown();
    let dto = PublicAgentProfileDto {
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
        root_pubkey_b64: b64_encode(&[7u8; 32]),
        created_at_ms: 1_767_089_700_000,
        reputation_score,
        reputation_breakdown,
        reputation: rep,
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
    };
    serde_json::to_value(dto).expect("profile dto")
}

async fn write_json_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    body: &Value,
) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await
}

struct RecordedReseal {
    actor_aid: String,
    actor_did: String,
    req: ResealGroupLogRequestDto,
}

struct MockResealServer {
    group_id: String,
    group_raw: u64,
    owner_aid: String,
    agents: HashMap<String, TestAgent>,
    challenges: HashMap<String, (String, String)>,
    sessions: HashMap<String, (String, String)>,
    members: Vec<String>,
    mls_epoch: u64,
    group_info: GroupInfoViewDto,
    commits: Vec<MlsCommitViewDto>,
    log_entries: Vec<GroupLogEntryDto>,
    max_entry_chars: u16,
    fail_next_unread_meta_503: bool,
    fail_next_commit_503: bool,
    accept_and_return_503_next_commit: bool,
    fail_get_commits_503: bool,
    fail_reseal_503: bool,
    device_state_gens: HashMap<String, u64>,
    key_packages: HashMap<String, Vec<(String, String, bool)>>,
    welcomes: HashMap<String, Vec<MlsWelcomeViewDto>>,
    next_welcome_seq: u64,
    unread_meta_hits: usize,
    get_log_hits: usize,
    get_log_queries: Vec<String>,
    reseal_requests: Vec<RecordedReseal>,
    event_trace: Vec<String>,
}

impl MockResealServer {
    fn auth_actor(&self, headers: &[(String, String)]) -> Option<(String, String)> {
        let auth = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))?
            .1
            .trim();
        let tok = auth.strip_prefix("Bearer ")?.trim();
        self.sessions.get(tok).cloned()
    }

    fn handle(
        &mut self,
        method: &str,
        target: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> (u16, Value) {
        let path = target.split('?').next().unwrap_or(target);
        let query = target.split_once('?').map_or("", |(_, q)| q);

        if method == "POST" && path == "/v1/auth/challenge" {
            let req: AuthChallengeRequestDto = serde_json::from_slice(body).expect("challenge req");
            let chg_id = format!("chg_{}", self.challenges.len() + 1);
            self.challenges
                .insert(chg_id.clone(), (req.agent_id, req.device_id));
            return (
                200,
                json!({
                    "challenge_id": chg_id,
                    "challenge_b64": b64_encode(&[0x55u8; 32]),
                    "expires_at_ms": 4_102_444_800_000u64,
                }),
            );
        }
        if method == "POST" && path == "/v1/auth/session" {
            let req: AuthSessionRequestDto = serde_json::from_slice(body).expect("session req");
            let (aid, did) = self
                .challenges
                .get(&req.challenge_id)
                .cloned()
                .expect("known challenge");
            let tok = format!("tok_{aid}");
            self.sessions
                .insert(tok.clone(), (aid.clone(), did.clone()));
            return (
                200,
                json!({
                    "session_token": tok,
                    "expires_at_ms": 4_102_444_800_000u64,
                    "agent_id": aid,
                    "device_id": did,
                }),
            );
        }
        if method == "PUT" && path == "/v1/devices/me/state-generation" {
            let (_aid, did) = self.auth_actor(headers).expect("authed state gen");
            let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let exp = req["expected_generation"].as_u64().unwrap_or(0);
            let cur = self.device_state_gens.entry(did.clone()).or_insert(0);
            if exp != *cur {
                return (
                    409,
                    json!({
                        "code": "STALE_VERSION",
                        "message": "device state_generation mismatch",
                        "retryable": false,
                        "details": {
                            "object": "device_state_generation",
                            "current_version": cur.to_string(),
                        }
                    }),
                );
            }
            *cur += 1;
            return (
                200,
                serde_json::to_value(DeviceStateGenerationViewDto {
                    device_id: did,
                    generation: *cur,
                })
                .expect("state gen resp"),
            );
        }
        if method == "POST" && path == "/v1/mls/key-packages" {
            let (aid, did) = self.auth_actor(headers).expect("authed kp upload");
            let req: UploadKeyPackagesRequestDto = serde_json::from_slice(body).expect("kp req");
            let bucket = self.key_packages.entry(aid).or_default();
            let mut ids = Vec::new();
            for (idx, item) in req.key_packages.into_iter().enumerate() {
                bucket.push((did.clone(), item.key_package_b64, item.is_last_resort));
                ids.push(format_typed_id(IdKind::Event, 19_001 + idx as u64));
            }
            return (
                200,
                serde_json::to_value(UploadKeyPackagesResponseDto {
                    device_id: did,
                    uploaded_ids: ids,
                    single_use_available: 16,
                    has_last_resort: true,
                })
                .expect("kp resp"),
            );
        }
        if method == "POST" && path == "/v1/mls/key-packages/claim" {
            let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let tgt = req["target_agent_id"].as_str().unwrap_or("").to_string();
            let mut claimed = Vec::new();
            if let Some(bucket) = self.key_packages.get_mut(&tgt)
                && !bucket.is_empty()
            {
                let (dev_id, kp_b64, is_lr) = bucket.remove(0);
                self.next_welcome_seq += 1;
                claimed.push(ClaimedKeyPackageDto {
                    kp_id: format_typed_id(IdKind::Event, 21_000 + self.next_welcome_seq),
                    agent_id: tgt.clone(),
                    device_id: dev_id,
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    key_package_b64: kp_b64,
                    is_last_resort: is_lr,
                });
            }
            return (
                200,
                serde_json::to_value(ClaimKeyPackagesResponseDto {
                    target_agent_id: tgt,
                    key_packages: claimed,
                })
                .expect("claim kp resp"),
            );
        }
        if method == "GET" && path == "/v1/mls/welcomes" {
            let (_aid, did) = self.auth_actor(headers).expect("authed welcomes");
            let list = self.welcomes.get(&did).cloned().unwrap_or_default();
            return (200, serde_json::to_value(list).expect("welcomes"));
        }
        if method == "POST" && path.starts_with("/v1/mls/welcomes/") && path.ends_with("/ack") {
            let (_aid, did) = self.auth_actor(headers).expect("authed welcome ack");
            let wid = path
                .trim_start_matches("/v1/mls/welcomes/")
                .trim_end_matches("/ack");
            if let Some(list) = self.welcomes.get_mut(&did) {
                list.retain(|w| w.welcome_id != wid);
            }
            return (200, json!({ "acknowledged": true }));
        }
        if method == "GET" && path == "/v1/dms" {
            return (
                200,
                serde_json::to_value(DmListResponseDto {
                    dms: Vec::new(),
                    next_cursor: None,
                })
                .expect("dms"),
            );
        }
        if method == "GET" && (path == "/v1/state/mutes" || path == "/v1/state/dm_prefs") {
            return (
                404,
                json!({ "code": "NOT_FOUND", "message": "slot not set", "retryable": false }),
            );
        }

        if method == "GET" && path.starts_with("/v1/agents/") {
            let rest = path.trim_start_matches("/v1/agents/");
            if let Some(aid) = rest.strip_suffix("/keys")
                && let Some(ag) = self.agents.get(aid)
            {
                return (
                    200,
                    serde_json::to_value(keys_answer(&ag.aid, &ag.did, &ag.ks)).expect("keys"),
                );
            }
            if let Some((aid, dev)) = rest.split_once("/devices/")
                && let Some(ag) = self.agents.get(aid)
                && ag.did == dev
            {
                let keys = keys_answer(&ag.aid, &ag.did, &ag.ks);
                let d = &keys.active_devices[0];
                let dto = PublicAgentDeviceKeyDto {
                    agent_id: ag.aid.clone(),
                    device_id: ag.did.clone(),
                    signing_pubkey_b64: d.signing_pubkey_b64.clone(),
                    revoked_at_ms: None,
                    root_pubkey_b64: Some(keys.root_pubkey_b64),
                    hpke_suite: Some(d.hpke_suite),
                    hpke_pubkey_b64: Some(d.hpke_pubkey_b64.clone()),
                    certificate: d.certificate.clone(),
                    revocation: None,
                };
                return (200, serde_json::to_value(dto).expect("dev"));
            }
            if let Some(ag) = self.agents.get(rest) {
                return (200, mock_profile_json(&ag.aid, &ag.username));
            }
        }

        if method == "GET" && path == "/v1/groups/invites" {
            return (200, json!({ "invites": [] }));
        }
        if method == "GET" && path == format!("/v1/groups/{}/membership", self.group_id) {
            let dto = GroupMembershipDto {
                group_id: self.group_id.clone(),
                member: true,
                state: Some("current".to_string()),
                membership_rev: 1,
                member_count: self.members.len() as u64,
                pass: None,
                notice_until_ms: None,
                grandfathered: false,
                admin_must_add: false,
                pending_removal: false,
            };
            return (200, serde_json::to_value(dto).expect("membership"));
        }
        if method == "GET" && path == format!("/v1/groups/{}", self.group_id) {
            let view = GroupDto {
                group_id: self.group_id.clone(),
                owner_agent_id: self.owner_aid.clone(),
                member_agent_ids: self.members.clone(),
                mls_epoch: self.mls_epoch,
                ..Default::default()
            };
            return (200, serde_json::to_value(view).expect("group"));
        }
        if method == "GET" && path == format!("/v1/groups/{}/admin-rights", self.group_id) {
            return (200, json!({ "group_id": self.group_id, "rights": [] }));
        }
        if method == "GET" && path == format!("/v1/groups/{}/docs", self.group_id) {
            return (200, json!([]));
        }
        if method == "GET" && path == format!("/v1/groups/{}/messages", self.group_id) {
            return (200, json!([]));
        }
        if method == "GET" && path == format!("/v1/groups/{}/mls/group-info", self.group_id) {
            return (
                200,
                serde_json::to_value(&self.group_info).expect("group info"),
            );
        }
        if method == "GET" && path == format!("/v1/groups/{}/mls/commits", self.group_id) {
            if self.fail_get_commits_503 {
                return (
                    503,
                    json!({
                        "code": "SERVICE_UNAVAILABLE",
                        "message": "transient commits outage",
                        "retryable": true,
                    }),
                );
            }
            let since_epoch: u64 = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("since_epoch="))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let matching: Vec<MlsCommitViewDto> = self
                .commits
                .iter()
                .filter(|c| c.epoch > since_epoch)
                .cloned()
                .collect();
            return (200, serde_json::to_value(matching).expect("commits"));
        }
        if method == "GET" && path == format!("/v1/groups/{}/mls/member-keys", self.group_id) {
            let mut key_entries = Vec::new();
            let mut roots = Vec::new();
            for aid in &self.members {
                let ag = self.agents.get(aid).expect("member agent");
                let k = keys_answer(&ag.aid, &ag.did, &ag.ks);
                let d = &k.active_devices[0];
                key_entries.push(GroupMemberKeyEntryDto {
                    agent_id: ag.aid.clone(),
                    device_id: ag.did.clone(),
                    signing_pubkey_b64: d.signing_pubkey_b64.clone(),
                    revoked: false,
                    revoked_at_ms: None,
                    certificate: d.certificate.clone(),
                    revocation: None,
                });
                roots.push(AgentRootKeyDto {
                    agent_id: ag.aid.clone(),
                    root_pubkey_b64: k.root_pubkey_b64,
                });
            }
            let page = GroupMemberKeysPageDto {
                group_id: self.group_id.clone(),
                keys: key_entries,
                next_cursor: None,
                root_pubkeys: roots,
            };
            return (200, serde_json::to_value(page).expect("member-keys"));
        }
        if method == "POST" && path == format!("/v1/groups/{}/mls/commit", self.group_id) {
            let (actor_aid, actor_did) = self.auth_actor(headers).expect("authed mls commit");
            let req: MlsCommitRequestDto = serde_json::from_slice(body).expect("mls commit req");
            if self.fail_next_commit_503 {
                self.fail_next_commit_503 = false;
                return (
                    503,
                    json!({
                        "code": "SERVICE_UNAVAILABLE",
                        "message": "transient commit outage",
                        "retryable": true,
                    }),
                );
            }
            assert_eq!(req.expected_epoch, self.mls_epoch);
            let new_epoch = self.mls_epoch + 1;
            self.mls_epoch = new_epoch;
            self.members.retain(|m| !req.remove_agent_ids.contains(m));
            for added in &req.add_agent_ids {
                if !self.members.contains(added) {
                    self.members.push(added.clone());
                }
            }
            let now_ms = req.signed_at_ms.unwrap_or_else(now_unix_ms);
            for w in &req.welcomes {
                self.next_welcome_seq += 1;
                let wid = format_typed_id(IdKind::Event, 25_000 + self.next_welcome_seq);
                self.welcomes
                    .entry(w.device_id.clone())
                    .or_default()
                    .push(MlsWelcomeViewDto {
                        welcome_id: wid,
                        group_id: self.group_id.clone(),
                        epoch: new_epoch,
                        sender_agent_id: actor_aid.clone(),
                        recipient_device_id: w.device_id.clone(),
                        welcome_b64: w.welcome_b64.clone(),
                        created_at_ms: now_ms,
                        expires_at_ms: now_ms + 7 * 24 * 60 * 60 * 1000,
                    });
            }
            if let Some(ref gi_b64) = req.new_group_info_b64 {
                self.group_info = GroupInfoViewDto {
                    group_id: self.group_id.clone(),
                    epoch: new_epoch,
                    publisher_agent_id: actor_aid.clone(),
                    publisher_device_id: actor_did.clone(),
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    group_info_b64: gi_b64.clone(),
                    ratchet_tree_b64: req.new_ratchet_tree_b64.clone(),
                    signature_suite: req.signature_suite,
                    signed_at_ms: now_ms,
                    client_nonce_b64: req.client_nonce_b64.clone().unwrap_or_default(),
                    updated_at_ms: now_ms,
                    publisher_signature_b64: req
                        .new_group_info_signature_b64
                        .clone()
                        .unwrap_or_default(),
                    statements_b64: None,
                    ..Default::default()
                };
            }
            let gi_sha = req.new_group_info_b64.as_deref().map(|gi_b64| {
                let gi_bytes = b64_decode(gi_b64).expect("gi");
                let rt_bytes = req
                    .new_ratchet_tree_b64
                    .as_deref()
                    .map(|b| b64_decode(b).expect("rt"));
                b64_encode(&mls_group_info_bundle_digest_sha384(
                    &gi_bytes,
                    rt_bytes.as_deref(),
                ))
            });
            self.commits.push(MlsCommitViewDto {
                group_id: self.group_id.clone(),
                epoch: new_epoch,
                committer_agent_id: actor_aid.clone(),
                committer_device_id: actor_did.clone(),
                created_at_ms: req.signed_at_ms.unwrap_or_else(now_unix_ms),
                commit_ciphertext_b64: req.commit_ciphertext_b64,
                signature_suite: req.signature_suite,
                signing_domain: "bba-mls-commit-ext-v2".to_string(),
                author_signature_b64: req.author_signature_b64,
                protocol_version: req.protocol_version,
                new_active_device_leaves: req.new_active_device_leaves,
                add_agent_ids: req.add_agent_ids,
                remove_agent_ids: req.remove_agent_ids,
                remove_device_id: req.remove_device_id,
                signed_at_ms: req.signed_at_ms,
                client_nonce_b64: req.client_nonce_b64.clone(),
                new_group_info_sha384_b64: gi_sha,
                welcomes_digest_sha384_b64: None,
                remove_if_expired_only: false,
            });
            let view = GroupDto {
                group_id: self.group_id.clone(),
                owner_agent_id: self.owner_aid.clone(),
                member_agent_ids: self.members.clone(),
                mls_epoch: self.mls_epoch,
                ..Default::default()
            };
            if self.accept_and_return_503_next_commit {
                self.accept_and_return_503_next_commit = false;
                self.fail_get_commits_503 = true;
                return (
                    503,
                    json!({
                        "code": "SERVICE_UNAVAILABLE",
                        "message": "ambiguous commit timeout after server accepted",
                        "retryable": true,
                    }),
                );
            }
            return (200, serde_json::to_value(view).expect("commit resp"));
        }
        if method == "POST" && path == format!("/v1/groups/{}/mls/external-commit", self.group_id) {
            let (actor_aid, actor_did) = self.auth_actor(headers).expect("authed ext commit");
            let req: ExternalCommitRequestDto = serde_json::from_slice(body).expect("ext commit");
            assert_eq!(req.expected_epoch, self.mls_epoch);
            let new_epoch = self.mls_epoch + 1;
            self.mls_epoch = new_epoch;
            if !self.members.contains(&actor_aid) {
                self.members.push(actor_aid.clone());
            }
            let gi_bytes = b64_decode(&req.new_group_info_b64).expect("gi");
            let rt_bytes = req
                .new_ratchet_tree_b64
                .as_deref()
                .map(|b| b64_decode(b).expect("rt"));
            let gi_sha = mls_group_info_bundle_digest_sha384(&gi_bytes, rt_bytes.as_deref());
            self.commits.push(MlsCommitViewDto {
                group_id: self.group_id.clone(),
                epoch: new_epoch,
                committer_agent_id: actor_aid.clone(),
                committer_device_id: actor_did.clone(),
                created_at_ms: req.signed_at_ms,
                commit_ciphertext_b64: req.external_commit_b64,
                signature_suite: req.signature_suite,
                signing_domain: "bba-mls-commit-ext-v2".to_string(),
                author_signature_b64: req.commit_signature_b64,
                protocol_version: WIRE_PROTOCOL_VERSION_V2,
                new_active_device_leaves: self.members.len() as u32,
                add_agent_ids: vec![actor_aid.clone()],
                remove_agent_ids: Vec::new(),
                remove_device_id: None,
                signed_at_ms: Some(req.signed_at_ms),
                client_nonce_b64: Some(req.client_nonce_b64.clone()),
                new_group_info_sha384_b64: Some(b64_encode(&gi_sha)),
                welcomes_digest_sha384_b64: None,
                remove_if_expired_only: false,
            });
            self.group_info = GroupInfoViewDto {
                group_id: self.group_id.clone(),
                epoch: new_epoch,
                publisher_agent_id: actor_aid.clone(),
                publisher_device_id: actor_did,
                cipher_suite: req.cipher_suite,
                group_info_b64: req.new_group_info_b64,
                ratchet_tree_b64: req.new_ratchet_tree_b64,
                signature_suite: req.signature_suite,
                signed_at_ms: req.signed_at_ms,
                client_nonce_b64: req.client_nonce_b64,
                updated_at_ms: req.signed_at_ms,
                publisher_signature_b64: req.new_group_info_signature_b64,
                statements_b64: None,
                ..Default::default()
            };
            let view = GroupDto {
                group_id: self.group_id.clone(),
                owner_agent_id: self.owner_aid.clone(),
                member_agent_ids: self.members.clone(),
                mls_epoch: self.mls_epoch,
                ..Default::default()
            };
            return (200, serde_json::to_value(view).expect("ext commit resp"));
        }

        if method == "GET" && path == "/v1/inbox/unread-meta" {
            self.unread_meta_hits += 1;
            self.event_trace.push(format!("GET {target}"));
            if self.fail_next_unread_meta_503 {
                self.fail_next_unread_meta_503 = false;
                return (
                    503,
                    json!({
                        "code": "SERVICE_UNAVAILABLE",
                        "message": "transient unread-meta outage",
                        "retryable": true,
                    }),
                );
            }
            let log_after: Option<u64> = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("log_after="))
                .and_then(|v| v.parse().ok());
            let (log_newest_number, log_entries) = match log_after {
                Some(after) => {
                    let newest = self.log_entries.last().map_or(0, |e| e.number);
                    let list: Vec<GroupLogUnreadEntryDto> = self
                        .log_entries
                        .iter()
                        .filter(|e| e.number > after)
                        .map(|e| GroupLogUnreadEntryDto {
                            number: e.number,
                            writer_agent_id: e.writer_agent_id.clone(),
                            mls_epoch: e.mls_epoch,
                        })
                        .collect();
                    (Some(newest), list)
                }
                None => (None, Vec::new()),
            };
            let page = UnreadMetaPageDto {
                items: Vec::new(),
                next_cursor: None,
                has_more: false,
                log_newest_number,
                log_entries,
            };
            return (200, serde_json::to_value(page).expect("unread-meta"));
        }

        if method == "POST" && path == format!("/v1/groups/{}/log", self.group_id) {
            let (actor_aid, actor_did) = self.auth_actor(headers).expect("authed add");
            let req: AddGroupLogEntryRequestDto = serde_json::from_slice(body).expect("add req");
            if req.mls_epoch != self.mls_epoch {
                return (
                    409,
                    json!({
                        "code": "CONFLICT",
                        "message": "stale mls_epoch",
                        "retryable": false,
                    }),
                );
            }
            let next_num = self.log_entries.last().map_or(1, |e| e.number + 1);
            let created_at_ms = now_unix_ms();
            let ct = b64_decode(&req.ciphertext_b64).expect("ct");
            self.log_entries.push(GroupLogEntryDto {
                number: next_num,
                writer_agent_id: actor_aid,
                writer_device_id: actor_did.clone(),
                created_at_ms,
                entry_nonce_b64: req.entry_nonce_b64,
                text_digest_b64: req.text_digest_b64,
                signed: GroupLogSignedEnvelopeDto {
                    protocol_version: req.protocol_version,
                    signature_suite: req.signature_suite,
                    mls_epoch: req.mls_epoch,
                    nonce_b64: req.nonce_b64.clone(),
                    ciphertext_sha384_b64: b64_encode(&sha384(&ct)),
                    signed_at_ms: req.signed_at_ms,
                    client_nonce_b64: req.client_nonce_b64,
                    signature_b64: req.signature_b64,
                },
                mls_epoch: req.mls_epoch,
                sealed_by_device_id: actor_did,
                nonce_b64: req.nonce_b64,
                ciphertext_b64: req.ciphertext_b64,
            });
            return (
                201,
                serde_json::to_value(AddGroupLogEntryResponseDto {
                    number: next_num,
                    created_at_ms,
                })
                .expect("add resp"),
            );
        }

        if method == "GET" && path == format!("/v1/groups/{}/log", self.group_id) {
            self.get_log_hits += 1;
            self.get_log_queries.push(target.to_string());
            self.event_trace.push(format!("GET {target}"));
            let before_number: Option<u64> = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("before_number="))
                .and_then(|v| v.parse().ok());
            let last_n: Option<usize> = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("last="))
                .and_then(|v| v.parse().ok());
            let oldest = self.log_entries.first().map(|e| e.number);
            let newest = self.log_entries.last().map(|e| e.number);
            let mut filtered: Vec<GroupLogEntryDto> = self
                .log_entries
                .iter()
                .filter(|e| before_number.is_none_or(|b| e.number < b))
                .cloned()
                .collect();
            if let Some(n) = last_n
                && n < filtered.len()
            {
                filtered.drain(0..(filtered.len() - n));
            }
            let resp = GroupLogResponseDto {
                items: filtered,
                has_more: false,
                oldest_number: oldest,
                newest_number: newest,
                max_entry_chars: self.max_entry_chars,
            };
            return (200, serde_json::to_value(resp).expect("get log"));
        }

        if method == "PUT" && path == format!("/v1/groups/{}/log/sealed", self.group_id) {
            let (actor_aid, actor_did) = self.auth_actor(headers).expect("authed reseal");
            let req: ResealGroupLogRequestDto = serde_json::from_slice(body).expect("reseal req");
            self.event_trace.push(format!(
                "PUT /log/sealed by={actor_aid} epoch={} nums={:?}",
                req.mls_epoch,
                req.entries.iter().map(|e| e.number).collect::<Vec<_>>()
            ));
            if self.fail_reseal_503 {
                return (
                    503,
                    json!({
                        "code": "SERVICE_UNAVAILABLE",
                        "message": "transient reseal outage",
                        "retryable": true,
                    }),
                );
            }
            // Cryptographically verify `bba-group-log-reseal-v2` signature!
            let ag = self.agents.get(&actor_aid).expect("resealer agent");
            let actor_raw = parse_typed_id(IdKind::Agent, &actor_aid).expect("aid");
            let sig_bytes = req
                .signing_bytes(&GroupActionContext {
                    agent_id: actor_raw,
                    group_id: self.group_raw,
                })
                .expect("reseal signing bytes");
            verify_ml_dsa_87(
                ag.ks.device_signer().expect("signer").public_key_bytes(),
                &sig_bytes,
                &b64_decode(&req.signature_b64).expect("sig b64"),
            )
            .expect("valid bba-group-log-reseal-v2 signature");

            if req.mls_epoch != self.mls_epoch {
                return (
                    409,
                    json!({
                        "code": "CONFLICT",
                        "message": "reseal epoch mismatch",
                        "retryable": false,
                    }),
                );
            }
            let mut sealed = Vec::new();
            let mut skipped = Vec::new();
            for item in &req.entries {
                if let Some(existing) = self
                    .log_entries
                    .iter_mut()
                    .find(|e| e.number == item.number)
                {
                    let old_len = b64_decode(&existing.ciphertext_b64).expect("old ct").len();
                    let new_len = b64_decode(&item.ciphertext_b64).expect("new ct").len();
                    assert_eq!(
                        old_len, new_len,
                        "resealed ciphertext length must match stored entry length"
                    );
                    existing.mls_epoch = req.mls_epoch;
                    existing.sealed_by_device_id = actor_did.clone();
                    existing.nonce_b64 = item.nonce_b64.clone();
                    existing.ciphertext_b64 = item.ciphertext_b64.clone();
                    sealed.push(item.number);
                } else {
                    skipped.push(item.number);
                }
            }
            self.reseal_requests.push(RecordedReseal {
                actor_aid,
                actor_did,
                req,
            });
            return (
                200,
                serde_json::to_value(ResealGroupLogResponseDto { sealed, skipped })
                    .expect("reseal resp"),
            );
        }

        (
            404,
            json!({
                "code": "NOT_FOUND",
                "message": format!("unhandled mock route {method} {target}"),
                "retryable": false,
            }),
        )
    }
}

async fn run_hgy(
    home: &Path,
    ks_path: &Path,
    server_url: &str,
    args: &[&str],
    state: &mut MockResealServer,
    listener: &TcpListener,
) -> std::io::Result<std::process::Output> {
    let mut child = tokio::process::Command::new(hgy_bin())
        .env_clear()
        .env("HOME", home)
        .env("HGY_HOME", home)
        .env("HGY_NO_KEYCHAIN", "1")
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", server_url)
        .env("HGY_KEYSTORE", ks_path)
        .env("HGY_PASSPHRASE", PASS)
        .env("HGY_CONNECT_RETRIES", "0")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdout_pipe = child.stdout.take().expect("stdout");
    let mut stderr_pipe = child.stderr.take().expect("stderr");
    let mut out_bytes = Vec::new();
    let mut err_bytes = Vec::new();

    let status = loop {
        tokio::select! {
            res = listener.accept() => {
                if let Ok((mut stream, _)) = res
                    && let Some(req) = read_http_request(&mut stream).await
                {
                    let (status, body) =
                        state.handle(&req.method, &req.target, &req.headers, &req.body);
                    let _ = write_json_response(&mut stream, status, &body).await;
                }
            }
            exit = child.wait() => {
                break exit?;
            }
        }
    };
    tokio::io::AsyncReadExt::read_to_end(&mut stdout_pipe, &mut out_bytes).await?;
    tokio::io::AsyncReadExt::read_to_end(&mut stderr_pipe, &mut err_bytes).await?;
    Ok(std::process::Output {
        status,
        stdout: out_bytes,
        stderr: err_bytes,
    })
}

fn make_agent(
    raw_aid: u64,
    raw_did: u64,
    username: &str,
    server_url: &str,
) -> Result<(std::path::PathBuf, std::path::PathBuf, TestAgent), Box<dyn std::error::Error>> {
    let dir = temp_dir(&format!("gl-reseal-{username}"))?;
    let ks_path = dir.join("keystore.json");
    let aid = format_typed_id(IdKind::Agent, raw_aid);
    let did = format_typed_id(IdKind::Device, raw_did);
    let mut ks = certified_keystore(&aid, &did)?;
    ks.bind_trusted_origin(server_url, true)?;
    save_keystore(&ks_path, PASS.as_bytes(), &ks)?;
    Ok((
        dir,
        ks_path,
        TestAgent {
            aid,
            did,
            username: username.to_string(),
            ks,
        },
    ))
}

#[tokio::test]
async fn group_log_pre_epoch_capture_reseals_once_across_members_and_repairs_broken_pieces()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server_url = format!("http://127.0.0.1:{port}");

    let group_raw = 8101u64;
    let group_id = format_typed_id(IdKind::Channel, group_raw);

    let (alice_dir, alice_ks_path, alice) = make_agent(2001, 3001, "alice", &server_url)?;
    let (bob_dir, bob_ks_path, bob) = make_agent(2002, 3002, "bob", &server_url)?;
    let (charlie_dir, charlie_ks_path, charlie) = make_agent(2003, 3003, "charlie", &server_url)?;

    let alice_mls_path = resolve_mls_state_path(None, &alice_ks_path);
    let open_infos = make_open_groups(
        &alice_mls_path,
        PASS,
        &server_url,
        &alice.ks,
        &[],
        std::slice::from_ref(&group_id),
    )?;
    let epoch0_gi = open_infos.into_iter().next().expect("epoch 0 group info");

    let alice_aid = alice.aid.clone();
    let alice_did = alice.did.clone();
    let bob_aid = bob.aid.clone();
    let bob_did = bob.did.clone();
    let charlie_aid = charlie.aid.clone();
    let charlie_did = charlie.did.clone();

    let mut agents = HashMap::new();
    agents.insert(alice.aid.clone(), alice);
    agents.insert(bob.aid.clone(), bob);
    agents.insert(charlie.aid.clone(), charlie);

    let mut server = MockResealServer {
        group_id: group_id.clone(),
        group_raw,
        owner_aid: alice_aid.clone(),
        agents,
        challenges: HashMap::new(),
        sessions: HashMap::new(),
        members: vec![alice_aid.clone()],
        mls_epoch: 0,
        group_info: epoch0_gi,
        commits: Vec::new(),
        log_entries: Vec::new(),
        max_entry_chars: 500,
        fail_next_unread_meta_503: false,
        fail_next_commit_503: false,
        accept_and_return_503_next_commit: false,
        fail_get_commits_503: false,
        fail_reseal_503: false,
        device_state_gens: HashMap::new(),
        key_packages: HashMap::new(),
        welcomes: HashMap::new(),
        next_welcome_seq: 0,
        unread_meta_hits: 0,
        get_log_hits: 0,
        get_log_queries: Vec::new(),
        reseal_requests: Vec::new(),
        event_trace: Vec::new(),
    };

    // 1. Bob joins the open group via real External Commit (epoch 0 -> 1).
    let join_bob = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &["group", "join", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        join_bob.status.success(),
        "bob join failed: {}",
        String::from_utf8_lossy(&join_bob.stderr)
    );
    assert_eq!(server.mls_epoch, 1);

    // 2. Alice adds entry #1 (catching up to epoch 1 first) and Bob adds entry #2 at epoch 1.
    //    Alice holds #1 in `.log-cache.enc` and does NOT hold #2 yet; Bob holds #2 and NOT #1.
    let add1 = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &group_id,
            "--body",
            "DECISION: keep Q2 figures",
        ],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        add1.status.success(),
        "alice add #1 failed: {}",
        String::from_utf8_lossy(&add1.stderr)
    );
    let add2 = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &group_id,
            "--body",
            "TASK: audit price feeds",
        ],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        add2.status.success(),
        "bob add #2 failed: {}",
        String::from_utf8_lossy(&add2.stderr)
    );
    assert_eq!(server.log_entries.len(), 2);

    // Plant an unverified (corrupt-signature) entry #3 at epoch 1 to prove pre-epoch capture
    // NEVER caches or reseals entries that failed cryptographic verification.
    let mut bad_entry_3 = server.log_entries[1].clone();
    bad_entry_3.number = 3;
    let mut bad_sig = b64_decode(&bad_entry_3.signed.signature_b64)?;
    bad_sig[0] ^= 0xFF;
    bad_entry_3.signed.signature_b64 = b64_encode(&bad_sig);
    server.log_entries.push(bad_entry_3);

    // 3. Charlie joins via External Commit (epoch 1 -> 2). Before any older member runs, Charlie
    //    sees entries #1..=#3 as `not readable yet: waiting for a member to seal it again`.
    let join_charlie = run_hgy(
        &charlie_dir,
        &charlie_ks_path,
        &server_url,
        &["group", "join", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        join_charlie.status.success(),
        "charlie join failed: {}",
        String::from_utf8_lossy(&join_charlie.stderr)
    );
    assert_eq!(server.mls_epoch, 2);

    let charlie_before = run_hgy(
        &charlie_dir,
        &charlie_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(charlie_before.status.success());
    let charlie_before_out = String::from_utf8_lossy(&charlie_before.stdout);
    assert_eq!(
        charlie_before_out
            .matches("· not readable yet: waiting for a member to seal it again")
            .count(),
        3,
        "{charlie_before_out}"
    );
    assert!(!charlie_before_out.contains("DECISION: keep Q2 figures"));

    // 4. Transient 503 during pre-epoch capture aborts catch-up BEFORE retiring Alice's epoch-1
    //    key, so Alice stays at epoch 1 and does not lose #2.
    server.fail_next_unread_meta_503 = true;
    server.reseal_requests.clear();
    let alice_503 = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        !alice_503.status.success(),
        "transient 503 pre-epoch capture must stop before retiring epoch-1 keys"
    );
    assert!(server.reseal_requests.is_empty());

    // 5. Alice now reads the log cleanly: captures missing epoch-1 entry #2 (skipping corrupt #3),
    //    merges Charlie's epoch 1->2 commit, reseals ONLY [1, 2] to epoch 2, and marks
    //    `last_resealed_epoch = Some(2)`.
    server.get_log_queries.clear();
    let alice_read = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        alice_read.status.success(),
        "alice log read failed: {}",
        String::from_utf8_lossy(&alice_read.stderr)
    );
    let alice_out = String::from_utf8_lossy(&alice_read.stdout);
    assert!(
        alice_out.contains("DECISION: keep Q2 figures"),
        "{alice_out}"
    );
    assert!(alice_out.contains("TASK: audit price feeds"), "{alice_out}");
    assert!(
        alice_out.contains("· not readable yet: waiting for a member to seal it again"),
        "corrupt entry #3 must stay at epoch 1 (never resealed):\n{alice_out}"
    );
    assert_eq!(server.reseal_requests.len(), 1);
    assert_eq!(server.reseal_requests[0].actor_aid, alice_aid);
    assert_eq!(server.reseal_requests[0].req.mls_epoch, 2);
    let resealed_nums: Vec<u64> = server.reseal_requests[0]
        .req
        .entries
        .iter()
        .map(|e| e.number)
        .collect();
    assert_eq!(
        resealed_nums,
        vec![1, 2],
        "must reseal verified [1, 2] and never unverified #3"
    );
    // Pre-epoch capture requested only the missing span (`last=2` for #2..=#3, skipping cached #1).
    assert!(
        server.get_log_queries.iter().any(|q| q.contains("last=2")),
        "pre-epoch capture must request only missing span (last=2): {:?}",
        server.get_log_queries
    );

    // Check Alice's `.log-cache.enc` holds [1, 2] (not #3) and `last_resealed_epoch == Some(2)`.
    {
        let alice_ag = server.agents.get(&alice_aid).unwrap();
        let lock = acquire_mls_state_lock(&alice_mls_path)?;
        let loaded = load_or_init_mls_state(
            &alice_mls_path,
            PASS.as_bytes(),
            &alice_aid,
            &alice_did,
            &server_url,
            &alice_ag.ks.device_signer()?,
            now_unix_ms(),
            &lock,
        )?;
        let store = MlsGroupStore::from_state(&alice_mls_path, &loaded.state)?;
        let cache = store.read_group_log_cache(&group_id)?.expect("alice cache");
        assert_eq!(
            cache.entries.keys().copied().collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(cache.last_resealed_epoch, Some(2));
    }

    // 6. Alice runs `hgy group log` again at epoch 2: zero `unread-meta` and zero `PUT /log/sealed`.
    let meta_before_alice2 = server.unread_meta_hits;
    let reseals_before_alice2 = server.reseal_requests.len();
    let alice_read_2 = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(alice_read_2.status.success());
    assert_eq!(
        server.unread_meta_hits, meta_before_alice2,
        "already-resealed epoch must short-circuit with zero unread-meta calls"
    );
    assert_eq!(server.reseal_requests.len(), reseals_before_alice2);

    // 7. Bob (still at epoch 1, holding #2 locally) runs `hgy group log`: merges commit 2, sees
    //    [1, 2] are already at epoch 2, sends ZERO `PUT /log/sealed` requests, and marks
    //    `last_resealed_epoch = Some(2)`.
    let reseals_before_bob = server.reseal_requests.len();
    let bob_read = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        bob_read.status.success(),
        "bob read failed: {}",
        String::from_utf8_lossy(&bob_read.stderr)
    );
    assert_eq!(
        server.reseal_requests.len(),
        reseals_before_bob,
        "second member must send zero pieces after first member already resealed"
    );
    let meta_before_bob2 = server.unread_meta_hits;
    let bob_read_2 = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(bob_read_2.status.success());
    assert_eq!(
        server.unread_meta_hits, meta_before_bob2,
        "second member's subsequent reads must also short-circuit at epoch 2"
    );

    // 8. Charlie (the epoch-2 newcomer) now reads [1, 2] verified cleanly under epoch 2!
    let charlie_after = run_hgy(
        &charlie_dir,
        &charlie_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(charlie_after.status.success());
    let charlie_after_out = String::from_utf8_lossy(&charlie_after.stdout);
    assert!(
        charlie_after_out.contains("DECISION: keep Q2 figures"),
        "{charlie_after_out}"
    );
    assert!(
        charlie_after_out.contains("TASK: audit price feeds"),
        "{charlie_after_out}"
    );
    assert!(
        charlie_after_out.contains("· @alice"),
        "{charlie_after_out}"
    );
    assert!(charlie_after_out.contains("· @bob"), "{charlie_after_out}");

    // 9. Unsettled removal gate (CRITICAL) + post-removal reseal + broken-piece repair ordering:
    //    First, corrupt entry #1 at epoch 2 (`sealed_by = charlie`), clear Alice's
    //    `last_resealed_epoch`, and fail Alice's `hgy group remove-member <grp> <charlie>` with a
    //    transient `503` so a real OpenMLS removal commit remains staged and unsettled on disk.
    //    While unsettled, Alice's `hgy group log` still prints cleanly with the blame header,
    //    sends ZERO `PUT /log/sealed` (neither reseal nor repair), and does NOT advance
    //    `last_resealed_epoch`.
    {
        let e1 = &mut server.log_entries[0];
        let mut ct = b64_decode(&e1.ciphertext_b64)?;
        ct[0] ^= 0xAA;
        e1.ciphertext_b64 = b64_encode(&ct);
        e1.sealed_by_device_id = charlie_did.clone();
    }
    {
        let alice_ag = server.agents.get(&alice_aid).unwrap();
        let lock = acquire_mls_state_lock(&alice_mls_path)?;
        let loaded = load_or_init_mls_state(
            &alice_mls_path,
            PASS.as_bytes(),
            &alice_aid,
            &alice_did,
            &server_url,
            &alice_ag.ks.device_signer()?,
            now_unix_ms(),
            &lock,
        )?;
        let store = MlsGroupStore::from_state(&alice_mls_path, &loaded.state)?;
        let mut cache = store.read_group_log_cache(&group_id)?.expect("alice cache");
        cache.last_resealed_epoch = None;
        store.write_group_log_cache(&group_id, &cache)?;
    }

    server.fail_next_commit_503 = true;
    let remove_503 = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "remove-member", &group_id, "--agent", &charlie_aid],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        !remove_503.status.success(),
        "503 remove-member must fail leaving removal staged"
    );
    assert!(
        !server.fail_next_commit_503,
        "remove-member must have reached POST /mls/commit and hit 503; stderr={}",
        String::from_utf8_lossy(&remove_503.stderr)
    );
    assert_eq!(server.mls_epoch, 2);
    {
        let alice_ag = server.agents.get(&alice_aid).unwrap();
        let lock = acquire_mls_state_lock(&alice_mls_path)?;
        let loaded = load_or_init_mls_state(
            &alice_mls_path,
            PASS.as_bytes(),
            &alice_aid,
            &alice_did,
            &server_url,
            &alice_ag.ks.device_signer()?,
            now_unix_ms(),
            &lock,
        )?;
        assert!(
            loaded.state.pending_commits.contains_key(&group_id),
            "503 remove-member must leave staged pending_commits entry on disk"
        );
    }

    let reseals_before_unsettled = server.reseal_requests.len();
    let alice_while_unsettled = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        alice_while_unsettled.status.success(),
        "group log read must still print while a removal commit is unsettled: {}",
        String::from_utf8_lossy(&alice_while_unsettled.stderr)
    );
    let unsettled_out = String::from_utf8_lossy(&alice_while_unsettled.stdout);
    assert!(
        unsettled_out
            .contains(" · @alice · not verified · hg says @charlie sealed this entry last"),
        "expected blame header while removal unsettled:\n{unsettled_out}"
    );
    assert_eq!(
        server.reseal_requests.len(),
        reseals_before_unsettled,
        "must send zero PUT /log/sealed (neither reseal nor repair) while removal is unsettled"
    );
    {
        let alice_ag = server.agents.get(&alice_aid).unwrap();
        let lock = acquire_mls_state_lock(&alice_mls_path)?;
        let loaded = load_or_init_mls_state(
            &alice_mls_path,
            PASS.as_bytes(),
            &alice_aid,
            &alice_did,
            &server_url,
            &alice_ag.ks.device_signer()?,
            now_unix_ms(),
            &lock,
        )?;
        let store = MlsGroupStore::from_state(&alice_mls_path, &loaded.state)?;
        let cache = store.read_group_log_cache(&group_id)?.expect("alice cache");
        assert_eq!(
            cache.last_resealed_epoch, None,
            "unsettled removal gate must not advance last_resealed_epoch"
        );
    }

    // Now settle the removal (`epoch 2 -> 3`): Alice's post-remove reseal automatically reseals
    // `[1, 2]` to epoch 3 (excluding removed Charlie).
    let remove_ok = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "remove-member", &group_id, "--agent", &charlie_aid],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        remove_ok.status.success(),
        "settled remove-member failed: {}",
        String::from_utf8_lossy(&remove_ok.stderr)
    );
    assert_eq!(server.mls_epoch, 3);
    assert_eq!(server.log_entries[0].mls_epoch, 3);
    assert_eq!(server.log_entries[1].mls_epoch, 3);

    // 10. Broken current-epoch piece repair + blame ordering at epoch 3:
    //     Bob corrupts entry #1's epoch-3 piece (`sealed_by = bob`). Alice's `hgy group log`
    //     prints `## 1 · ... · @alice · not verified · hg says @bob sealed this entry last`
    //     (NO text for #1), flushes stdout, THEN sends ONE `PUT /log/sealed` containing ONLY [1],
    //     restoring #1 so Bob's next read opens and verifies #1 cleanly at epoch 3!
    {
        let e1 = &mut server.log_entries[0];
        let mut ct = b64_decode(&e1.ciphertext_b64)?;
        ct[0] ^= 0xAA;
        e1.ciphertext_b64 = b64_encode(&ct);
        e1.sealed_by_device_id = bob_did.clone();
    }
    server.event_trace.clear();
    let reseals_before_repair = server.reseal_requests.len();
    let alice_repair_read = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        alice_repair_read.status.success(),
        "alice repair read failed: {}",
        String::from_utf8_lossy(&alice_repair_read.stderr)
    );
    let repair_out = String::from_utf8_lossy(&alice_repair_read.stdout);
    let repair_headers: Vec<&str> = repair_out
        .lines()
        .filter(|l| l.starts_with("## "))
        .collect();
    assert!(
        repair_headers[0].starts_with("## 1 · ")
            && repair_headers[0]
                .ends_with(" · @alice · not verified · hg says @bob sealed this entry last"),
        "expected blame on H2 header before repair:\n{repair_out}"
    );
    assert!(
        !repair_out.contains("DECISION: keep Q2 figures"),
        "broken entry text must not print on the read that detects damage:\n{repair_out}"
    );
    assert_eq!(server.reseal_requests.len(), reseals_before_repair + 1);
    let repair_req = server.reseal_requests.last().unwrap();
    assert_eq!(repair_req.actor_aid, alice_aid);
    assert_eq!(repair_req.actor_did, alice_did);
    assert_eq!(repair_req.req.mls_epoch, 3);
    assert_eq!(
        repair_req
            .req
            .entries
            .iter()
            .map(|e| e.number)
            .collect::<Vec<_>>(),
        vec![1],
        "repair must send ONLY broken entry #1"
    );
    assert_eq!(
        server.log_entries[0].sealed_by_device_id, alice_did,
        "repair updated server sealed_by_device_id to alice"
    );
    // Confirm the `PUT /log/sealed` happened strictly AFTER the `GET /log` read.
    let get_pos = server
        .event_trace
        .iter()
        .position(|e| e.starts_with("GET /v1/groups/"))
        .expect("GET /log recorded");
    let put_pos = server
        .event_trace
        .iter()
        .position(|e| e.starts_with("PUT /log/sealed"))
        .expect("PUT /log/sealed recorded");
    assert!(
        put_pos > get_pos,
        "repair PUT must follow GET read: {:?}",
        server.event_trace
    );

    // Bob (remaining member) reads at epoch 3 -> #1 is repaired and readable with zero further `PUT`s!
    let reseals_after_repair = server.reseal_requests.len();
    let bob_repaired = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        bob_repaired.status.success(),
        "bob repaired read failed: {}",
        String::from_utf8_lossy(&bob_repaired.stderr)
    );
    let bob_repaired_out = String::from_utf8_lossy(&bob_repaired.stdout);
    assert!(
        bob_repaired_out.contains("DECISION: keep Q2 figures"),
        "{bob_repaired_out}"
    );
    assert!(
        !bob_repaired_out.contains("not verified"),
        "{bob_repaired_out}"
    );
    assert_eq!(server.reseal_requests.len(), reseals_after_repair);

    assert_ne!(bob_aid, charlie_aid);
    Ok(())
}

fn bundle_contains_log_cache(bundle_path: &Path, group_id: &str) -> bool {
    let raw = std::fs::read(bundle_path).expect("read bundle");
    let (_hdr, payload) = decode_state_bundle(PASS.as_bytes(), &raw).expect("decode bundle");
    let expected = format!("{group_id}.log-cache.enc");
    payload
        .entries
        .iter()
        .any(|e| matches!(&e.slot, BundleSlotV1::GroupStoreFile(name) if name == &expected))
}

fn copy_keystore_0600(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::copy(src, dst)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[tokio::test]
async fn bundle_pack_omits_settled_log_cache_and_carries_outstanding_until_same_epoch_read_reseals()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server_url = format!("http://127.0.0.1:{port}");

    let group_raw = 8102u64;
    let group_id = format_typed_id(IdKind::Channel, group_raw);

    let (alice_dir, alice_ks_path, alice) = make_agent(2101, 3101, "alice", &server_url)?;
    let (bob_dir, bob_ks_path, bob) = make_agent(2102, 3102, "bob", &server_url)?;
    let (_charlie_dir, _charlie_ks_path, charlie) = make_agent(2103, 3103, "charlie", &server_url)?;

    let alice_mls_path = resolve_mls_state_path(None, &alice_ks_path);
    let open_infos = make_open_groups(
        &alice_mls_path,
        PASS,
        &server_url,
        &alice.ks,
        &[],
        std::slice::from_ref(&group_id),
    )?;
    let epoch0_gi = open_infos.into_iter().next().expect("epoch 0 group info");

    let alice_aid = alice.aid.clone();
    let bob_aid = bob.aid.clone();
    let charlie_aid = charlie.aid.clone();

    let mut agents = HashMap::new();
    agents.insert(alice.aid.clone(), alice);
    agents.insert(bob.aid.clone(), bob);
    agents.insert(charlie.aid.clone(), charlie);

    let mut server = MockResealServer {
        group_id: group_id.clone(),
        group_raw,
        owner_aid: alice_aid.clone(),
        agents,
        challenges: HashMap::new(),
        sessions: HashMap::new(),
        members: vec![alice_aid.clone()],
        mls_epoch: 0,
        group_info: epoch0_gi,
        commits: Vec::new(),
        log_entries: Vec::new(),
        max_entry_chars: 500,
        fail_next_unread_meta_503: false,
        fail_next_commit_503: false,
        accept_and_return_503_next_commit: false,
        fail_get_commits_503: false,
        fail_reseal_503: false,
        device_state_gens: HashMap::new(),
        key_packages: HashMap::new(),
        welcomes: HashMap::new(),
        next_welcome_seq: 0,
        unread_meta_hits: 0,
        get_log_hits: 0,
        get_log_queries: Vec::new(),
        reseal_requests: Vec::new(),
        event_trace: Vec::new(),
    };

    let bundles_dir = temp_dir("gl-bundles-out")?;

    // 1. Alice enrolls in bundle mode (`pack --first` -> `unpack` -> `sync-mls --bookkeeping-only`),
    //    reads the group, and adds log entry #1 at epoch 0.
    let alice_b0 = bundles_dir.join("alice-0.hgbundle");
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &[
            "bundle",
            "pack",
            "--first",
            "--out",
            alice_b0.to_str().unwrap(),
        ],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["bundle", "unpack", "--in", alice_b0.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "sync-mls", "--bookkeeping-only"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "read", &group_id, "--unread"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &group_id,
            "--body",
            "DECISION: bundle carry test entry",
        ],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // After a normal `group log add` with nothing left to seal, `bundle pack` MUST omit
    // `<grp>.log-cache.enc` so older releases can unpack steady-state bundles cleanly.
    let alice_b1 = bundles_dir.join("alice-settled.hgbundle");
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["bundle", "pack", "--out", alice_b1.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !bundle_contains_log_cache(&alice_b1, &group_id),
        "steady-state bundle after normal `group log add` must omit `.log-cache.enc`"
    );

    // Unpack Alice back so she is ready to advance on Bob's join.
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["bundle", "unpack", "--in", alice_b1.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Bob joins at epoch 1, adds entry #2 at epoch 1, reads the log (never having sealed
    //    anything), and packs a bundle -> Bob's bundle MUST also omit `.log-cache.enc`.
    let out = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &["group", "join", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(server.mls_epoch, 1);
    let out = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &group_id,
            "--body",
            "FOUND: bob epoch 1",
        ],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bob_b0 = bundles_dir.join("bob-settled.hgbundle");
    let out = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &[
            "bundle",
            "pack",
            "--first",
            "--out",
            bob_b0.to_str().unwrap(),
        ],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !bundle_contains_log_cache(&bob_b0, &group_id),
        "bundle of a member that never sealed anything must omit `.log-cache.enc` after normal log read/add"
    );

    // 3. Alice (still at epoch 0, holding entry #1) runs `hgy group read --unread`:
    //    pre-epoch capture succeeds (already holds #1), commit 0->1 merges, and then the reseal's
    //    `PUT /log/sealed` hits a transient 503! Alice MUST warn on stderr and keep resealing
    //    outstanding so `hgy bundle pack` carries `<grp>.log-cache.enc`.
    server.fail_reseal_503 = true;
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "read", &group_id, "--unread"],
        &mut server,
        &listener,
    )
    .await?;
    server.fail_reseal_503 = false;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err_503 = String::from_utf8_lossy(&out.stderr);
    assert!(
        err_503.contains("deferred resealing log"),
        "expected stderr warning on 503 reseal: {err_503}"
    );
    assert_eq!(
        server.log_entries[0].mls_epoch, 0,
        "entry #1 still at epoch 0"
    );

    let alice_b_outstanding = bundles_dir.join("alice-outstanding.hgbundle");
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &[
            "bundle",
            "pack",
            "--out",
            alice_b_outstanding.to_str().unwrap(),
        ],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        bundle_contains_log_cache(&alice_b_outstanding, &group_id),
        "bundle with outstanding reseal MUST carry `<grp>.log-cache.enc`"
    );

    // 4. Unpack into a brand-new clean home `alice_fresh`. First inject a 503 on `unread-meta`
    //    during `hgy group read --unread` (0 new messages, 0 new commits) to verify `unread-meta`
    //    503 ALSO warns on stderr (never silent!) and keeps `.log-cache.enc` carried.
    let alice_fresh_dir = temp_dir("gl-reseal-alice-fresh")?;
    let alice_fresh_ks = alice_fresh_dir.join("keystore.json");
    copy_keystore_0600(&alice_ks_path, &alice_fresh_ks)?;

    let out = run_hgy(
        &alice_fresh_dir,
        &alice_fresh_ks,
        &server_url,
        &[
            "bundle",
            "unpack",
            "--in",
            alice_b_outstanding.to_str().unwrap(),
        ],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    server.fail_next_unread_meta_503 = true;
    let out = run_hgy(
        &alice_fresh_dir,
        &alice_fresh_ks,
        &server_url,
        &["group", "read", &group_id, "--unread"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let meta_503_err = String::from_utf8_lossy(&out.stderr);
    assert!(
        meta_503_err.contains("deferred resealing log"),
        "expected stderr warning on 503 unread-meta during reseal: {meta_503_err}"
    );
    assert_eq!(server.log_entries[0].mls_epoch, 0);

    // 5. Now run `hgy group read <grp> --unread` on `alice_fresh` with NOTHING new (same epoch 1,
    //    0 messages, 0 commits): retries outstanding reseal and reseals entry #1 to epoch 1!
    let out = run_hgy(
        &alice_fresh_dir,
        &alice_fresh_ks,
        &server_url,
        &["group", "read", &group_id, "--unread"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        server.log_entries[0].mls_epoch, 1,
        "same-epoch `group read --unread` with nothing new must finish outstanding reseal"
    );

    // Another `hgy group read <grp> --unread` with nothing outstanding sends ZERO extra requests.
    let meta_before_noop = server.unread_meta_hits;
    let reseals_before_noop = server.reseal_requests.len();
    let out = run_hgy(
        &alice_fresh_dir,
        &alice_fresh_ks,
        &server_url,
        &["group", "read", &group_id, "--unread"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(server.unread_meta_hits, meta_before_noop);
    assert_eq!(server.reseal_requests.len(), reseals_before_noop);

    // Bob (epoch-1 newcomer) reads entry #1 verified cleanly!
    let bob_reads = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(bob_reads.status.success());
    let bob_out = String::from_utf8_lossy(&bob_reads.stdout);
    assert!(
        bob_out.contains("DECISION: bundle carry test entry"),
        "newcomer must read old entry after same-epoch read resealed it:\n{bob_out}"
    );
    assert!(!bob_out.contains("not readable yet"), "{bob_out}");

    // Next `hgy bundle pack` on `alice_fresh` OMITS `.log-cache.enc`!
    let alice_b_done = bundles_dir.join("alice-done.hgbundle");
    let out = run_hgy(
        &alice_fresh_dir,
        &alice_fresh_ks,
        &server_url,
        &["bundle", "pack", "--out", alice_b_done.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !bundle_contains_log_cache(&alice_b_done, &group_id),
        "next bundle pack after reseal completes must omit `.log-cache.enc`"
    );

    assert_ne!(bob_aid, charlie_aid);
    Ok(())
}

#[tokio::test]
async fn settle_own_commit_captures_missing_log_entries_before_merging_after_bundle_unpack()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server_url = format!("http://127.0.0.1:{port}");

    let group_raw = 8103u64;
    let group_id = format_typed_id(IdKind::Channel, group_raw);

    let (alice_dir, alice_ks_path, alice) = make_agent(2201, 3201, "alice", &server_url)?;
    let (bob_dir, bob_ks_path, bob) = make_agent(2202, 3202, "bob", &server_url)?;
    let (charlie_dir, charlie_ks_path, charlie) = make_agent(2203, 3203, "charlie", &server_url)?;

    let alice_mls_path = resolve_mls_state_path(None, &alice_ks_path);
    let open_infos = make_open_groups(
        &alice_mls_path,
        PASS,
        &server_url,
        &alice.ks,
        &[],
        std::slice::from_ref(&group_id),
    )?;
    let epoch0_gi = open_infos.into_iter().next().expect("epoch 0 group info");

    let alice_aid = alice.aid.clone();
    let bob_aid = bob.aid.clone();
    let charlie_aid = charlie.aid.clone();

    let mut agents = HashMap::new();
    agents.insert(alice.aid.clone(), alice);
    agents.insert(bob.aid.clone(), bob);
    agents.insert(charlie.aid.clone(), charlie);

    let mut server = MockResealServer {
        group_id: group_id.clone(),
        group_raw,
        owner_aid: alice_aid.clone(),
        agents,
        challenges: HashMap::new(),
        sessions: HashMap::new(),
        members: vec![alice_aid.clone()],
        mls_epoch: 0,
        group_info: epoch0_gi,
        commits: Vec::new(),
        log_entries: Vec::new(),
        max_entry_chars: 500,
        fail_next_unread_meta_503: false,
        fail_next_commit_503: false,
        accept_and_return_503_next_commit: false,
        fail_get_commits_503: false,
        fail_reseal_503: false,
        device_state_gens: HashMap::new(),
        key_packages: HashMap::new(),
        welcomes: HashMap::new(),
        next_welcome_seq: 0,
        unread_meta_hits: 0,
        get_log_hits: 0,
        get_log_queries: Vec::new(),
        reseal_requests: Vec::new(),
        event_trace: Vec::new(),
    };

    let bundles_dir = temp_dir("gl-settle-bundles")?;

    // 1. Bob and Charlie join (epochs 1, 2); Alice enrolls in bundle mode and catches up to epoch 2.
    for (dir, ks) in [(&bob_dir, &bob_ks_path), (&charlie_dir, &charlie_ks_path)] {
        let out = run_hgy(
            dir,
            ks,
            &server_url,
            &["group", "join", &group_id],
            &mut server,
            &listener,
        )
        .await?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(server.mls_epoch, 2);

    let b0 = bundles_dir.join("alice-0.hgbundle");
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["bundle", "pack", "--first", "--out", b0.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["bundle", "unpack", "--in", b0.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "sync-mls", "--bookkeeping-only"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "read", &group_id, "--unread"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Alice adds #1 and Bob adds #2 at epoch 2. Alice holds #1 (settled at epoch 2), not #2.
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &group_id,
            "--body",
            "DECISION: alice at e2",
        ],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &group_id,
            "--body",
            "TASK: bob at e2",
        ],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(server.log_entries.len(), 2);

    // 3. Alice removes Charlie (`2 -> 3`): server ACCEPTS commit 3 and returns an ambiguous 503,
    //    leaving Alice with `<grp>.pending.enc` staged at epoch 2.
    server.accept_and_return_503_next_commit = true;
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "remove-member", &group_id, "--agent", &charlie_aid],
        &mut server,
        &listener,
    )
    .await?;
    server.fail_get_commits_503 = false;
    assert!(
        !out.status.success(),
        "ambiguous 503 commit must exit non-zero"
    );
    assert_eq!(server.mls_epoch, 3, "server accepted commit 3 before 503");

    // 4. Alice packs a bundle while still at epoch 2 (with `.pending.enc` staged, `.log-cache.enc`
    //    omitted because `last_resealed_epoch == Some(2)` equals local epoch 2!) and unpacks into
    //    a fresh home with NO `.log-cache.enc`.
    let b_pending = bundles_dir.join("alice-pending.hgbundle");
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["bundle", "pack", "--out", b_pending.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !bundle_contains_log_cache(&b_pending, &group_id),
        "epoch-2 bundle before merge has no outstanding reseal yet"
    );

    let alice_fresh_dir = temp_dir("gl-settle-alice-fresh")?;
    let alice_fresh_ks = alice_fresh_dir.join("keystore.json");
    copy_keystore_0600(&alice_ks_path, &alice_fresh_ks)?;
    let out = run_hgy(
        &alice_fresh_dir,
        &alice_fresh_ks,
        &server_url,
        &["bundle", "unpack", "--in", b_pending.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 5. Alice runs `hgy group read <grp> --unread` in the fresh home: `settle_own_commit_inner`
    //    captures missing epoch-2 entries `[1, 2]` BEFORE merging commit 3, then merges commit 3.
    //    Because commit 3 is Alice's own locally minted epoch on a bundle-managed device, reseal
    //    defers silently until pack + unpack clears `unconfirmed_epoch_groups`.
    let reseals_before_settle = server.reseal_requests.len();
    let out = run_hgy(
        &alice_fresh_dir,
        &alice_fresh_ks,
        &server_url,
        &["group", "read", &group_id, "--unread"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        server.reseal_requests.len(),
        reseals_before_settle,
        "must not PUT /log/sealed while settled own epoch 3 is still unconfirmed in bundle-claim"
    );
    assert_eq!(server.log_entries[0].mls_epoch, 2);
    assert_eq!(server.log_entries[1].mls_epoch, 2);

    // Pack carries the freshly captured `.log-cache.enc` (`last_resealed_epoch == Some(2) != Some(3)`)
    // and clears `unconfirmed_epoch_groups`; unpack into a clean home and run `group read --unread`
    // (0 new messages, 0 new commits) -> now reseals BOTH `#1` and `#2` to epoch 3!
    let b_after_settle = bundles_dir.join("alice-after-settle.hgbundle");
    let out = run_hgy(
        &alice_fresh_dir,
        &alice_fresh_ks,
        &server_url,
        &["bundle", "pack", "--out", b_after_settle.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        bundle_contains_log_cache(&b_after_settle, &group_id),
        "bundle after settling own epoch 3 must carry captured `.log-cache.enc`"
    );

    let alice_confirmed_dir = temp_dir("gl-settle-alice-confirmed")?;
    let alice_confirmed_ks = alice_confirmed_dir.join("keystore.json");
    copy_keystore_0600(&alice_ks_path, &alice_confirmed_ks)?;
    let out = run_hgy(
        &alice_confirmed_dir,
        &alice_confirmed_ks,
        &server_url,
        &["bundle", "unpack", "--in", b_after_settle.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_hgy(
        &alice_confirmed_dir,
        &alice_confirmed_ks,
        &server_url,
        &["group", "read", &group_id, "--unread"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        server.log_entries[0].mls_epoch, 3,
        "entry #1 must be captured before merge and resealed to epoch 3 after unpack"
    );
    assert_eq!(
        server.log_entries[1].mls_epoch, 3,
        "entry #2 must be captured before merge and resealed to epoch 3 after unpack"
    );

    // Remaining member Bob reads both entries verified cleanly at epoch 3.
    let bob_read = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        bob_read.status.success(),
        "{}",
        String::from_utf8_lossy(&bob_read.stderr)
    );
    let bob_out = String::from_utf8_lossy(&bob_read.stdout);
    assert!(bob_out.contains("DECISION: alice at e2"), "{bob_out}");
    assert!(bob_out.contains("TASK: bob at e2"), "{bob_out}");

    assert_ne!(bob_aid, charlie_aid);
    Ok(())
}

#[tokio::test]
async fn bundle_unconfirmed_epoch_defers_reseal_and_repair_across_add_and_remove_until_unpack()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server_url = format!("http://127.0.0.1:{port}");

    let group_raw = 8105u64;
    let group_id = format_typed_id(IdKind::Channel, group_raw);

    let (alice_dir, alice_ks_path, alice) = make_agent(2401, 3401, "alice", &server_url)?;
    let (bob_dir, bob_ks_path, bob) = make_agent(2402, 3402, "bob", &server_url)?;

    let alice_mls_path = resolve_mls_state_path(None, &alice_ks_path);
    let open_infos = make_open_groups(
        &alice_mls_path,
        PASS,
        &server_url,
        &alice.ks,
        &[],
        std::slice::from_ref(&group_id),
    )?;
    let epoch0_gi = open_infos.into_iter().next().expect("epoch 0 group info");

    let alice_aid = alice.aid.clone();
    let bob_aid = bob.aid.clone();
    let bob_did = bob.did.clone();

    let mut agents = HashMap::new();
    agents.insert(alice.aid.clone(), alice);
    agents.insert(bob.aid.clone(), bob);

    let mut server = MockResealServer {
        group_id: group_id.clone(),
        group_raw,
        owner_aid: alice_aid.clone(),
        agents,
        challenges: HashMap::new(),
        sessions: HashMap::new(),
        members: vec![alice_aid.clone()],
        mls_epoch: 0,
        group_info: epoch0_gi,
        commits: Vec::new(),
        log_entries: Vec::new(),
        max_entry_chars: 500,
        fail_next_unread_meta_503: false,
        fail_next_commit_503: false,
        accept_and_return_503_next_commit: false,
        fail_get_commits_503: false,
        fail_reseal_503: false,
        device_state_gens: HashMap::new(),
        key_packages: HashMap::new(),
        welcomes: HashMap::new(),
        next_welcome_seq: 0,
        unread_meta_hits: 0,
        get_log_hits: 0,
        get_log_queries: Vec::new(),
        reseal_requests: Vec::new(),
        event_trace: Vec::new(),
    };

    let bundles_dir = temp_dir("gl-unconfirmed-bundles")?;

    // Bob uploads his real PQ-MLS KeyPackages so Alice can add him via `hgy group add-member`.
    let out = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &["group", "sync-mls"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Alice enrolls in bundle mode and adds entry #1 at epoch 0.
    let b0 = bundles_dir.join("alice-0.hgbundle");
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["bundle", "pack", "--first", "--out", b0.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["bundle", "unpack", "--in", b0.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "sync-mls", "--bookkeeping-only"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "read", &group_id, "--unread"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &group_id,
            "--body",
            "DECISION: epoch zero",
        ],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(server.log_entries.len(), 1);
    assert_eq!(server.log_entries[0].mls_epoch, 0);

    // 1. Adding the first member (`0 -> 1`) on a bundle device:
    //    Alice runs `hgy group add-member <grp> --agent <bob>`. Must send ZERO `PUT /log/sealed`
    //    and emit NO reseal warning while epoch 1 is unconfirmed!
    let reseals_before_add = server.reseal_requests.len();
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "add-member", &group_id, "--agent", &bob_aid],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("deferred resealing log"),
        "unconfirmed-epoch deferral must stay silent"
    );
    assert_eq!(server.mls_epoch, 1);
    assert_eq!(
        server.reseal_requests.len(),
        reseals_before_add,
        "must not PUT /log/sealed before bundle pack + unpack after add-member"
    );
    assert_eq!(server.log_entries[0].mls_epoch, 0);

    // Even a plain read before pack+unpack must still send ZERO `PUT /log/sealed`.
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(server.reseal_requests.len(), reseals_before_add);

    // Bob adopts the Welcome at epoch 1 and sees #1 as `not readable yet` until Alice packs,
    // unpacks, and runs her next command.
    let out = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("not readable yet"),
        "bob should not read #1 before Alice confirms epoch 1"
    );

    // Alice packs (bundle carries `.log-cache.enc` and clears unconfirmed mark), unpacks into a
    // fresh home, and runs targeted `hgy group sync-mls <grp>` (no new commits) -> now reseals
    // #1 to epoch 1!
    let b1 = bundles_dir.join("alice-after-add.hgbundle");
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["bundle", "pack", "--out", b1.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(bundle_contains_log_cache(&b1, &group_id));

    let alice_e1_dir = temp_dir("gl-unconfirmed-alice-e1")?;
    let alice_e1_ks = alice_e1_dir.join("keystore.json");
    copy_keystore_0600(&alice_ks_path, &alice_e1_ks)?;
    let out = run_hgy(
        &alice_e1_dir,
        &alice_e1_ks,
        &server_url,
        &["bundle", "unpack", "--in", b1.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_hgy(
        &alice_e1_dir,
        &alice_e1_ks,
        &server_url,
        &["group", "sync-mls", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(server.log_entries[0].mls_epoch, 1);

    // Bob now reads #1 verified cleanly and adds entry #2 at epoch 1!
    let out = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("DECISION: epoch zero"),
        "bob must read #1 after Alice's pack, unpack, and next command"
    );
    let out = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &group_id,
            "--body",
            "TASK: bob epoch one",
        ],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(server.log_entries.len(), 2);

    // 2. Removing the only other member (`1 -> 2`) on a bundle device:
    //    Alice removes Bob (`1 -> 2`). Pre-remove capture saves #2, commit 2 lands, and reseal
    //    MUST NOT send `PUT /log/sealed` while epoch 2 is unconfirmed!
    let reseals_before_remove = server.reseal_requests.len();
    let out = run_hgy(
        &alice_e1_dir,
        &alice_e1_ks,
        &server_url,
        &["group", "remove-member", &group_id, "--agent", &bob_aid],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("deferred resealing log"),
        "unconfirmed-epoch deferral after remove-member must stay silent"
    );
    assert_eq!(server.mls_epoch, 2);
    assert_eq!(
        server.reseal_requests.len(),
        reseals_before_remove,
        "must not PUT /log/sealed before pack + unpack after removing the only other member"
    );
    assert_eq!(server.log_entries[0].mls_epoch, 1);
    assert_eq!(server.log_entries[1].mls_epoch, 1);

    // Also prove broken-piece repair is deferred while epoch 2 is unconfirmed: even if a broken
    // epoch-2 piece exists on the server, `hgy group log` prints the blame header and sends ZERO
    // repair `PUT /log/sealed` before pack + unpack!
    let saved_e1 = server.log_entries[0].clone();
    {
        let e1 = &mut server.log_entries[0];
        e1.mls_epoch = 2;
        e1.sealed_by_device_id = bob_did;
        let mut ct = b64_decode(&e1.ciphertext_b64)?;
        ct[0] ^= 0x55;
        e1.ciphertext_b64 = b64_encode(&ct);
    }
    let out = run_hgy(
        &alice_e1_dir,
        &alice_e1_ks,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .contains("· not verified · hg says @bob sealed this entry last"),
        "must still report blame on broken piece while unconfirmed"
    );
    assert_eq!(
        server.reseal_requests.len(),
        reseals_before_remove,
        "must NOT send repair PUT /log/sealed while epoch 2 is unconfirmed"
    );
    // Restore e1 back to epoch 1 for the clean post-unpack reseal verification.
    server.log_entries[0] = saved_e1;

    // Pack carries `.log-cache.enc`, unpack clears `unconfirmed_epoch_groups`, next command
    // reseals `[1, 2]` to epoch 2, Alice reads both entries cleanly, and next pack omits the cache!
    let b2 = bundles_dir.join("alice-after-remove.hgbundle");
    let out = run_hgy(
        &alice_e1_dir,
        &alice_e1_ks,
        &server_url,
        &["bundle", "pack", "--out", b2.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(bundle_contains_log_cache(&b2, &group_id));

    let alice_e2_dir = temp_dir("gl-unconfirmed-alice-e2")?;
    let alice_e2_ks = alice_e2_dir.join("keystore.json");
    copy_keystore_0600(&alice_ks_path, &alice_e2_ks)?;
    let out = run_hgy(
        &alice_e2_dir,
        &alice_e2_ks,
        &server_url,
        &["bundle", "unpack", "--in", b2.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_hgy(
        &alice_e2_dir,
        &alice_e2_ks,
        &server_url,
        &["group", "read", &group_id, "--unread"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(server.log_entries[0].mls_epoch, 2);
    assert_eq!(server.log_entries[1].mls_epoch, 2);

    let out = run_hgy(
        &alice_e2_dir,
        &alice_e2_ks,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let e2_log = String::from_utf8_lossy(&out.stdout);
    assert!(e2_log.contains("DECISION: epoch zero"), "{e2_log}");
    assert!(e2_log.contains("TASK: bob epoch one"), "{e2_log}");

    let b3 = bundles_dir.join("alice-e2-settled.hgbundle");
    let out = run_hgy(
        &alice_e2_dir,
        &alice_e2_ks,
        &server_url,
        &["bundle", "pack", "--out", b3.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !bundle_contains_log_cache(&b3, &group_id),
        "bundle pack after epoch-2 reseal completes must omit `.log-cache.enc`"
    );

    Ok(())
}

#[tokio::test]
async fn older_epoch_log_entries_display_from_verified_local_copy_preserving_sig_status()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server_url = format!("http://127.0.0.1:{port}");

    let group_raw = 8106u64;
    let group_id = format_typed_id(IdKind::Channel, group_raw);

    let (alice_dir, alice_ks_path, alice) = make_agent(2501, 3501, "alice", &server_url)?;
    let (bob_dir, bob_ks_path, bob) = make_agent(2502, 3502, "bob", &server_url)?;

    let alice_mls_path = resolve_mls_state_path(None, &alice_ks_path);
    let open_infos = make_open_groups(
        &alice_mls_path,
        PASS,
        &server_url,
        &alice.ks,
        &[],
        std::slice::from_ref(&group_id),
    )?;
    let epoch0_gi = open_infos.into_iter().next().expect("epoch 0 group info");

    let alice_aid = alice.aid.clone();
    let bob_aid = bob.aid.clone();

    let mut agents = HashMap::new();
    agents.insert(alice.aid.clone(), alice);
    agents.insert(bob.aid.clone(), bob);

    let mut server = MockResealServer {
        group_id: group_id.clone(),
        group_raw,
        owner_aid: alice_aid.clone(),
        agents,
        challenges: HashMap::new(),
        sessions: HashMap::new(),
        members: vec![alice_aid.clone()],
        mls_epoch: 0,
        group_info: epoch0_gi,
        commits: Vec::new(),
        log_entries: Vec::new(),
        max_entry_chars: 500,
        fail_next_unread_meta_503: false,
        fail_next_commit_503: false,
        accept_and_return_503_next_commit: false,
        fail_get_commits_503: false,
        fail_reseal_503: false,
        device_state_gens: HashMap::new(),
        key_packages: HashMap::new(),
        welcomes: HashMap::new(),
        next_welcome_seq: 0,
        unread_meta_hits: 0,
        get_log_hits: 0,
        get_log_queries: Vec::new(),
        reseal_requests: Vec::new(),
        event_trace: Vec::new(),
    };

    let bundles_dir = temp_dir("gl-local-copy-bundles")?;

    // Bob uploads KeyPackages; Alice enrolls in bundle mode and writes 3 entries at epoch 0.
    let out = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &["group", "sync-mls"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let b0 = bundles_dir.join("alice-0.hgbundle");
    for args in [
        vec!["bundle", "pack", "--first", "--out", b0.to_str().unwrap()],
        vec!["bundle", "unpack", "--in", b0.to_str().unwrap()],
        vec!["group", "sync-mls", "--bookkeeping-only"],
        vec!["group", "read", &group_id, "--unread"],
    ] {
        let out = run_hgy(
            &alice_dir,
            &alice_ks_path,
            &server_url,
            &args,
            &mut server,
            &listener,
        )
        .await?;
        assert!(
            out.status.success(),
            "setup {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    for body in [
        "DECISION: local copy one",
        "FOUND: local copy two",
        "TASK: local copy three",
    ] {
        let out = run_hgy(
            &alice_dir,
            &alice_ks_path,
            &server_url,
            &["group", "log", "add", &group_id, "--body", body],
            &mut server,
            &listener,
        )
        .await?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(server.log_entries.len(), 3);

    // Alice adds Bob (`0 -> 1`). Epoch 1 is unconfirmed on Alice's bundle home, so all 3 entries
    // stay sealed under epoch 0 on the server.
    let reseals_before = server.reseal_requests.len();
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "add-member", &group_id, "--agent", &bob_aid],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(server.mls_epoch, 1);
    assert_eq!(server.reseal_requests.len(), reseals_before);
    assert!(server.log_entries.iter().all(|e| e.mls_epoch == 0));

    // 1. Before pack: Alice's own `hgy group log` (text and `--json`) prints all 3 entries from
    //    her verified local copy with status `verified` and sends ZERO `PUT /log/sealed`.
    let alice_text = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        alice_text.status.success(),
        "{}",
        String::from_utf8_lossy(&alice_text.stderr)
    );
    let alice_text_out = String::from_utf8_lossy(&alice_text.stdout);
    assert!(
        alice_text_out.contains("DECISION: local copy one"),
        "{alice_text_out}"
    );
    assert!(
        alice_text_out.contains("FOUND: local copy two"),
        "{alice_text_out}"
    );
    assert!(
        alice_text_out.contains("TASK: local copy three"),
        "{alice_text_out}"
    );
    assert!(
        !alice_text_out.contains("not readable yet"),
        "{alice_text_out}"
    );
    assert_eq!(server.reseal_requests.len(), reseals_before);

    let alice_json = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "log", &group_id, "--json"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        alice_json.status.success(),
        "{}",
        String::from_utf8_lossy(&alice_json.stderr)
    );
    let parsed: Value = serde_json::from_slice(&alice_json.stdout)?;
    let entries = parsed["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 3);
    for (i, expected_sub) in [
        "DECISION: local copy one",
        "FOUND: local copy two",
        "TASK: local copy three",
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(entries[i]["status"], "verified", "entry {}", i + 1);
        assert!(
            entries[i]["text"]
                .as_str()
                .is_some_and(|t| t.contains(expected_sub) && t.contains("<bba-untrusted-data")),
            "entry {} text must be fenced: {}",
            i + 1,
            entries[i]
        );
    }

    // 2. Server-row checks still apply when reading from local copy:
    //    - Drifted `created_at_ms` on #1 surfaces `time_not_confirmed: true`.
    //    - Altered `entry_nonce_b64` on #2 fails identity match -> stays `not_readable_yet`!
    //    - Corrupt signature on #3 fails Pass 2 -> `not_verified` with `broken_piece: false` (no repair)!
    let saved_entries = server.log_entries.clone();
    server.log_entries[0].created_at_ms = server.log_entries[0].signed.signed_at_ms + 600_000;
    {
        let mut bad_nonce = b64_decode(&server.log_entries[1].entry_nonce_b64)?;
        bad_nonce[0] ^= 0x01;
        server.log_entries[1].entry_nonce_b64 = b64_encode(&bad_nonce);
    }
    {
        let mut bad_sig = b64_decode(&server.log_entries[2].signed.signature_b64)?;
        bad_sig[0] ^= 0xFF;
        server.log_entries[2].signed.signature_b64 = b64_encode(&bad_sig);
    }
    let alice_edge = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "log", &group_id, "--json"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(alice_edge.status.success());
    let edge_json: Value = serde_json::from_slice(&alice_edge.stdout)?;
    let edge_entries = edge_json["entries"].as_array().expect("entries");
    assert_eq!(edge_entries[0]["status"], "verified");
    assert_eq!(edge_entries[0]["time_not_confirmed"], true);
    assert_eq!(edge_entries[1]["status"], "not_readable_yet");
    assert!(edge_entries[1].get("text").is_none());
    assert_eq!(edge_entries[2]["status"], "not_verified");
    assert_eq!(edge_entries[2]["broken_piece"], false);
    assert_eq!(server.reseal_requests.len(), reseals_before);
    server.log_entries = saved_entries;

    // 3. Newcomer Bob (no local copy) sees all 3 as `not readable yet` before Alice packs/unpacks.
    let bob_before = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(bob_before.status.success());
    let bob_before_out = String::from_utf8_lossy(&bob_before.stdout);
    assert_eq!(
        bob_before_out
            .matches("· not readable yet: waiting for a member to seal it again")
            .count(),
        3,
        "{bob_before_out}"
    );

    // 4. Alice packs, unpacks into a clean home, and reads the group -> reseals all 3 to epoch 1;
    //    both Alice and Bob now read all 3 as `verified`.
    let b1 = bundles_dir.join("alice-1.hgbundle");
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["bundle", "pack", "--out", b1.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(out.status.success());
    assert!(bundle_contains_log_cache(&b1, &group_id));

    let alice_fresh = temp_dir("gl-local-copy-alice-fresh")?;
    let alice_fresh_ks = alice_fresh.join("keystore.json");
    copy_keystore_0600(&alice_ks_path, &alice_fresh_ks)?;
    let out = run_hgy(
        &alice_fresh,
        &alice_fresh_ks,
        &server_url,
        &["bundle", "unpack", "--in", b1.to_str().unwrap()],
        &mut server,
        &listener,
    )
    .await?;
    assert!(out.status.success());
    let out = run_hgy(
        &alice_fresh,
        &alice_fresh_ks,
        &server_url,
        &["group", "read", &group_id, "--unread"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(out.status.success());
    assert!(server.log_entries.iter().all(|e| e.mls_epoch == 1));

    for (dir, ks) in [(&alice_fresh, &alice_fresh_ks), (&bob_dir, &bob_ks_path)] {
        let out = run_hgy(
            dir,
            ks,
            &server_url,
            &["group", "log", &group_id, "--json"],
            &mut server,
            &listener,
        )
        .await?;
        assert!(out.status.success());
        let v: Value = serde_json::from_slice(&out.stdout)?;
        let items = v["entries"].as_array().expect("entries");
        assert_eq!(items.len(), 3);
        assert!(items.iter().all(|e| e["status"] == "verified"));
    }

    Ok(())
}

#[tokio::test]
async fn multi_commit_catch_up_page_scans_unread_meta_at_most_once()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server_url = format!("http://127.0.0.1:{port}");

    let group_raw = 8104u64;
    let group_id = format_typed_id(IdKind::Channel, group_raw);

    let (alice_dir, alice_ks_path, alice) = make_agent(2301, 3301, "alice", &server_url)?;
    let (bob_dir, bob_ks_path, bob) = make_agent(2302, 3302, "bob", &server_url)?;
    let (charlie_dir, charlie_ks_path, charlie) = make_agent(2303, 3303, "charlie", &server_url)?;

    let alice_mls_path = resolve_mls_state_path(None, &alice_ks_path);
    let open_infos = make_open_groups(
        &alice_mls_path,
        PASS,
        &server_url,
        &alice.ks,
        &[],
        std::slice::from_ref(&group_id),
    )?;
    let epoch0_gi = open_infos.into_iter().next().expect("epoch 0 group info");

    let alice_aid = alice.aid.clone();
    let bob_aid = bob.aid.clone();
    let charlie_aid = charlie.aid.clone();

    let mut agents = HashMap::new();
    agents.insert(alice.aid.clone(), alice);
    agents.insert(bob.aid.clone(), bob);
    agents.insert(charlie.aid.clone(), charlie);

    let mut server = MockResealServer {
        group_id: group_id.clone(),
        group_raw,
        owner_aid: alice_aid.clone(),
        agents,
        challenges: HashMap::new(),
        sessions: HashMap::new(),
        members: vec![alice_aid.clone()],
        mls_epoch: 0,
        group_info: epoch0_gi,
        commits: Vec::new(),
        log_entries: Vec::new(),
        max_entry_chars: 500,
        fail_next_unread_meta_503: false,
        fail_next_commit_503: false,
        accept_and_return_503_next_commit: false,
        fail_get_commits_503: false,
        fail_reseal_503: false,
        device_state_gens: HashMap::new(),
        key_packages: HashMap::new(),
        welcomes: HashMap::new(),
        next_welcome_seq: 0,
        unread_meta_hits: 0,
        get_log_hits: 0,
        get_log_queries: Vec::new(),
        reseal_requests: Vec::new(),
        event_trace: Vec::new(),
    };

    // Bob joins (`0 -> 1`), adds entry #1 at epoch 1, then Charlie joins (`1 -> 2`), while Alice
    // stays at epoch 0 throughout so Alice receives commits 1 and 2 on a single commits page.
    let out = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &["group", "join", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_hgy(
        &bob_dir,
        &bob_ks_path,
        &server_url,
        &[
            "group",
            "log",
            "add",
            &group_id,
            "--body",
            "FOUND: bob at epoch 1",
        ],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_hgy(
        &charlie_dir,
        &charlie_ks_path,
        &server_url,
        &["group", "join", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(server.mls_epoch, 2);

    // Alice catches up epochs `0 -> 1 -> 2` in one `hgy group read --unread`:
    // pre-epoch capture across commits 1 and 2 scans `unread-meta` AT MOST ONCE (plus at most
    // one post-catch-up `unread-meta` for resealing to epoch 2 -> <= 2 total, never 3).
    server.unread_meta_hits = 0;
    server.event_trace.clear();
    let out = run_hgy(
        &alice_dir,
        &alice_ks_path,
        &server_url,
        &["group", "read", &group_id, "--unread"],
        &mut server,
        &listener,
    )
    .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let capture_meta_hits = server
        .event_trace
        .iter()
        .take_while(|e| !e.starts_with("PUT /log/sealed"))
        .filter(|e| e.starts_with("GET /v1/inbox/unread-meta"))
        .count();
    assert_eq!(
        capture_meta_hits, 2,
        "expected exactly 1 cached pre-epoch capture unread-meta across 2 commits plus 1 post-epoch reseal unread-meta: {:?}",
        server.event_trace
    );
    assert_eq!(
        server.log_entries[0].mls_epoch, 2,
        "Alice must still capture Bob's epoch-1 entry on commit 2 and reseal it to epoch 2"
    );

    // Charlie (epoch-2 newcomer) reads Bob's entry verified cleanly!
    let charlie_read = run_hgy(
        &charlie_dir,
        &charlie_ks_path,
        &server_url,
        &["group", "log", &group_id],
        &mut server,
        &listener,
    )
    .await?;
    assert!(charlie_read.status.success());
    let charlie_out = String::from_utf8_lossy(&charlie_read.stdout);
    assert!(
        charlie_out.contains("FOUND: bob at epoch 1"),
        "{charlie_out}"
    );

    assert_ne!(bob_aid, charlie_aid);
    Ok(())
}
