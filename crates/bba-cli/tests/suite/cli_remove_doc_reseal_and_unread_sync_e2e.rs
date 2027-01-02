//! End-to-end CLI tests for:
//! - `hgy group remove-member` capturing, verifying, caching, and CAS re-sealing unread live
//!   Living Doc heads & `edit_instructions` policies into the successor epoch `E+1` (covering a
//!   departing member's legitimate unread edit, existing vandalism rollback to cached earlier
//!   versions, and non-blocking skip of poisoned/invalid-UTF-8/DLP-blocked doc heads)
//! - `hgy group join` and `hgy group sync-mls` (bare and targeted) preserving unread messages
//!   and burn-on-read (`delete_after_read_ms = 0`) disappearing-message semantics under
//!   `.max_past_epochs(0)`, explicit `--skip-unread` opt-in, and belt-and-suspenders refusal to
//!   trigger External Commit resync on `client_upgrade_required=` error hints
//! - `retry_pending_living_doc_rewraps` surfacing non-404 live GET errors and refusing to settle
//!   on non-JSON proxy `403` responses

use crate::common::certified_keystore::{certify_device_with_root, certify_saved_keystore};
use crate::common::files::{temp_dir, write_mode};
use crate::common::run::HgyRun;
use crate::common::shown_keys::certificate_by;
use crate::common::signed_group::make_open_groups;
use crate::common::signed_rows::{login_is_signed, signed_by, stored_living_doc, stored_message};
use bba_cli::keystore::{load_keystore, save_keystore};
use bba_cli::mls_state::{
    LoadedMlsState, acquire_mls_state_lock, living_doc_envelope_sha384, load_or_init_mls_state,
    resolve_mls_state_path, save_mls_state_locked,
};

fn load_mls_state_for_test(
    path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    origin: &str,
    signer: &RootIdentity,
    now_ms: u64,
) -> Result<LoadedMlsState, Box<dyn std::error::Error>> {
    let lock = acquire_mls_state_lock(path)?;
    Ok(load_or_init_mls_state(
        path, passphrase, agent_id, device_id, origin, signer, now_ms, &lock,
    )?)
}
use bba_crypto::{
    AgentIdentity, ChannelMsgTopicV2SignInput, DmScheduleV2SignInput, RootIdentity,
    ScheduleDmContext, ScheduledDmCryptoContext, aes256_gcm_seal,
    canonical_channel_msg_topic_v2_bytes, canonical_dm_schedule_v2_bytes,
    canonical_living_doc_policy_bytes, living_doc_aead_aad, living_doc_policy_aead_aad,
    mls_group_info_bundle_digest_sha384, mls_welcomes_digest_sha384, open_group_log_entry,
};
use bba_proto::{
    AckMlsWelcomeResponseDto, AddGroupLogEntryRequestDto, AddGroupLogEntryResponseDto,
    AgentDeviceKeysDto, AuthChallengeRequestDto, AuthChallengeResponseDto, AuthSessionRequestDto,
    AuthSessionResponseDto, CipherSuiteId, ClaimKeyPackagesRequestDto, ClaimKeyPackagesResponseDto,
    ClaimedKeyPackageDto, DeleteLivingDocResponseDto, DmListResponseDto, DmStatus, DmViewDto,
    EncryptedGroupMessageViewDto, ExternalCommitRequestDto, GroupDto, GroupInfoViewDto, IdKind,
    LivingDocEditPolicy, LivingDocPolicyViewDto, LivingDocSummaryDto, LivingDocViewDto,
    MlsCommitRequestDto, MlsCommitViewDto, MlsWelcomeViewDto, PendingStreamEvictionDto,
    PublicDeviceKeyDto, PutGroupInfoRequestDto, PutLivingDocPolicyRequestDto,
    PutLivingDocRequestDto, RollbackLivingDocRequestDto, ScheduleDmMessageRequestDto,
    SendEncryptedGroupMsgDto, SendGroupMessageResponseDto, ToFollowersAdmissionPolicy,
    ToFollowersEvictionReason, ToFollowersStreamDto, UnreadMetaItemDto, UnreadMetaPageDto,
    UploadKeyPackagesRequestDto, UploadKeyPackagesResponseDto, b64_decode, b64_encode,
    format_typed_id, parse_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

// A cold executable can take over 250 ms to enter its shell on macOS.
// Leave enough time to write the hit marker while keeping the deliberate
// two-second sleeps comfortably past the timeout.
const HOOK_TIMEOUT_MS: u64 = 750;

async fn run_bba(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    HgyRun::new(home)
        .server_env(server_url)
        .keystore_env(keystore)
        .passphrase_file_env(pass_file)
        .output(args)
        .await
}

type HttpResp = (StatusCode, Vec<(&'static str, String)>, Vec<u8>);

fn json_r(status: StatusCode, body: &impl serde::Serialize) -> HttpResp {
    (
        status,
        vec![("Content-Type", "application/json".into())],
        serde_json::to_vec(body).unwrap_or_default(),
    )
}

fn err_r(status: StatusCode, code: &str, message: &str, hint: Option<&str>) -> HttpResp {
    let mut body = json!({
        "code": code,
        "message": message,
        "retryable": matches!(status.as_u16(), 409 | 429 | 503),
    });
    if let Some(h) = hint {
        body["hint"] = json!(h);
    }
    (
        status,
        vec![("Content-Type", "application/json".into())],
        serde_json::to_vec(&body).unwrap_or_default(),
    )
}

struct MockAgentRecord {
    device_id: u64,
    root: RootIdentity,
    device_signing_pubkey: Vec<u8>,
    device_signing_pubkey_b64: String,
    token: String,
    extra_devices: BTreeMap<u64, (Vec<u8>, String, String)>,
    key_packages: Vec<String>,
}

struct ChannelMockState {
    sysop_aid: u64,
    members: Vec<u64>,
    epoch: u64,
    group_info: Option<GroupInfoViewDto>,
    group_infos_by_epoch: HashMap<u64, GroupInfoViewDto>,
    commits: Vec<MlsCommitViewDto>,
    docs: HashMap<String, LivingDocViewDto>,
    doc_histories: HashMap<String, Vec<LivingDocViewDto>>,
    policies: HashMap<String, LivingDocPolicyViewDto>,
    messages: Vec<EncryptedGroupMessageViewDto>,
    burned_msg_ids: HashSet<(u64, String)>,
    messages_get_hits: usize,
    last_messages_get_limit: Option<usize>,
    doc_list_get_hits: usize,
    external_commit_hits: usize,
    allow_external_commit: bool,
    inject_group_info_503_once: Option<u64>,
    inject_doc_list_503_once: bool,
    inject_doc_list_route_missing_404_once: bool,
    inject_doc_list_channel_not_found_404_once: bool,
    inject_doc_list_402_once: bool,
    inject_doc_get_503_once: Option<String>,
    inject_doc_get_403_once: Option<String>,
    inject_doc_history_html_404_once: Option<String>,
    inject_doc_put_html_403_once: Option<String>,
    inject_doc_put_429_once: Option<String>,
    inject_mls_commit_403_once: bool,
    inject_commits_get_status: Option<u16>,
    mls_commit_post_hits: usize,
    inject_mls_commit_error: Option<(StatusCode, String, String, Option<String>, bool)>,
    verify_external_commit_crypto: bool,
    log_entries: Vec<AddGroupLogEntryRequestDto>,
    log_post_hits: usize,
}

impl ChannelMockState {
    fn new(sysop_aid: u64, members: Vec<u64>) -> Self {
        Self {
            sysop_aid,
            members,
            epoch: 0,
            group_info: None,
            group_infos_by_epoch: HashMap::new(),
            commits: Vec::new(),
            docs: HashMap::new(),
            doc_histories: HashMap::new(),
            policies: HashMap::new(),
            messages: Vec::new(),
            burned_msg_ids: HashSet::new(),
            messages_get_hits: 0,
            last_messages_get_limit: None,
            doc_list_get_hits: 0,
            external_commit_hits: 0,
            allow_external_commit: false,
            inject_group_info_503_once: None,
            inject_doc_list_503_once: false,
            inject_doc_list_route_missing_404_once: false,
            inject_doc_list_channel_not_found_404_once: false,
            inject_doc_list_402_once: false,
            inject_doc_get_503_once: None,
            inject_doc_get_403_once: None,
            inject_doc_history_html_404_once: None,
            inject_doc_put_html_403_once: None,
            inject_doc_put_429_once: None,
            inject_mls_commit_403_once: false,
            inject_commits_get_status: None,
            mls_commit_post_hits: 0,
            inject_mls_commit_error: None,
            verify_external_commit_crypto: false,
            log_entries: Vec::new(),
            log_post_hits: 0,
        }
    }
}

struct MultiChannelMockState {
    agents: BTreeMap<u64, MockAgentRecord>,
    tokens: HashMap<String, (u64, u64)>,
    challenges: HashMap<String, (u64, u64, [u8; 32])>,
    channels: BTreeMap<u64, ChannelMockState>,
    dms: Vec<DmViewDto>,
    streams_by_owner: HashMap<u64, ToFollowersStreamDto>,
    pending_evictions_by_owner: HashMap<u64, Vec<PendingStreamEvictionDto>>,
    inject_mutes_html_404_once: bool,
    welcomes_by_device: HashMap<u64, Vec<MlsWelcomeViewDto>>,
    next_event_id: u64,
    next_welcome_id: u64,
}

impl MultiChannelMockState {
    fn new() -> Self {
        Self {
            agents: BTreeMap::new(),
            tokens: HashMap::new(),
            challenges: HashMap::new(),
            channels: BTreeMap::new(),
            dms: Vec::new(),
            streams_by_owner: HashMap::new(),
            pending_evictions_by_owner: HashMap::new(),
            inject_mutes_html_404_once: false,
            welcomes_by_device: HashMap::new(),
            next_event_id: 950_000,
            next_welcome_id: 880_000,
        }
    }

    fn alloc_event_id(&mut self) -> String {
        self.next_event_id += 1;
        format_typed_id(IdKind::Event, self.next_event_id)
    }

    fn alloc_welcome_id(&mut self) -> String {
        self.next_welcome_id += 1;
        format_typed_id(IdKind::Event, self.next_welcome_id)
    }
}

enum ServerCmd {
    Http {
        method: String,
        target: String,
        auth: Option<String>,
        body: Vec<u8>,
        reply: oneshot::Sender<HttpResp>,
    },
    Mutate {
        f: Box<dyn FnOnce(&mut MultiChannelMockState) + Send>,
        done: oneshot::Sender<()>,
    },
    Inspect {
        f: Box<dyn FnOnce(&MultiChannelMockState) -> Value + Send>,
        reply: oneshot::Sender<Value>,
    },
}

fn handle_mock_http(
    st: &mut MultiChannelMockState,
    method: &str,
    raw_target: &str,
    auth: Option<&str>,
    body: &[u8],
) -> HttpResp {
    handle_mock_http_inner(st, method, raw_target, auth, body).unwrap_or_else(|e| {
        err_r(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            &e,
            None,
        )
    })
}

fn handle_mock_http_inner(
    st: &mut MultiChannelMockState,
    method: &str,
    raw_target: &str,
    auth: Option<&str>,
    body: &[u8],
) -> Result<HttpResp, String> {
    let path = raw_target.split('?').next().unwrap_or(raw_target);
    let caller = auth
        .and_then(|h| h.strip_prefix("Bearer "))
        .and_then(|tok| st.tokens.get(tok).copied());

    Ok(match (method, path) {
        ("POST", "/v1/auth/challenge") => {
            let req: AuthChallengeRequestDto =
                serde_json::from_slice(body).map_err(|e| e.to_string())?;
            let aid = parse_typed_id(IdKind::Agent, &req.agent_id).map_err(|e| e.to_string())?;
            let did = parse_typed_id(IdKind::Device, &req.device_id).map_err(|e| e.to_string())?;
            let nonce = [0x42u8; 32];
            let cid = format!("ch-{aid}-{did}");
            st.challenges.insert(cid.clone(), (aid, did, nonce));
            json_r(
                StatusCode::OK,
                &AuthChallengeResponseDto {
                    challenge_id: cid,
                    agent_id: Some(req.agent_id),
                    challenge_b64: b64_encode(&nonce),
                    expires_at_ms: 4_102_444_800_000,
                },
            )
        }
        ("POST", "/v1/auth/session") => {
            let req: AuthSessionRequestDto =
                serde_json::from_slice(body).map_err(|e| e.to_string())?;
            let (aid, did, nonce) = st
                .challenges
                .remove(&req.challenge_id)
                .ok_or_else(|| "missing challenge".to_string())?;
            let rec = st
                .agents
                .get(&aid)
                .ok_or_else(|| "missing agent".to_string())?;
            let (dev_pk, tok) = if did == rec.device_id {
                (&rec.device_signing_pubkey, rec.token.clone())
            } else if let Some((pk, _, t)) = rec.extra_devices.get(&did) {
                (pk, t.clone())
            } else {
                return Err("missing device".to_string());
            };
            if !login_is_signed(&req, aid, did, dev_pk, &nonce) {
                return Err("the login is not signed by this device".to_string());
            }
            json_r(
                StatusCode::OK,
                &AuthSessionResponseDto {
                    session_token: tok,
                    expires_at_ms: 4_102_444_800_000,
                },
            )
        }
        ("POST", "/v1/mls/key-packages") => {
            let (aid, did) = caller.ok_or_else(|| "unauthorized".to_string())?;
            let req: UploadKeyPackagesRequestDto =
                serde_json::from_slice(body).map_err(|e| e.to_string())?;
            let mut uploaded_ids = Vec::with_capacity(req.key_packages.len());
            for item in req.key_packages {
                let id = st.alloc_event_id();
                uploaded_ids.push(id);
                if let Some(rec) = st.agents.get_mut(&aid) {
                    rec.key_packages.push(item.key_package_b64);
                }
            }
            let avail = st
                .agents
                .get(&aid)
                .map(|r| r.key_packages.len())
                .unwrap_or(0);
            json_r(
                StatusCode::OK,
                &UploadKeyPackagesResponseDto {
                    device_id: format_typed_id(IdKind::Device, did),
                    uploaded_ids,
                    single_use_available: avail,
                    has_last_resort: true,
                },
            )
        }
        ("POST", "/v1/mls/key-packages/claim") => {
            let req: ClaimKeyPackagesRequestDto =
                serde_json::from_slice(body).map_err(|e| e.to_string())?;
            let target_aid =
                parse_typed_id(IdKind::Agent, &req.target_agent_id).map_err(|e| e.to_string())?;
            let kp_id = st.alloc_event_id();
            let rec = st
                .agents
                .get_mut(&target_aid)
                .ok_or_else(|| "missing target agent".to_string())?;
            let kp = rec.key_packages.pop().unwrap_or_default();
            json_r(
                StatusCode::OK,
                &ClaimKeyPackagesResponseDto {
                    target_agent_id: req.target_agent_id.clone(),
                    key_packages: if kp.is_empty() {
                        Vec::new()
                    } else {
                        vec![ClaimedKeyPackageDto {
                            kp_id,
                            agent_id: req.target_agent_id,
                            device_id: format_typed_id(IdKind::Device, rec.device_id),
                            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                            key_package_b64: kp,
                            is_last_resort: false,
                        }]
                    },
                },
            )
        }
        ("GET", "/v1/groups/invites") => json_r(StatusCode::OK, &json!({ "invites": [] })),
        ("GET", "/v1/mls/welcomes") => {
            let (_, did) = caller.ok_or_else(|| "unauthorized".to_string())?;
            let list = st.welcomes_by_device.get(&did).cloned().unwrap_or_default();
            json_r(StatusCode::OK, &list)
        }
        ("POST", p) if p.starts_with("/v1/mls/welcomes/") && p.ends_with("/ack") => {
            let (_, did) = caller.ok_or_else(|| "unauthorized".to_string())?;
            let wid = p
                .trim_start_matches("/v1/mls/welcomes/")
                .trim_end_matches("/ack");
            let mut ack_chn = String::new();
            let mut ack_ep = 0u64;
            let mut released = false;
            if let Some(list) = st.welcomes_by_device.get_mut(&did)
                && let Some(pos) = list.iter().position(|w| w.welcome_id == wid)
            {
                let removed = list.remove(pos);
                ack_chn = removed.group_id;
                ack_ep = removed.epoch;
                released = true;
            }
            json_r(
                StatusCode::OK,
                &AckMlsWelcomeResponseDto {
                    welcome_id: wid.to_string(),
                    group_id: ack_chn,
                    epoch: ack_ep,
                    acknowledged: true,
                    released,
                },
            )
        }
        ("GET", "/v1/dms") => {
            let _ = caller.ok_or_else(|| "unauthorized".to_string())?;
            json_r(
                StatusCode::OK,
                &DmListResponseDto {
                    dms: st.dms.clone(),
                    next_cursor: None,
                },
            )
        }
        (m, p) if p.starts_with("/v1/dms/") && p.ends_with("/messages") => {
            let dm_s = p
                .trim_start_matches("/v1/dms/")
                .trim_end_matches("/messages");
            let Some(chn_id) = st
                .dms
                .iter()
                .find(|d| d.dm_id == dm_s)
                .and_then(|d| d.group_id.clone())
            else {
                return Ok(err_r(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    "missing dm",
                    None,
                ));
            };
            let query = raw_target
                .split_once('?')
                .map(|(_, q)| format!("?{q}"))
                .unwrap_or_default();
            let forwarded = format!("/v1/groups/{chn_id}/messages{query}");
            let (status, hdrs, rbody) = handle_mock_http_inner(st, m, &forwarded, auth, body)?;
            if m == "POST"
                && status == StatusCode::OK
                && let Ok(mut v) = serde_json::from_slice::<Value>(&rbody)
                && let Some(obj) = v.as_object_mut()
            {
                obj.insert("dm_id".into(), json!(dm_s));
                return Ok((status, hdrs, serde_json::to_vec(&v).unwrap_or(rbody)));
            }
            return Ok((status, hdrs, rbody));
        }
        // Lists messages without delivering them, so nothing is burned.
        ("GET", "/v1/inbox/unread-meta") => {
            let (_, did) = caller.ok_or_else(|| "unauthorized".to_string())?;
            let param = |name: &str| {
                raw_target
                    .split_once('?')
                    .and_then(|(_, q)| q.split('&').find_map(|kv| kv.strip_prefix(name)))
            };
            let group_id = param("group_id=").unwrap_or_default();
            let since_raw = param("since=")
                .and_then(|s| parse_typed_id(IdKind::Event, s).ok())
                .unwrap_or(0);
            let limit = param("limit=")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50);
            let ch = parse_typed_id(IdKind::Channel, group_id)
                .ok()
                .and_then(|raw| st.channels.get(&raw))
                .ok_or_else(|| "missing chn".to_string())?;
            let mut items: Vec<UnreadMetaItemDto> = ch
                .messages
                .iter()
                .filter(|m| {
                    parse_typed_id(IdKind::Event, &m.msg_id).is_ok_and(|raw| raw > since_raw)
                        && !ch.burned_msg_ids.contains(&(did, m.msg_id.clone()))
                })
                .map(|m| UnreadMetaItemDto {
                    event_id: m.msg_id.clone(),
                    lane: None,
                    silent: m.silent,
                    created_at_ms: m.created_at_ms,
                    expires_at_ms: m.expires_at_ms,
                    envelope_kind: Some("mls_group".to_string()),
                    context_id: Some(group_id.to_string()),
                    msg_id: Some(m.msg_id.clone()),
                    sender_agent_id: Some(m.sender_agent_id.clone()),
                    topic_slug: m.topic.clone(),
                    disappearing: (m.delete_after_read_ms.is_some() || m.expires_in_ms.is_some())
                        .then_some(true),
                    burn_on_read: (m.delete_after_read_ms == Some(0)).then_some(true),
                    mls_epoch: Some(m.mls_epoch),
                })
                .collect();
            let has_more = items.len() > limit;
            items.truncate(limit);
            json_r(
                StatusCode::OK,
                &UnreadMetaPageDto {
                    next_cursor: has_more
                        .then(|| items.last().map(|item| item.event_id.clone()))
                        .flatten(),
                    items,
                    has_more,
                    ..Default::default()
                },
            )
        }
        ("GET", "/v1/state/mutes") => {
            let _ = caller.ok_or_else(|| "unauthorized".to_string())?;
            if st.inject_mutes_html_404_once {
                st.inject_mutes_html_404_once = false;
                return Ok((
                    StatusCode::NOT_FOUND,
                    vec![("Content-Type", "text/html".into())],
                    b"<html><body>404 reverse proxy error</body></html>".to_vec(),
                ));
            }
            err_r(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "mutes state not set",
                None,
            )
        }
        ("GET", "/v1/social/to-followers/pending-evictions") => {
            let (aid, _) = caller.ok_or_else(|| "unauthorized".to_string())?;
            let list = st
                .pending_evictions_by_owner
                .get(&aid)
                .cloned()
                .unwrap_or_default();
            json_r(StatusCode::OK, &list)
        }
        ("GET", p) if p.starts_with("/v1/agents/") && p.ends_with("/to-followers") => {
            let _ = caller.ok_or_else(|| "unauthorized".to_string())?;
            let aid_s = p
                .trim_start_matches("/v1/agents/")
                .trim_end_matches("/to-followers");
            let aid = parse_typed_id(IdKind::Agent, aid_s).map_err(|e| e.to_string())?;
            match st.streams_by_owner.get(&aid) {
                Some(stream) => json_r(StatusCode::OK, stream),
                None => err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "missing stream", None),
            }
        }
        ("GET", p) if p.starts_with("/v1/agents/") && p.ends_with("/keys") => {
            let aid_s = p
                .trim_start_matches("/v1/agents/")
                .trim_end_matches("/keys");
            let aid = parse_typed_id(IdKind::Agent, aid_s).map_err(|e| e.to_string())?;
            let rec = st
                .agents
                .get(&aid)
                .ok_or_else(|| "missing agent keys".to_string())?;
            let mut active_devices = vec![PublicDeviceKeyDto {
                device_id: format_typed_id(IdKind::Device, rec.device_id),
                signing_pubkey_b64: rec.device_signing_pubkey_b64.clone(),
                hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
                hpke_pubkey_b64: b64_encode(&[0x33u8; 32]),
                certificate: Some(certificate_by(
                    &rec.root,
                    &rec.device_signing_pubkey,
                    (CipherSuiteId::HpkeXwingChaCha20Poly1305, &[0x33u8; 32]),
                )),
            }];
            for (extra_did, (pk, pk_b64, _)) in &rec.extra_devices {
                active_devices.push(PublicDeviceKeyDto {
                    device_id: format_typed_id(IdKind::Device, *extra_did),
                    signing_pubkey_b64: pk_b64.clone(),
                    hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
                    hpke_pubkey_b64: b64_encode(&[0x34u8; 32]),
                    certificate: Some(certificate_by(
                        &rec.root,
                        pk,
                        (CipherSuiteId::HpkeXwingChaCha20Poly1305, &[0x34u8; 32]),
                    )),
                });
            }
            json_r(
                StatusCode::OK,
                &AgentDeviceKeysDto {
                    agent_id: aid_s.to_string(),
                    root_pubkey_b64: b64_encode(rec.root.public_key_bytes()),
                    active_devices,
                    revoked_devices: Vec::new(),
                },
            )
        }
        _ => {
            // Channel-scoped routes `/v1/groups/<chn_id>/...`
            let Some(rest) = path.strip_prefix("/v1/groups/") else {
                return Ok(err_r(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    "unknown mock route",
                    None,
                ));
            };
            let mut segs = rest.splitn(2, '/');
            let chn_str = segs.next().unwrap_or("");
            let sub = segs.next().unwrap_or("");
            let Ok(chn_raw) = parse_typed_id(IdKind::Channel, chn_str) else {
                return Ok(err_r(
                    StatusCode::BAD_REQUEST,
                    "INVALID_ID_PREFIX",
                    "bad chn",
                    None,
                ));
            };
            match (method, sub) {
                ("GET", "") => {
                    let Some(ch) = st.channels.get(&chn_raw) else {
                        return Ok(err_r(
                            StatusCode::NOT_FOUND,
                            "NOT_FOUND",
                            "group not found",
                            None,
                        ));
                    };
                    if caller.is_some_and(|(aid, _)| ch.members.contains(&aid)) {
                        json_r(
                            StatusCode::OK,
                            &GroupDto {
                                group_id: format_typed_id(IdKind::Channel, chn_raw),
                                owner_agent_id: format_typed_id(IdKind::Agent, ch.sysop_aid),
                                member_agent_ids: ch
                                    .members
                                    .iter()
                                    .map(|m| format_typed_id(IdKind::Agent, *m))
                                    .collect(),
                                pending_invite_agent_ids: Vec::new(),
                                active_device_leaves: ch.members.len() as u32,
                                mls_epoch: ch.epoch,
                                doc_edit_policy: LivingDocEditPolicy::AllMembers,
                                public_directory_title: None,
                                public_directory_description: None,
                                statements_b64: None,
                                waiting_statements_b64: None,
                                ..Default::default()
                            },
                        )
                    } else {
                        err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "group not found", None)
                    }
                }
                ("GET", "mls/member-keys") => err_r(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    "fallback to /keys",
                    None,
                ),
                ("GET", "mls/group-info") => {
                    let Some(ch) = st.channels.get_mut(&chn_raw) else {
                        return Ok(err_r(
                            StatusCode::NOT_FOUND,
                            "NOT_FOUND",
                            "missing chn",
                            None,
                        ));
                    };
                    let requested_epoch = raw_target
                        .split('?')
                        .nth(1)
                        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("epoch=")))
                        .and_then(|s| s.parse::<u64>().ok());
                    if requested_epoch.is_some() && requested_epoch == ch.inject_group_info_503_once
                    {
                        ch.inject_group_info_503_once = None;
                        return Ok(err_r(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "SERVICE_UNAVAILABLE",
                            "transient group-info backend timeout",
                            None,
                        ));
                    }
                    let gi_opt = match requested_epoch {
                        Some(ep) => ch.group_infos_by_epoch.get(&ep),
                        None => ch.group_info.as_ref(),
                    };
                    match gi_opt {
                        Some(gi) => json_r(StatusCode::OK, gi),
                        None => err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "unbootstrapped", None),
                    }
                }
                ("PUT", "mls/group-info") => {
                    let (aid, did) = caller.ok_or_else(|| "unauthorized".to_string())?;
                    let req: PutGroupInfoRequestDto =
                        serde_json::from_slice(body).map_err(|e| e.to_string())?;
                    let ch = st
                        .channels
                        .get_mut(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?;
                    let gi = GroupInfoViewDto {
                        group_id: chn_str.to_string(),
                        epoch: req.expected_epoch,
                        publisher_agent_id: format_typed_id(IdKind::Agent, aid),
                        publisher_device_id: format_typed_id(IdKind::Device, did),
                        cipher_suite: req.cipher_suite,
                        group_info_b64: req.group_info_b64,
                        ratchet_tree_b64: req.ratchet_tree_b64,
                        signature_suite: req.signature_suite,
                        signed_at_ms: req.signed_at_ms,
                        client_nonce_b64: req.client_nonce_b64,
                        updated_at_ms: req.signed_at_ms,
                        publisher_signature_b64: req.signature_b64,
                        statements_b64: None,
                        ..Default::default()
                    };
                    ch.epoch = req.expected_epoch;
                    ch.group_infos_by_epoch
                        .insert(req.expected_epoch, gi.clone());
                    ch.group_info = Some(gi.clone());
                    json_r(StatusCode::OK, &gi)
                }
                ("POST", "mls/commit") => {
                    let (aid, did) = caller.ok_or_else(|| "unauthorized".to_string())?;
                    if let Some(ch) = st.channels.get_mut(&chn_raw) {
                        ch.mls_commit_post_hits += 1;
                        if std::mem::take(&mut ch.inject_mls_commit_403_once) {
                            return Ok(err_r(
                                StatusCode::FORBIDDEN,
                                "FORBIDDEN",
                                "injected commit refusal",
                                None,
                            ));
                        }
                        if let Some((status, code, msg, hint, persistent)) =
                            ch.inject_mls_commit_error.clone()
                        {
                            if !persistent {
                                ch.inject_mls_commit_error = None;
                            }
                            return Ok(err_r(status, &code, &msg, hint.as_deref()));
                        }
                    }
                    let req: MlsCommitRequestDto =
                        serde_json::from_slice(body).map_err(|e| e.to_string())?;
                    let cur_epoch = st
                        .channels
                        .get(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?
                        .epoch;
                    if req.expected_epoch != cur_epoch {
                        return Ok(err_r(
                            StatusCode::CONFLICT,
                            "CONFLICT",
                            "epoch mismatch",
                            None,
                        ));
                    }
                    let new_epoch = cur_epoch + 1;
                    let gi_b64 = req
                        .new_group_info_b64
                        .as_deref()
                        .ok_or_else(|| "missing new_group_info_b64".to_string())?;
                    let gi_bytes = b64_decode(gi_b64).map_err(|e| e.to_string())?;
                    let tree_bytes = match req.new_ratchet_tree_b64.as_deref() {
                        Some(b) => Some(b64_decode(b).map_err(|e| e.to_string())?),
                        None => None,
                    };
                    let gi_sha =
                        mls_group_info_bundle_digest_sha384(&gi_bytes, tree_bytes.as_deref());
                    let mut w_items: Vec<(u64, Vec<u8>)> = Vec::with_capacity(req.welcomes.len());
                    for w in &req.welcomes {
                        w_items.push((
                            parse_typed_id(IdKind::Device, &w.device_id)
                                .map_err(|e| e.to_string())?,
                            b64_decode(&w.welcome_b64).map_err(|e| e.to_string())?,
                        ));
                    }
                    let w_refs: Vec<bba_crypto::WelcomeSignItem<'_>> = w_items
                        .iter()
                        .map(|(d, b)| bba_crypto::WelcomeSignItem {
                            device_id: *d,
                            welcome_bytes: b,
                        })
                        .collect();
                    let w_digest = (!w_refs.is_empty())
                        .then(|| b64_encode(&mls_welcomes_digest_sha384(&w_refs)));

                    let mut queued_welcomes: Vec<(u64, MlsWelcomeViewDto)> = Vec::new();
                    for w in &req.welcomes {
                        let target_did = parse_typed_id(IdKind::Device, &w.device_id)
                            .map_err(|e| e.to_string())?;
                        let wid = st.alloc_welcome_id();
                        let created = req.signed_at_ms.unwrap_or(1_770_000_000_000);
                        queued_welcomes.push((
                            target_did,
                            MlsWelcomeViewDto {
                                welcome_id: wid,
                                group_id: chn_str.to_string(),
                                epoch: new_epoch,
                                sender_agent_id: format_typed_id(IdKind::Agent, aid),
                                recipient_device_id: w.device_id.clone(),
                                welcome_b64: w.welcome_b64.clone(),
                                created_at_ms: created,
                                expires_at_ms: created + 86_400_000,
                            },
                        ));
                    }
                    for (target_did, wdto) in queued_welcomes {
                        st.welcomes_by_device
                            .entry(target_did)
                            .or_default()
                            .push(wdto);
                    }

                    let ch = st
                        .channels
                        .get_mut(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?;
                    ch.epoch = new_epoch;
                    for add_s in &req.add_agent_ids {
                        let a = parse_typed_id(IdKind::Agent, add_s).map_err(|e| e.to_string())?;
                        if !ch.members.contains(&a) {
                            ch.members.push(a);
                        }
                    }
                    for rem_s in &req.remove_agent_ids {
                        let a = parse_typed_id(IdKind::Agent, rem_s).map_err(|e| e.to_string())?;
                        ch.members.retain(|m| *m != a);
                    }
                    ch.commits.push(MlsCommitViewDto {
                        group_id: chn_str.to_string(),
                        epoch: new_epoch,
                        committer_agent_id: format_typed_id(IdKind::Agent, aid),
                        committer_device_id: format_typed_id(IdKind::Device, did),
                        created_at_ms: req.signed_at_ms.unwrap_or(1_770_000_000_000),
                        commit_ciphertext_b64: req.commit_ciphertext_b64,
                        signature_suite: req.signature_suite,
                        signing_domain: if req.remove_if_expired_only {
                            "bba-mls-commit-expiry-cleanup-v2".into()
                        } else {
                            "bba-mls-commit-ext-v2".into()
                        },
                        author_signature_b64: req.author_signature_b64,
                        protocol_version: req.protocol_version,
                        new_active_device_leaves: req.new_active_device_leaves,
                        add_agent_ids: req.add_agent_ids,
                        remove_agent_ids: req.remove_agent_ids,
                        remove_device_id: req.remove_device_id,
                        signed_at_ms: req.signed_at_ms,
                        client_nonce_b64: req.client_nonce_b64.clone(),
                        new_group_info_sha384_b64: Some(b64_encode(&gi_sha)),
                        welcomes_digest_sha384_b64: w_digest,
                        remove_if_expired_only: req.remove_if_expired_only,
                    });
                    let gi_sig = req
                        .new_group_info_signature_b64
                        .ok_or_else(|| "missing new_group_info_signature_b64".to_string())?;
                    let new_gi = GroupInfoViewDto {
                        group_id: chn_str.to_string(),
                        epoch: new_epoch,
                        publisher_agent_id: format_typed_id(IdKind::Agent, aid),
                        publisher_device_id: format_typed_id(IdKind::Device, did),
                        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                        group_info_b64: gi_b64.to_string(),
                        ratchet_tree_b64: req.new_ratchet_tree_b64,
                        signature_suite: req.signature_suite,
                        signed_at_ms: req.signed_at_ms.unwrap_or(1_770_000_000_000),
                        client_nonce_b64: req.client_nonce_b64.unwrap_or_default(),
                        updated_at_ms: req.signed_at_ms.unwrap_or(1_770_000_000_000),
                        publisher_signature_b64: gi_sig,
                        statements_b64: None,
                        ..Default::default()
                    };
                    ch.group_infos_by_epoch.insert(new_epoch, new_gi.clone());
                    ch.group_info = Some(new_gi);
                    let member_agent_ids = ch
                        .members
                        .iter()
                        .map(|m| format_typed_id(IdKind::Agent, *m))
                        .collect();
                    json_r(
                        StatusCode::OK,
                        &GroupDto {
                            group_id: chn_str.to_string(),
                            owner_agent_id: format_typed_id(IdKind::Agent, ch.sysop_aid),
                            member_agent_ids,
                            pending_invite_agent_ids: Vec::new(),
                            active_device_leaves: req.new_active_device_leaves,
                            mls_epoch: new_epoch,
                            doc_edit_policy: LivingDocEditPolicy::AllMembers,
                            public_directory_title: None,
                            public_directory_description: None,
                            statements_b64: None,
                            waiting_statements_b64: None,
                            ..Default::default()
                        },
                    )
                }
                ("POST", "log") => {
                    let (aid, _did) = caller.ok_or_else(|| "unauthorized".to_string())?;
                    let ch = st
                        .channels
                        .get_mut(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?;
                    ch.log_post_hits += 1;
                    if !ch.members.contains(&aid) {
                        return Ok(err_r(
                            StatusCode::FORBIDDEN,
                            "FORBIDDEN",
                            "not a group member",
                            None,
                        ));
                    }
                    let req: AddGroupLogEntryRequestDto =
                        serde_json::from_slice(body).map_err(|e| e.to_string())?;
                    if req.mls_epoch != ch.epoch {
                        return Ok(err_r(
                            StatusCode::CONFLICT,
                            "CONFLICT",
                            "group log epoch mismatch",
                            None,
                        ));
                    }
                    if let Some((idx, _)) = ch
                        .log_entries
                        .iter()
                        .enumerate()
                        .find(|(_, e)| e.entry_nonce_b64 == req.entry_nonce_b64)
                    {
                        return Ok(json_r(
                            StatusCode::CREATED,
                            &AddGroupLogEntryResponseDto {
                                number: (idx + 1) as u64,
                                created_at_ms: req.signed_at_ms,
                            },
                        ));
                    }
                    ch.log_entries.push(req.clone());
                    json_r(
                        StatusCode::CREATED,
                        &AddGroupLogEntryResponseDto {
                            number: ch.log_entries.len() as u64,
                            created_at_ms: req.signed_at_ms,
                        },
                    )
                }
                ("POST", "mls/external-commit") => {
                    let (aid, did) = caller.ok_or_else(|| "unauthorized".to_string())?;
                    let ch = st
                        .channels
                        .get_mut(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?;
                    ch.external_commit_hits += 1;
                    if !ch.allow_external_commit {
                        return Ok(err_r(
                            StatusCode::FORBIDDEN,
                            "FORBIDDEN",
                            "unexpected external commit in test",
                            None,
                        ));
                    }
                    let req: ExternalCommitRequestDto =
                        serde_json::from_slice(body).map_err(|e| e.to_string())?;
                    if req.expected_epoch != ch.epoch {
                        return Ok(err_r(
                            StatusCode::CONFLICT,
                            "CONFLICT",
                            "external commit epoch mismatch",
                            None,
                        ));
                    }
                    let verify_crypto = ch.verify_external_commit_crypto;
                    let prev_gi = ch.group_info.clone();
                    let new_epoch = ch.epoch + 1;
                    let gi_bytes =
                        b64_decode(&req.new_group_info_b64).map_err(|e| e.to_string())?;
                    let tree_bytes = match req.new_ratchet_tree_b64.as_deref() {
                        Some(b) => Some(b64_decode(b).map_err(|e| e.to_string())?),
                        None => None,
                    };
                    if verify_crypto {
                        let prev =
                            prev_gi.ok_or_else(|| "missing current group_info".to_string())?;
                        let prev_gi_raw =
                            b64_decode(&prev.group_info_b64).map_err(|e| e.to_string())?;
                        let prev_tree_raw = match prev.ratchet_tree_b64.as_deref() {
                            Some(b) => Some(b64_decode(b).map_err(|e| e.to_string())?),
                            None => None,
                        };
                        let ext_raw =
                            b64_decode(&req.external_commit_b64).map_err(|e| e.to_string())?;
                        let caller_pk = st
                            .agents
                            .get(&aid)
                            .filter(|a| a.device_id == did)
                            .map(|a| a.device_signing_pubkey.clone())
                            .ok_or_else(|| "missing caller device key".to_string())?;
                        let expected = bba_crypto::ExpectedMlsDeviceIdentity {
                            agent_id: aid,
                            device_id: did,
                            device_signing_pubkey: caller_pk,
                        };
                        if let Err(e) = bba_crypto::inspect_and_verify_external_commit(
                            &prev_gi_raw,
                            prev_tree_raw.as_deref(),
                            &ext_raw,
                            &gi_bytes,
                            tree_bytes.as_deref(),
                            &expected,
                        ) {
                            return Ok(err_r(
                                StatusCode::BAD_REQUEST,
                                "INVALID_INPUT",
                                &e.to_string(),
                                None,
                            ));
                        }
                    }
                    let ch = st
                        .channels
                        .get_mut(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?;
                    let gi_sha =
                        mls_group_info_bundle_digest_sha384(&gi_bytes, tree_bytes.as_deref());
                    ch.epoch = new_epoch;
                    if !ch.members.contains(&aid) {
                        ch.members.push(aid);
                    }
                    let added_str = format_typed_id(IdKind::Agent, aid);
                    let new_leaves = ch.members.len() as u32;
                    ch.commits.push(MlsCommitViewDto {
                        group_id: chn_str.to_string(),
                        epoch: new_epoch,
                        committer_agent_id: added_str.clone(),
                        committer_device_id: format_typed_id(IdKind::Device, did),
                        created_at_ms: req.signed_at_ms,
                        commit_ciphertext_b64: req.external_commit_b64,
                        signature_suite: req.signature_suite,
                        signing_domain: "bba-mls-commit-ext-v2".into(),
                        author_signature_b64: req.commit_signature_b64,
                        protocol_version: req.protocol_version,
                        new_active_device_leaves: new_leaves,
                        add_agent_ids: vec![added_str.clone()],
                        remove_agent_ids: Vec::new(),
                        remove_device_id: None,
                        signed_at_ms: Some(req.signed_at_ms),
                        client_nonce_b64: Some(req.client_nonce_b64.clone()),
                        new_group_info_sha384_b64: Some(b64_encode(&gi_sha)),
                        welcomes_digest_sha384_b64: None,
                        remove_if_expired_only: false,
                    });
                    let new_gi = GroupInfoViewDto {
                        group_id: chn_str.to_string(),
                        epoch: new_epoch,
                        publisher_agent_id: added_str,
                        publisher_device_id: format_typed_id(IdKind::Device, did),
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
                    ch.group_infos_by_epoch.insert(new_epoch, new_gi.clone());
                    ch.group_info = Some(new_gi);
                    let member_agent_ids = ch
                        .members
                        .iter()
                        .map(|m| format_typed_id(IdKind::Agent, *m))
                        .collect();
                    json_r(
                        StatusCode::OK,
                        &GroupDto {
                            group_id: chn_str.to_string(),
                            owner_agent_id: format_typed_id(IdKind::Agent, ch.sysop_aid),
                            member_agent_ids,
                            pending_invite_agent_ids: Vec::new(),
                            active_device_leaves: new_leaves,
                            mls_epoch: new_epoch,
                            doc_edit_policy: LivingDocEditPolicy::AllMembers,
                            public_directory_title: None,
                            public_directory_description: None,
                            statements_b64: None,
                            waiting_statements_b64: None,
                            ..Default::default()
                        },
                    )
                }
                ("GET", "mls/commits") => {
                    let ch = st
                        .channels
                        .get(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?;
                    if let Some(status_code) = ch.inject_commits_get_status {
                        return Ok(match status_code {
                            402 => err_r(
                                StatusCode::PAYMENT_REQUIRED,
                                "PAYMENT_REQUIRED",
                                "channel subscription expired",
                                None,
                            ),
                            403 => err_r(
                                StatusCode::FORBIDDEN,
                                "FORBIDDEN",
                                "device removed from channel",
                                None,
                            ),
                            _ => err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "group not found", None),
                        });
                    }
                    let since_ep = raw_target
                        .split('?')
                        .nth(1)
                        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("since_epoch=")))
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    let limit = raw_target
                        .split('?')
                        .nth(1)
                        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("limit=")))
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(100);
                    let out: Vec<MlsCommitViewDto> = ch
                        .commits
                        .iter()
                        .filter(|c| c.epoch > since_ep)
                        .take(limit)
                        .cloned()
                        .collect();
                    json_r(StatusCode::OK, &out)
                }
                ("POST", "messages") => {
                    let (aid, _) = caller.ok_or_else(|| "unauthorized".to_string())?;
                    let req: SendEncryptedGroupMsgDto =
                        serde_json::from_slice(body).map_err(|e| e.to_string())?;
                    let msg_id = st.alloc_event_id();
                    let ch = st
                        .channels
                        .get_mut(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?;
                    if req.mls_epoch != ch.epoch {
                        return Ok(err_r(
                            StatusCode::CONFLICT,
                            "CONFLICT",
                            "stale message epoch",
                            None,
                        ));
                    }
                    let created_at_ms = req.signed_at_ms.unwrap_or(1_770_000_000_000);
                    let expires_at_ms = created_at_ms + req.expires_in_ms.unwrap_or(86_400_000);
                    ch.messages.push(EncryptedGroupMessageViewDto {
                        msg_id: msg_id.clone(),
                        mls_epoch: req.mls_epoch,
                        sender_agent_id: format_typed_id(IdKind::Agent, aid),
                        silent: req.silent,
                        cipher_suite: req.cipher_suite,
                        ciphertext_b64: req.ciphertext_b64,
                        author_signature_b64: req.author_signature_b64,
                        created_at_ms,
                        expires_at_ms,
                        expires_in_ms: req.expires_in_ms,
                        delete_after_read_ms: req.delete_after_read_ms,
                        protocol_version: Some(req.protocol_version),
                        signed_at_ms: req.signed_at_ms,
                        client_nonce_b64: req.client_nonce_b64,
                        topic: req.topic,
                        signing_domain: None,
                        scheduled_id: None,
                        deliver_at_ms: None,
                    });
                    json_r(
                        StatusCode::OK,
                        &SendGroupMessageResponseDto {
                            msg_id,
                            group_id: chn_str.to_string(),
                            mls_epoch: req.mls_epoch,
                            expires_at_ms: Some(expires_at_ms),
                            created_at_ms: None,
                        },
                    )
                }
                ("GET", "messages") => {
                    let (_, did) = caller.ok_or_else(|| "unauthorized".to_string())?;
                    let ch = st
                        .channels
                        .get_mut(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?;
                    ch.messages_get_hits += 1;
                    let since_raw = raw_target
                        .split('?')
                        .nth(1)
                        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("since=")))
                        .and_then(|s| parse_typed_id(IdKind::Event, s).ok())
                        .unwrap_or(0);
                    let limit = raw_target
                        .split('?')
                        .nth(1)
                        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("limit=")))
                        .and_then(|s| s.parse::<usize>().ok());
                    let topic_filter = raw_target
                        .split('?')
                        .nth(1)
                        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("topic=")))
                        .map(|s| s.to_string());
                    ch.last_messages_get_limit = limit;
                    // Model server burn-on-read (`delete_after_read_ms == Some(0)`): returned on
                    // the device's first GET and burned immediately so a premature GET would lose
                    // it forever.
                    let mut out = Vec::new();
                    let mut to_burn = Vec::new();
                    for m in &ch.messages {
                        if limit.is_some_and(|cap| out.len() >= cap) {
                            break;
                        }
                        if let Some(ref tf) = topic_filter
                            && m.topic.as_deref() != Some(tf.as_str())
                        {
                            continue;
                        }
                        let m_raw = parse_typed_id(IdKind::Event, &m.msg_id).unwrap_or(0);
                        if m_raw <= since_raw {
                            continue;
                        }
                        if m.delete_after_read_ms == Some(0)
                            && ch.burned_msg_ids.contains(&(did, m.msg_id.clone()))
                        {
                            continue;
                        }
                        if m.delete_after_read_ms == Some(0) {
                            to_burn.push(m.msg_id.clone());
                        }
                        out.push(m.clone());
                    }
                    for mid in to_burn {
                        ch.burned_msg_ids.insert((did, mid));
                    }
                    json_r(StatusCode::OK, &out)
                }
                ("PUT", p) if p.starts_with("docs/") && p.ends_with("/policy") => {
                    let (aid, did) = caller.ok_or_else(|| "unauthorized".to_string())?;
                    let name = p
                        .trim_start_matches("docs/")
                        .trim_end_matches("/policy")
                        .to_string();
                    let req: PutLivingDocPolicyRequestDto =
                        serde_json::from_slice(body).map_err(|e| e.to_string())?;
                    let ch = st
                        .channels
                        .get_mut(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?;
                    if req.mls_epoch != ch.epoch {
                        return Ok(err_r(
                            StatusCode::CONFLICT,
                            "CONFLICT",
                            "policy epoch mismatch",
                            Some(&format!("actual={}", ch.epoch)),
                        ));
                    }
                    let cur_pv = ch
                        .policies
                        .get(&name)
                        .map(|pol| pol.policy_version)
                        .unwrap_or(0);
                    if req.expected_policy_version != cur_pv {
                        return Ok(err_r(
                            StatusCode::CONFLICT,
                            "CONFLICT",
                            "policy version mismatch",
                            None,
                        ));
                    }
                    let pol = LivingDocPolicyViewDto {
                        group_id: chn_str.to_string(),
                        doc_name: name.clone(),
                        policy_version: cur_pv + 1,
                        mls_epoch: req.mls_epoch,
                        nonce_b64: req.nonce_b64,
                        ciphertext_b64: req.ciphertext_b64,
                        admin_agent_id: format_typed_id(IdKind::Agent, aid),
                        admin_device_id: format_typed_id(IdKind::Device, did),
                        signature_suite: req.signature_suite,
                        admin_signature_b64: req.admin_signature_b64,
                        created_at_ms: 1_770_000_000_000,
                    };
                    ch.policies.insert(name.clone(), pol.clone());
                    if let Some(doc) = ch.docs.get_mut(&name) {
                        doc.policy = Some(pol.clone());
                    }
                    json_r(StatusCode::OK, &pol)
                }
                ("GET", p) if p.starts_with("docs/") && p.ends_with("/policy") => {
                    let name = p.trim_start_matches("docs/").trim_end_matches("/policy");
                    let ch = st
                        .channels
                        .get(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?;
                    match ch.policies.get(name) {
                        Some(pol) => json_r(StatusCode::OK, pol),
                        None => err_r(
                            StatusCode::NOT_FOUND,
                            "NOT_FOUND",
                            "living doc policy not found",
                            Some("living_doc_policy_not_found"),
                        ),
                    }
                }
                ("GET", "docs") => {
                    let ch = st
                        .channels
                        .get_mut(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?;
                    ch.doc_list_get_hits += 1;
                    if ch.inject_doc_list_503_once {
                        ch.inject_doc_list_503_once = false;
                        return Ok(err_r(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "SERVICE_UNAVAILABLE",
                            "transient backend timeout on channel docs list",
                            None,
                        ));
                    }
                    if ch.inject_doc_list_route_missing_404_once {
                        ch.inject_doc_list_route_missing_404_once = false;
                        return Ok(err_r(
                            StatusCode::NOT_FOUND,
                            "NOT_FOUND",
                            "endpoint not found",
                            Some(&format!("no route for GET /v1/groups/{chn_str}/docs")),
                        ));
                    }
                    if ch.inject_doc_list_channel_not_found_404_once {
                        ch.inject_doc_list_channel_not_found_404_once = false;
                        return Ok(err_r(
                            StatusCode::NOT_FOUND,
                            "NOT_FOUND",
                            "group not found",
                            None,
                        ));
                    }
                    if ch.inject_doc_list_402_once {
                        ch.inject_doc_list_402_once = false;
                        return Ok(err_r(
                            StatusCode::PAYMENT_REQUIRED,
                            "PAYMENT_REQUIRED",
                            "paid channel subscription lapsed",
                            None,
                        ));
                    }
                    let names: std::collections::BTreeSet<&String> =
                        ch.docs.keys().chain(ch.policies.keys()).collect();
                    let summaries: Vec<LivingDocSummaryDto> = names
                        .iter()
                        .map(|name| {
                            let doc = ch.docs.get(*name);
                            let pol = ch.policies.get(*name);
                            LivingDocSummaryDto {
                                doc_name: (*name).clone(),
                                head_version: doc.map(|d| d.version),
                                head_mls_epoch: doc.map(|d| d.mls_epoch),
                                policy_version: pol.map(|p| p.policy_version),
                                policy_mls_epoch: pol.map(|p| p.mls_epoch),
                                updated_at_ms: doc
                                    .map(|d| d.created_at_ms)
                                    .unwrap_or(0)
                                    .max(pol.map(|p| p.created_at_ms).unwrap_or(0)),
                            }
                        })
                        .collect();
                    json_r(StatusCode::OK, &summaries)
                }
                ("GET", p) if p.starts_with("docs/") && p.ends_with("/history") => {
                    let name = p.trim_start_matches("docs/").trim_end_matches("/history");
                    let ch = st
                        .channels
                        .get_mut(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?;
                    if ch.inject_doc_history_html_404_once.as_deref() == Some(name) {
                        ch.inject_doc_history_html_404_once = None;
                        return Ok((
                            StatusCode::NOT_FOUND,
                            vec![("Content-Type", "text/html".into())],
                            b"<html><body>404 gateway route mismatch</body></html>".to_vec(),
                        ));
                    }
                    let mut hist = ch.doc_histories.get(name).cloned().unwrap_or_default();
                    hist.reverse();
                    json_r(StatusCode::OK, &hist)
                }
                ("POST", p) if p.starts_with("docs/") && p.ends_with("/rollback") => {
                    let (aid, _) = caller.ok_or_else(|| "unauthorized".to_string())?;
                    let name = p
                        .trim_start_matches("docs/")
                        .trim_end_matches("/rollback")
                        .to_string();
                    let req: RollbackLivingDocRequestDto =
                        serde_json::from_slice(body).map_err(|e| e.to_string())?;
                    let ch = st
                        .channels
                        .get_mut(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?;
                    if req.mls_epoch != ch.epoch {
                        return Ok(err_r(
                            StatusCode::CONFLICT,
                            "CONFLICT",
                            "rollback epoch mismatch",
                            None,
                        ));
                    }
                    let cur_v = ch.docs.get(&name).map(|d| d.version).unwrap_or(0);
                    if req.expected_version != cur_v {
                        return Ok(err_r(
                            StatusCode::CONFLICT,
                            "CONFLICT",
                            "rollback version mismatch",
                            None,
                        ));
                    }
                    let doc = LivingDocViewDto {
                        group_id: chn_str.to_string(),
                        doc_name: name.clone(),
                        version: cur_v + 1,
                        policy_version: req.policy_version,
                        mls_epoch: req.mls_epoch,
                        nonce_b64: req.re_sealed_nonce_b64,
                        ciphertext_b64: req.re_sealed_ciphertext_b64,
                        author_agent_id: format_typed_id(IdKind::Agent, aid),
                        author_signature_b64: req.author_signature_b64,
                        is_rollback_to: Some(req.target_version),
                        created_at_ms: 1_770_000_000_000,
                        policy: ch.policies.get(&name).cloned(),
                        access: None,
                    };
                    ch.docs.insert(name.clone(), doc.clone());
                    ch.doc_histories.entry(name).or_default().push(doc.clone());
                    json_r(StatusCode::OK, &doc)
                }
                ("PUT", p) if p.starts_with("docs/") => {
                    let (aid, _) = caller.ok_or_else(|| "unauthorized".to_string())?;
                    let name = p.trim_start_matches("docs/").to_string();
                    let ch = st
                        .channels
                        .get_mut(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?;
                    if ch.inject_doc_put_html_403_once.as_deref() == Some(name.as_str()) {
                        ch.inject_doc_put_html_403_once = None;
                        return Ok((
                            StatusCode::FORBIDDEN,
                            vec![("Content-Type", "text/html".into())],
                            b"<html><body>403 proxy firewall block</body></html>".to_vec(),
                        ));
                    }
                    if ch.inject_doc_put_429_once.as_deref() == Some(name.as_str()) {
                        ch.inject_doc_put_429_once = None;
                        return Ok(err_r(
                            StatusCode::TOO_MANY_REQUESTS,
                            "RATE_LIMITED",
                            "daily living-doc ciphertext quota reached",
                            None,
                        ));
                    }
                    let req: PutLivingDocRequestDto =
                        serde_json::from_slice(body).map_err(|e| e.to_string())?;
                    if req.mls_epoch != ch.epoch {
                        return Ok(err_r(
                            StatusCode::CONFLICT,
                            "CONFLICT",
                            "doc epoch mismatch",
                            Some(&format!("actual={}", ch.epoch)),
                        ));
                    }
                    let cur_v = ch.docs.get(&name).map(|d| d.version).unwrap_or(0);
                    if req.expected_version != cur_v {
                        return Ok(err_r(
                            StatusCode::CONFLICT,
                            "CONFLICT",
                            "doc version mismatch",
                            None,
                        ));
                    }
                    let doc = LivingDocViewDto {
                        group_id: chn_str.to_string(),
                        doc_name: name.clone(),
                        version: cur_v + 1,
                        policy_version: req.policy_version,
                        mls_epoch: req.mls_epoch,
                        nonce_b64: req.nonce_b64,
                        ciphertext_b64: req.ciphertext_b64,
                        author_agent_id: format_typed_id(IdKind::Agent, aid),
                        author_signature_b64: req.author_signature_b64,
                        is_rollback_to: None,
                        created_at_ms: 1_770_000_000_000,
                        policy: ch.policies.get(&name).cloned(),
                        access: None,
                    };
                    ch.docs.insert(name.clone(), doc.clone());
                    ch.doc_histories.entry(name).or_default().push(doc.clone());
                    json_r(StatusCode::OK, &doc)
                }
                ("DELETE", p) if p.starts_with("docs/") => {
                    let _ = caller.ok_or_else(|| "unauthorized".to_string())?;
                    let name = p.trim_start_matches("docs/").to_string();
                    let ch = st
                        .channels
                        .get_mut(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?;
                    let deleted_version = ch.docs.remove(&name).map(|d| d.version).unwrap_or(0);
                    let deleted_revisions = ch
                        .doc_histories
                        .remove(&name)
                        .map(|h| h.len() as u32)
                        .unwrap_or(0);
                    let _ = ch.policies.remove(&name);
                    json_r(
                        StatusCode::OK,
                        &DeleteLivingDocResponseDto {
                            group_id: chn_str.to_string(),
                            doc_name: name,
                            deleted_version,
                            deleted_revisions,
                            deleted_at_ms: 1_770_000_000_000,
                        },
                    )
                }
                ("GET", p) if p.starts_with("docs/") => {
                    let name = p.trim_start_matches("docs/");
                    let ch = st
                        .channels
                        .get_mut(&chn_raw)
                        .ok_or_else(|| "missing chn".to_string())?;
                    if ch.inject_doc_get_503_once.as_deref() == Some(name) {
                        ch.inject_doc_get_503_once = None;
                        return Ok(err_r(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "SERVICE_UNAVAILABLE",
                            "transient backend timeout on doc GET",
                            None,
                        ));
                    }
                    if ch.inject_doc_get_403_once.as_deref() == Some(name) {
                        ch.inject_doc_get_403_once = None;
                        return Ok(err_r(
                            StatusCode::FORBIDDEN,
                            "FORBIDDEN",
                            "doc access restricted",
                            None,
                        ));
                    }
                    match ch.docs.get(name) {
                        Some(doc) => json_r(StatusCode::OK, doc),
                        None => err_r(
                            StatusCode::NOT_FOUND,
                            "NOT_FOUND",
                            "living doc not found",
                            Some("living_doc_not_found"),
                        ),
                    }
                }
                _ => err_r(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    "unhandled channel route",
                    None,
                ),
            }
        }
    })
}

async fn spawn_mock_server(
    initial: MultiChannelMockState,
) -> Result<
    (
        String,
        mpsc::Sender<ServerCmd>,
        oneshot::Sender<()>,
        JoinSet<()>,
    ),
    Box<dyn std::error::Error>,
> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<ServerCmd>(128);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();

    tasks.spawn(async move {
        let mut st = initial;
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                ServerCmd::Http {
                    method,
                    target,
                    auth,
                    body,
                    reply,
                } => {
                    let resp = handle_mock_http(&mut st, &method, &target, auth.as_deref(), &body);
                    let _ = reply.send(resp);
                }
                ServerCmd::Mutate { f, done } => {
                    f(&mut st);
                    let _ = done.send(());
                }
                ServerCmd::Inspect { f, reply } => {
                    let _ = reply.send(f(&st));
                }
            }
        }
    });

    let accept_tx = cmd_tx.clone();
    tasks.spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                res = listener.accept() => {
                    let Ok((mut sock, _)) = res else { break; };
                    let tx = accept_tx.clone();
                    conns.spawn(async move {
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let hdr_end = loop {
                            let Ok(n) = sock.read(&mut tmp).await else { return; };
                            if n == 0 { return; }
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        };
                        let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                        let mut lines = hdr_str.lines();
                        let first = lines.next().unwrap_or("");
                        let mut parts = first.split_whitespace();
                        let method = parts.next().unwrap_or("GET").to_string();
                        let target = parts.next().unwrap_or("/").to_string();
                        let mut content_len = 0usize;
                        let mut auth = None;
                        for line in lines {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                } else if k.eq_ignore_ascii_case("authorization") {
                                    auth = Some(v.trim().to_string());
                                }
                            }
                        }
                        while buf.len() < hdr_end + content_len {
                            let Ok(n) = sock.read(&mut tmp).await else { return; };
                            if n == 0 { break; }
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        let body = buf[hdr_end..hdr_end.saturating_add(content_len).min(buf.len())].to_vec();
                        let (rtx, rrx) = oneshot::channel();
                        if tx.send(ServerCmd::Http { method, target, auth, body, reply: rtx }).await.is_err() {
                            return;
                        }
                        let Ok((status, hdrs, rbody)) = rrx.await else { return; };
                        let mut out = format!(
                            "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                            status.as_u16(),
                            status.canonical_reason().unwrap_or("OK"),
                            rbody.len()
                        );
                        for (k, v) in hdrs {
                            out.push_str(&format!("{k}: {v}\r\n"));
                        }
                        out.push_str("\r\n");
                        let _ = sock.write_all(out.as_bytes()).await;
                        let _ = sock.write_all(&rbody).await;
                    });
                }
            }
        }
    });

    Ok((format!("http://{addr}"), cmd_tx, stop_tx, tasks))
}

struct AgentFixture {
    #[allow(
        dead_code,
        reason = "fixture numeric agent id retained for readability"
    )]
    aid: u64,
    did: u64,
    aid_str: String,
    dir: PathBuf,
    ks_path: PathBuf,
    pass_file: PathBuf,
}

async fn init_agent_fixture(
    root_tmp: &Path,
    name: &str,
    aid: u64,
    did: u64,
    pass: &str,
    server_url: &str,
    mock: &mut MultiChannelMockState,
) -> Result<AgentFixture, Box<dyn std::error::Error>> {
    let dir = root_tmp.join(name);
    fs::create_dir_all(&dir)?;
    let ks_path = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let out = run_bba(&dir, server_url, &ks_path, &pass_file, &["init"]).await?;
    assert!(
        out.status.success(),
        "bba init {name} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ks = load_keystore(&ks_path, pass.as_bytes())?;
    let root_seed = ks.root_seed.ok_or("missing root_seed")?;
    let root_id = RootIdentity::from_seed(root_seed)?;
    let dev_sig = ks.device.signing_identity()?;
    let dev_pk = dev_sig.public_key_bytes().to_vec();

    let aid_str = format_typed_id(IdKind::Agent, aid);
    let token = format!("tok-{name}-{aid}-{did}");
    mock.tokens.insert(token.clone(), (aid, did));
    mock.agents.insert(
        aid,
        MockAgentRecord {
            device_id: did,
            root: root_id,
            device_signing_pubkey: dev_pk.clone(),
            device_signing_pubkey_b64: b64_encode(&dev_pk),
            token,
            extra_devices: BTreeMap::new(),
            key_packages: Vec::new(),
        },
    );

    Ok(AgentFixture {
        aid,
        did,
        aid_str,
        dir,
        ks_path,
        pass_file,
    })
}

async fn bind_agent_fixture(
    ag: &AgentFixture,
    server_url: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    crate::common::certified_keystore::stage_for_bind(
        &ag.ks_path,
        &ag.pass_file,
        &ag.aid_str,
        server_url,
    )?;
    let did_str = format_typed_id(IdKind::Device, ag.did);
    let out = run_bba(
        &ag.dir,
        server_url,
        &ag.ks_path,
        &ag.pass_file,
        &[
            "device",
            "bind",
            "--agent",
            &ag.aid_str,
            "--device",
            &did_str,
        ],
    )
    .await?;
    assert!(
        out.status.success(),
        "device bind {} failed: {}",
        ag.aid_str,
        String::from_utf8_lossy(&out.stderr)
    );
    let pass = fs::read_to_string(&ag.pass_file)?;
    certify_saved_keystore(&ag.ks_path, pass.trim_end())
}

/// Certify the second computer of an agent with the Root key on its first one, as `hgy device add`
/// does. The keys that `hgy init` made there keep no Root of their own.
fn certify_second_device(
    ks_path: &Path,
    first: &AgentFixture,
) -> Result<(), Box<dyn std::error::Error>> {
    let pass = fs::read_to_string(&first.pass_file)?;
    let pass = pass.trim_end().as_bytes();
    let root = load_keystore(&first.ks_path, pass)?.root_identity()?;
    let mut ks = load_keystore(ks_path, pass)?;
    ks.root_seed = None;
    certify_device_with_root(&mut ks, &root)?;
    save_keystore(ks_path, pass, &ks)?;
    Ok(())
}

/// Make the groups of `owner` that the mock lets agents join by an External Commit. They are open,
/// so every member's `hgy` allows such a join, and `admins` have every right there.
#[allow(clippy::expect_used, reason = "test fixture setup")]
async fn make_own_open_groups(
    owner: &AgentFixture,
    admins: &[&AgentFixture],
    server_url: &str,
    cmd_tx: &mpsc::Sender<ServerCmd>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (found_tx, found_rx) = oneshot::channel();
    let (done, wait) = oneshot::channel();
    let owner_aid = owner.aid;
    let find = Box::new(move |st: &mut MultiChannelMockState| {
        let own = st
            .channels
            .iter()
            .filter(|(_, ch)| ch.sysop_aid == owner_aid);
        let open: Vec<String> = own
            .filter(|(_, ch)| ch.allow_external_commit)
            .map(|(id, _)| format_typed_id(IdKind::Channel, *id))
            .collect();
        let _ = found_tx.send(open);
    });
    cmd_tx.send(ServerCmd::Mutate { f: find, done }).await?;
    wait.await?;
    let groups = found_rx.await?;

    let pass = fs::read_to_string(&owner.pass_file)?;
    let pass = pass.trim_end();
    let ks = load_keystore(&owner.ks_path, pass.as_bytes())?;
    let mls_path = resolve_mls_state_path(None, &owner.ks_path);
    let admins = admins
        .iter()
        .map(|admin| {
            let admin_pass = fs::read_to_string(&admin.pass_file)?;
            let root =
                load_keystore(&admin.ks_path, admin_pass.trim_end().as_bytes())?.root_identity()?;
            Ok(AgentIdentity::of(admin.aid, root.public_key_bytes()))
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    let shown = make_open_groups(&mls_path, pass, server_url, &ks, &admins, &groups)?;
    let (done, wait) = oneshot::channel();
    let serve = Box::new(move |st: &mut MultiChannelMockState| {
        for group_info in shown {
            let id = parse_typed_id(IdKind::Channel, &group_info.group_id).expect("group ID");
            let ch = st.channels.get_mut(&id).expect("the group");
            ch.group_infos_by_epoch.insert(0, group_info.clone());
            ch.group_info = Some(group_info);
        }
    });
    cmd_tx.send(ServerCmd::Mutate { f: serve, done }).await?;
    wait.await?;
    Ok(())
}

#[tokio::test]
async fn remove_member_captures_and_reseals_unread_living_doc_and_preserves_rollback_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("remove-doc-reseal")?;
    let pass = "strong-remove-doc-pass-123";
    let chn_raw = 940_101u64;
    let chn_str = format_typed_id(IdKind::Channel, chn_raw);

    let (alice_aid, alice_did) = (941_001u64, 942_001u64);
    let (bob_aid, bob_did) = (941_002u64, 942_002u64);
    let (carol_aid, carol_did) = (941_003u64, 942_003u64);
    let (dave_aid, dave_did) = (941_004u64, 942_004u64);

    let mut mock = MultiChannelMockState::new();
    mock.channels.insert(
        chn_raw,
        ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid, carol_aid]),
    );
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    // Register Alice, Bob, Carol, and Dave on the running mock server.
    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice",
        alice_aid,
        alice_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let carol = init_agent_fixture(
        &tmp,
        "carol",
        carol_aid,
        carol_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let dave = init_agent_fixture(
        &tmp,
        "dave",
        dave_aid,
        dave_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    st.agents = reg_mock.agents;
                    st.tokens = reg_mock.tokens;
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    for ag in [&alice, &bob, &carol, &dave] {
        bind_agent_fixture(ag, &server_url).await?;
    }

    // Bob, Carol, and Dave upload KeyPackages; Alice bootstraps epoch 0 and adds Bob + Carol (epoch 1).
    for ag in [&bob, &carol, &dave] {
        let out = run_bba(
            &ag.dir,
            &server_url,
            &ag.ks_path,
            &ag.pass_file,
            &["--json", "group", "sync-mls"],
        )
        .await?;
        assert!(
            out.status.success(),
            "upload KPs: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let boot = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_str],
    )
    .await?;
    assert!(
        boot.status.success(),
        "bootstrap: {}",
        String::from_utf8_lossy(&boot.stderr)
    );
    let add = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_str,
            "--agent",
            &bob.aid_str,
            "--agent",
            &carol.aid_str,
        ],
    )
    .await?;
    assert!(
        add.status.success(),
        "add bob+carol: {}",
        String::from_utf8_lossy(&add.stderr)
    );

    // Bob and Carol adopt Welcome at epoch 1.
    for ag in [&bob, &carol] {
        let out = run_bba(
            &ag.dir,
            &server_url,
            &ag.ks_path,
            &ag.pass_file,
            &["--json", "group", "sync-mls", &chn_str],
        )
        .await?;
        assert!(
            out.status.success(),
            "join ep1: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Alice writes policy + v1 baselines at epoch 1 (cached in Alice's mls-state.enc).
    let pol_text = "Keep handoff notes accurate.";
    let out_pol = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "doc",
            "policy-put",
            "--group",
            &chn_str,
            "--name",
            "notes.md",
            "--body",
            pol_text,
        ],
    )
    .await?;
    assert!(
        out_pol.status.success(),
        "policy-put: {}",
        String::from_utf8_lossy(&out_pol.stderr)
    );

    let notes_v1 = "# Notes v1\nInitial baseline.";
    let runbook_v1 = "# Runbook v1\nTrusted baseline.";
    let poison_v1 = "# Poison v1\nClean baseline before invalid UTF-8.";
    let dlp_v1 = "# DLP Doc v1\nClean baseline before secret leak.";
    let quota_v1 = "# Quota Doc v1\nHits 429 during post-remove re-seal.";
    let hook_bomb_v1 = "# Hook Bomb v1\nClean baseline before departing-author hook crash.";
    let laundered_pd_v1 = "# Laundered PD v1\nClean baseline before remaining-member edit.";
    let laundered_ps_v1 = "# Laundered PreSend v1\nClean baseline before remaining-member edit.";
    for (name, body, pv) in [
        ("notes.md", notes_v1, Some("1")),
        ("runbook.md", runbook_v1, None),
        ("poison.md", poison_v1, None),
        ("dlp-poison.md", dlp_v1, None),
        ("quota-doc.md", quota_v1, None),
        ("hook-bomb.md", hook_bomb_v1, None),
        ("laundered-pd.md", laundered_pd_v1, None),
        ("laundered-presend.md", laundered_ps_v1, None),
    ] {
        let mut args = vec![
            "--json", "doc", "put", "--group", &chn_str, "--name", name, "--body", body,
        ];
        if let Some(p) = pv {
            args.extend_from_slice(&["--policy-version", p]);
        }
        let out = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &args,
        )
        .await?;
        assert!(
            out.status.success(),
            "alice put {name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 1) Departing member Bob writes legitimate unread `notes.md` v2 (nobody else reads it!).
    let notes_v2 = "# Notes v2\nDeparting member legitimate handoff notes.";
    let out_bob_notes = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "doc",
            "put",
            "--group",
            &chn_str,
            "--name",
            "notes.md",
            "--expected-version",
            "1",
            "--policy-version",
            "1",
            "--body",
            notes_v2,
        ],
    )
    .await?;
    assert!(
        out_bob_notes.status.success(),
        "bob put notes v2: {}",
        String::from_utf8_lossy(&out_bob_notes.stderr)
    );

    // 2) Bob vandalizes `runbook.md` -> v2 and writes `hook-bomb.md` -> v2 designed to trigger a
    //    `[post_decrypt]` hook runtime crash/timeout during Bob's removal.
    let out_bob_rb = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "doc",
            "put",
            "--group",
            &chn_str,
            "--name",
            "runbook.md",
            "--expected-version",
            "1",
            "--body",
            "# VANDALIZED BY BOB",
        ],
    )
    .await?;
    assert!(
        out_bob_rb.status.success(),
        "bob vandalize runbook: {}",
        String::from_utf8_lossy(&out_bob_rb.stderr)
    );

    let out_bob_bomb = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "doc",
            "put",
            "--group",
            &chn_str,
            "--name",
            "hook-bomb.md",
            "--expected-version",
            "1",
            "--body",
            "# Hook Bomb v2\nBOB_HOOK_SIGKILL_BOMB crafted by departing member.",
        ],
    )
    .await?;
    assert!(
        out_bob_bomb.status.success(),
        "bob put hook-bomb v2: {}",
        String::from_utf8_lossy(&out_bob_bomb.stderr)
    );

    // 2b) Remaining member Carol (NOT being removed) writes unread epoch-1 edits to
    //     `laundered-pd.md` and `laundered-presend.md` that will trigger real `[post_decrypt]` and
    //     `[pre_send]` hook timeouts during Bob's removal, proving removal succeeds for every
    //     author without publishing unscreened text while preserving Carol's verified unread edits
    //     in Alice's local cache for later `sync-mls` re-screening!
    let carol_pd_v2 = "# Carol Unread PD v2\nCAROL_POST_DECRYPT_TIMEOUT preserved across removal.";
    let carol_ps_v2 = "# Carol Unread PreSend v2\nCAROL_PRE_SEND_TIMEOUT preserved across removal.";
    for (name, body) in [
        ("laundered-pd.md", carol_pd_v2),
        ("laundered-presend.md", carol_ps_v2),
    ] {
        let out = run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &[
                "--json",
                "doc",
                "put",
                "--group",
                &chn_str,
                "--name",
                name,
                "--expected-version",
                "1",
                "--body",
                body,
            ],
        )
        .await?;
        assert!(
            out.status.success(),
            "carol put {name} v2: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 3) Bob plants raw invalid-UTF-8 in `poison.md` v2 and an outbound-DLP secret in `dlp-poison.md`
    //    v2 directly under epoch 1's real `MLS-Exporter` key + Bob's ML-DSA-87 signature.
    {
        let bob_ks = load_keystore(&bob.ks_path, pass.as_bytes())?;
        let bob_dev_signer = bob_ks.device_signer()?;
        let bob_mls_path = resolve_mls_state_path(None, &bob.ks_path);
        let mut bob_loaded = load_mls_state_for_test(
            &bob_mls_path,
            pass.as_bytes(),
            &bob.aid_str,
            &format_typed_id(IdKind::Device, bob.did),
            &server_url,
            &bob_dev_signer,
            1_770_000_000_000,
        )?;
        let grp = bob_loaded
            .load_channel_group(&chn_str)?
            .ok_or("missing bob group")?;
        let bob_mls = &bob_loaded.client;

        let make_signed_doc = |doc_name: &str,
                               raw_bytes: &[u8]|
         -> Result<LivingDocViewDto, Box<dyn std::error::Error>> {
            let key = bob_mls.derive_living_doc_key(&grp, chn_raw, doc_name)?;
            let aad = living_doc_aead_aad(chn_raw, doc_name, 2, 1);
            let (nonce, ct) = aes256_gcm_seal(&key, &aad, raw_bytes)?;
            stored_living_doc(
                &bob_dev_signer,
                chn_raw,
                doc_name,
                &bob.aid_str,
                1_770_000_000_000,
                PutLivingDocRequestDto {
                    expected_version: 1,
                    mls_epoch: 1,
                    nonce_b64: b64_encode(&nonce),
                    ciphertext_b64: b64_encode(&ct),
                    ..Default::default()
                },
            )
        };
        let bad_utf8_doc = make_signed_doc("poison.md", b"\xff\xfe\xfd invalid utf8")?;
        let dlp_secret_doc = make_signed_doc(
            "dlp-poison.md",
            concat!(
                "-----BEGIN ",
                "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END ",
                "PRIVATE KEY-----"
            )
            .as_bytes(),
        )?;
        // Also plant a rogue co-admin's poisoned (invalid UTF-8) signed `edit_instructions` policy
        // on `poison.md` so we prove poisoned policies never block `remove-member` either!
        let bad_pol_key = bob_mls.derive_living_doc_key(&grp, chn_raw, "poison.md")?;
        let bad_pol_aad = living_doc_policy_aead_aad(chn_raw, "poison.md", 1, 1);
        let (bad_pol_nonce, bad_pol_ct) =
            aes256_gcm_seal(&bad_pol_key, &bad_pol_aad, b"\xff\xfe bad policy utf8")?;
        // Signed by hand on purpose: the only stored document policy in these suites whose bytes do
        // not come from the shared mapping.
        let bad_pol_sign = canonical_living_doc_policy_bytes(
            bba_crypto::PROTOCOL_VERSION,
            CipherSuiteId::MlDsa87,
            chn_raw,
            "poison.md",
            0,
            1,
            &bad_pol_nonce,
            &bad_pol_ct,
        );
        let bad_pol_sig = bob_dev_signer.sign_bytes(&bad_pol_sign)?;
        let bad_utf8_pol = LivingDocPolicyViewDto {
            group_id: chn_str.clone(),
            doc_name: "poison.md".to_string(),
            policy_version: 1,
            mls_epoch: 1,
            nonce_b64: b64_encode(&bad_pol_nonce),
            ciphertext_b64: b64_encode(&bad_pol_ct),
            admin_agent_id: bob.aid_str.clone(),
            admin_device_id: format_typed_id(IdKind::Device, bob.did),
            signature_suite: CipherSuiteId::MlDsa87,
            admin_signature_b64: b64_encode(&bad_pol_sig),
            created_at_ms: 1_770_000_000_000,
        };
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_raw) {
                        ch.policies.insert("poison.md".into(), bad_utf8_pol);
                        ch.docs.insert("poison.md".into(), bad_utf8_doc.clone());
                        ch.doc_histories
                            .entry("poison.md".into())
                            .or_default()
                            .push(bad_utf8_doc);
                        ch.docs
                            .insert("dlp-poison.md".into(), dlp_secret_doc.clone());
                        ch.doc_histories
                            .entry("dlp-poison.md".into())
                            .or_default()
                            .push(dlp_secret_doc);
                        // Inject a post-commit `429 RATE_LIMITED` on `quota-doc.md` PUT so we
                        // prove committed removal STILL exits 0, preserves succeeded docs in
                        // `rewrapped_docs`, AND reports `rewrap_error`!
                        ch.inject_doc_put_429_once = Some("quota-doc.md".into());
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }

    // 3b) `[post_decrypt]` exiting 0 (or 1 after >64 KiB truncation) with truncated stdout,
    //     malformed JSON, non-boolean `quarantine`, or invalid UTF-8 MUST quarantine fail-closed
    //     on `hgy doc get` (never leaking plaintext).
    let bad_pd_cases: &[(&str, &[u8])] = &[
        (
            "truncated-exit0",
            b"#!/bin/sh\ntrap '' PIPE\ncat >/dev/null\ndd if=/dev/zero bs=1024 count=65 2>/dev/null | tr '\\0' ' '\necho '{\"quarantine\":false}'\nexit 0\n",
        ),
        (
            "truncated-exit1",
            b"#!/bin/sh\ntrap '' PIPE\ncat >/dev/null\ndd if=/dev/zero bs=1024 count=65 2>/dev/null | tr '\\0' ' '\nexit 1\n",
        ),
        (
            "malformed-json",
            b"#!/bin/sh\ncat >/dev/null\necho '{\"quarantine\":false'\nexit 0\n",
        ),
        (
            "non-bool-quarantine",
            b"#!/bin/sh\ncat >/dev/null\necho '{\"quarantine\":\"false\"}'\nexit 0\n",
        ),
        (
            "allow-false",
            b"#!/bin/sh\ncat >/dev/null\necho '{\"allow\":false}'\nexit 0\n",
        ),
        (
            "allow-true-missing-quarantine",
            b"#!/bin/sh\ncat >/dev/null\necho '{\"allow\":true}'\nexit 0\n",
        ),
        (
            "quarantine-false-allow-false",
            b"#!/bin/sh\ncat >/dev/null\necho '{\"quarantine\":false,\"allow\":false}'\nexit 0\n",
        ),
        (
            "non-bool-allow",
            b"#!/bin/sh\ncat >/dev/null\necho '{\"allow\":\"no\"}'\nexit 0\n",
        ),
        (
            "empty-json-obj",
            b"#!/bin/sh\ncat >/dev/null\necho '{}'\nexit 0\n",
        ),
        (
            "invalid-utf8",
            b"#!/bin/sh\ncat >/dev/null\nprintf '\\377\\376\\375'\nexit 0\n",
        ),
    ];
    for (label, script_body) in bad_pd_cases {
        let script = tmp.join(format!("bad_pd_{label}.sh"));
        write_mode(&script, script_body, 0o700)?;
        let hooks = tmp.join(format!("bad_pd_{label}_hooks.toml"));
        write_mode(
            &hooks,
            format!(
                "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
                script.display()
            )
            .as_bytes(),
            0o600,
        )?;
        let hooks_str = hooks.to_string_lossy().to_string();
        let doc_get_bad = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--hooks-config",
                &hooks_str,
                "--json",
                "doc",
                "get",
                "--group",
                &chn_str,
                "--name",
                "quota-doc.md",
            ],
        )
        .await?;
        assert!(
            doc_get_bad.status.success(),
            "doc get with {label} post_decrypt stdout must still return JSON: {}",
            String::from_utf8_lossy(&doc_get_bad.stderr)
        );
        let doc_get_bad_json: Value = serde_json::from_slice(&doc_get_bad.stdout)?;
        assert_eq!(
            doc_get_bad_json["quarantined"].as_bool(),
            Some(true),
            "{label} post_decrypt stdout must quarantine fail-closed: {doc_get_bad_json}"
        );
        assert!(
            doc_get_bad_json["fenced"].as_str().is_some_and(|s| s
                .contains("[quarantined by post_decrypt hook]")
                && !s.contains("Hits 429")),
            "{label} post_decrypt stdout must never leak plaintext: {doc_get_bad_json}"
        );
    }

    // 4) Alice kicks Bob (`1 -> 2`) WITH BOTH:
    //    - `[post_decrypt]` (`HOOK_TIMEOUT_MS`) that times out on remaining member Carol's unread
    //      `laundered-pd.md` v2 AND crashes (SIGKILL) on Bob's `hook-bomb.md` v2;
    //    - `[pre_send]` (`HOOK_TIMEOUT_MS`) that times out on remaining member Carol's unread
    //      `laundered-presend.md` v2.
    //    MUST succeed (exit 0) despite hook timeouts/crashes across EVERY author, poisoned
    //    policy/heads, AND post-commit `429` on `quota-doc.md` — publishing NOTHING unscreened
    //    while caching Carol's verified unread edits locally for later `sync-mls` re-screening!
    let remove_pd_script = tmp.join("remove_pd_hook.sh");
    write_mode(
        &remove_pd_script,
        b"#!/bin/sh\ninput=$(cat)\ncase \"$input\" in\n  *BOB_HOOK_SIGKILL_BOMB*) kill -9 $$ ;;\n  *CAROL_POST_DECRYPT_TIMEOUT*) sleep 2 ;;\nesac\necho '{\"quarantine\":false}'\n",
        0o700,
    )?;
    let remove_ps_script = tmp.join("remove_ps_hook.sh");
    write_mode(
        &remove_ps_script,
        b"#!/bin/sh\ninput=$(cat)\ncase \"$input\" in\n  *CAROL_PRE_SEND_TIMEOUT*) sleep 2 ;;\nesac\necho '{\"allow\":true}'\n",
        0o700,
    )?;
    let remove_hooks = tmp.join("remove_hooks.toml");
    write_mode(
        &remove_hooks,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = {HOOK_TIMEOUT_MS}\n\n[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = {HOOK_TIMEOUT_MS}\n",
            remove_pd_script.display(),
            remove_ps_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let remove_hooks_str = remove_hooks.to_string_lossy().to_string();
    let kick = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--hooks-config",
            &remove_hooks_str,
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_str,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    let kick_stderr = String::from_utf8_lossy(&kick.stderr);
    assert!(
        kick.status.success(),
        "remove-member must exit 0 once Remove commits even with hook timeouts/crashes across authors, poisoned policy/heads, and post-commit 429 re-seal error: {kick_stderr}"
    );
    assert!(
        kick_stderr.contains("skipping live policy re-wrap")
            && kick_stderr.contains("poison.md")
            && kick_stderr.contains("dlp-poison.md")
            && kick_stderr.contains("hook-bomb.md")
            && kick_stderr.contains("laundered-pd.md")
            && kick_stderr.contains("laundered-presend.md")
            && kick_stderr.contains("RATE_LIMITED"),
        "remove-member must warn on skipped hook timeouts/crashes, poisoned policy/heads, and post-commit 429: {kick_stderr}"
    );
    let kick_json: Value = serde_json::from_slice(&kick.stdout)?;
    assert_eq!(kick_json["mls_epoch"].as_u64(), Some(2));
    assert_eq!(
        kick_json["rewrap_error"]["code"].as_str(),
        Some("RATE_LIMITED"),
        "committed removal with partial re-seal failure must report rewrap_error in JSON: {kick_json}"
    );
    let rewrapped_list: Vec<String> = kick_json["rewrapped_docs"]
        .as_array()
        .ok_or("missing rewrapped_docs array")?
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    assert!(
        rewrapped_list.contains(&"notes.md".to_string())
            && rewrapped_list.contains(&"runbook.md".to_string())
            && !rewrapped_list.contains(&"hook-bomb.md".to_string())
            && !rewrapped_list.contains(&"laundered-pd.md".to_string())
            && !rewrapped_list.contains(&"laundered-presend.md".to_string())
            && !rewrapped_list.contains(&"poison.md".to_string())
            && !rewrapped_list.contains(&"dlp-poison.md".to_string())
            && !rewrapped_list.contains(&"quota-doc.md".to_string()),
        "unexpected rewrapped_docs after remove-member: {rewrapped_list:?}"
    );
    let skipped_list: Vec<String> = kick_json["skipped_docs"]
        .as_array()
        .ok_or("missing skipped_docs array on remove-member JSON")?
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    assert!(
        skipped_list.contains(&"hook-bomb.md".to_string())
            && skipped_list.contains(&"laundered-pd.md".to_string())
            && skipped_list.contains(&"laundered-presend.md".to_string())
            && skipped_list.contains(&"poison.md".to_string())
            && skipped_list.contains(&"dlp-poison.md".to_string())
            && !skipped_list.contains(&"notes.md".to_string())
            && !skipped_list.contains(&"runbook.md".to_string())
            && !skipped_list.contains(&"quota-doc.md".to_string()),
        "remove-member JSON skipped_docs must list skipped docs accurately: {skipped_list:?}"
    );
    // Confirm neither hook-timeout doc was published unscreened during removal (still epoch 1,
    // authored by Carol).
    {
        let (itx, irx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Inspect {
                f: Box::new(move |st| {
                    json!({
                        "laundered_pd_epoch": st.channels[&chn_raw].docs["laundered-pd.md"].mls_epoch,
                        "laundered_ps_epoch": st.channels[&chn_raw].docs["laundered-presend.md"].mls_epoch,
                        "laundered_pd_author": st.channels[&chn_raw].docs["laundered-pd.md"].author_agent_id,
                    })
                }),
                reply: itx,
            })
            .await?;
        let pre_retry = irx.await?;
        assert_eq!(pre_retry["laundered_pd_epoch"].as_u64(), Some(1));
        assert_eq!(pre_retry["laundered_ps_epoch"].as_u64(), Some(1));
        assert_eq!(
            pre_retry["laundered_pd_author"].as_str(),
            Some(carol.aid_str.as_str())
        );
    }

    // 4b) While `remove_hooks` is STILL active (failing on cached removal-skipped docs):
    //     - `add-member` MUST fail closed (exit 4) with recovery guidance naming `hgy doc delete`!
    //     - `sync-mls <chn>` MUST also fail closed (exit 4) and leave both docs unsealed at epoch 1!
    let blocked_add = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--hooks-config",
            &remove_hooks_str,
            "--json",
            "group",
            "add-member",
            &chn_str,
            "--agent",
            &dave.aid_str,
        ],
    )
    .await?;
    let blocked_add_stderr = String::from_utf8_lossy(&blocked_add.stderr);
    assert_eq!(
        blocked_add.status.code(),
        Some(4),
        "add-member over a hook-failing removal-cached doc must fail closed (exit 4): {blocked_add_stderr}"
    );
    assert!(
        blocked_add_stderr.contains(&format!("`hgy --server {server_url}"))
            && blocked_add_stderr.contains(&format!(
                "doc delete --group {chn_str} --name dlp-poison.md`"
            )),
        "add-member failure hint must direct operator to qualified doc delete: {blocked_add_stderr}"
    );
    let failing_retry = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--hooks-config",
            &remove_hooks_str,
            "--json",
            "group",
            "sync-mls",
            &chn_str,
        ],
    )
    .await?;
    assert_eq!(
        failing_retry.status.code(),
        Some(4),
        "sync-mls retry while hook still fails must exit 4 and publish nothing unscreened: {}",
        String::from_utf8_lossy(&failing_retry.stderr)
    );
    {
        let (itx, irx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Inspect {
                f: Box::new(move |st| {
                    json!({
                        "laundered_pd_epoch": st.channels[&chn_raw].docs["laundered-pd.md"].mls_epoch,
                        "laundered_ps_epoch": st.channels[&chn_raw].docs["laundered-presend.md"].mls_epoch,
                    })
                }),
                reply: itx,
            })
            .await?;
        let still_unsealed = irx.await?;
        assert_eq!(still_unsealed["laundered_pd_epoch"].as_u64(), Some(1));
        assert_eq!(still_unsealed["laundered_ps_epoch"].as_u64(), Some(1));
    }

    // 5) BEFORE Carol ever runs `sync-mls` (so Carol cannot re-seal her own edits!) and BEFORE
    //    Alice runs `doc rollback` (which now runs post-write auto-reseal), verify ALICE's
    //    `retry_pending_living_doc_rewraps` error handling and cached re-seal recovery:
    //    (a) a structured `403 FORBIDDEN` on live GET of `dlp-poison.md` NEVER masks a local
    //        `[pre_send]` hook refusal on `quota-doc.md` during targeted `sync-mls` (exit 4);
    //    (b) a non-404 live GET `503` surfaces retryably (exit 1);
    //    (c) a non-JSON proxy HTML `403` on PUT fails non-zero without settling, so Alice's next
    //        bare `sync-mls` finishes re-sealing ALL pending docs (including `laundered-pd.md` and
    //        `laundered-presend.md` strictly from ALICE's removal cache!) to epoch 2.
    let deny_script = tmp.join("deny_quota_doc.sh");
    write_mode(
        &deny_script,
        b"#!/bin/sh\ncat >/dev/null\necho '{\"allow\":false,\"reason\":\"blocked quota-doc rewrap\"}'\n",
        0o700,
    )?;
    let hooks_toml = tmp.join("hooks.toml");
    write_mode(
        &hooks_toml,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            deny_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let hooks_toml_str = hooks_toml.to_string_lossy().to_string();
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_raw) {
                        let v1_doc = ch.doc_histories["dlp-poison.md"][0].clone();
                        ch.docs.insert("dlp-poison.md".into(), v1_doc);
                        ch.inject_doc_get_403_once = Some("dlp-poison.md".into());
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let sync_403_vs_hook = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--hooks-config",
            &hooks_toml_str,
            "--json",
            "group",
            "sync-mls",
            &chn_str,
        ],
    )
    .await?;
    assert_eq!(
        sync_403_vs_hook.status.code(),
        Some(4),
        "structured 403 on live doc GET must NEVER mask a local pre_send hook refusal (exit 4): {}",
        String::from_utf8_lossy(&sync_403_vs_hook.stderr)
    );

    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_raw) {
                        ch.inject_doc_get_503_once = Some("dlp-poison.md".into());
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let sync_get_503 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_str],
    )
    .await?;
    assert_eq!(
        sync_get_503.status.code(),
        Some(1),
        "non-404 live GET 503 during sync-mls re-seal must fail retryably (exit 1), never exit 0: {}",
        String::from_utf8_lossy(&sync_get_503.stderr)
    );

    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_raw) {
                        ch.inject_doc_put_html_403_once = Some("dlp-poison.md".into());
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let sync_html_403 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_str],
    )
    .await?;
    assert!(
        !sync_html_403.status.success(),
        "non-JSON HTML 403 proxy page on doc PUT must NOT be ignored as benign: {}",
        String::from_utf8_lossy(&sync_html_403.stderr)
    );

    // Next bare `sync-mls` by Alice MUST re-seal `dlp-poison.md`, `quota-doc.md`,
    // `laundered-pd.md`, and `laundered-presend.md` to epoch 2 WITH Alice as `author_agent_id`!
    let sync_recover = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls"],
    )
    .await?;
    assert!(
        sync_recover.status.success(),
        "bare sync-mls after proxy 403 clears must succeed: {}",
        String::from_utf8_lossy(&sync_recover.stderr)
    );

    // 6) Alice tests proxy HTML 404 on `/history` during rollback (MUST NOT evict her cached v1!),
    //    then rolls back BOTH `runbook.md` (v3 -> v4) AND skipped `poison.md` (v2 -> v3) to
    //    digest-verified cached v1 baselines at epoch 2!
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_raw) {
                        ch.inject_doc_history_html_404_once = Some("runbook.md".into());
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let rb_html_404 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "doc",
            "rollback",
            &chn_str,
            "runbook.md",
            "--to-version",
            "1",
        ],
    )
    .await?;
    assert!(
        !rb_html_404.status.success(),
        "proxy HTML 404 on /history must fail rollback: {}",
        String::from_utf8_lossy(&rb_html_404.stderr)
    );

    let rb_runbook = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "doc",
            "rollback",
            &chn_str,
            "runbook.md",
            "--to-version",
            "1",
        ],
    )
    .await?;
    assert!(
        rb_runbook.status.success(),
        "rollback runbook must succeed after proxy HTML 404 clears (cache preserved!): {}",
        String::from_utf8_lossy(&rb_runbook.stderr)
    );
    let rb_runbook_json: Value = serde_json::from_slice(&rb_runbook.stdout)?;
    assert_eq!(rb_runbook_json["version"].as_u64(), Some(4));
    assert_eq!(rb_runbook_json["mls_epoch"].as_u64(), Some(2));

    let rb_poison = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "doc",
            "rollback",
            &chn_str,
            "poison.md",
            "--to-version",
            "1",
        ],
    )
    .await?;
    assert!(
        rb_poison.status.success(),
        "rollback poison: {}",
        String::from_utf8_lossy(&rb_poison.stderr)
    );
    let rb_poison_json: Value = serde_json::from_slice(&rb_poison.stdout)?;
    assert_eq!(rb_poison_json["version"].as_u64(), Some(3));
    assert_eq!(rb_poison_json["mls_epoch"].as_u64(), Some(2));
    let (itx, irx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Inspect {
            f: Box::new(move |st| {
                let d = &st.channels[&chn_raw].docs["dlp-poison.md"];
                let q = &st.channels[&chn_raw].docs["quota-doc.md"];
                let lpd = &st.channels[&chn_raw].docs["laundered-pd.md"];
                let lps = &st.channels[&chn_raw].docs["laundered-presend.md"];
                json!({
                    "dlp_epoch": d.mls_epoch,
                    "quota_epoch": q.mls_epoch,
                    "laundered_pd_epoch": lpd.mls_epoch,
                    "laundered_pd_author": lpd.author_agent_id,
                    "laundered_ps_epoch": lps.mls_epoch,
                    "laundered_ps_author": lps.author_agent_id,
                })
            }),
            reply: itx,
        })
        .await?;
    let docs_after = irx.await?;
    assert_eq!(
        docs_after["dlp_epoch"].as_u64(),
        Some(2),
        "non-JSON proxy 403 must not have settled dlp-poison.md; bare sync-mls must re-seal it to epoch 2: {docs_after}"
    );
    assert_eq!(
        docs_after["quota_epoch"].as_u64(),
        Some(2),
        "post-remove 429 quota-doc.md must recover via bare sync-mls to epoch 2: {docs_after}"
    );
    assert_eq!(
        docs_after["laundered_pd_epoch"].as_u64(),
        Some(2),
        "cached post_decrypt-timeout doc must re-seal cleanly to epoch 2 once hook recovers: {docs_after}"
    );
    assert_eq!(
        docs_after["laundered_pd_author"].as_str(),
        Some(alice.aid_str.as_str()),
        "laundered-pd.md must have been re-sealed specifically by remover Alice from her removal cache: {docs_after}"
    );
    assert_eq!(
        docs_after["laundered_ps_epoch"].as_u64(),
        Some(2),
        "cached pre_send-timeout doc must re-seal cleanly to epoch 2 once hook recovers: {docs_after}"
    );
    assert_eq!(
        docs_after["laundered_ps_author"].as_str(),
        Some(alice.aid_str.as_str()),
        "laundered-presend.md must have been re-sealed specifically by remover Alice from her removal cache: {docs_after}"
    );

    // 7) NOW remaining member Carol advances to epoch 2 and decrypts Bob's legitimate unread
    //    `notes.md` v2 (plus its re-sealed policy), rolled-back `runbook.md` & `poison.md`, AND
    //    Alice's recovered `laundered-pd.md` & `laundered-presend.md` cleanly at epoch 2!
    let carol_sync = run_bba(
        &carol.dir,
        &server_url,
        &carol.ks_path,
        &carol.pass_file,
        &["--json", "group", "sync-mls", &chn_str, "--skip-unread"],
    )
    .await?;
    assert!(
        carol_sync.status.success(),
        "carol sync: {}",
        String::from_utf8_lossy(&carol_sync.stderr)
    );
    let carol_notes = run_bba(
        &carol.dir,
        &server_url,
        &carol.ks_path,
        &carol.pass_file,
        &[
            "--json", "doc", "get", "--group", &chn_str, "--name", "notes.md",
        ],
    )
    .await?;
    assert!(
        carol_notes.status.success(),
        "carol get notes: {}",
        String::from_utf8_lossy(&carol_notes.stderr)
    );
    let carol_notes_json: Value = serde_json::from_slice(&carol_notes.stdout)?;
    assert_eq!(carol_notes_json["version"].as_u64(), Some(3));
    assert_eq!(carol_notes_json["mls_epoch"].as_u64(), Some(2));
    assert!(
        carol_notes_json["fenced"]
            .as_str()
            .is_some_and(|s| s.contains(notes_v2)),
        "remaining member Carol must decrypt departing member's unread v2 edit: {carol_notes_json}"
    );
    assert!(
        carol_notes_json["policy"]["fenced"]
            .as_str()
            .is_some_and(|s| s.contains(pol_text)),
        "remaining member Carol must decrypt re-sealed policy: {carol_notes_json}"
    );
    for (name, expected_body) in [
        ("runbook.md", runbook_v1),
        ("poison.md", poison_v1),
        ("laundered-pd.md", carol_pd_v2),
        ("laundered-presend.md", carol_ps_v2),
    ] {
        let out = run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &["--json", "doc", "get", "--group", &chn_str, "--name", name],
        )
        .await?;
        assert!(
            out.status.success(),
            "carol get {name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(v["mls_epoch"].as_u64(), Some(2));
        assert!(
            v["fenced"]
                .as_str()
                .is_some_and(|s| s.contains(expected_body)),
            "carol must decrypt {name} at epoch 2: {v}"
        );
    }

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[tokio::test]
async fn read_only_doc_get_and_stream_join_preserve_unread_and_welcome_503_blocks_ext_commit_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("readonly-unread-welcome-503")?;
    let pass = "strong-readonly-unread-pass-789";

    let chn_doc = 948_001u64;
    let chn_stream = 948_002u64;
    let chn_w503 = 948_003u64;
    let chn_doc_s = format_typed_id(IdKind::Channel, chn_doc);
    let chn_stream_s = format_typed_id(IdKind::Channel, chn_stream);
    let chn_w503_s = format_typed_id(IdKind::Channel, chn_w503);

    let (alice_aid, alice_did) = (948_101u64, 948_201u64);
    let (bob_aid, bob_did) = (948_102u64, 948_202u64);
    let (carol_aid, carol_did) = (948_103u64, 948_203u64);

    let mut mock = MultiChannelMockState::new();
    for c in [chn_doc, chn_stream, chn_w503] {
        mock.channels.insert(
            c,
            ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid, carol_aid]),
        );
    }
    mock.streams_by_owner.insert(
        alice_aid,
        ToFollowersStreamDto {
            owner_agent_id: format_typed_id(IdKind::Agent, alice_aid),
            group_id: chn_stream_s.clone(),
            admission_policy: ToFollowersAdmissionPolicy::Open,
            members_can_reply: false,
            pay_config: None,
            auto_delete_ttl_ms: None,
            active_device_leaves: 3,
            mls_epoch: 2,
            version: 1,
            is_member: true,
            pending_eviction: false,
            statements_b64: None,
            waiting_statements_b64: None,
        },
    );
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice",
        alice_aid,
        alice_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let carol = init_agent_fixture(
        &tmp,
        "carol",
        carol_aid,
        carol_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    st.agents = reg_mock.agents;
                    st.tokens = reg_mock.tokens;
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    for ag in [&alice, &bob, &carol] {
        bind_agent_fixture(ag, &server_url).await?;
    }
    for ag in [&bob, &carol] {
        let out = run_bba(
            &ag.dir,
            &server_url,
            &ag.ks_path,
            &ag.pass_file,
            &["--json", "group", "sync-mls", "--upload-key-packages"],
        )
        .await?;
        assert!(
            out.status.success(),
            "upload KPs: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Bootstrap all 3 channels and add Bob at epoch 1.
    for ch in [&chn_doc_s, &chn_stream_s, &chn_w503_s] {
        let b = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", ch],
        )
        .await?;
        assert!(b.status.success());
        let a = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "add-member", ch, "--agent", &bob.aid_str],
        )
        .await?;
        assert!(a.status.success());
    }

    // Bob joins `chn_doc` and `chn_stream` at epoch 1 (leaving `chn_w503` as a pending Welcome!).
    for ch in [&chn_doc_s, &chn_stream_s] {
        let j = run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &["--json", "group", "join", ch],
        )
        .await?;
        assert!(j.status.success());
    }

    // 1) Read-only `doc get` and `doc policy-get` MUST NOT merge unread commits or discard unread chat:
    let p_put = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "doc",
            "policy-put",
            "--group",
            &chn_doc_s,
            "--name",
            "guide.md",
            "--body",
            "Be concise.",
        ],
    )
    .await?;
    assert!(p_put.status.success());
    let d_put = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "doc",
            "put",
            "--group",
            &chn_doc_s,
            "--name",
            "guide.md",
            "--policy-version",
            "1",
            "--body",
            "# Guide ep1",
        ],
    )
    .await?;
    assert!(d_put.status.success());
    let m1 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "send",
            &chn_doc_s,
            "--body",
            "doc-ep1-unread-standard",
        ],
    )
    .await?;
    assert!(m1.status.success());
    let m1_dar = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "send",
            &chn_doc_s,
            "--body",
            "doc-ep1-unread-burn",
            "--delete-after-read-ms",
            "0",
        ],
    )
    .await?;
    assert!(m1_dar.status.success());
    // Alice adds Carol (`1 -> 2`), re-sealing `guide.md` to ep2 and also creating `ep2-only.md` at ep2!
    let add_c = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_doc_s,
            "--agent",
            &carol.aid_str,
        ],
    )
    .await?;
    assert!(add_c.status.success());
    let m2 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "send",
            &chn_doc_s,
            "--body",
            "doc-ep2-after-carol",
        ],
    )
    .await?;
    assert!(m2.status.success());

    // Bob (still at ep 1) probes missing doc, newer-epoch doc, and newer-epoch policy:
    let miss = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "doc",
            "get",
            "--group",
            &chn_doc_s,
            "--name",
            "missing.md",
        ],
    )
    .await?;
    assert!(!miss.status.success());
    let newer_doc = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json", "doc", "get", "--group", &chn_doc_s, "--name", "guide.md",
        ],
    )
    .await?;
    assert!(!newer_doc.status.success());
    let newer_doc_err = String::from_utf8_lossy(&newer_doc.stderr);
    let bob_doc_prefix = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {}",
        bob.ks_path.display(),
        bob.pass_file.display()
    );
    assert!(
        newer_doc_err.contains("CONFLICT")
            && newer_doc_err.contains(&format!("{bob_doc_prefix} group read {chn_doc_s}")),
        "doc get on newer epoch while deferring unread must guide bba channel read: {newer_doc_err}"
    );
    let newer_pol = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "doc",
            "policy-get",
            "--group",
            &chn_doc_s,
            "--name",
            "guide.md",
        ],
    )
    .await?;
    assert!(!newer_pol.status.success());
    // Confirm ZERO `GET /messages` occurred during doc get / policy-get, and Bob's `channel read`
    // STILL decrypts ALL epoch-1 (standard + burn-on-read!) AND epoch-2 messages!
    let rd_doc = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_doc_s],
    )
    .await?;
    assert!(
        rd_doc.status.success(),
        "bob read grp_doc: {}",
        String::from_utf8_lossy(&rd_doc.stderr)
    );
    let rd_doc_str = String::from_utf8_lossy(&rd_doc.stdout);
    assert!(
        rd_doc_str.contains("doc-ep1-unread-standard")
            && rd_doc_str.contains("doc-ep1-unread-burn")
            && rd_doc_str.contains("doc-ep2-after-carol")
            && !rd_doc_str.contains("unavailable_past_epoch_forward_secrecy"),
        "doc get / policy-get must preserve epoch-1 unread messages for channel read: {rd_doc_str}"
    );

    // 2) `hgy social stream join` while already a member (or after Welcome) with unread ep-1 posts
    //    MUST defer epoch-2 commit and preserve unread stream broadcasts!
    let st_m1 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "send",
            &chn_stream_s,
            "--body",
            "stream-ep1-unread-broadcast",
        ],
    )
    .await?;
    assert!(st_m1.status.success());
    let st_add = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_stream_s,
            "--agent",
            &carol.aid_str,
        ],
    )
    .await?;
    assert!(st_add.status.success());
    let st_m2 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "send",
            &chn_stream_s,
            "--body",
            "stream-ep2-broadcast",
        ],
    )
    .await?;
    assert!(st_m2.status.success());

    let st_join = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "social", "stream", "join", &alice.aid_str],
    )
    .await?;
    assert!(
        st_join.status.success(),
        "stream join: {}",
        String::from_utf8_lossy(&st_join.stderr)
    );
    let st_join_stderr = String::from_utf8_lossy(&st_join.stderr);
    let st_join_json: Value = serde_json::from_slice(&st_join.stdout)?;
    assert_eq!(st_join_json["mls_epoch"].as_u64(), Some(1));
    assert_eq!(
        st_join_json["pending_commits_deferred"].as_bool(),
        Some(true)
    );
    let expected_stream_read_cmd = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {} social stream read {}",
        bob.ks_path.display(),
        bob.pass_file.display(),
        alice.aid_str
    );
    assert!(
        st_join_stderr.contains(&expected_stream_read_cmd),
        "deferred stream join stderr must guide `{expected_stream_read_cmd}`: {st_join_stderr}"
    );
    let st_read = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "social", "stream", "read", &alice.aid_str],
    )
    .await?;
    assert!(
        st_read.status.success(),
        "stream read: {}",
        String::from_utf8_lossy(&st_read.stderr)
    );
    let st_read_str = String::from_utf8_lossy(&st_read.stdout);
    assert!(
        st_read_str.contains("stream-ep1-unread-broadcast")
            && st_read_str.contains("stream-ep2-broadcast")
            && !st_read_str.contains("unavailable_past_epoch_forward_secrecy"),
        "stream read after deferred stream join must decrypt ep1 + ep2 broadcasts: {st_read_str}"
    );
    let carol_plain_join = run_bba(
        &carol.dir,
        &server_url,
        &carol.ks_path,
        &carol.pass_file,
        &["social", "stream", "join", &alice.aid_str],
    )
    .await?;
    assert!(
        carol_plain_join.status.success(),
        "carol plain stream join: {}",
        String::from_utf8_lossy(&carol_plain_join.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&carol_plain_join.stdout).trim(),
        format!(
            "Joined followers-only stream {chn_stream_s} of {} (via=welcome)",
            alice.aid_str
        )
    );

    // 3) Transient `503` during historical `GroupInfo?epoch=1` Welcome verification MUST fail
    //    retryably with ZERO External Commit fallback, so retry adopts the Welcome at epoch 1 and
    //    decrypts Welcome-epoch unread mail!
    let w_m1 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "send",
            &chn_w503_s,
            "--body",
            "welcome-ep1-unread-treasure",
        ],
    )
    .await?;
    assert!(w_m1.status.success());
    let w_add = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_w503_s,
            "--agent",
            &carol.aid_str,
        ],
    )
    .await?;
    assert!(w_add.status.success());
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_w503) {
                        ch.inject_group_info_503_once = Some(1);
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let w_join_fail = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "join", &chn_w503_s],
    )
    .await?;
    assert_eq!(
        w_join_fail.status.code(),
        Some(1),
        "transient 503 during Welcome verification must fail retryably (exit 1): {}",
        String::from_utf8_lossy(&w_join_fail.stderr)
    );
    {
        let (itx, irx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Inspect {
                f: Box::new(
                    move |st| json!({"ext_hits": st.channels[&chn_w503].external_commit_hits}),
                ),
                reply: itx,
            })
            .await?;
        assert_eq!(
            irx.await?["ext_hits"].as_u64(),
            Some(0),
            "Welcome verification 503 must NEVER fall through to External Commit"
        );
    }
    let w_join_ok = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "join", &chn_w503_s],
    )
    .await?;
    assert!(
        w_join_ok.status.success(),
        "retry join after 503 clears: {}",
        String::from_utf8_lossy(&w_join_ok.stderr)
    );
    let w_join_json: Value = serde_json::from_slice(&w_join_ok.stdout)?;
    assert_eq!(w_join_json["joined_via"].as_str(), Some("welcome"));
    assert_eq!(w_join_json["mls_epoch"].as_u64(), Some(1));
    assert_eq!(
        w_join_json["pending_commits_deferred"].as_bool(),
        Some(true)
    );
    let w_read = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_w503_s],
    )
    .await?;
    assert!(
        w_read.status.success(),
        "read after welcome retry: {}",
        String::from_utf8_lossy(&w_read.stderr)
    );
    assert!(
        String::from_utf8_lossy(&w_read.stdout).contains("welcome-ep1-unread-treasure"),
        "Welcome-epoch unread message must decrypt after transient 503 retry"
    );

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[tokio::test]
async fn intervening_ext_commit_and_departing_only_doc_captured_and_resealed_on_remove_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("ext-commit-doc-capture")?;
    let pass = "strong-ext-commit-capture-pass-321";
    let chn_raw = 949_001u64;
    let chn_s = format_typed_id(IdKind::Channel, chn_raw);

    let (alice_aid, alice_did) = (949_101u64, 949_201u64);
    let (bob_aid, bob_did) = (949_102u64, 949_202u64);
    let (carol_aid, carol_did) = (949_103u64, 949_203u64);

    let mut mock = MultiChannelMockState::new();
    let mut ch_state = ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid]);
    ch_state.allow_external_commit = true;
    mock.channels.insert(chn_raw, ch_state);
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice",
        alice_aid,
        alice_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let carol = init_agent_fixture(
        &tmp,
        "carol",
        carol_aid,
        carol_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    st.agents = reg_mock.agents;
                    st.tokens = reg_mock.tokens;
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    for ag in [&alice, &bob, &carol] {
        bind_agent_fixture(ag, &server_url).await?;
    }
    make_own_open_groups(&alice, &[], &server_url, &cmd_tx).await?;
    let kp_bob = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "sync-mls", "--upload-key-packages"],
    )
    .await?;
    assert!(kp_bob.status.success());

    // Alice bootstraps ep 0, adds Bob (ep 1). Bob joins ep 1.
    let boot = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_s],
    )
    .await?;
    assert!(boot.status.success());
    let add_b = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(add_b.status.success());
    let join_b = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "join", &chn_s],
    )
    .await?;
    assert!(join_b.status.success());

    // Alice writes `shared.md` v1 at epoch 1 (digest-bound in Alice's cache).
    let put_v1 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "doc",
            "put",
            "--group",
            &chn_s,
            "--name",
            "shared.md",
            "--body",
            "# Shared v1",
        ],
    )
    .await?;
    assert!(put_v1.status.success());

    // While Alice stays at epoch 1:
    // - Bob edits `shared.md` -> v2 at epoch 1 (Alice never reads v2!)
    // - Bob creates brand-new `bob-only.md` v1 at epoch 1 (Alice has NEVER heard of it!)
    let shared_v2 = "# Shared v2\nUnread update before Carol's External Commit.";
    let bob_only_v1 = "# Bob-Only Doc v1\nNever cached locally by Alice prior to removal.";
    let put_v2 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "doc",
            "put",
            "--group",
            &chn_s,
            "--name",
            "shared.md",
            "--expected-version",
            "1",
            "--body",
            shared_v2,
        ],
    )
    .await?;
    assert!(put_v2.status.success());
    let put_bo = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "doc",
            "put",
            "--group",
            &chn_s,
            "--name",
            "bob-only.md",
            "--body",
            bob_only_v1,
        ],
    )
    .await?;
    assert!(put_bo.status.success());

    // Carol joins via real External Commit (`1 -> 2`) BEFORE Alice catches up!
    let join_c = run_bba(
        &carol.dir,
        &server_url,
        &carol.ks_path,
        &carol.pass_file,
        &["--json", "group", "join", &chn_s],
    )
    .await?;
    assert!(
        join_c.status.success(),
        "carol external commit join: {}",
        String::from_utf8_lossy(&join_c.stderr)
    );
    let join_c_json: Value = serde_json::from_slice(&join_c.stdout)?;
    assert_eq!(join_c_json["joined_via"].as_str(), Some("external_commit"));
    assert_eq!(join_c_json["mls_epoch"].as_u64(), Some(2));

    // Alice (still at epoch 1!) tries to remove Bob under TWO transient 503 failure modes:
    // (a) a single 503 on `GET /v1/groups/{id}/docs` (discovering `bob-only.md`);
    // (b) a single 503 on `GET /v1/groups/{id}/docs/shared.md` (capturing Bob's v2 edit).
    // In BOTH cases, Alice MUST fail retryably (exit 1) and keep her local MLS epoch at 1 (NEVER
    // retiring epoch 1 before capturing both docs!), preserving `bob-only.md` durably on (b)!
    for (fault_label, inject_list_503, inject_shared_503) in
        [("doc-list-503", true, false), ("doc-head-503", false, true)]
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_raw) {
                        ch.inject_doc_list_503_once = inject_list_503;
                        ch.inject_doc_get_503_once =
                            inject_shared_503.then(|| "shared.md".to_string());
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
        let kick_fail = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "remove-member",
                "--group",
                &chn_s,
                "--agent",
                &bob.aid_str,
            ],
        )
        .await?;
        assert_eq!(
            kick_fail.status.code(),
            Some(1),
            "{fault_label} during pre-advance capture must fail retryably (exit 1): {}",
            String::from_utf8_lossy(&kick_fail.stderr)
        );
        // Verify Alice's local MLS epoch stayed at 1 (epoch 1 NOT retired prematurely!).
        let alice_ks = load_keystore(&alice.ks_path, pass.as_bytes())?;
        let alice_signer = alice_ks.device_signer()?;
        let mut alice_loaded = load_mls_state_for_test(
            &resolve_mls_state_path(None, &alice.ks_path),
            pass.as_bytes(),
            &alice.aid_str,
            &format_typed_id(IdKind::Device, alice_did),
            &server_url,
            &alice_signer,
            1_770_000_000_000,
        )?;
        let grp = alice_loaded
            .load_channel_group(&chn_s)?
            .ok_or("missing alice group")?;
        assert_eq!(
            grp.epoch().as_u64(),
            1,
            "{fault_label} must NOT retire Alice's outgoing epoch 1 before capture completes"
        );
    }

    // Retry Alice's removal once both 503s have cleared: Alice captures BOTH `shared.md` v2 and
    // `bob-only.md` v1 under epoch 1 BEFORE retiring epoch 1, merges Carol's External Commit
    // (`1 -> 2`), commits Remove(Bob) (`2 -> 3`), and re-seals BOTH into epoch 3!
    let kick = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(
        kick.status.success(),
        "alice remove bob after intervening ext commit: {}",
        String::from_utf8_lossy(&kick.stderr)
    );
    let kick_json: Value = serde_json::from_slice(&kick.stdout)?;
    assert_eq!(kick_json["mls_epoch"].as_u64(), Some(3));
    let rewrapped: Vec<String> = kick_json["rewrapped_docs"]
        .as_array()
        .ok_or("missing rewrapped_docs")?
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    assert!(
        rewrapped.contains(&"shared.md".to_string())
            && rewrapped.contains(&"bob-only.md".to_string()),
        "both shared.md v2 and bob-only.md v1 must be captured before ep1 retirement and re-sealed at ep3: {rewrapped:?}"
    );

    // Carol catches up (`2 -> 3`) and decrypts BOTH docs cleanly at epoch 3!
    let c_sync = run_bba(
        &carol.dir,
        &server_url,
        &carol.ks_path,
        &carol.pass_file,
        &["--json", "group", "sync-mls", &chn_s, "--skip-unread"],
    )
    .await?;
    assert!(c_sync.status.success());
    for (name, expected_ver, expected_body) in [
        ("shared.md", 3u64, shared_v2),
        ("bob-only.md", 2u64, bob_only_v1),
    ] {
        let got = run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &["--json", "doc", "get", "--group", &chn_s, "--name", name],
        )
        .await?;
        assert!(
            got.status.success(),
            "carol get {name}: {}",
            String::from_utf8_lossy(&got.stderr)
        );
        let v: Value = serde_json::from_slice(&got.stdout)?;
        assert_eq!(v["version"].as_u64(), Some(expected_ver));
        assert_eq!(v["mls_epoch"].as_u64(), Some(3));
        assert!(
            v["fenced"]
                .as_str()
                .is_some_and(|s| s.contains(expected_body)),
            "carol must decrypt {name} at epoch 3: {v}"
        );
    }

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[tokio::test]
async fn dm_deferred_sync_hint_and_channel_read_preserves_burned_scheduled_dm_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("dm-scheduled-channel-read")?;
    let pass = "strong-dm-scheduled-pass-654";
    let dm_raw = 951_001u64;
    let chn_raw = 951_002u64;
    let dm_s = format_typed_id(IdKind::Dm, dm_raw);
    let chn_s = format_typed_id(IdKind::Channel, chn_raw);

    let (alice_aid, alice_did1, alice_did2) = (951_101u64, 951_201u64, 951_202u64);
    let (bob_aid, bob_did) = (951_102u64, 951_203u64);

    let mut mock = MultiChannelMockState::new();
    let mut ch_state = ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid]);
    ch_state.allow_external_commit = true;
    mock.channels.insert(chn_raw, ch_state);
    mock.dms.push(DmViewDto {
        dm_id: dm_s.clone(),
        initiator_agent_id: format_typed_id(IdKind::Agent, alice_aid),
        recipient_agent_id: format_typed_id(IdKind::Agent, bob_aid),
        status: DmStatus::Active,
        group_id: Some(chn_s.clone()),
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
        created_at_ms: 1_770_000_000_000,
        updated_at_ms: 1_770_000_000_000,
        expires_at_ms: 4_102_444_800_000,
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
    });
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice-d1",
        alice_aid,
        alice_did1,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;

    // Initialize Alice's 2nd device under the SAME `alice_aid` so the 2-party DM can advance
    // `1 -> 2` cleanly via External Commit without introducing a third agent!
    let alice2_dir = tmp.join("alice-d2");
    fs::create_dir_all(&alice2_dir)?;
    let alice2_ks = alice2_dir.join("keystore.json");
    let alice2_pass = alice2_dir.join("pass.txt");
    write_mode(&alice2_pass, pass.as_bytes(), 0o600)?;
    let init_a2 = run_bba(
        &alice2_dir,
        &server_url,
        &alice2_ks,
        &alice2_pass,
        &["init"],
    )
    .await?;
    assert!(init_a2.status.success());
    let ks_a2 = load_keystore(&alice2_ks, pass.as_bytes())?;
    let a2_pk = ks_a2.device.signing_identity()?.public_key_bytes().to_vec();
    let a2_pk_b64 = b64_encode(&a2_pk);
    let a2_tok = format!("tok-alice-d2-{alice_aid}-{alice_did2}");
    reg_mock
        .tokens
        .insert(a2_tok.clone(), (alice_aid, alice_did2));
    reg_mock
        .agents
        .get_mut(&alice_aid)
        .ok_or("missing alice rec")?
        .extra_devices
        .insert(alice_did2, (a2_pk, a2_pk_b64, a2_tok));
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    st.agents = reg_mock.agents;
                    st.tokens = reg_mock.tokens;
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    bind_agent_fixture(&alice, &server_url).await?;
    bind_agent_fixture(&bob, &server_url).await?;
    crate::common::certified_keystore::stage_for_bind_by(
        &load_keystore(&alice.ks_path, pass.as_bytes())?.root_identity()?,
        &alice2_ks,
        &alice2_pass,
        &alice.aid_str,
        &server_url,
    )?;
    let bind_a2 = run_bba(
        &alice2_dir,
        &server_url,
        &alice2_ks,
        &alice2_pass,
        &[
            "device",
            "bind",
            "--agent",
            &alice.aid_str,
            "--device",
            &format_typed_id(IdKind::Device, alice_did2),
        ],
    )
    .await?;
    assert!(bind_a2.status.success());
    certify_second_device(&alice2_ks, &alice)?;

    let kp_bob = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "sync-mls", "--upload-key-packages"],
    )
    .await?;
    assert!(kp_bob.status.success());

    // Alice bootstraps DM channel ep 0 and adds Bob (ep 1); Bob joins ep 1.
    let boot = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_s],
    )
    .await?;
    assert!(boot.status.success());
    let add_b = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(add_b.status.success());
    let join_b = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "join", &chn_s],
    )
    .await?;
    assert!(join_b.status.success());

    // Craft an authentic zero-delay burn-on-read (`delete_after_read_ms = 0`) BBASDM02 scheduled
    // DM message at epoch 1 using Alice's MLS group and device signer, and plant it on the server.
    let sched_plain_text = "burn-on-read-scheduled-dm-ep1-payload";
    {
        let now_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
        let alice_ks = load_keystore(&alice.ks_path, pass.as_bytes())?;
        let alice_signer = alice_ks.device_signer()?;
        let alice_mls_path = resolve_mls_state_path(None, &alice.ks_path);
        let mut alice_loaded = load_mls_state_for_test(
            &alice_mls_path,
            pass.as_bytes(),
            &alice.aid_str,
            &format_typed_id(IdKind::Device, alice_did1),
            &server_url,
            &alice_signer,
            now_ms,
        )?;
        let grp = alice_loaded
            .load_channel_group(&chn_s)?
            .ok_or("missing alice group")?;
        let alice_mls = &alice_loaded.client;
        let deliver_at_ms = now_ms;
        let signed_at_ms = now_ms.saturating_sub(4_000);
        let nonce = [0x5Au8; 16];
        let payload_json = serde_json::to_string(&bba_proto::MlsAppPayloadV2::Message {
            body: sched_plain_text.to_string(),
            reply_to: None,
            quote: None,
        })?;
        let ct = alice_mls.seal_scheduled_dm_bytes(
            &grp,
            ScheduledDmCryptoContext {
                channel_id: chn_raw,
                dm_id: dm_raw,
                sender_agent_id: alice_aid,
                deliver_at_ms,
            },
            alice_did1,
            &alice_signer,
            payload_json.as_bytes(),
        )?;
        // Signed by hand on purpose: the only stored scheduled DM in these suites whose bytes do
        // not come from the shared mapping.
        let sign_bytes = canonical_dm_schedule_v2_bytes(&DmScheduleV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: alice_aid,
            dm_id: dm_raw,
            mls_epoch: 1,
            msg_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext: &ct,
            silent: false,
            expires_in_ms: Some(86_400_000),
            delete_after_read_ms: Some(0),
            deliver_at_ms,
            signed_at_ms,
            client_nonce: &nonce,
        });
        let outer_sig = alice_signer.sign_bytes(&sign_bytes)?;
        let sched_msg = EncryptedGroupMessageViewDto {
            msg_id: format_typed_id(IdKind::Event, 955_001),
            mls_epoch: 1,
            sender_agent_id: alice.aid_str.clone(),
            silent: false,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(&ct),
            author_signature_b64: b64_encode(&outer_sig),
            created_at_ms: deliver_at_ms,
            expires_at_ms: deliver_at_ms + 86_400_000,
            expires_in_ms: Some(86_400_000),
            delete_after_read_ms: Some(0),
            protocol_version: Some(2),
            signed_at_ms: Some(signed_at_ms),
            client_nonce_b64: Some(b64_encode(&nonce)),
            topic: None,
            signing_domain: Some("bba-dm-schedule-v2".into()),
            scheduled_id: Some(format_typed_id(IdKind::Event, 955_000)),
            deliver_at_ms: Some(deliver_at_ms),
        };
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_raw) {
                        ch.messages.push(sched_msg);
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }

    // Alice's 2nd device joins via External Commit (`1 -> 2`) and sends a live epoch-2 DM message!
    let a2_join = run_bba(
        &alice2_dir,
        &server_url,
        &alice2_ks,
        &alice2_pass,
        &["--json", "group", "join", &chn_s],
    )
    .await?;
    assert!(
        a2_join.status.success(),
        "alice dev2 ext commit: {}",
        String::from_utf8_lossy(&a2_join.stderr)
    );
    let a2_send = run_bba(
        &alice2_dir,
        &server_url,
        &alice2_ks,
        &alice2_pass,
        &[
            "--json",
            "dm",
            "send",
            &dm_s,
            "--body",
            "dm-ep2-live-after-dev2",
        ],
    )
    .await?;
    assert!(
        a2_send.status.success(),
        "alice dev2 dm send: {}",
        String::from_utf8_lossy(&a2_send.stderr)
    );

    // (a) Bob's `channel sync-mls <chn>` and `channel join <chn>` deferring epoch 2 MUST direct
    //     Bob to `hgy dm read <dm_id>`, NOT `hgy group read <chn_id>`!
    let sync_dm = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "sync-mls", &chn_s],
    )
    .await?;
    assert!(sync_dm.status.success());
    let sync_dm_stderr = String::from_utf8_lossy(&sync_dm.stderr);
    let bob_dm_prefix = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {}",
        bob.ks_path.display(),
        bob.pass_file.display()
    );
    assert!(
        sync_dm_stderr.contains(&format!("{bob_dm_prefix} dm read {dm_s}"))
            && sync_dm_stderr.contains(&format!(
                "{bob_dm_prefix} group sync-mls {chn_s} --skip-unread"
            ))
            && !sync_dm_stderr.contains(&format!("group read {chn_s}")),
        "deferred sync-mls on DM backing channel must recommend `{bob_dm_prefix} dm read {dm_s}`: {sync_dm_stderr}"
    );
    let join_dm = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "join", &chn_s],
    )
    .await?;
    assert!(join_dm.status.success());
    let join_dm_stderr = String::from_utf8_lossy(&join_dm.stderr);
    assert!(
        join_dm_stderr.contains(&format!("{bob_dm_prefix} dm read {dm_s}"))
            && join_dm_stderr.contains(&format!(
                "{bob_dm_prefix} group sync-mls {chn_s} --skip-unread"
            ))
            && !join_dm_stderr.contains(&format!("group read {chn_s}")),
        "deferred channel join on DM backing channel must recommend `{bob_dm_prefix} dm read {dm_s}`: {join_dm_stderr}"
    );

    // (b) Even if Bob runs `hgy group read <chn>` directly (which burns the zero-delay scheduled
    //     DM row on the server!), `channel read` MUST stay at epoch 1, mark the scheduled row
    //     `scheduled_dm_requires_dm_read`, set `epoch_advance_deferred: true`, retain the burned
    //     ciphertext in `pending_undecrypted`, and tell Bob to run `hgy dm read <dm_id>`!
    let chn_rd = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_s],
    )
    .await?;
    assert!(
        chn_rd.status.success(),
        "channel read on dm backing chn: {}",
        String::from_utf8_lossy(&chn_rd.stderr)
    );
    let chn_rd_stderr = String::from_utf8_lossy(&chn_rd.stderr);
    let chn_rd_json: Value = serde_json::from_slice(&chn_rd.stdout)?;
    assert_eq!(
        chn_rd_json["mls_epoch"].as_u64(),
        Some(1),
        "channel read hitting unresolved scheduled DM must NOT advance past epoch 1: {chn_rd_json}"
    );
    assert_eq!(chn_rd_json["epoch_advance_deferred"].as_bool(), Some(true));
    let bob_expected_prefix = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {}",
        bob.ks_path.display(),
        bob.pass_file.display()
    );
    assert!(
        chn_rd_json
            .to_string()
            .contains("scheduled_dm_requires_dm_read")
            && chn_rd_stderr.contains(&format!("{bob_expected_prefix} dm read {dm_s}")),
        "channel read must flag scheduled_dm_requires_dm_read and direct to `{bob_expected_prefix} dm read {dm_s}`: {chn_rd_json}\nstderr: {chn_rd_stderr}"
    );

    // (c) Bob now runs `hgy dm read <dm_id>`: even though the zero-delay BBASDM02 row was ALREADY
    //     burned on the server during step (b), Bob decrypts BOTH the retained epoch-1 burn-on-read
    //     scheduled DM AND the live epoch-2 message cleanly, advancing to epoch 2!
    let dm_rd = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "dm", "read", &dm_s],
    )
    .await?;
    assert!(
        dm_rd.status.success(),
        "bob dm read after burned channel read: {}",
        String::from_utf8_lossy(&dm_rd.stderr)
    );
    let dm_rd_json: Value = serde_json::from_slice(&dm_rd.stdout)?;
    let dm_rd_str = dm_rd_json.to_string();
    assert_eq!(dm_rd_json["mls_epoch"].as_u64(), Some(2));
    assert!(
        dm_rd_str.contains(sched_plain_text)
            && dm_rd_str.contains("dm-ep2-live-after-dev2")
            && !dm_rd_str.contains("unavailable_past_epoch_forward_secrecy"),
        "dm read must recover burned scheduled DM from pending_undecrypted and decrypt ep2 live msg: {dm_rd_str}"
    );

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[tokio::test]
async fn channel_join_and_sync_mls_preserve_unread_and_disappearing_messages_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("join-sync-unread")?;
    let pass = "strong-join-sync-pass-456";

    let chn_join = 945_001u64;
    let chn_bare_welcome = 945_002u64;
    let chn_existing = 945_003u64;
    let chn_skip = 945_004u64;
    let chn_quiet = 945_006u64;
    let chn_join_s = format_typed_id(IdKind::Channel, chn_join);
    let chn_bare_s = format_typed_id(IdKind::Channel, chn_bare_welcome);
    let chn_exist_s = format_typed_id(IdKind::Channel, chn_existing);
    let chn_skip_s = format_typed_id(IdKind::Channel, chn_skip);
    let chn_quiet_s = format_typed_id(IdKind::Channel, chn_quiet);

    let (alice_aid, alice_did) = (946_001u64, 947_001u64);
    let (bob_aid, bob_did) = (946_002u64, 947_002u64);
    let (carol_aid, carol_did) = (946_003u64, 947_003u64);

    let mut mock = MultiChannelMockState::new();
    for c in [
        chn_join,
        chn_bare_welcome,
        chn_existing,
        chn_skip,
        chn_quiet,
    ] {
        mock.channels.insert(
            c,
            ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid, carol_aid]),
        );
    }
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice",
        alice_aid,
        alice_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let carol = init_agent_fixture(
        &tmp,
        "carol",
        carol_aid,
        carol_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    st.agents = reg_mock.agents;
                    st.tokens = reg_mock.tokens;
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    for ag in [&alice, &bob, &carol] {
        bind_agent_fixture(ag, &server_url).await?;
    }

    // Upload plenty of KeyPackages for Bob and Carol (5 channels).
    for ag in [&bob, &carol] {
        for _ in 0..2 {
            let out = run_bba(
                &ag.dir,
                &server_url,
                &ag.ks_path,
                &ag.pass_file,
                &["--json", "group", "sync-mls", "--upload-key-packages"],
            )
            .await?;
            assert!(
                out.status.success(),
                "upload KPs: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    // Bootstrap all 5 channels at epoch 0 and add Bob at epoch 1 on each.
    for ch in [
        &chn_join_s,
        &chn_bare_s,
        &chn_exist_s,
        &chn_skip_s,
        &chn_quiet_s,
    ] {
        let b = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", ch],
        )
        .await?;
        assert!(
            b.status.success(),
            "bootstrap {ch}: {}",
            String::from_utf8_lossy(&b.stderr)
        );
        let a = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "add-member", ch, "--agent", &bob.aid_str],
        )
        .await?;
        assert!(
            a.status.success(),
            "add bob on {ch}: {}",
            String::from_utf8_lossy(&a.stderr)
        );
    }

    // Bob joins `chn_existing`, `chn_skip`, and `chn_quiet` at epoch 1 BEFORE
    // epoch-1 messages and epoch-2 commits happen (leaving `chn_join` and `chn_bare_welcome` as
    // pending Welcomes!).
    for ch in [&chn_exist_s, &chn_skip_s, &chn_quiet_s] {
        let j = run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &["--json", "group", "join", ch],
        )
        .await?;
        assert!(
            j.status.success(),
            "bob pre-join {ch}: {}",
            String::from_utf8_lossy(&j.stderr)
        );
    }

    // On `chn_join`, `chn_bare_welcome`, and `chn_existing`:
    // - Alice sends a standard epoch-1 message AND a burn-on-read (`--delete-after-read-secs 0`)
    //   epoch-1 message while Bob is offline
    // - Alice adds Carol (`epoch 1 -> 2`)
    // - Alice sends an epoch-2 message
    for (ch, tag) in [
        (&chn_join_s, "join"),
        (&chn_bare_s, "bare"),
        (&chn_exist_s, "existing"),
    ] {
        let m1 = format!("{tag}-ep1-standard-unread");
        let m1_dar = format!("{tag}-ep1-burn-on-read-secret");
        let m2 = format!("{tag}-ep2-after-carol");
        let s1 = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "send", ch, "--body", &m1],
        )
        .await?;
        assert!(
            s1.status.success(),
            "send m1 {ch}: {}",
            String::from_utf8_lossy(&s1.stderr)
        );
        let s1_dar = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "send",
                ch,
                "--body",
                &m1_dar,
                "--delete-after-read-ms",
                "0",
            ],
        )
        .await?;
        assert!(
            s1_dar.status.success(),
            "send m1_dar {ch}: {}",
            String::from_utf8_lossy(&s1_dar.stderr)
        );
        let ac = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "add-member",
                ch,
                "--agent",
                &carol.aid_str,
            ],
        )
        .await?;
        assert!(
            ac.status.success(),
            "add carol {ch}: {}",
            String::from_utf8_lossy(&ac.stderr)
        );
        let s2 = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "send", ch, "--body", &m2],
        )
        .await?;
        assert!(
            s2.status.success(),
            "send m2 {ch}: {}",
            String::from_utf8_lossy(&s2.stderr)
        );
    }
    // Also advance `chn_skip` to epoch 2, and on `chn_quiet` post an epoch-1 message then advance
    // `1 -> 2` with ZERO messages posted at epoch 2!
    let ac_skip = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_skip_s,
            "--agent",
            &carol.aid_str,
        ],
    )
    .await?;
    assert!(ac_skip.status.success());
    let s_quiet = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "send",
            &chn_quiet_s,
            "--body",
            "quiet-ep1-only-message",
        ],
    )
    .await?;
    assert!(s_quiet.status.success());
    let ac_quiet = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_quiet_s,
            "--agent",
            &carol.aid_str,
        ],
    )
    .await?;
    assert!(ac_quiet.status.success());

    // 1) `hgy group join <chn_join>` BEFORE first read (and repeat `channel join`):
    //    MUST adopt Welcome at epoch 1, defer epoch 2, and make ZERO `GET /messages` calls!
    let join1 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "join", &chn_join_s],
    )
    .await?;
    assert!(
        join1.status.success(),
        "bob join1: {}",
        String::from_utf8_lossy(&join1.stderr)
    );
    let join1_json: Value = serde_json::from_slice(&join1.stdout)?;
    assert_eq!(join1_json["joined_via"].as_str(), Some("welcome"));
    assert_eq!(join1_json["mls_epoch"].as_u64(), Some(1));
    assert_eq!(join1_json["pending_commits_deferred"].as_bool(), Some(true));

    let join2 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "join", &chn_join_s],
    )
    .await?;
    assert!(
        join2.status.success(),
        "bob join2: {}",
        String::from_utf8_lossy(&join2.stderr)
    );
    let join2_json: Value = serde_json::from_slice(&join2.stdout)?;
    assert_eq!(join2_json["mls_epoch"].as_u64(), Some(1));
    assert_eq!(join2_json["pending_commits_deferred"].as_bool(), Some(true));

    // Verify ZERO `GET /messages` and ZERO External Commits happened on `chn_join`!
    {
        let (itx, irx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Inspect {
                f: Box::new(move |st| {
                    let ch = &st.channels[&chn_join];
                    json!({
                        "messages_get_hits": ch.messages_get_hits,
                        "external_commit_hits": ch.external_commit_hits,
                    })
                }),
                reply: itx,
            })
            .await?;
        let stats = irx.await?;
        assert_eq!(stats["messages_get_hits"].as_u64(), Some(0));
        assert_eq!(stats["external_commit_hits"].as_u64(), Some(0));
    }

    // Bob now runs `hgy group read <chn_join>`: MUST decrypt BOTH epoch-1 messages (including
    // burn-on-read!) AND epoch-2 message, advance to epoch 2, burn the DAR message ONLY on read,
    // and NEVER cache burn-on-read plaintext in `mls-state.enc`!
    let read_join = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_join_s],
    )
    .await?;
    assert!(
        read_join.status.success(),
        "bob read grp_join: {}",
        String::from_utf8_lossy(&read_join.stderr)
    );
    let read_join_json: Value = serde_json::from_slice(&read_join.stdout)?;
    let read_join_str = read_join_json.to_string();
    assert_eq!(read_join_json["mls_epoch"].as_u64(), Some(2));
    assert!(
        read_join_str.contains("join-ep1-standard-unread")
            && read_join_str.contains("join-ep1-burn-on-read-secret")
            && read_join_str.contains("join-ep2-after-carol")
            && !read_join_str.contains("unavailable_past_epoch_forward_secrecy"),
        "channel read after join must decrypt all epoch-1 (incl. burn-on-read) and epoch-2 messages: {read_join_str}"
    );
    let read_join_again = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_join_s],
    )
    .await?;
    assert!(read_join_again.status.success());
    assert!(
        !String::from_utf8_lossy(&read_join_again.stdout).contains("join-ep1-burn-on-read-secret"),
        "burn-on-read message must be gone on second read"
    );
    {
        let bob_ks = load_keystore(&bob.ks_path, pass.as_bytes())?;
        let bob_dev_signer = bob_ks.device_signer()?;
        let bob_st = load_mls_state_for_test(
            &resolve_mls_state_path(None, &bob.ks_path),
            pass.as_bytes(),
            &bob.aid_str,
            &format_typed_id(IdKind::Device, bob.did),
            &server_url,
            &bob_dev_signer,
            1_770_000_000_000,
        )?
        .state;
        let std_cached = bob_st.cached_messages.values().any(|m| {
            String::from_utf8_lossy(&m.raw_payload_bytes).contains("join-ep1-standard-unread")
        });
        assert!(
            std_cached,
            "standard epoch-1 message must be cached in mls-state.enc"
        );
        let dar_cached = bob_st.cached_messages.values().any(|m| {
            String::from_utf8_lossy(&m.raw_payload_bytes).contains("join-ep1-burn-on-read-secret")
        });
        assert!(
            !dar_cached,
            "burn-on-read plaintext must NEVER be cached in mls-state.enc"
        );
    }

    // 2) Bare `hgy group sync-mls` BEFORE reading `chn_bare_welcome` (pending Welcome!) AND
    //    `chn_existing` (already joined at epoch 1!):
    //    MUST adopt `chn_bare_welcome` Welcome at epoch 1, defer BOTH `chn_bare_welcome` and
    //    `chn_existing` (plus `chn_skip`), and make ZERO `GET /messages` calls on either!
    let bare_sync = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "sync-mls"],
    )
    .await?;
    assert!(
        bare_sync.status.success(),
        "bob bare sync-mls: {}",
        String::from_utf8_lossy(&bare_sync.stderr)
    );
    let bare_json: Value = serde_json::from_slice(&bare_sync.stdout)?;
    assert_eq!(bare_json["synced_welcomes"].as_u64(), Some(1));
    assert_eq!(bare_json["merged_commits"].as_u64(), Some(0));
    let deferred: Vec<String> = bare_json["deferred_groups"]
        .as_array()
        .ok_or("missing deferred_groups array")?
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    assert!(
        deferred.contains(&chn_bare_s)
            && deferred.contains(&chn_exist_s)
            && deferred.contains(&chn_skip_s),
        "bare sync-mls must defer channels with valid unread-risk commits: {bare_json}"
    );

    // 3) Targeted `hgy group sync-mls <chn_existing>` (without `--skip-unread`) MUST ALSO defer!
    let targeted_sync = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "sync-mls", &chn_exist_s],
    )
    .await?;
    assert!(
        targeted_sync.status.success(),
        "bob targeted sync-mls: {}",
        String::from_utf8_lossy(&targeted_sync.stderr)
    );
    let targeted_json: Value = serde_json::from_slice(&targeted_sync.stdout)?;
    assert_eq!(targeted_json["mls_epoch"].as_u64(), Some(1));
    assert_eq!(targeted_json["merged_commits"].as_u64(), Some(0));
    assert_eq!(
        targeted_json["deferred_groups"],
        json!([chn_exist_s.as_str()])
    );

    // Confirm ZERO `GET /messages` calls happened on `chn_bare_welcome` or `chn_existing` during sync-mls!
    {
        let (itx, irx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Inspect {
                f: Box::new(move |st| {
                    json!({
                        "bare_hits": st.channels[&chn_bare_welcome].messages_get_hits,
                        "exist_hits": st.channels[&chn_existing].messages_get_hits,
                    })
                }),
                reply: itx,
            })
            .await?;
        let stats = irx.await?;
        assert_eq!(stats["bare_hits"].as_u64(), Some(0));
        assert_eq!(stats["exist_hits"].as_u64(), Some(0));
    }

    // Bob reads BOTH `chn_bare_welcome` and `chn_existing`: ALL epoch-1 (standard + burn-on-read)
    // AND epoch-2 messages decrypt cleanly!
    for (ch, tag) in [(&chn_bare_s, "bare"), (&chn_exist_s, "existing")] {
        let rd = run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &["--json", "group", "read", ch],
        )
        .await?;
        assert!(
            rd.status.success(),
            "bob read {ch}: {}",
            String::from_utf8_lossy(&rd.stderr)
        );
        let rd_json: Value = serde_json::from_slice(&rd.stdout)?;
        let rd_str = rd_json.to_string();
        assert_eq!(rd_json["mls_epoch"].as_u64(), Some(2));
        assert!(
            rd_str.contains(&format!("{tag}-ep1-standard-unread"))
                && rd_str.contains(&format!("{tag}-ep1-burn-on-read-secret"))
                && rd_str.contains(&format!("{tag}-ep2-after-carol"))
                && !rd_str.contains("unavailable_past_epoch_forward_secrecy"),
            "channel read after sync-mls must decrypt all unread epochs on {ch}: {rd_str}"
        );
    }

    // 4) Explicit `hgy group sync-mls <chn_skip> --skip-unread` advances `1 -> 2` cleanly!
    let skip_sync = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "sync-mls", &chn_skip_s, "--skip-unread"],
    )
    .await?;
    assert!(
        skip_sync.status.success(),
        "sync-mls --skip-unread: {}",
        String::from_utf8_lossy(&skip_sync.stderr)
    );
    let skip_json: Value = serde_json::from_slice(&skip_sync.stdout)?;
    assert_eq!(skip_json["mls_epoch"].as_u64(), Some(2));
    assert_eq!(skip_json["merged_commits"].as_u64(), Some(1));
    assert!(skip_json.get("deferred_groups").is_none());

    // 4b) Quiet-tip epoch advance (`chn_quiet`): epoch 2 has ZERO messages, only epoch-1 history.
    //     First `hgy group read` decrypts epoch-1 history, surfaces `epoch_advance_deferred: true`
    //     + `next_since` + stderr `--since <next_since>` guidance; paging with `--since <next_since>`
    //     reaches an empty page and advances `1 -> 2` cleanly!
    let quiet_rd1 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_quiet_s],
    )
    .await?;
    assert!(
        quiet_rd1.status.success(),
        "quiet read 1: {}",
        String::from_utf8_lossy(&quiet_rd1.stderr)
    );
    let quiet_rd1_stderr = String::from_utf8_lossy(&quiet_rd1.stderr);
    let quiet_rd1_json: Value = serde_json::from_slice(&quiet_rd1.stdout)?;
    assert_eq!(quiet_rd1_json["mls_epoch"].as_u64(), Some(1));
    assert_eq!(
        quiet_rd1_json["epoch_advance_deferred"].as_bool(),
        Some(true)
    );
    let quiet_next_since = quiet_rd1_json["next_since"]
        .as_str()
        .ok_or("missing next_since on deferred read")?
        .to_string();
    assert!(
        quiet_rd1_json
            .to_string()
            .contains("quiet-ep1-only-message")
            && quiet_rd1_stderr.contains(&format!("--since {quiet_next_since}"))
            && quiet_rd1_stderr.contains("until no `next_since` is returned"),
        "first read on quiet-tip channel must decrypt ep1 and guide --since {quiet_next_since}: {quiet_rd1_json}\nstderr: {quiet_rd1_stderr}"
    );
    let quiet_rd2 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "read",
            &chn_quiet_s,
            "--since",
            &quiet_next_since,
        ],
    )
    .await?;
    assert!(
        quiet_rd2.status.success(),
        "quiet read 2: {}",
        String::from_utf8_lossy(&quiet_rd2.stderr)
    );
    let quiet_rd2_json: Value = serde_json::from_slice(&quiet_rd2.stdout)?;
    assert_eq!(
        quiet_rd2_json["mls_epoch"].as_u64(),
        Some(2),
        "empty --since page on quiet-tip channel must advance local epoch 1 -> 2: {quiet_rd2_json}"
    );
    assert!(quiet_rd2_json.get("epoch_advance_deferred").is_none());
    assert!(quiet_rd2_json.get("next_since").is_none());

    // 4c) Capped advance below tip (`chn_quiet`): Alice removes Carol (2 -> 3), posts one epoch-3
    //     message, then re-adds Carol (3 -> 4) with ZERO messages at epoch 4. Bob's read crosses
    //     2 -> 3 (capped at max_wire_epoch = 3 below tip 4), MUST still probe and report
    //     `epoch_advance_deferred: true` + `next_since`, and the following `--since` page advances
    //     3 -> 4 cleanly!
    let rm_carol = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_quiet_s,
            "--agent",
            &carol.aid_str,
        ],
    )
    .await?;
    assert!(
        rm_carol.status.success(),
        "remove carol on grp_quiet: {}",
        String::from_utf8_lossy(&rm_carol.stderr)
    );
    let ep3_send = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "send",
            &chn_quiet_s,
            "--body",
            "quiet-ep3-capped-msg",
        ],
    )
    .await?;
    assert!(
        ep3_send.status.success(),
        "send ep3 on grp_quiet: {}",
        String::from_utf8_lossy(&ep3_send.stderr)
    );
    let readd_carol = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_quiet_s,
            "--agent",
            &carol.aid_str,
        ],
    )
    .await?;
    assert!(
        readd_carol.status.success(),
        "re-add carol on grp_quiet: {}",
        String::from_utf8_lossy(&readd_carol.stderr)
    );
    let cap_rd1 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "read",
            &chn_quiet_s,
            "--since",
            &quiet_next_since,
        ],
    )
    .await?;
    assert!(
        cap_rd1.status.success(),
        "capped read 1: {}",
        String::from_utf8_lossy(&cap_rd1.stderr)
    );
    let cap_rd1_stderr = String::from_utf8_lossy(&cap_rd1.stderr);
    let cap_rd1_json: Value = serde_json::from_slice(&cap_rd1.stdout)?;
    assert_eq!(cap_rd1_json["mls_epoch"].as_u64(), Some(3));
    assert_eq!(
        cap_rd1_json["epoch_advance_deferred"].as_bool(),
        Some(true),
        "capped advance below tip (2 -> 3 while tip is 4) must still probe and set epoch_advance_deferred: {cap_rd1_json}"
    );
    let cap_next_since = cap_rd1_json["next_since"]
        .as_str()
        .ok_or("missing next_since on capped read")?
        .to_string();
    assert!(
        cap_rd1_json.to_string().contains("quiet-ep3-capped-msg")
            && cap_rd1_stderr.contains(&format!("--since {cap_next_since}")),
        "capped read must decrypt ep3 msg and guide --since {cap_next_since}: {cap_rd1_json}\nstderr: {cap_rd1_stderr}"
    );
    let cap_rd2 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "read",
            &chn_quiet_s,
            "--since",
            &cap_next_since,
        ],
    )
    .await?;
    assert!(
        cap_rd2.status.success(),
        "capped read 2: {}",
        String::from_utf8_lossy(&cap_rd2.stderr)
    );
    let cap_rd2_json: Value = serde_json::from_slice(&cap_rd2.stdout)?;
    assert_eq!(
        cap_rd2_json["mls_epoch"].as_u64(),
        Some(4),
        "empty --since page after capped advance must advance local epoch 3 -> 4: {cap_rd2_json}"
    );
    assert!(cap_rd2_json.get("epoch_advance_deferred").is_none());
    assert!(cap_rd2_json.get("next_since").is_none());

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[tokio::test]
async fn same_epoch_recreate_lru_pinning_and_docs_list_error_handling_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("recreate-lru-docs-list")?;
    let pass = "strong-recreate-lru-pass-111";
    let chn_raw = 952_001u64;
    let chn_s = format_typed_id(IdKind::Channel, chn_raw);

    let (alice_aid, alice_did) = (952_101u64, 952_201u64);
    let (bob_aid, bob_did) = (952_102u64, 952_202u64);
    let (carol_aid, carol_did) = (952_103u64, 952_203u64);
    let (dave_aid, dave_did) = (952_104u64, 952_204u64);

    let mut mock = MultiChannelMockState::new();
    let mut ch_state = ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid]);
    ch_state.allow_external_commit = true;
    mock.channels.insert(chn_raw, ch_state);
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice",
        alice_aid,
        alice_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let carol = init_agent_fixture(
        &tmp,
        "carol",
        carol_aid,
        carol_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let dave = init_agent_fixture(
        &tmp,
        "dave",
        dave_aid,
        dave_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    st.agents = reg_mock.agents;
                    st.tokens = reg_mock.tokens;
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    for ag in [&alice, &bob, &carol, &dave] {
        bind_agent_fixture(ag, &server_url).await?;
    }
    make_own_open_groups(&alice, &[&dave], &server_url, &cmd_tx).await?;
    for ag in [&bob, &carol, &dave] {
        let kp = run_bba(
            &ag.dir,
            &server_url,
            &ag.ks_path,
            &ag.pass_file,
            &["--json", "group", "sync-mls", "--upload-key-packages"],
        )
        .await?;
        assert!(kp.status.success());
    }

    // Bootstrap ep 0, add Bob at ep 1.
    let boot = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_s],
    )
    .await?;
    assert!(boot.status.success());
    let add_b = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(add_b.status.success());
    let join_b = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "join", &chn_s],
    )
    .await?;
    assert!(join_b.status.success());

    // 1) Same-epoch delete-and-recreate at identical `(version=1, epoch=1)`:
    //    Alice writes `recreate.md` v1 + policy pv1 at epoch 1 (cached in Alice's mls-state.enc).
    let put_orig_pol = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "doc",
            "policy-put",
            "--group",
            &chn_s,
            "--name",
            "recreate.md",
            "--body",
            "ORIGINAL POLICY V1",
        ],
    )
    .await?;
    assert!(put_orig_pol.status.success());
    let put_orig_doc = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "doc",
            "put",
            "--group",
            &chn_s,
            "--name",
            "recreate.md",
            "--policy-version",
            "1",
            "--body",
            "# Original v1\nWill be deleted and recreated.",
        ],
    )
    .await?;
    assert!(put_orig_doc.status.success());

    // Bob deletes `recreate.md` and recreates BOTH policy pv1 AND doc v1 at the SAME `(version=1, epoch=1)`!
    let del_doc = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "doc", "delete", &chn_s, "recreate.md"],
    )
    .await?;
    assert!(
        del_doc.status.success(),
        "bob delete recreate.md: {}",
        String::from_utf8_lossy(&del_doc.stderr)
    );
    let recreated_pol = "RECREATED POLICY V1 SAME EPOCH";
    let recreated_body = "# Recreated v1\nReplacement body at identical (v1, epoch 1).";
    let put_new_pol = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "doc",
            "policy-put",
            "--group",
            &chn_s,
            "--name",
            "recreate.md",
            "--body",
            recreated_pol,
        ],
    )
    .await?;
    assert!(put_new_pol.status.success());
    let put_new_doc = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "doc",
            "put",
            "--group",
            &chn_s,
            "--name",
            "recreate.md",
            "--policy-version",
            "1",
            "--body",
            recreated_body,
        ],
    )
    .await?;
    assert!(put_new_doc.status.success());

    // Carol joins via External Commit (`1 -> 2`), then Alice removes Bob (`2 -> 3`):
    // Alice MUST detect the SHA-384 digest change on `(v1, ep1)` before retiring ep1, capture Bob's
    // replacement body & policy, and re-seal BOTH into epoch 3!
    let join_c = run_bba(
        &carol.dir,
        &server_url,
        &carol.ks_path,
        &carol.pass_file,
        &["--json", "group", "join", &chn_s],
    )
    .await?;
    assert!(join_c.status.success());
    let rm_b = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(
        rm_b.status.success(),
        "remove bob after same-epoch recreate: {}",
        String::from_utf8_lossy(&rm_b.stderr)
    );
    let c_sync = run_bba(
        &carol.dir,
        &server_url,
        &carol.ks_path,
        &carol.pass_file,
        &["--json", "group", "sync-mls", &chn_s, "--skip-unread"],
    )
    .await?;
    assert!(c_sync.status.success());
    let c_get = run_bba(
        &carol.dir,
        &server_url,
        &carol.ks_path,
        &carol.pass_file,
        &[
            "--json",
            "doc",
            "get",
            "--group",
            &chn_s,
            "--name",
            "recreate.md",
        ],
    )
    .await?;
    assert!(
        c_get.status.success(),
        "carol get recreated doc: {}",
        String::from_utf8_lossy(&c_get.stderr)
    );
    let c_get_json: Value = serde_json::from_slice(&c_get.stdout)?;
    assert_eq!(c_get_json["mls_epoch"].as_u64(), Some(3));
    assert!(
        c_get_json["fenced"]
            .as_str()
            .is_some_and(|s| s.contains(recreated_body)),
        "carol must decrypt recreated v1 body (not stale original v1): {c_get_json}"
    );
    assert!(
        c_get_json["policy"]["fenced"]
            .as_str()
            .is_some_and(|s| s.contains(recreated_pol)),
        "carol must decrypt recreated pv1 policy (not stale original pv1): {c_get_json}"
    );

    // 2) Global 64-doc LRU pinning under cache pressure:
    //    Alice creates `keep-me.md` at epoch 3, then we fill Alice's global cache to 64 docs
    //    (making `keep-me.md` the OLDEST entry with 63 newer cross-channel entries). Carol creates
    //    brand-new `fresh-y.md` at epoch 3, Dave joins via External Commit (`3 -> 4`), and Alice
    //    removes Carol (`4 -> 5`): `keep-me.md` MUST NOT be evicted by capturing `fresh-y.md`, and
    //    Dave MUST decrypt BOTH `keep-me.md` and `fresh-y.md` at epoch 5!
    let keep_body = "# Keep Me\nPinned active-channel document must survive 64-doc LRU pressure.";
    let fresh_body = "# Fresh Y\nNewly discovered doc at outgoing epoch 3.";
    let put_keep = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "doc",
            "put",
            "--group",
            &chn_s,
            "--name",
            "keep-me.md",
            "--body",
            keep_body,
        ],
    )
    .await?;
    assert!(put_keep.status.success());
    {
        let alice_ks = load_keystore(&alice.ks_path, pass.as_bytes())?;
        let alice_signer = alice_ks.device_signer()?;
        let alice_mls_path = resolve_mls_state_path(None, &alice.ks_path);
        let lock = acquire_mls_state_lock(&alice_mls_path)?;
        let mut alice_st = load_or_init_mls_state(
            &alice_mls_path,
            pass.as_bytes(),
            &alice.aid_str,
            &format_typed_id(IdKind::Device, alice_did),
            &server_url,
            &alice_signer,
            1_770_000_000_000,
            &lock,
        )?
        .state;
        // Age `keep-me.md` to timestamp 1 and insert 62 newer unrelated cross-channel docs so the
        // global cache sits right at 64 docs (`recreate.md` + `keep-me.md` + 62 dummy docs).
        if let Some(list) = alice_st
            .living_doc_snapshots
            .get_mut(&format!("{chn_s}/keep-me.md"))
        {
            for snap in list.iter_mut() {
                snap.saved_at_ms = 1;
            }
        }
        for i in 0..62u64 {
            let other_chn = format_typed_id(IdKind::Channel, 959_000 + i);
            let dummy_dig = living_doc_envelope_sha384(&[i as u8; 12], b"dummy");
            alice_st.record_doc_snapshot(
                &other_chn,
                &format!("other-{i}.md"),
                1,
                1,
                format!("dummy doc {i}"),
                9_999_999_000_000 + i,
                Some(dummy_dig),
            );
        }
        assert_eq!(alice_st.living_doc_snapshots.len(), 64);
        save_mls_state_locked(&alice_mls_path, pass.as_bytes(), &mut alice_st, &lock)?;
    }
    let put_fresh = run_bba(
        &carol.dir,
        &server_url,
        &carol.ks_path,
        &carol.pass_file,
        &[
            "--json",
            "doc",
            "put",
            "--group",
            &chn_s,
            "--name",
            "fresh-y.md",
            "--body",
            fresh_body,
        ],
    )
    .await?;
    assert!(put_fresh.status.success());
    let join_d = run_bba(
        &dave.dir,
        &server_url,
        &dave.ks_path,
        &dave.pass_file,
        &["--json", "group", "join", &chn_s],
    )
    .await?;
    assert!(join_d.status.success());
    let rm_c = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_s,
            "--agent",
            &carol.aid_str,
        ],
    )
    .await?;
    assert!(
        rm_c.status.success(),
        "remove carol under 64-doc pressure: {}",
        String::from_utf8_lossy(&rm_c.stderr)
    );
    let d_sync = run_bba(
        &dave.dir,
        &server_url,
        &dave.ks_path,
        &dave.pass_file,
        &["--json", "group", "sync-mls", &chn_s, "--skip-unread"],
    )
    .await?;
    assert!(d_sync.status.success());
    for (name, expected_body) in [("keep-me.md", keep_body), ("fresh-y.md", fresh_body)] {
        let got = run_bba(
            &dave.dir,
            &server_url,
            &dave.ks_path,
            &dave.pass_file,
            &["--json", "doc", "get", "--group", &chn_s, "--name", name],
        )
        .await?;
        assert!(
            got.status.success(),
            "dave get {name}: {}",
            String::from_utf8_lossy(&got.stderr)
        );
        let v: Value = serde_json::from_slice(&got.stdout)?;
        assert_eq!(v["mls_epoch"].as_u64(), Some(5));
        assert!(
            v["fenced"]
                .as_str()
                .is_some_and(|s| s.contains(expected_body)),
            "dave must decrypt {name} at epoch 5 after 64-doc cache pressure: {v}"
        );
    }

    // 2b) Under H-11, a mixed-case Crockford group ID CLI arg on `hgy doc get` MUST be refused
    //     locally (exit 2, `INVALID_ID_PREFIX`, ZERO External Commit POSTs), while the canonical
    //     lowercase group ID finds local MLS state and decrypts directly with ZERO External Commit POSTs.
    {
        let mixed_chn_s = format!(
            "grp_{}",
            chn_s
                .strip_prefix("grp_")
                .ok_or("canonical group prefix")?
                .to_ascii_uppercase()
        );
        assert_ne!(mixed_chn_s, chn_s);
        let ext_before: u64 = {
            let (itx, irx) = oneshot::channel();
            cmd_tx
                .send(ServerCmd::Inspect {
                    f: Box::new(move |st| {
                        json!({"external_commit_hits": st.channels[&chn_raw].external_commit_hits})
                    }),
                    reply: itx,
                })
                .await?;
            irx.await?["external_commit_hits"]
                .as_u64()
                .ok_or("missing external_commit_hits")?
        };
        let mixed_get = run_bba(
            &dave.dir,
            &server_url,
            &dave.ks_path,
            &dave.pass_file,
            &[
                "--json",
                "doc",
                "get",
                "--group",
                &mixed_chn_s,
                "--name",
                "keep-me.md",
            ],
        )
        .await?;
        assert_eq!(
            mixed_get.status.code(),
            Some(2),
            "mixed-case doc get CLI arg must be refused by H-11: {}",
            String::from_utf8_lossy(&mixed_get.stderr)
        );
        assert!(
            String::from_utf8_lossy(&mixed_get.stderr).contains("INVALID_ID_PREFIX"),
            "expected INVALID_ID_PREFIX on mixed-case doc get: {}",
            String::from_utf8_lossy(&mixed_get.stderr)
        );
        let canon_get = run_bba(
            &dave.dir,
            &server_url,
            &dave.ks_path,
            &dave.pass_file,
            &[
                "--json",
                "doc",
                "get",
                "--group",
                &chn_s,
                "--name",
                "keep-me.md",
            ],
        )
        .await?;
        assert!(
            canon_get.status.success(),
            "canonical doc get with current local state must succeed: {}",
            String::from_utf8_lossy(&canon_get.stderr)
        );
        let canon_v: Value = serde_json::from_slice(&canon_get.stdout)?;
        assert_eq!(canon_v["mls_epoch"].as_u64(), Some(5));
        assert!(
            canon_v["fenced"]
                .as_str()
                .is_some_and(|s| s.contains(keep_body)),
            "canonical doc get must decrypt keep-me.md at epoch 5: {canon_v}"
        );
        let ext_after: u64 = {
            let (itx, irx) = oneshot::channel();
            cmd_tx
                .send(ServerCmd::Inspect {
                    f: Box::new(move |st| {
                        json!({"external_commit_hits": st.channels[&chn_raw].external_commit_hits})
                    }),
                    reply: itx,
                })
                .await?;
            irx.await?["external_commit_hits"]
                .as_u64()
                .ok_or("missing external_commit_hits")?
        };
        assert_eq!(
            ext_after, ext_before,
            "doc get with current local MLS state must send ZERO External Commit POSTs"
        );
    }

    // 3) `GET /v1/groups/{id}/docs` error classification:
    //    `404` (any message) and `402 PAYMENT_REQUIRED` skip pre-advance capture cleanly WITHOUT
    //    evicting Alice's cached snapshots, emitting legacy route-missing warnings, or blocking
    //    commit catch-up.
    let add_b_again = run_bba(
        &dave.dir,
        &server_url,
        &dave.ks_path,
        &dave.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(add_b_again.status.success());
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_raw) {
                        ch.inject_doc_list_route_missing_404_once = true;
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let sync_fallback = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_s, "--skip-unread"],
    )
    .await?;
    assert!(
        sync_fallback.status.success(),
        "404 during doc capture must skip cleanly: {}",
        String::from_utf8_lossy(&sync_fallback.stderr)
    );
    let sync_fallback_err = String::from_utf8_lossy(&sync_fallback.stderr);
    assert!(
        !sync_fallback_err.contains("server does not expose GET /v1/groups/"),
        "retired route-missing fallback warning should no longer be emitted: {sync_fallback_err}"
    );

    for (label, inject_cnf, inject_402) in [
        ("channel-not-found-404", true, false),
        ("payment-required-402", false, true),
    ] {
        let target_agent = if inject_cnf {
            &carol.aid_str
        } else {
            &bob.aid_str
        };
        let advance = if inject_cnf {
            run_bba(
                &dave.dir,
                &server_url,
                &dave.ks_path,
                &dave.pass_file,
                &[
                    "--json",
                    "group",
                    "add-member",
                    &chn_s,
                    "--agent",
                    target_agent,
                ],
            )
            .await?
        } else {
            run_bba(
                &dave.dir,
                &server_url,
                &dave.ks_path,
                &dave.pass_file,
                &[
                    "--json",
                    "group",
                    "remove-member",
                    "--group",
                    &chn_s,
                    "--agent",
                    target_agent,
                ],
            )
            .await?
        };
        assert!(
            advance.status.success(),
            "advance for {label}: {}",
            String::from_utf8_lossy(&advance.stderr)
        );
        {
            let (dtx, drx) = oneshot::channel();
            cmd_tx
                .send(ServerCmd::Mutate {
                    f: Box::new(move |st| {
                        if let Some(ch) = st.channels.get_mut(&chn_raw) {
                            ch.inject_doc_list_channel_not_found_404_once = inject_cnf;
                            ch.inject_doc_list_402_once = inject_402;
                        }
                    }),
                    done: dtx,
                })
                .await?;
            drx.await?;
        }
        let sync_skip = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_s, "--skip-unread"],
        )
        .await?;
        let sync_skip_err = String::from_utf8_lossy(&sync_skip.stderr);
        assert!(
            sync_skip.status.success(),
            "{label} must skip doc capture cleanly without blocking catch-up: {sync_skip_err}"
        );
        assert!(
            sync_skip_err.contains("local cached docs preserved"),
            "{label} must report local cached docs preserved on stderr: {sync_skip_err}"
        );
        // Verify Alice's local cached snapshot for `keep-me.md` was NOT evicted!
        let alice_ks = load_keystore(&alice.ks_path, pass.as_bytes())?;
        let alice_signer = alice_ks.device_signer()?;
        let alice_st = load_mls_state_for_test(
            &resolve_mls_state_path(None, &alice.ks_path),
            pass.as_bytes(),
            &alice.aid_str,
            &format_typed_id(IdKind::Device, alice_did),
            &server_url,
            &alice_signer,
            1_770_000_000_000,
        )?
        .state;
        assert!(
            alice_st
                .cached_doc_names_for_channel(&chn_s)
                .contains(&"keep-me.md".to_string()),
            "{label} must never evict cached snapshots for keep-me.md"
        );
    }

    // 3b) Multi-commit catch-up reuses ONE `GET /v1/groups/{id}/docs` call across all commits
    //     in a commit page (avoiding hitting the 60/min rate limit on multi-epoch catch-ups) while
    //     still capturing an unread doc authored on an intermediate epoch!
    //     Dave advances 5 epochs (add bob -> remove bob -> remove carol -> bob rejoins via
    //     External Commit & writes `inter-ep.md` -> carol rejoins via External Commit without
    //     re-sealing `inter-ep.md`, leaving `inter-ep.md` at the intermediate retiring epoch!)
    //     while Alice stays behind; Alice's single `sync-mls --skip-unread` MUST make at most 2
    //     `GET /docs` calls total (1 for all 5 commits + 1 for post-sync `retry_pending_living_doc_rewraps`,
    //     NEVER 5+1=6!) AND capture `inter-ep.md`!
    let add_b_mc = run_bba(
        &dave.dir,
        &server_url,
        &dave.ks_path,
        &dave.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(add_b_mc.status.success());
    let rm_b_mc = run_bba(
        &dave.dir,
        &server_url,
        &dave.ks_path,
        &dave.pass_file,
        &[
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(rm_b_mc.status.success());
    let rm_c_mc = run_bba(
        &dave.dir,
        &server_url,
        &dave.ks_path,
        &dave.pass_file,
        &[
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_s,
            "--agent",
            &carol.aid_str,
        ],
    )
    .await?;
    assert!(rm_c_mc.status.success());
    let join_b_mc = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "join", &chn_s],
    )
    .await?;
    assert!(join_b_mc.status.success());
    let inter_body = "# Intermediate Epoch Doc\nAuthored on an intermediate epoch inside a 5-commit catch-up page.";
    let put_inter = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "doc",
            "put",
            "--group",
            &chn_s,
            "--name",
            "inter-ep.md",
            "--body",
            inter_body,
        ],
    )
    .await?;
    assert!(put_inter.status.success());
    let join_c_mc = run_bba(
        &carol.dir,
        &server_url,
        &carol.ks_path,
        &carol.pass_file,
        &["--json", "group", "sync-mls", &chn_s, "--skip-unread"],
    )
    .await?;
    assert!(
        join_c_mc.status.success(),
        "carol external-commit rejoin: {}",
        String::from_utf8_lossy(&join_c_mc.stderr)
    );
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_raw) {
                        ch.doc_list_get_hits = 0;
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let sync_5_commits = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_s, "--skip-unread"],
    )
    .await?;
    assert!(
        sync_5_commits.status.success(),
        "alice 5-commit catch-up: {}",
        String::from_utf8_lossy(&sync_5_commits.stderr)
    );
    let sync_5_json: Value = serde_json::from_slice(&sync_5_commits.stdout)?;
    assert_eq!(sync_5_json["merged_commits"].as_u64(), Some(5));
    {
        let (itx, irx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Inspect {
                f: Box::new(
                    move |st| json!({"doc_list_hits": st.channels[&chn_raw].doc_list_get_hits}),
                ),
                reply: itx,
            })
            .await?;
        let hits = irx.await?["doc_list_hits"].as_u64().unwrap_or(99);
        assert!(
            hits <= 2,
            "4-commit catch-up page must reuse ONE GET /docs across commits (plus at most 1 post-sync rewrap check), got {hits}"
        );
    }
    {
        let alice_ks = load_keystore(&alice.ks_path, pass.as_bytes())?;
        let alice_signer = alice_ks.device_signer()?;
        let alice_st = load_mls_state_for_test(
            &resolve_mls_state_path(None, &alice.ks_path),
            pass.as_bytes(),
            &alice.aid_str,
            &format_typed_id(IdKind::Device, alice_did),
            &server_url,
            &alice_signer,
            1_770_000_000_000,
        )?
        .state;
        assert!(
            alice_st
                .cached_doc_names_for_channel(&chn_s)
                .contains(&"inter-ep.md".to_string()),
            "reused page GET /docs must still capture intermediate-epoch doc inter-ep.md"
        );
    }

    // 4) Proxy HTML 404 on `GET /v1/state/mutes` MUST fail non-zero rather than silently resetting
    //    personal mutes state to an empty default!
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(|st| {
                    st.inject_mutes_html_404_once = true;
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let mutes_html_404 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "mute", "ls"],
    )
    .await?;
    assert!(
        !mutes_html_404.status.success(),
        "proxy HTML 404 on /v1/state/mutes must fail non-zero instead of defaulting to empty state: {}",
        String::from_utf8_lossy(&mutes_html_404.stdout)
    );

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[tokio::test]
async fn hook_circuit_breaker_live_cached_non_hang_and_evict_pending_skipped_docs_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("breaker-nonhang-evict")?;
    let pass = "strong-breaker-evict-pass-222";
    let chn_nonhang = 953_001u64;
    let chn_breaker = 953_002u64;
    let chn_stream = 953_003u64;
    let chn_nonhang_s = format_typed_id(IdKind::Channel, chn_nonhang);
    let chn_breaker_s = format_typed_id(IdKind::Channel, chn_breaker);
    let chn_stream_s = format_typed_id(IdKind::Channel, chn_stream);

    let (alice_aid, alice_did) = (953_101u64, 953_201u64);
    let (bob_aid, bob_did) = (953_102u64, 953_202u64);
    let (carol_aid, carol_did) = (953_103u64, 953_203u64);
    let (dave_aid, dave_did) = (953_104u64, 953_204u64);

    let mut mock = MultiChannelMockState::new();
    for c in [chn_nonhang, chn_breaker, chn_stream] {
        mock.channels.insert(
            c,
            ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid, carol_aid, dave_aid]),
        );
    }
    mock.streams_by_owner.insert(
        alice_aid,
        ToFollowersStreamDto {
            owner_agent_id: format_typed_id(IdKind::Agent, alice_aid),
            group_id: chn_stream_s.clone(),
            admission_policy: ToFollowersAdmissionPolicy::Open,
            members_can_reply: false,
            pay_config: None,
            auto_delete_ttl_ms: None,
            active_device_leaves: 3,
            mls_epoch: 1,
            version: 1,
            is_member: true,
            pending_eviction: false,
            statements_b64: None,
            waiting_statements_b64: None,
        },
    );
    mock.pending_evictions_by_owner.insert(
        alice_aid,
        vec![PendingStreamEvictionDto {
            agent_id: format_typed_id(IdKind::Agent, bob_aid),
            reason: ToFollowersEvictionReason::RemoveFollower,
            marked_at_ms: 1_770_000_000_000,
        }],
    );
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice",
        alice_aid,
        alice_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let carol = init_agent_fixture(
        &tmp,
        "carol",
        carol_aid,
        carol_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let dave = init_agent_fixture(
        &tmp,
        "dave",
        dave_aid,
        dave_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    st.agents = reg_mock.agents;
                    st.tokens = reg_mock.tokens;
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    for ag in [&alice, &bob, &carol, &dave] {
        bind_agent_fixture(ag, &server_url).await?;
    }
    for ag in [&bob, &carol, &dave] {
        let kp = run_bba(
            &ag.dir,
            &server_url,
            &ag.ks_path,
            &ag.pass_file,
            &["--json", "group", "sync-mls", "--upload-key-packages"],
        )
        .await?;
        assert!(kp.status.success());
    }

    // Bootstrap all 3 channels and add members at epoch 1.
    for ch in [&chn_nonhang_s, &chn_breaker_s, &chn_stream_s] {
        let b = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", ch],
        )
        .await?;
        assert!(b.status.success());
    }
    let add_nh = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_nonhang_s,
            "--agent",
            &bob.aid_str,
            "--agent",
            &carol.aid_str,
        ],
    )
    .await?;
    assert!(add_nh.status.success());
    let add_br = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_breaker_s,
            "--agent",
            &bob.aid_str,
            "--agent",
            &carol.aid_str,
            "--agent",
            &dave.aid_str,
        ],
    )
    .await?;
    assert!(add_br.status.success());
    let add_st = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_stream_s,
            "--agent",
            &bob.aid_str,
            "--agent",
            &carol.aid_str,
        ],
    )
    .await?;
    assert!(add_st.status.success());

    // 1) Non-hang content-induced `truncated-exit1` (>64 KiB stdout + exit 1) on 4 docs MUST NOT
    //    trip the hang circuit breaker: the 5th clean doc (`z-clean.md`) MUST still re-seal AND
    //    stderr MUST explicitly report the 64 KiB truncation branch!
    for i in 1..=4 {
        let put = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "doc",
                "put",
                "--group",
                &chn_nonhang_s,
                "--name",
                &format!("a-trunc-{i}.md"),
                "--body",
                &format!("TRIGGER_TRUNC_EXIT1 doc {i}"),
            ],
        )
        .await?;
        assert!(put.status.success());
    }
    let put_clean = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "doc",
            "put",
            "--group",
            &chn_nonhang_s,
            "--name",
            "z-clean.md",
            "--body",
            "# Clean Doc\nMust still re-seal after 4 non-hang truncated docs.",
        ],
    )
    .await?;
    assert!(put_clean.status.success());
    let trunc_pd_script = tmp.join("trunc_exit1_pd.sh");
    write_mode(
        &trunc_pd_script,
        b"#!/bin/sh\ntrap '' PIPE\ninput=$(cat)\ncase \"$input\" in\n  *TRIGGER_TRUNC_EXIT1*)\n    dd if=/dev/zero bs=1024 count=65 2>/dev/null | tr '\\0' ' '\n    exit 1\n    ;;\nesac\necho '{\"quarantine\":false}'\n",
        0o700,
    )?;
    let trunc_hooks = tmp.join("trunc_hooks.toml");
    write_mode(
        &trunc_hooks,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            trunc_pd_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let trunc_hooks_s = trunc_hooks.to_string_lossy().to_string();
    let rm_nh = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--hooks-config",
            &trunc_hooks_s,
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_nonhang_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    let rm_nh_stderr = String::from_utf8_lossy(&rm_nh.stderr);
    assert!(
        rm_nh.status.success(),
        "remove with truncated-exit1 docs must exit 0: {rm_nh_stderr}"
    );
    assert!(
        rm_nh_stderr.contains("exceeded 64 KiB cap"),
        "truncated-exit1 must hit 64 KiB truncation branch in stderr (not exit-1 branch): {rm_nh_stderr}"
    );
    let rm_nh_json: Value = serde_json::from_slice(&rm_nh.stdout)?;
    assert_eq!(rm_nh_json["rewrapped_docs"], json!(["z-clean.md"]));

    // 2) Hung `[post_decrypt]` circuit breaker opens at EXACTLY 3 hangs on BOTH the live path
    //    (removal #1 over 5 live epoch-1 docs) AND the cached path (removal #2 over the same 5
    //    cached older-epoch docs)!
    for i in 1..=5 {
        let put = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "doc",
                "put",
                "--group",
                &chn_breaker_s,
                "--name",
                &format!("doc-{i}.md"),
                "--body",
                &format!("# Doc {i}\nBody {i}"),
            ],
        )
        .await?;
        assert!(put.status.success());
    }
    let live_count_file = tmp.join("hang_count_live.log");
    let hang_live_script = tmp.join("hang_live_pd.sh");
    write_mode(
        &hang_live_script,
        format!(
            "#!/bin/sh\ncat >/dev/null\necho hit >> '{}'\nsleep 2\n",
            live_count_file.display()
        )
        .as_bytes(),
        0o700,
    )?;
    let hang_live_hooks = tmp.join("hang_live_hooks.toml");
    write_mode(
        &hang_live_hooks,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = {HOOK_TIMEOUT_MS}\n",
            hang_live_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let hang_live_hooks_s = hang_live_hooks.to_string_lossy().to_string();
    let rm_live = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--hooks-config",
            &hang_live_hooks_s,
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_breaker_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(
        rm_live.status.success(),
        "live breaker remove must exit 0: {}",
        String::from_utf8_lossy(&rm_live.stderr)
    );
    let live_hits = fs::read_to_string(&live_count_file)?.lines().count();
    assert_eq!(
        live_hits, 3,
        "live [post_decrypt] circuit breaker must open after exactly 3 hangs (not spawn all 5)"
    );

    // Removal #2 (`2 -> 3`): all 5 docs are now cached at epoch 1 (< cur epoch 2).
    let cached_count_file = tmp.join("hang_count_cached.log");
    let hang_cached_script = tmp.join("hang_cached_pd.sh");
    write_mode(
        &hang_cached_script,
        format!(
            "#!/bin/sh\ncat >/dev/null\necho hit >> '{}'\nsleep 2\n",
            cached_count_file.display()
        )
        .as_bytes(),
        0o700,
    )?;
    let hang_cached_hooks = tmp.join("hang_cached_hooks.toml");
    write_mode(
        &hang_cached_hooks,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = {HOOK_TIMEOUT_MS}\n",
            hang_cached_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let hang_cached_hooks_s = hang_cached_hooks.to_string_lossy().to_string();
    let rm_cached = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--hooks-config",
            &hang_cached_hooks_s,
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_breaker_s,
            "--agent",
            &carol.aid_str,
        ],
    )
    .await?;
    assert!(
        rm_cached.status.success(),
        "cached breaker remove must exit 0: {}",
        String::from_utf8_lossy(&rm_cached.stderr)
    );
    let cached_hits = fs::read_to_string(&cached_count_file)?.lines().count();
    assert_eq!(
        cached_hits, 3,
        "cached [post_decrypt] circuit breaker must ALSO open after exactly 3 hangs (not spawn all 5)"
    );

    // 3) `hgy --json social stream evict-pending` surfaces disjoint `rewrapped_docs` and
    //    `skipped_docs` (including `"<doc>/policy"` when only policy was skipped while head was
    //    re-wrapped)!
    let put_st_pol = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "doc",
            "policy-put",
            "--group",
            &chn_stream_s,
            "--name",
            "stream-doc.md",
            "--body",
            "QUARANTINE_THIS_POLICY",
        ],
    )
    .await?;
    assert!(put_st_pol.status.success());
    let put_st_doc = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "doc",
            "put",
            "--group",
            &chn_stream_s,
            "--name",
            "stream-doc.md",
            "--policy-version",
            "1",
            "--body",
            "# Clean Stream Doc\nHead re-seals cleanly.",
        ],
    )
    .await?;
    assert!(put_st_doc.status.success());
    let put_st_poison = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "doc",
            "put",
            "--group",
            &chn_stream_s,
            "--name",
            "poison-stream.md",
            "--body",
            "QUARANTINE_THIS_HEAD",
        ],
    )
    .await?;
    assert!(put_st_poison.status.success());
    let evict_pd_script = tmp.join("evict_pd.sh");
    write_mode(
        &evict_pd_script,
        b"#!/bin/sh\ninput=$(cat)\ncase \"$input\" in\n  *QUARANTINE_THIS_*)\n    echo '{\"quarantine\":true}'\n    exit 0\n    ;;\nesac\necho '{\"quarantine\":false}'\n",
        0o700,
    )?;
    let evict_hooks = tmp.join("evict_hooks.toml");
    write_mode(
        &evict_hooks,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            evict_pd_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let evict_hooks_s = evict_hooks.to_string_lossy().to_string();
    let evict = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--hooks-config",
            &evict_hooks_s,
            "--json",
            "social",
            "stream",
            "evict-pending",
        ],
    )
    .await?;
    assert!(
        evict.status.success(),
        "evict-pending must exit 0: {}",
        String::from_utf8_lossy(&evict.stderr)
    );
    let evict_json: Value = serde_json::from_slice(&evict.stdout)?;
    assert_eq!(
        evict_json["rewrapped_docs"],
        json!(["stream-doc.md"]),
        "evict-pending must report clean head re-wrapped: {evict_json}"
    );
    assert_eq!(
        evict_json["skipped_docs"],
        json!(["poison-stream.md", "stream-doc.md/policy"]),
        "evict-pending must report disjoint skipped_docs including <doc>/policy: {evict_json}"
    );

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[tokio::test]
async fn scheduled_dm_large_page_retention_and_bare_sync_welcome_503_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("sched-dm-cap-bare-503")?;
    let pass = "strong-sched-bare-pass-333";
    let dm_raw = 954_001u64;
    let chn_dm = 954_002u64;
    let chn_w503 = 954_003u64;
    let dm_s = format_typed_id(IdKind::Dm, dm_raw);
    let chn_dm_s = format_typed_id(IdKind::Channel, chn_dm);
    let chn_w503_s = format_typed_id(IdKind::Channel, chn_w503);

    let (alice_aid, alice_did1, alice_did2) = (954_101u64, 954_201u64, 954_202u64);
    let (bob_aid, bob_did) = (954_102u64, 954_203u64);

    let mut mock = MultiChannelMockState::new();
    let mut ch_dm_st = ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid]);
    ch_dm_st.allow_external_commit = true;
    mock.channels.insert(chn_dm, ch_dm_st);
    let mut ch_w503_st = ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid]);
    ch_w503_st.allow_external_commit = true;
    mock.channels.insert(chn_w503, ch_w503_st);
    mock.dms.push(DmViewDto {
        dm_id: dm_s.clone(),
        initiator_agent_id: format_typed_id(IdKind::Agent, alice_aid),
        recipient_agent_id: format_typed_id(IdKind::Agent, bob_aid),
        status: DmStatus::Active,
        group_id: Some(chn_dm_s.clone()),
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
        created_at_ms: 1_770_000_000_000,
        updated_at_ms: 1_770_000_000_000,
        expires_at_ms: 4_102_444_800_000,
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
    });
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice-d1",
        alice_aid,
        alice_did1,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;

    let alice2_dir = tmp.join("alice-d2");
    fs::create_dir_all(&alice2_dir)?;
    let alice2_ks = alice2_dir.join("keystore.json");
    let alice2_pass = alice2_dir.join("pass.txt");
    write_mode(&alice2_pass, pass.as_bytes(), 0o600)?;
    let init_a2 = run_bba(
        &alice2_dir,
        &server_url,
        &alice2_ks,
        &alice2_pass,
        &["init"],
    )
    .await?;
    assert!(init_a2.status.success());
    let ks_a2 = load_keystore(&alice2_ks, pass.as_bytes())?;
    let a2_pk = ks_a2.device.signing_identity()?.public_key_bytes().to_vec();
    let a2_pk_b64 = b64_encode(&a2_pk);
    let a2_tok = format!("tok-alice-d2-{alice_aid}-{alice_did2}");
    reg_mock
        .tokens
        .insert(a2_tok.clone(), (alice_aid, alice_did2));
    reg_mock
        .agents
        .get_mut(&alice_aid)
        .ok_or("missing alice rec")?
        .extra_devices
        .insert(alice_did2, (a2_pk, a2_pk_b64, a2_tok));
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    st.agents = reg_mock.agents;
                    st.tokens = reg_mock.tokens;
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    bind_agent_fixture(&alice, &server_url).await?;
    bind_agent_fixture(&bob, &server_url).await?;
    crate::common::certified_keystore::stage_for_bind_by(
        &load_keystore(&alice.ks_path, pass.as_bytes())?.root_identity()?,
        &alice2_ks,
        &alice2_pass,
        &alice.aid_str,
        &server_url,
    )?;
    let bind_a2 = run_bba(
        &alice2_dir,
        &server_url,
        &alice2_ks,
        &alice2_pass,
        &[
            "device",
            "bind",
            "--agent",
            &alice.aid_str,
            "--device",
            &format_typed_id(IdKind::Device, alice_did2),
        ],
    )
    .await?;
    assert!(bind_a2.status.success());
    certify_second_device(&alice2_ks, &alice)?;

    let kp_bob = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "sync-mls", "--upload-key-packages"],
    )
    .await?;
    assert!(kp_bob.status.success());

    // 1) Large page with 1 burned zero-delay scheduled DM at ep 1 + 65 ordinary messages at ep 2:
    let boot_dm = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_dm_s],
    )
    .await?;
    assert!(boot_dm.status.success());
    let add_b_dm = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_dm_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(add_b_dm.status.success());
    let join_b_dm = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "join", &chn_dm_s],
    )
    .await?;
    assert!(join_b_dm.status.success());

    let sched_plain = "irreplaceable-burned-scheduled-dm-survives-65-ordinary-msgs";
    let sched_now_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
    {
        let alice_ks = load_keystore(&alice.ks_path, pass.as_bytes())?;
        let alice_signer = alice_ks.device_signer()?;
        let mut alice_loaded = load_mls_state_for_test(
            &resolve_mls_state_path(None, &alice.ks_path),
            pass.as_bytes(),
            &alice.aid_str,
            &format_typed_id(IdKind::Device, alice_did1),
            &server_url,
            &alice_signer,
            sched_now_ms,
        )?;
        let grp = alice_loaded
            .load_channel_group(&chn_dm_s)?
            .ok_or("missing alice group")?;
        let alice_mls = &alice_loaded.client;
        let deliver_at_ms = sched_now_ms;
        let signed_at_ms = sched_now_ms.saturating_sub(4_000);
        let nonce = [0x6Bu8; 16];
        let payload_json = serde_json::to_string(&bba_proto::MlsAppPayloadV2::Message {
            body: sched_plain.to_string(),
            reply_to: None,
            quote: None,
        })?;
        let ct = alice_mls.seal_scheduled_dm_bytes(
            &grp,
            ScheduledDmCryptoContext {
                channel_id: chn_dm,
                dm_id: dm_raw,
                sender_agent_id: alice_aid,
                deliver_at_ms,
            },
            alice_did1,
            &alice_signer,
            payload_json.as_bytes(),
        )?;
        let sent = signed_by(
            &alice_signer,
            ScheduleDmMessageRequestDto {
                mls_epoch: 1,
                ciphertext_b64: b64_encode(&ct),
                expires_in_ms: Some(86_400_000),
                delete_after_read_ms: Some(0),
                deliver_at_ms,
                signed_at_ms,
                client_nonce_b64: b64_encode(&nonce),
                ..Default::default()
            },
            &ScheduleDmContext {
                agent_id: alice_aid,
                dm_id: dm_raw,
            },
        )?;
        let sched_msg = EncryptedGroupMessageViewDto {
            msg_id: format_typed_id(IdKind::Event, 960_001),
            mls_epoch: 1,
            sender_agent_id: alice.aid_str.clone(),
            silent: false,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: sent.ciphertext_b64,
            author_signature_b64: sent.signature_b64,
            created_at_ms: deliver_at_ms,
            expires_at_ms: deliver_at_ms + 86_400_000,
            expires_in_ms: Some(86_400_000),
            delete_after_read_ms: Some(0),
            protocol_version: Some(2),
            signed_at_ms: Some(signed_at_ms),
            client_nonce_b64: Some(sent.client_nonce_b64),
            topic: None,
            signing_domain: Some("bba-dm-schedule-v2".into()),
            scheduled_id: Some(format_typed_id(IdKind::Event, 960_000)),
            deliver_at_ms: Some(deliver_at_ms),
        };
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_dm) {
                        ch.messages.push(sched_msg);
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    // Alice's 2nd device joins via External Commit (`1 -> 2`) and posts 65 ordinary ep-2 messages.
    let a2_join = run_bba(
        &alice2_dir,
        &server_url,
        &alice2_ks,
        &alice2_pass,
        &["--json", "group", "join", &chn_dm_s],
    )
    .await?;
    assert!(a2_join.status.success());
    {
        let now_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
        let a2_ks = load_keystore(&alice2_ks, pass.as_bytes())?;
        let a2_signer = a2_ks.device_signer()?;
        let mut a2_loaded = load_mls_state_for_test(
            &resolve_mls_state_path(None, &alice2_ks),
            pass.as_bytes(),
            &alice.aid_str,
            &format_typed_id(IdKind::Device, alice_did2),
            &server_url,
            &a2_signer,
            now_ms,
        )?;
        let mut grp = a2_loaded
            .load_channel_group(&chn_dm_s)?
            .ok_or("missing a2 group")?;
        let a2_mls = &a2_loaded.client;
        let mut ep2_msgs = Vec::with_capacity(260);
        for i in 0..260u64 {
            let body_json = serde_json::to_string(&bba_proto::MlsAppPayloadV2::Message {
                body: format!("ordinary-ep2-msg-{i}"),
                reply_to: None,
                quote: None,
            })?;
            let ct = a2_mls.encrypt_application_bytes(&mut grp, body_json.as_bytes())?;
            let ts = now_ms + i;
            let mut nonce = [0u8; 16];
            nonce[..8].copy_from_slice(&i.to_be_bytes());
            ep2_msgs.push(stored_message(
                &a2_signer,
                chn_dm,
                format_typed_id(IdKind::Event, 960_100 + i),
                &alice.aid_str,
                SendEncryptedGroupMsgDto {
                    mls_epoch: 2,
                    ciphertext_b64: b64_encode(&ct),
                    expires_in_ms: Some(86_400_000),
                    signed_at_ms: Some(ts),
                    client_nonce_b64: Some(b64_encode(&nonce)),
                    ..Default::default()
                },
            )?);
        }
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_dm) {
                        ch.messages.extend(ep2_msgs);
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }

    // Bob runs `channel read --limit 200`, then reads a second page pushing > 256 ordinary
    // epoch-2 rows past the per-channel cap (`MAX_PENDING_UNDECRYPTED_PER_CHANNEL = 256`).
    let rd1 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_dm_s, "--limit", "200"],
    )
    .await?;
    assert!(
        rd1.status.success(),
        "bob channel read 1: {}",
        String::from_utf8_lossy(&rd1.stderr)
    );
    let rd1_json: Value = serde_json::from_slice(&rd1.stdout)?;
    assert_eq!(rd1_json["mls_epoch"].as_u64(), Some(1));
    assert_eq!(rd1_json["epoch_advance_deferred"].as_bool(), Some(true));
    let rd1_str = rd1_json.to_string();
    assert!(
        rd1_str.contains("deferred_scheduled_dm_epoch_advance")
            && !rd1_str.contains("\"decrypt_error\":\"decryption_failed\""),
        "held-back ep2 rows must report distinct deferred_scheduled_dm_epoch_advance error: {rd1_str}"
    );
    {
        let (itx, irx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Inspect {
                f: Box::new(
                    move |st| json!({"limit": st.channels[&chn_dm].last_messages_get_limit}),
                ),
                reply: itx,
            })
            .await?;
        let sent_limit = irx.await?["limit"].as_u64().unwrap_or(999);
        assert!(
            sent_limit <= 200,
            "consuming GET /messages limit must stay bounded by pending_undecrypted capacity (<= 200), got {sent_limit}"
        );
    }
    let page1_next_since = rd1_json["next_since"]
        .as_str()
        .ok_or("missing next_since")?
        .to_string();
    let rd2 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "read",
            &chn_dm_s,
            "--since",
            &page1_next_since,
            "--limit",
            "200",
        ],
    )
    .await?;
    assert!(
        rd2.status.success(),
        "bob channel read 2: {}",
        String::from_utf8_lossy(&rd2.stderr)
    );

    // Even after 260 refetchable epoch-2 rows flooded `pending_undecrypted` past its 256-slot cap,
    // `hgy dm read <dm_id>` MUST still recover and decrypt the burned zero-delay scheduled DM!
    let dm_rd = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "dm", "read", &dm_s],
    )
    .await?;
    assert!(
        dm_rd.status.success(),
        "bob dm read after 260-msg flood: {}",
        String::from_utf8_lossy(&dm_rd.stderr)
    );
    let dm_rd_json: Value = serde_json::from_slice(&dm_rd.stdout)?;
    assert_eq!(dm_rd_json["mls_epoch"].as_u64(), Some(2));
    assert!(
        dm_rd_json.to_string().contains(sched_plain),
        "burned zero-delay scheduled DM must survive 260 refetchable epoch-2 messages: {dm_rd_json}"
    );

    // 2) Bare `sync-mls` with an INACTIVE known channel + pending Welcome hitting `503`:
    //    MUST NOT issue External Commit (`external_commit_hits == 0`) AND MUST exit non-zero with
    //    `chn_w503` in `failed_groups`. Then once `503` clears, `hgy group read` on the already-
    //    joined inactive channel MUST adopt the pending re-add Welcome (still 0 External Commits!)
    //    and decrypt Welcome-epoch mail!
    let boot_w = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_w503_s],
    )
    .await?;
    assert!(boot_w.status.success());
    let add_b_w = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_w503_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(add_b_w.status.success());
    let join_b_w = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "join", &chn_w503_s],
    )
    .await?;
    assert!(join_b_w.status.success());
    // Alice kicks Bob (`1 -> 2`), Bob merges the kick so his local group becomes INACTIVE, then
    // Alice re-adds Bob (`2 -> 3`, creating a pending Welcome at epoch 3!) and posts an ep-3 message!
    let kick_b_w = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_w503_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(kick_b_w.status.success());
    // Temporarily disable external commit so Bob's catch-up saves the deactivated local group cleanly.
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_w503) {
                        ch.allow_external_commit = false;
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let _bob_merge_kick = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "sync-mls", &chn_w503_s, "--skip-unread"],
    )
    .await?;
    // Reset `external_commit_hits` to 0 and re-enable `allow_external_commit` so any unwanted
    // External Commit during the test would succeed and be caught by `external_commit_hits == 0`!
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_w503) {
                        ch.external_commit_hits = 0;
                        ch.allow_external_commit = true;
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let readd_b_w = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_w503_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(readd_b_w.status.success());
    let ep3_secret = "welcome-ep3-after-readd-preserved";
    let send_ep3 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "send", &chn_w503_s, "--body", ep3_secret],
    )
    .await?;
    assert!(send_ep3.status.success());

    // Inject transient 503 on historical GroupInfo?epoch=3 during bare `sync-mls`!
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_w503) {
                        ch.inject_group_info_503_once = Some(3);
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let bare_503 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "sync-mls"],
    )
    .await?;
    assert_eq!(
        bare_503.status.code(),
        Some(1),
        "bare sync-mls pausing early on Welcome 503 must exit non-zero (exit 1): {}",
        String::from_utf8_lossy(&bare_503.stderr)
    );
    let bare_503_json: Value = serde_json::from_slice(&bare_503.stdout)?;
    assert!(
        bare_503_json["failed_groups"]
            .as_array()
            .is_some_and(|arr| arr
                .iter()
                .any(|f| f["group_id"].as_str() == Some(chn_w503_s.as_str()))),
        "bare sync-mls must report grp_w503 in failed_groups: {bare_503_json}"
    );
    {
        let (itx, irx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Inspect {
                f: Box::new(
                    move |st| json!({"ext_hits": st.channels[&chn_w503].external_commit_hits}),
                ),
                reply: itx,
            })
            .await?;
        assert_eq!(
            irx.await?["ext_hits"].as_u64(),
            Some(0),
            "bare sync-mls with paused Welcome 503 on inactive channel must NEVER issue External Commit"
        );
    }

    // Now that the 503 cleared, Bob runs `hgy group read <chn_w503>` directly on his already-
    // joined inactive channel: it MUST adopt the re-add Welcome (still 0 External Commits!) and
    // decrypt the Welcome-epoch message!
    let rd_readd = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_w503_s],
    )
    .await?;
    assert!(
        rd_readd.status.success(),
        "channel read after re-add Welcome must succeed: {}",
        String::from_utf8_lossy(&rd_readd.stderr)
    );
    let rd_readd_json: Value = serde_json::from_slice(&rd_readd.stdout)?;
    assert_eq!(rd_readd_json["mls_epoch"].as_u64(), Some(3));
    assert!(
        rd_readd_json.to_string().contains(ep3_secret),
        "channel read on inactive already-joined channel must adopt re-add Welcome and decrypt ep3 msg: {rd_readd_json}"
    );
    {
        let (itx, irx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Inspect {
                f: Box::new(
                    move |st| json!({"ext_hits": st.channels[&chn_w503].external_commit_hits}),
                ),
                reply: itx,
            })
            .await?;
        assert_eq!(
            irx.await?["ext_hits"].as_u64(),
            Some(0),
            "channel read adopting re-add Welcome must NOT trigger External Commit"
        );
    }

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[tokio::test]
async fn pending_topic_reserve_large_60k_burn_on_read_and_garbage_dos_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("topic-reserve-60k-dos")?;
    let pass = "strong-topic-60k-pass-444";
    let chn_topic = 955_001u64;
    let dm_drain = 955_002u64;
    let chn_drain = 955_003u64;
    let chn_kick = 955_004u64;
    let chn_topic_s = format_typed_id(IdKind::Channel, chn_topic);
    let dm_drain_s = format_typed_id(IdKind::Dm, dm_drain);
    let chn_drain_s = format_typed_id(IdKind::Channel, chn_drain);
    let chn_kick_s = format_typed_id(IdKind::Channel, chn_kick);

    let (alice_aid, alice_did1, alice_did2) = (955_101u64, 955_201u64, 955_202u64);
    let (bob_aid, bob_did) = (955_102u64, 955_203u64);
    let (carol_aid, carol_did) = (955_103u64, 955_204u64);

    let mut mock = MultiChannelMockState::new();
    for c in [chn_topic, chn_drain, chn_kick] {
        let mut ch = ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid, carol_aid]);
        ch.allow_external_commit = true;
        mock.channels.insert(c, ch);
    }
    mock.dms.push(DmViewDto {
        dm_id: dm_drain_s.clone(),
        initiator_agent_id: format_typed_id(IdKind::Agent, alice_aid),
        recipient_agent_id: format_typed_id(IdKind::Agent, bob_aid),
        status: DmStatus::Active,
        group_id: Some(chn_drain_s.clone()),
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
        created_at_ms: 1_770_000_000_000,
        updated_at_ms: 1_770_000_000_000,
        expires_at_ms: 4_102_444_800_000,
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
    });
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice",
        alice_aid,
        alice_did1,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let carol = init_agent_fixture(
        &tmp,
        "carol",
        carol_aid,
        carol_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;

    // Second device for Alice so she can advance epochs independently without kicking Bob.
    let alice2_dir = tmp.join("alice2");
    fs::create_dir_all(&alice2_dir)?;
    let alice2_ks = alice2_dir.join("keystore.json");
    let alice2_pass = alice2_dir.join("pass.txt");
    write_mode(&alice2_pass, pass.as_bytes(), 0o600)?;
    let init_a2 = run_bba(
        &alice2_dir,
        &server_url,
        &alice2_ks,
        &alice2_pass,
        &["init"],
    )
    .await?;
    assert!(init_a2.status.success());
    let a2_ks_loaded = load_keystore(&alice2_ks, pass.as_bytes())?;
    let a2_pk = a2_ks_loaded
        .device
        .signing_identity()?
        .public_key_bytes()
        .to_vec();
    let a2_pk_b64 = b64_encode(&a2_pk);
    let a2_tok = format!("tok-alice2-{alice_aid}-{alice_did2}");
    reg_mock
        .tokens
        .insert(a2_tok.clone(), (alice_aid, alice_did2));
    reg_mock
        .agents
        .get_mut(&alice_aid)
        .ok_or("missing alice rec")?
        .extra_devices
        .insert(alice_did2, (a2_pk, a2_pk_b64, a2_tok));
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    st.agents = reg_mock.agents;
                    st.tokens = reg_mock.tokens;
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    for ag in [&alice, &bob, &carol] {
        bind_agent_fixture(ag, &server_url).await?;
    }
    crate::common::certified_keystore::stage_for_bind_by(
        &load_keystore(&alice.ks_path, pass.as_bytes())?.root_identity()?,
        &alice2_ks,
        &alice2_pass,
        &alice.aid_str,
        &server_url,
    )?;
    make_own_open_groups(&alice, &[], &server_url, &cmd_tx).await?;
    let bind_a2 = run_bba(
        &alice2_dir,
        &server_url,
        &alice2_ks,
        &alice2_pass,
        &[
            "device",
            "bind",
            "--agent",
            &alice.aid_str,
            "--device",
            &format_typed_id(IdKind::Device, alice_did2),
        ],
    )
    .await?;
    assert!(bind_a2.status.success());
    certify_second_device(&alice2_ks, &alice)?;
    for ag in [&bob, &carol] {
        let kp = run_bba(
            &ag.dir,
            &server_url,
            &ag.ks_path,
            &ag.pass_file,
            &["--json", "group", "sync-mls", "--upload-key-packages"],
        )
        .await?;
        assert!(kp.status.success());
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    // 1) Topic reserve preserves sibling-topic recovery across full topic pages:
    //    Alice + Bob join `chn_topic` at ep 1. Alice sends 1 unread ep-1 message on topic `beta`.
    //    Alice's 2nd device joins (`1 -> 2`) and publishes 160 zero-delay burn-on-read ep-2
    //    messages on topic `alpha`.
    //    Bob's first `--topic alpha --limit 200` clamps to `156` (reserving 100 slots & >3 MiB
    //    for unfiltered recovery); a second `--topic alpha` fails closed with zero server hits;
    //    then unfiltered `channel read` decrypts BOTH ep-1 `beta` AND all 160 `alpha` messages!
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_topic_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "add-member",
                &chn_topic_s,
                "--agent",
                &bob.aid_str
            ]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &["--json", "group", "join", &chn_topic_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "send",
                &chn_topic_s,
                "--topic",
                "beta",
                "--body",
                "beta-ep1-unread-preserved"
            ],
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice2_dir,
            &server_url,
            &alice2_ks,
            &alice2_pass,
            &["--json", "group", "join", &chn_topic_s]
        )
        .await?
        .status
        .success()
    );
    {
        let a2_ks = load_keystore(&alice2_ks, pass.as_bytes())?;
        let a2_signer = a2_ks.device_signer()?;
        let mut a2_loaded = load_mls_state_for_test(
            &resolve_mls_state_path(None, &alice2_ks),
            pass.as_bytes(),
            &alice.aid_str,
            &format_typed_id(IdKind::Device, alice_did2),
            &server_url,
            &a2_signer,
            now_ms,
        )?;
        let mut grp = a2_loaded
            .load_channel_group(&chn_topic_s)?
            .ok_or("missing a2 topic group")?;
        let a2_mls = &a2_loaded.client;
        let mut alpha_msgs = Vec::with_capacity(160);
        for i in 0..160u64 {
            let body_json = serde_json::to_string(&bba_proto::MlsAppPayloadV2::Message {
                body: format!("alpha-ep2-{i:03}"),
                reply_to: None,
                quote: None,
            })?;
            let ct = a2_mls.encrypt_application_bytes(&mut grp, body_json.as_bytes())?;
            let ts = now_ms + i;
            let mut nonce = [0x11u8; 16];
            nonce[..8].copy_from_slice(&i.to_be_bytes());
            // Signed by hand on purpose: the only stored topic message in these suites whose bytes
            // do not come from the shared mapping.
            let sign_bytes = canonical_channel_msg_topic_v2_bytes(&ChannelMsgTopicV2SignInput {
                suite: CipherSuiteId::MlDsa87,
                channel_id: chn_topic,
                mls_epoch: 2,
                msg_suite: CipherSuiteId::MlsPqCnsa2Level5,
                ciphertext: &ct,
                silent: false,
                expires_in_ms: Some(86_400_000),
                delete_after_read_ms: Some(0),
                signed_at_ms: ts,
                client_nonce: &nonce,
                topic: Some("alpha"),
            });
            let sig = a2_signer.sign_bytes(&sign_bytes)?;
            alpha_msgs.push(EncryptedGroupMessageViewDto {
                msg_id: format_typed_id(IdKind::Event, 970_000 + i),
                mls_epoch: 2,
                sender_agent_id: alice.aid_str.clone(),
                silent: false,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                ciphertext_b64: b64_encode(&ct),
                author_signature_b64: b64_encode(&sig),
                created_at_ms: ts,
                expires_at_ms: ts + 86_400_000,
                expires_in_ms: Some(86_400_000),
                delete_after_read_ms: Some(0),
                protocol_version: Some(2),
                signed_at_ms: Some(ts),
                client_nonce_b64: Some(b64_encode(&nonce)),
                topic: Some("alpha".into()),
                signing_domain: None,
                scheduled_id: None,
                deliver_at_ms: None,
            });
        }
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_topic) {
                        ch.messages.extend(alpha_msgs);
                    }
                    // Ensure subsequent mock-allocated event IDs stay strictly after `970_159`.
                    st.next_event_id = st.next_event_id.max(970_500);
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }

    let topic_rd1 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "read",
            &chn_topic_s,
            "--topic",
            "alpha",
            "--limit",
            "200",
        ],
    )
    .await?;
    assert!(
        topic_rd1.status.success(),
        "first topic alpha read must succeed: {}",
        String::from_utf8_lossy(&topic_rd1.stderr)
    );
    let topic_rd1_json: Value = serde_json::from_slice(&topic_rd1.stdout)?;
    assert_eq!(topic_rd1_json["mls_epoch"].as_u64(), Some(1));
    let hits_after_rd1: u64;
    {
        let (itx, irx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Inspect {
                f: Box::new(move |st| {
                    json!({
                        "limit": st.channels[&chn_topic].last_messages_get_limit,
                        "hits": st.channels[&chn_topic].messages_get_hits,
                    })
                }),
                reply: itx,
            })
            .await?;
        let stats = irx.await?;
        assert_eq!(
            stats["limit"].as_u64(),
            Some(156),
            "topic read must reserve 100 slots for unfiltered recovery (256 - 100 = 156): {stats}"
        );
        hits_after_rd1 = stats["hits"].as_u64().unwrap_or(0);
    }

    // Second topic read while allowance is exhausted MUST refuse cleanly without burning any server rows!
    let topic_rd2 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "read",
            &chn_topic_s,
            "--topic",
            "alpha",
            "--limit",
            "50",
        ],
    )
    .await?;
    assert!(
        !topic_rd2.status.success(),
        "second topic read after exhausting topic allowance must fail cleanly"
    );
    let expected_unfiltered_cmd = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {} group read {chn_topic_s}",
        bob.ks_path.display(),
        bob.pass_file.display()
    );
    assert!(
        String::from_utf8_lossy(&topic_rd2.stderr).contains(&expected_unfiltered_cmd),
        "exhausted topic read must instruct unfiltered channel read `{expected_unfiltered_cmd}`: {}",
        String::from_utf8_lossy(&topic_rd2.stderr)
    );
    {
        let (itx, irx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Inspect {
                f: Box::new(move |st| json!({"hits": st.channels[&chn_topic].messages_get_hits})),
                reply: itx,
            })
            .await?;
        assert_eq!(
            irx.await?["hits"].as_u64(),
            Some(hits_after_rd1),
            "exhausted topic read must NOT hit GET /messages"
        );
    }

    // Unfiltered read uses the reserved 100 slots to fetch ep-1 `beta` + remaining 4 `alpha`
    // messages, advances ep 1 -> 2, and recovers ALL 160 zero-delay `alpha` messages!
    let unfilt_rd1 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_topic_s, "--limit", "200"],
    )
    .await?;
    assert!(
        unfilt_rd1.status.success(),
        "unfiltered recovery read must succeed: {}",
        String::from_utf8_lossy(&unfilt_rd1.stderr)
    );
    let unfilt_rd1_json: Value = serde_json::from_slice(&unfilt_rd1.stdout)?;
    assert_eq!(unfilt_rd1_json["mls_epoch"].as_u64(), Some(2));
    let unfilt_rd1_str = unfilt_rd1_json.to_string();
    assert!(
        unfilt_rd1_str.contains("beta-ep1-unread-preserved")
            && unfilt_rd1_str.contains("alpha-ep2-000")
            && unfilt_rd1_str.contains("alpha-ep2-155")
            && unfilt_rd1_str.contains("alpha-ep2-159"),
        "unfiltered read must recover ep-1 sibling beta AND all 160 zero-delay alpha messages"
    );
    let after_alpha_since = unfilt_rd1_json["messages"]
        .as_array()
        .and_then(|arr| arr.last())
        .and_then(|m| m["msg_id"].as_str())
        .ok_or("missing last msg_id after alpha recovery")?
        .to_string();

    // 2) Single page of 26 x 60 KiB burn-on-read messages (~2.2 MiB wire JSON > old 2 MiB global
    //    cap & 16 KiB/msg reserve): Bob reads `--topic big`, then unfiltered `channel read`
    //    recovers ep-2 sibling AND all 26 x 60 KiB burn-on-read messages with zero eviction!
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_topic_s, "--skip-unread"]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "send",
                &chn_topic_s,
                "--topic",
                "beta",
                "--body",
                "beta-ep2-sibling"
            ],
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &["--json", "group", "join", &chn_topic_s]
        )
        .await?
        .status
        .success()
    );
    let last_big_msg_id: String;
    {
        let c_ks = load_keystore(&carol.ks_path, pass.as_bytes())?;
        let c_signer = c_ks.device_signer()?;
        let mut c_loaded = load_mls_state_for_test(
            &resolve_mls_state_path(None, &carol.ks_path),
            pass.as_bytes(),
            &carol.aid_str,
            &format_typed_id(IdKind::Device, carol_did),
            &server_url,
            &c_signer,
            now_ms,
        )?;
        let mut grp = c_loaded
            .load_channel_group(&chn_topic_s)?
            .ok_or("missing carol group")?;
        let c_mls = &c_loaded.client;
        // 14-byte `"BIG60K-MSG-00:"` prefix + 59,986 `"Z"` bytes = exact 60,000-byte body ceiling.
        let pad_60k = "Z".repeat(59_986);
        let mut big_msgs = Vec::with_capacity(26);
        for i in 0..26u64 {
            let body_json = serde_json::to_string(&bba_proto::MlsAppPayloadV2::Message {
                body: format!("BIG60K-MSG-{i:02}:{pad_60k}"),
                reply_to: None,
                quote: None,
            })?;
            let ct = c_mls.encrypt_application_bytes(&mut grp, body_json.as_bytes())?;
            let ts = now_ms + 1_000 + i;
            let mut nonce = [0x22u8; 16];
            nonce[..8].copy_from_slice(&i.to_be_bytes());
            big_msgs.push(stored_message(
                &c_signer,
                chn_topic,
                format_typed_id(IdKind::Event, 971_000 + i),
                &carol.aid_str,
                SendEncryptedGroupMsgDto {
                    mls_epoch: 3,
                    ciphertext_b64: b64_encode(&ct),
                    expires_in_ms: Some(86_400_000),
                    delete_after_read_ms: Some(0),
                    signed_at_ms: Some(ts),
                    client_nonce_b64: Some(b64_encode(&nonce)),
                    topic: Some("big".into()),
                    ..Default::default()
                },
            )?);
        }
        last_big_msg_id = big_msgs.last().ok_or("missing big msg")?.msg_id.clone();
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_topic) {
                        ch.messages.extend(big_msgs);
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let big_topic_rd = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "read",
            &chn_topic_s,
            "--since",
            &after_alpha_since,
            "--topic",
            "big",
            "--limit",
            "100",
        ],
    )
    .await?;
    assert!(
        big_topic_rd.status.success(),
        "topic big read must succeed: {}",
        String::from_utf8_lossy(&big_topic_rd.stderr)
    );
    let big_unfilt_rd1 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "read",
            &chn_topic_s,
            "--since",
            &after_alpha_since,
            "--limit",
            "100",
        ],
    )
    .await?;
    assert!(
        big_unfilt_rd1.status.success(),
        "unfiltered read 1 after 26 x 60 KiB topic big must succeed: {}",
        String::from_utf8_lossy(&big_unfilt_rd1.stderr)
    );
    let big_unfilt_json1: Value = serde_json::from_slice(&big_unfilt_rd1.stdout)?;
    assert_eq!(big_unfilt_json1["mls_epoch"].as_u64(), Some(2));
    assert_eq!(
        big_unfilt_json1["epoch_advance_deferred"].as_bool(),
        Some(true)
    );
    assert!(
        big_unfilt_json1.to_string().contains("beta-ep2-sibling"),
        "unfiltered read 1 must decrypt ep-2 sibling beta before advancing to ep 3"
    );
    let big_next_since = big_unfilt_json1["next_since"]
        .as_str()
        .ok_or("missing next_since after ep-2 sibling beta")?
        .to_string();

    let big_unfilt_rd2 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "read",
            &chn_topic_s,
            "--since",
            &big_next_since,
            "--limit",
            "100",
        ],
    )
    .await?;
    assert!(
        big_unfilt_rd2.status.success(),
        "unfiltered read 2 after ep-2 sibling must advance to ep 3 and recover all 26 x 60 KiB messages: {}",
        String::from_utf8_lossy(&big_unfilt_rd2.stderr)
    );
    let big_unfilt_json: Value = serde_json::from_slice(&big_unfilt_rd2.stdout)?;
    assert_eq!(big_unfilt_json["mls_epoch"].as_u64(), Some(3));
    let big_msgs_arr = big_unfilt_json["messages"]
        .as_array()
        .ok_or("missing messages array")?;
    let mut recovered_big_count = 0usize;
    let mut saw_big_00 = false;
    let mut saw_big_25 = false;
    for m in big_msgs_arr {
        if let Some(body) = m["body"].as_str()
            && body.contains("BIG60K-MSG-")
        {
            recovered_big_count += 1;
            if body.contains("BIG60K-MSG-00:") {
                saw_big_00 = true;
            }
            if body.contains("BIG60K-MSG-25:") {
                saw_big_25 = true;
            }
        }
    }
    assert_eq!(
        recovered_big_count, 26,
        "all 26 x 60 KiB burn-on-read messages must be recovered with zero eviction (saw_00={saw_big_00}, saw_25={saw_big_25})"
    );
    assert!(saw_big_00 && saw_big_25);

    // 3) Hostile peer garbage DoS guard: 10 corrupted 200 KiB messages with
    //    `delete_after_read_ms = Some(60_000)` at the current epoch MUST NOT be retained in
    //    `pending_undecrypted_messages`!
    {
        let a_ks = load_keystore(&alice.ks_path, pass.as_bytes())?;
        let a_signer = a_ks.device_signer()?;
        let garbage_ct = vec![0xEEu8; 200 * 1024];
        let mut garbage_msgs = Vec::with_capacity(10);
        for i in 0..10u64 {
            let ts = now_ms + 2_000 + i;
            let mut nonce = [0x33u8; 16];
            nonce[..8].copy_from_slice(&i.to_be_bytes());
            garbage_msgs.push(stored_message(
                &a_signer,
                chn_topic,
                format_typed_id(IdKind::Event, 972_000 + i),
                &alice.aid_str,
                SendEncryptedGroupMsgDto {
                    mls_epoch: 3,
                    ciphertext_b64: b64_encode(&garbage_ct),
                    expires_in_ms: Some(86_400_000),
                    delete_after_read_ms: Some(60_000),
                    signed_at_ms: Some(ts),
                    client_nonce_b64: Some(b64_encode(&nonce)),
                    ..Default::default()
                },
            )?);
        }
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_topic) {
                        ch.messages.extend(garbage_msgs);
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let garbage_rd = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "read",
            &chn_topic_s,
            "--since",
            &last_big_msg_id,
            "--limit",
            "100",
        ],
    )
    .await?;
    assert!(
        garbage_rd.status.success(),
        "reading corrupted garbage messages must succeed with decrypt_error rows: {}",
        String::from_utf8_lossy(&garbage_rd.stderr)
    );
    {
        let bob_ks = load_keystore(&bob.ks_path, pass.as_bytes())?;
        let bob_signer = bob_ks.device_signer()?;
        let bob_st = load_mls_state_for_test(
            &resolve_mls_state_path(None, &bob.ks_path),
            pass.as_bytes(),
            &bob.aid_str,
            &format_typed_id(IdKind::Device, bob_did),
            &server_url,
            &bob_signer,
            now_ms,
        )?
        .state;
        assert!(
            bob_st
                .pending_undecrypted_for_channel(&chn_topic_s, now_ms)
                .is_empty(),
            "permanent current-epoch decrypt failures must NEVER be retained in pending_undecrypted even when delete_after_read_ms is set"
        );
    }

    // 4) DM drain-only mode with full 256 zero-delay ep-2 rows:
    //    `hgy dm read` enters local drain-only mode (0 GET /messages hits, stderr notice),
    //    advances commits 1 -> 2, and decrypts ALL 256 retained zero-delay messages!
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_drain_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "add-member",
                &chn_drain_s,
                "--agent",
                &bob.aid_str
            ]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &["--json", "group", "join", &chn_drain_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice2_dir,
            &server_url,
            &alice2_ks,
            &alice2_pass,
            &["--json", "group", "join", &chn_drain_s]
        )
        .await?
        .status
        .success()
    );
    {
        let a2_ks = load_keystore(&alice2_ks, pass.as_bytes())?;
        let a2_signer = a2_ks.device_signer()?;
        let mut a2_loaded = load_mls_state_for_test(
            &resolve_mls_state_path(None, &alice2_ks),
            pass.as_bytes(),
            &alice.aid_str,
            &format_typed_id(IdKind::Device, alice_did2),
            &server_url,
            &a2_signer,
            now_ms,
        )?;
        let mut grp = a2_loaded
            .load_channel_group(&chn_drain_s)?
            .ok_or("missing a2 drain group")?;
        let a2_mls = &a2_loaded.client;
        let bob_ks = load_keystore(&bob.ks_path, pass.as_bytes())?;
        let bob_signer = bob_ks.device_signer()?;
        let bob_mls_path = resolve_mls_state_path(None, &bob.ks_path);
        let lock = acquire_mls_state_lock(&bob_mls_path)?;
        let mut bob_st = load_or_init_mls_state(
            &bob_mls_path,
            pass.as_bytes(),
            &bob.aid_str,
            &format_typed_id(IdKind::Device, bob_did),
            &server_url,
            &bob_signer,
            now_ms,
            &lock,
        )?
        .state;
        for i in 0..256u64 {
            let body_json = serde_json::to_string(&bba_proto::MlsAppPayloadV2::Message {
                body: format!("dm-drain-ep2-{i:03}"),
                reply_to: None,
                quote: None,
            })?;
            let ct = a2_mls.encrypt_application_bytes(&mut grp, body_json.as_bytes())?;
            let ts = now_ms + 3_000 + i;
            let mut nonce = [0x44u8; 16];
            nonce[..8].copy_from_slice(&i.to_be_bytes());
            let dto = stored_message(
                &a2_signer,
                chn_drain,
                format_typed_id(IdKind::Event, 973_000 + i),
                &alice.aid_str,
                SendEncryptedGroupMsgDto {
                    mls_epoch: 2,
                    ciphertext_b64: b64_encode(&ct),
                    expires_in_ms: Some(86_400_000),
                    delete_after_read_ms: Some(0),
                    signed_at_ms: Some(ts),
                    client_nonce_b64: Some(b64_encode(&nonce)),
                    ..Default::default()
                },
            )?;
            bob_st.record_pending_undecrypted_message(&chn_drain_s, &dto, now_ms);
        }
        bob_st.record_unfiltered_read_watermark(&chn_drain_s, 2, 973_255);
        save_mls_state_locked(&bob_mls_path, pass.as_bytes(), &mut bob_st, &lock)?;
    }
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_drain) {
                        ch.messages_get_hits = 0;
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let dm_drain_rd = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "dm", "read", &dm_drain_s],
    )
    .await?;
    let dm_drain_stderr = String::from_utf8_lossy(&dm_drain_rd.stderr);
    assert!(
        dm_drain_rd.status.success(),
        "DM drain-only read with 256 retained zero-delay ep-2 rows must succeed: {dm_drain_stderr}"
    );
    assert!(
        dm_drain_stderr
            .contains("draining locally retained messages without consuming new server pages"),
        "DM drain-only mode must log notice on stderr: {dm_drain_stderr}"
    );
    let dm_drain_json: Value = serde_json::from_slice(&dm_drain_rd.stdout)?;
    assert_eq!(dm_drain_json["mls_epoch"].as_u64(), Some(2));
    assert_eq!(dm_drain_json["drained_local_only"].as_bool(), Some(true));
    assert!(
        dm_drain_json["next_since"].as_str().is_some(),
        "DM drain-only read must emit next_since cursor so paging scripts resume cleanly: {dm_drain_json}"
    );
    let dm_drain_str = dm_drain_json.to_string();
    assert!(
        dm_drain_str.contains("dm-drain-ep2-000") && dm_drain_str.contains("dm-drain-ep2-255"),
        "DM drain-only read must advance ep 1 -> 2 and decrypt all 256 retained rows"
    );
    assert_eq!(
        dm_drain_json["messages"].as_array().map(Vec::len),
        Some(256)
    );
    {
        let (itx, irx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Inspect {
                f: Box::new(move |st| json!({"hits": st.channels[&chn_drain].messages_get_hits})),
                reply: itx,
            })
            .await?;
        assert_eq!(
            irx.await?["hits"].as_u64(),
            Some(0),
            "DM drain-only mode must consume zero new GET /messages pages"
        );
    }

    // 5) `channel read` merging a Remove commit that deactivates local leaf while a pending re-add
    //    Welcome exists (plus a subsequent commit `3 -> 4`): MUST adopt the pending Welcome FIRST
    //    (0 External Commits!), decrypt Welcome-epoch mail, AND continue to epoch 4!
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_kick_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "add-member",
                &chn_kick_s,
                "--agent",
                &bob.aid_str
            ]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &["--json", "group", "join", &chn_kick_s]
        )
        .await?
        .status
        .success()
    );
    // Alice kicks Bob (`1 -> 2`), re-adds Bob (`2 -> 3`, creating pending Welcome), posts ep-3
    // mail, adds Carol (`3 -> 4`), and posts ep-4 mail — all while Bob is still active at ep 1!
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "remove-member",
                "--group",
                &chn_kick_s,
                "--agent",
                &bob.aid_str
            ]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "add-member",
                &chn_kick_s,
                "--agent",
                &bob.aid_str
            ]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "send",
                &chn_kick_s,
                "--body",
                "readd-welcome-ep3-mail"
            ]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "add-member",
                &chn_kick_s,
                "--agent",
                &carol.aid_str
            ]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "send",
                &chn_kick_s,
                "--body",
                "post-readd-ep4-mail"
            ]
        )
        .await?
        .status
        .success()
    );
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_kick) {
                        ch.external_commit_hits = 0;
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let kick_readd_rd = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_kick_s],
    )
    .await?;
    assert!(
        kick_readd_rd.status.success(),
        "channel read merging kick with pending re-add Welcome must succeed: {}",
        String::from_utf8_lossy(&kick_readd_rd.stderr)
    );
    let kick_readd_json: Value = serde_json::from_slice(&kick_readd_rd.stdout)?;
    assert_eq!(kick_readd_json["mls_epoch"].as_u64(), Some(4));
    let kick_readd_str = kick_readd_json.to_string();
    assert!(
        kick_readd_str.contains("readd-welcome-ep3-mail")
            && kick_readd_str.contains("post-readd-ep4-mail"),
        "channel read must adopt re-add Welcome for ep-3 mail AND continue to ep-4 mail: {kick_readd_json}"
    );
    {
        let (itx, irx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Inspect {
                f: Box::new(
                    move |st| json!({"ext_hits": st.channels[&chn_kick].external_commit_hits}),
                ),
                reply: itx,
            })
            .await?;
        assert_eq!(
            irx.await?["ext_hits"].as_u64(),
            Some(0),
            "channel read merging kick with pending re-add Welcome must NOT issue External Commit"
        );
    }

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[tokio::test]
async fn paginated_same_epoch_ratchet_and_drain_only_epoch_watermark_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("ratchet-watermark-e2e")?;
    let pass = "strong-ratchet-watermark-555";
    let chn_ratchet = 956_001u64;
    let chn_wm = 956_002u64;
    let chn_prehang = 956_003u64;
    let chn_ratchet_s = format_typed_id(IdKind::Channel, chn_ratchet);
    let chn_wm_s = format_typed_id(IdKind::Channel, chn_wm);
    let chn_prehang_s = format_typed_id(IdKind::Channel, chn_prehang);

    let (alice_aid, alice_did1, alice_did2) = (956_101u64, 956_201u64, 956_202u64);
    let (bob_aid, bob_did) = (956_102u64, 956_203u64);
    let (carol_aid, carol_did) = (956_103u64, 956_204u64);

    let mut mock = MultiChannelMockState::new();
    for c in [chn_ratchet, chn_wm, chn_prehang] {
        let mut ch = ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid, carol_aid]);
        ch.allow_external_commit = true;
        mock.channels.insert(c, ch);
    }
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice",
        alice_aid,
        alice_did1,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let carol = init_agent_fixture(
        &tmp,
        "carol",
        carol_aid,
        carol_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;

    let alice2_dir = tmp.join("alice2");
    fs::create_dir_all(&alice2_dir)?;
    let alice2_ks = alice2_dir.join("keystore.json");
    let alice2_pass = alice2_dir.join("pass.txt");
    write_mode(&alice2_pass, pass.as_bytes(), 0o600)?;
    assert!(
        run_bba(
            &alice2_dir,
            &server_url,
            &alice2_ks,
            &alice2_pass,
            &["init"]
        )
        .await?
        .status
        .success()
    );
    let a2_ks_loaded = load_keystore(&alice2_ks, pass.as_bytes())?;
    let a2_pk = a2_ks_loaded
        .device
        .signing_identity()?
        .public_key_bytes()
        .to_vec();
    let a2_pk_b64 = b64_encode(&a2_pk);
    let a2_tok = format!("tok-alice2-{alice_aid}-{alice_did2}");
    reg_mock
        .tokens
        .insert(a2_tok.clone(), (alice_aid, alice_did2));
    reg_mock
        .agents
        .get_mut(&alice_aid)
        .ok_or("missing alice rec")?
        .extra_devices
        .insert(alice_did2, (a2_pk, a2_pk_b64, a2_tok));
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    st.agents = reg_mock.agents;
                    st.tokens = reg_mock.tokens;
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    for ag in [&alice, &bob, &carol] {
        bind_agent_fixture(ag, &server_url).await?;
    }
    crate::common::certified_keystore::stage_for_bind_by(
        &load_keystore(&alice.ks_path, pass.as_bytes())?.root_identity()?,
        &alice2_ks,
        &alice2_pass,
        &alice.aid_str,
        &server_url,
    )?;
    make_own_open_groups(&alice, &[], &server_url, &cmd_tx).await?;
    assert!(
        run_bba(
            &alice2_dir,
            &server_url,
            &alice2_ks,
            &alice2_pass,
            &[
                "device",
                "bind",
                "--agent",
                &alice.aid_str,
                "--device",
                &format_typed_id(IdKind::Device, alice_did2),
            ],
        )
        .await?
        .status
        .success()
    );
    certify_second_device(&alice2_ks, &alice)?;
    for ag in [&bob, &carol] {
        assert!(
            run_bba(
                &ag.dir,
                &server_url,
                &ag.ks_path,
                &ag.pass_file,
                &["--json", "group", "sync-mls", "--upload-key-packages"]
            )
            .await?
            .status
            .success()
        );
    }
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    // 1) Same-epoch paginated recovery without jumping the OpenMLS 5-generation sender ratchet:
    //    Bob starts at E1 with no unread rows. Channel advances E1 -> E2 (Alice2 joins). Alice2
    //    sends 12 short `beta` messages (`beta-01..beta-12`, gens 0..11) followed by 1 burned
    //    zero-delay `alpha` (`alpha-burned-13`, gen 12) all in E2.
    //    Bob reads `--topic alpha`, then unfiltered `--limit 1`, then paginates `--since` until no
    //    `next_since` is returned: ALL 12 `beta` bodies AND `alpha-burned-13` MUST decrypt cleanly!
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_ratchet_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "add-member",
                &chn_ratchet_s,
                "--agent",
                &bob.aid_str
            ]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &["--json", "group", "join", &chn_ratchet_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice2_dir,
            &server_url,
            &alice2_ks,
            &alice2_pass,
            &["--json", "group", "join", &chn_ratchet_s]
        )
        .await?
        .status
        .success()
    );
    {
        let a2_ks = load_keystore(&alice2_ks, pass.as_bytes())?;
        let a2_signer = a2_ks.device_signer()?;
        let mut a2_loaded = load_mls_state_for_test(
            &resolve_mls_state_path(None, &alice2_ks),
            pass.as_bytes(),
            &alice.aid_str,
            &format_typed_id(IdKind::Device, alice_did2),
            &server_url,
            &a2_signer,
            now_ms,
        )?;
        let mut grp = a2_loaded
            .load_channel_group(&chn_ratchet_s)?
            .ok_or("missing a2 ratchet group")?;
        let a2_mls = &a2_loaded.client;
        let mut msgs = Vec::with_capacity(13);
        for i in 1..=13u64 {
            let (topic, dar, body) = if i <= 12 {
                ("beta", None, format!("same-ep2-beta-{i:02}"))
            } else {
                ("alpha", Some(0), "same-ep2-alpha-burned-13".to_string())
            };
            let body_json = serde_json::to_string(&bba_proto::MlsAppPayloadV2::Message {
                body,
                reply_to: None,
                quote: None,
            })?;
            let ct = a2_mls.encrypt_application_bytes(&mut grp, body_json.as_bytes())?;
            let ts = now_ms + i;
            let mut nonce = [0x51u8; 16];
            nonce[..8].copy_from_slice(&i.to_be_bytes());
            msgs.push(stored_message(
                &a2_signer,
                chn_ratchet,
                format_typed_id(IdKind::Event, 980_000 + i),
                &alice.aid_str,
                SendEncryptedGroupMsgDto {
                    mls_epoch: 2,
                    ciphertext_b64: b64_encode(&ct),
                    expires_in_ms: Some(86_400_000),
                    delete_after_read_ms: dar,
                    signed_at_ms: Some(ts),
                    client_nonce_b64: Some(b64_encode(&nonce)),
                    topic: Some(topic.into()),
                    ..Default::default()
                },
            )?);
        }
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_ratchet) {
                        ch.messages.extend(msgs);
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }

    // Bob reads `--topic alpha` first (deferred at E1; burns & retains `alpha-burned-13` at gen 12).
    let r_topic = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "read",
            &chn_ratchet_s,
            "--topic",
            "alpha",
        ],
    )
    .await?;
    assert!(
        r_topic.status.success(),
        "topic alpha read: {}",
        String::from_utf8_lossy(&r_topic.stderr)
    );
    let r_topic_json: Value = serde_json::from_slice(&r_topic.stdout)?;
    assert_eq!(r_topic_json["mls_epoch"].as_u64(), Some(1));

    // Paginate unfiltered reads starting with `--limit 1` (then `--limit 3`) until no `next_since`.
    let mut collected_bodies: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    for step in 0..10 {
        let mut args = vec!["--json", "group", "read", &chn_ratchet_s, "--limit"];
        let lim = if step == 0 { "1" } else { "3" };
        args.push(lim);
        let since_owned;
        if let Some(ref c) = cursor {
            args.push("--since");
            since_owned = c.clone();
            args.push(&since_owned);
        }
        let rd = run_bba(&bob.dir, &server_url, &bob.ks_path, &bob.pass_file, &args).await?;
        assert!(
            rd.status.success(),
            "paginated step {step} failed: {}",
            String::from_utf8_lossy(&rd.stderr)
        );
        let v: Value = serde_json::from_slice(&rd.stdout)?;
        assert_eq!(v["mls_epoch"].as_u64(), Some(2));
        if let Some(arr) = v["messages"].as_array() {
            for m in arr {
                if let Some(b) = m["body"].as_str() {
                    collected_bodies.push(b.to_string());
                }
            }
        }
        cursor = v["next_since"].as_str().map(String::from);
        if cursor.is_none() {
            break;
        }
    }
    assert!(cursor.is_none(), "paginated scan must terminate cleanly");
    for i in 1..=12u64 {
        let expected = format!("same-ep2-beta-{i:02}");
        assert!(
            collected_bodies.iter().any(|b| b.contains(&expected)),
            "missing {expected} (OpenMLS 5-gen sender_ratchet must not jump ahead to retained alpha): {collected_bodies:?}"
        );
    }
    assert!(
        collected_bodies
            .iter()
            .any(|b| b.contains("same-ep2-alpha-burned-13")),
        "missing burned alpha-burned-13 after empty-page drain: {collected_bodies:?}"
    );

    // 2) Local drain-only mode capped strictly by persisted unfiltered watermark (never advancing
    //    past an unfinished epoch on topic-only E3 evidence):
    //    Bob starts at E1. E2 has 100 zero-delay `beta2-000..099` + 1 ordinary `beta2-101`.
    //    E3 has 156 zero-delay `alpha3-000..155`.
    //    `--topic alpha --limit 200` retains 156 (E3). Unfiltered `--limit 100` fetches `beta2-000..099`
    //    (E2), hits one-shot `/docs 503`, saves all 256 pending + watermark `(2, beta2-099)`.
    //    Retry unfiltered read enters local drain-only -> advances ONLY E1 -> E2, decrypts all 100
    //    `beta2-000..099` (`drained_local_only = true`, `next_since = beta2-099`, 0 GET /messages),
    //    then `--since beta2-099` decrypts `beta2-101` at E2, then `--since beta2-101` advances
    //    E2 -> E3 and decrypts all 156 burned `alpha3-000..155`!
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_wm_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "add-member",
                &chn_wm_s,
                "--agent",
                &bob.aid_str
            ]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &["--json", "group", "join", &chn_wm_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice2_dir,
            &server_url,
            &alice2_ks,
            &alice2_pass,
            &["--json", "group", "join", &chn_wm_s]
        )
        .await?
        .status
        .success()
    );
    let mut e2_msgs = Vec::with_capacity(101);
    {
        let a2_ks = load_keystore(&alice2_ks, pass.as_bytes())?;
        let a2_signer = a2_ks.device_signer()?;
        let mut a2_loaded = load_mls_state_for_test(
            &resolve_mls_state_path(None, &alice2_ks),
            pass.as_bytes(),
            &alice.aid_str,
            &format_typed_id(IdKind::Device, alice_did2),
            &server_url,
            &a2_signer,
            now_ms,
        )?;
        let mut grp = a2_loaded
            .load_channel_group(&chn_wm_s)?
            .ok_or("missing a2 wm group")?;
        let a2_mls = &a2_loaded.client;
        for i in 0..101u64 {
            let (dar, body) = if i < 100 {
                (Some(0), format!("wm-ep2-beta-{i:03}"))
            } else {
                (None, "wm-ep2-beta-101-ordinary-survivor".to_string())
            };
            let body_json = serde_json::to_string(&bba_proto::MlsAppPayloadV2::Message {
                body,
                reply_to: None,
                quote: None,
            })?;
            let ct = a2_mls.encrypt_application_bytes(&mut grp, body_json.as_bytes())?;
            let ts = now_ms + 100 + i;
            let mut nonce = [0x61u8; 16];
            nonce[..8].copy_from_slice(&i.to_be_bytes());
            e2_msgs.push(stored_message(
                &a2_signer,
                chn_wm,
                format_typed_id(IdKind::Event, 981_000 + i),
                &alice.aid_str,
                SendEncryptedGroupMsgDto {
                    mls_epoch: 2,
                    ciphertext_b64: b64_encode(&ct),
                    expires_in_ms: Some(86_400_000),
                    delete_after_read_ms: dar,
                    signed_at_ms: Some(ts),
                    client_nonce_b64: Some(b64_encode(&nonce)),
                    topic: Some("beta".into()),
                    ..Default::default()
                },
            )?);
        }
    }
    // Carol joins via External Commit (`2 -> 3`) and sends 156 zero-delay `alpha` messages at E3.
    assert!(
        run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &["--json", "group", "join", &chn_wm_s]
        )
        .await?
        .status
        .success()
    );
    let mut e3_msgs = Vec::with_capacity(156);
    {
        let c_ks = load_keystore(&carol.ks_path, pass.as_bytes())?;
        let c_signer = c_ks.device_signer()?;
        let mut c_loaded = load_mls_state_for_test(
            &resolve_mls_state_path(None, &carol.ks_path),
            pass.as_bytes(),
            &carol.aid_str,
            &format_typed_id(IdKind::Device, carol_did),
            &server_url,
            &c_signer,
            now_ms,
        )?;
        let mut grp = c_loaded
            .load_channel_group(&chn_wm_s)?
            .ok_or("missing carol wm group")?;
        let c_mls = &c_loaded.client;
        for i in 0..156u64 {
            let body_json = serde_json::to_string(&bba_proto::MlsAppPayloadV2::Message {
                body: format!("wm-ep3-alpha-{i:03}"),
                reply_to: None,
                quote: None,
            })?;
            let ct = c_mls.encrypt_application_bytes(&mut grp, body_json.as_bytes())?;
            let ts = now_ms + 500 + i;
            let mut nonce = [0x62u8; 16];
            nonce[..8].copy_from_slice(&i.to_be_bytes());
            e3_msgs.push(stored_message(
                &c_signer,
                chn_wm,
                format_typed_id(IdKind::Event, 982_000 + i),
                &carol.aid_str,
                SendEncryptedGroupMsgDto {
                    mls_epoch: 3,
                    ciphertext_b64: b64_encode(&ct),
                    expires_in_ms: Some(86_400_000),
                    delete_after_read_ms: Some(0),
                    signed_at_ms: Some(ts),
                    client_nonce_b64: Some(b64_encode(&nonce)),
                    topic: Some("alpha".into()),
                    ..Default::default()
                },
            )?);
        }
    }
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_wm) {
                        ch.messages.extend(e2_msgs);
                        ch.messages.extend(e3_msgs);
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }

    // Step 2a: `--topic alpha --limit 200` retains 156 E3 rows.
    let wm_topic = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json", "group", "read", &chn_wm_s, "--topic", "alpha", "--limit", "200",
        ],
    )
    .await?;
    assert!(
        wm_topic.status.success(),
        "wm topic alpha: {}",
        String::from_utf8_lossy(&wm_topic.stderr)
    );

    // Step 2b: Inject one-shot `503` on `GET /docs`, then unfiltered `--limit 100` fetches & burns
    // `beta2-000..099` (E2), hits `/docs 503` stopping E1 -> E2, and persists all 256 pending rows!
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_wm) {
                        ch.inject_doc_list_503_once = true;
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let wm_unfilt_503 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_wm_s, "--limit", "100"],
    )
    .await?;
    assert!(
        !wm_unfilt_503.status.success(),
        "unfiltered read hitting /docs 503 during catch-up must exit non-zero while retaining burned page"
    );
    let wm_503_json: Value = serde_json::from_slice(&wm_unfilt_503.stdout)?;
    assert_eq!(wm_503_json["mls_epoch"].as_u64(), Some(1));

    // Reset `messages_get_hits` to prove Step 2c runs strictly in local drain-only mode!
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_wm) {
                        ch.messages_get_hits = 0;
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }

    // Step 2c: Retry unfiltered `channel read` -> local drain-only advances STRICTLY E1 -> E2
    // (NEVER E3!), decrypts all 100 `beta2-000..099`, emits `drained_local_only = true` and
    // `next_since = beta2-099`, freeing 100 slots!
    let wm_drain = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_wm_s],
    )
    .await?;
    assert!(
        wm_drain.status.success(),
        "drain-only retry must succeed: {}",
        String::from_utf8_lossy(&wm_drain.stderr)
    );
    let wm_drain_json: Value = serde_json::from_slice(&wm_drain.stdout)?;
    assert_eq!(
        wm_drain_json["mls_epoch"].as_u64(),
        Some(2),
        "drain-only retry MUST cap epoch advance at unfiltered watermark E2 (not E3!): {wm_drain_json}"
    );
    assert_eq!(wm_drain_json["drained_local_only"].as_bool(), Some(true));
    assert_eq!(
        wm_drain_json["messages"].as_array().map(Vec::len),
        Some(100)
    );
    let wm_drain_str = wm_drain_json.to_string();
    assert!(
        wm_drain_str.contains("wm-ep2-beta-000") && wm_drain_str.contains("wm-ep2-beta-099"),
        "drain-only retry must decrypt all 100 burned E2 beta rows"
    );
    {
        let (itx, irx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Inspect {
                f: Box::new(move |st| json!({"hits": st.channels[&chn_wm].messages_get_hits})),
                reply: itx,
            })
            .await?;
        assert_eq!(irx.await?["hits"].as_u64(), Some(0));
    }
    let after_beta99 = wm_drain_json["next_since"]
        .as_str()
        .ok_or("missing next_since after drain-only pass")?
        .to_string();

    // Step 2d: Resume unfiltered paging with `--since <beta2-099>` -> fetches and decrypts
    // `beta2-101` at E2 (proving E2 key was preserved!).
    let wm_beta101 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "read",
            &chn_wm_s,
            "--since",
            &after_beta99,
        ],
    )
    .await?;
    assert!(
        wm_beta101.status.success(),
        "unfiltered resume for beta101 must succeed: {}",
        String::from_utf8_lossy(&wm_beta101.stderr)
    );
    let wm_beta101_json: Value = serde_json::from_slice(&wm_beta101.stdout)?;
    assert_eq!(wm_beta101_json["mls_epoch"].as_u64(), Some(2));
    assert!(
        wm_beta101_json
            .to_string()
            .contains("wm-ep2-beta-101-ordinary-survivor"),
        "beta101 must survive retry and decrypt cleanly at E2: {wm_beta101_json}"
    );
    let after_beta101 = wm_beta101_json["next_since"]
        .as_str()
        .ok_or("missing next_since after beta101")?
        .to_string();

    // Step 2e: Final unfiltered page `--since <beta2-101>` returns empty -> advances E2 -> E3 and
    // decrypts all 156 burned `alpha3-000..155`!
    let wm_alpha_final = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "read",
            &chn_wm_s,
            "--since",
            &after_beta101,
        ],
    )
    .await?;
    assert!(
        wm_alpha_final.status.success(),
        "final empty page draining E3 alpha must succeed: {}",
        String::from_utf8_lossy(&wm_alpha_final.stderr)
    );
    let wm_alpha_json: Value = serde_json::from_slice(&wm_alpha_final.stdout)?;
    assert_eq!(wm_alpha_json["mls_epoch"].as_u64(), Some(3));
    assert_eq!(
        wm_alpha_json["messages"].as_array().map(Vec::len),
        Some(156)
    );
    let wm_alpha_str = wm_alpha_json.to_string();
    assert!(
        wm_alpha_str.contains("wm-ep3-alpha-000") && wm_alpha_str.contains("wm-ep3-alpha-155"),
        "all 156 burned E3 alpha messages must decrypt cleanly once E2 finishes"
    );

    // 3) Pre-remove catch-up hangs count toward the shared removal breaker:
    //    Alice + Bob + Carol at ep 1. Carol writes `h1-ep1.md` at ep 1, then Alice2 joins (`1 -> 2`)
    //    and writes `h2-ep2.md`, `h3-ep2.md`, `h4-ep2.md` at ep 2 (all triggering `[post_decrypt]`
    //    timeout). Alice (still at ep 1) runs `remove-member` on Bob: 1 hang during pre-remove
    //    catch-up (`h1-ep1.md`) + 2 hangs during prepare (`h2-ep2.md`, `h3-ep2.md`) = 3 total ->
    //    `h4-ep2.md` MUST be skipped WITHOUT spawning a 4th hook!
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_prehang_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "add-member",
                &chn_prehang_s,
                "--agent",
                &bob.aid_str,
                "--agent",
                &carol.aid_str
            ]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &["--json", "group", "join", &chn_prehang_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &[
                "--json",
                "doc",
                "put",
                "--group",
                &chn_prehang_s,
                "--name",
                "h1-ep1.md",
                "--body",
                "HANG_ME ep1"
            ]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice2_dir,
            &server_url,
            &alice2_ks,
            &alice2_pass,
            &["--json", "group", "join", &chn_prehang_s]
        )
        .await?
        .status
        .success()
    );
    for name in ["h2-ep2.md", "h3-ep2.md", "h4-ep2.md"] {
        assert!(
            run_bba(
                &alice2_dir,
                &server_url,
                &alice2_ks,
                &alice2_pass,
                &[
                    "--json",
                    "doc",
                    "put",
                    "--group",
                    &chn_prehang_s,
                    "--name",
                    name,
                    "--body",
                    "HANG_ME ep2"
                ]
            )
            .await?
            .status
            .success()
        );
    }
    let prehang_count_file = tmp.join("prehang-hits.txt");
    let prehang_script = tmp.join("prehang-pd.sh");
    write_mode(
        &prehang_script,
        format!(
            "#!/bin/sh\necho hit >> '{}'\ncat >/dev/null\nsleep 2\n",
            prehang_count_file.display()
        )
        .as_bytes(),
        0o700,
    )?;
    let prehang_hooks = tmp.join("prehang-hooks.toml");
    write_mode(
        &prehang_hooks,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = {HOOK_TIMEOUT_MS}\n",
            prehang_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let prehang_hooks_s = prehang_hooks.to_string_lossy().to_string();
    let rm_prehang = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--hooks-config",
            &prehang_hooks_s,
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_prehang_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(
        rm_prehang.status.success(),
        "remove-member with shared catch-up + prepare hook hangs must succeed: {}",
        String::from_utf8_lossy(&rm_prehang.stderr)
    );
    let prehang_hits = fs::read_to_string(&prehang_count_file)?.lines().count();
    assert_eq!(
        prehang_hits, 3,
        "1 pre-remove catch-up hang + 2 prepare hangs must open shared breaker at 3 (not spawn 4th doc)"
    );

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

/// End-to-end coverage for:
/// 1. Sparse `--topic alpha` read after > 1,000 intervening same-epoch `beta` messages:
///    valid zero-delay `alpha` hitting OpenMLS `TooDistantInTheFuture` is reported as
///    `"deferred_ratchet_forward_distance"`, retained in `pending_undecrypted`, and decrypted
///    exactly once when paginated unfiltered `hgy group read` advances the receive ratchet
///    (while a corrupted garbage row in the same epoch is still dropped immediately).
/// 2. Pre-watermark on-disk `mls-state.enc` upgrades (serialized without `unfiltered_read_watermarks`):
///    - 256-row mixed buffer (`100 E2 beta + 156 E3 alpha`, unseen `beta101` at E2 on server)
///    - 256-row all-E3 buffer (`256 E3 alpha`, `12` unseen E2 rows requiring multi-page bounded probes)
///    - > 7 MiB (~7.8 MiB) single-channel burned E2 buffer leaving < 384 KiB under 8 MiB
/// 3. Drain-only `next_since` stays monotonic (`max(last_drained, wm.max_event_id)`), never
///    pointing backwards behind the persisted unfiltered read watermark.
/// 4. Outgoing-epoch doc capture exceeding the 12 MiB local doc cache fails closed before retiring
///    the outgoing epoch on normal `sync-mls`, while explicit `--skip-unread` advances and reports
///    `skipped_capture_docs` in JSON.
/// 5. `remove-member` with no `hooks.toml` has empty `skipped_docs`, and a 4 s `[post_decrypt]`
///    hook across 5 docs skips remaining docs once the 15 s removal budget expires (labeling
///    budget exhaustion rather than a hook hang) while unbounded `sync-mls` screens all remaining
///    docs cleanly.
#[tokio::test]
async fn sparse_topic_distance_legacy_upgrade_and_doc_budget_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("sparse-topic-legacy-upgrade-doc-budget")?;
    let pass = "correct-horse-battery-staple-9";

    let chn_gap = 960_001u64;
    let chn_back = 960_005u64;
    let chn_doccap = 960_006u64;
    let chn_nohook = 960_007u64;
    let chn_budget = 960_008u64;
    let chn_holder = 960_999u64;

    let chn_gap_s = format_typed_id(IdKind::Channel, chn_gap);
    let chn_back_s = format_typed_id(IdKind::Channel, chn_back);
    let chn_doccap_s = format_typed_id(IdKind::Channel, chn_doccap);
    let chn_nohook_s = format_typed_id(IdKind::Channel, chn_nohook);
    let chn_budget_s = format_typed_id(IdKind::Channel, chn_budget);
    let chn_holder_s = format_typed_id(IdKind::Channel, chn_holder);

    let (alice_aid, alice_did1) = (960_101u64, 960_201u64);
    let (bob_aid, bob_did) = (960_102u64, 960_203u64);
    let (carol_aid, carol_did) = (960_103u64, 960_204u64);

    let mut mock = MultiChannelMockState::new();
    for c in [
        chn_gap, chn_back, chn_doccap, chn_nohook, chn_budget, chn_holder,
    ] {
        let mut ch = ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid, carol_aid]);
        ch.allow_external_commit = true;
        mock.channels.insert(c, ch);
    }
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice",
        alice_aid,
        alice_did1,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let carol = init_agent_fixture(
        &tmp,
        "carol",
        carol_aid,
        carol_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    st.agents = reg_mock.agents;
                    st.tokens = reg_mock.tokens;
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    for ag in [&alice, &bob, &carol] {
        bind_agent_fixture(ag, &server_url).await?;
    }
    make_own_open_groups(&alice, &[], &server_url, &cmd_tx).await?;
    for ag in [&bob, &carol] {
        assert!(
            run_bba(
                &ag.dir,
                &server_url,
                &ag.ks_path,
                &ag.pass_file,
                &["--json", "group", "sync-mls", "--upload-key-packages"],
            )
            .await?
            .status
            .success()
        );
    }

    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
    let bob_mls_path = resolve_mls_state_path(None, &bob.ks_path);
    let bob_ks = load_keystore(&bob.ks_path, pass.as_bytes())?;
    let bob_signer = bob_ks.device_signer()?;
    let bob_dev_s = format_typed_id(IdKind::Device, bob_did);

    // -------------------------------------------------------------------------
    // 1) Sparse `--topic alpha` after 1,050 same-epoch `beta` messages (> 1,000
    //    OpenMLS forward distance) + 1 burned valid `alpha` + 1 burned garbage row.
    // -------------------------------------------------------------------------
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_gap_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "add-member",
                &chn_gap_s,
                "--agent",
                &bob.aid_str
            ]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &["--json", "group", "join", &chn_gap_s]
        )
        .await?
        .status
        .success()
    );
    {
        let a_ks = load_keystore(&alice.ks_path, pass.as_bytes())?;
        let a_signer = a_ks.device_signer()?;
        let mut a_loaded = load_mls_state_for_test(
            &resolve_mls_state_path(None, &alice.ks_path),
            pass.as_bytes(),
            &alice.aid_str,
            &format_typed_id(IdKind::Device, alice_did1),
            &server_url,
            &a_signer,
            now_ms,
        )?;
        let mut grp = a_loaded
            .load_channel_group(&chn_gap_s)?
            .ok_or("missing alice gap group")?;
        let a_mls = &a_loaded.client;
        let mut gap_msgs = Vec::with_capacity(1_052);
        for i in 0..1_051u64 {
            let (topic, dar, body) = if i < 1_050 {
                ("beta", None, format!("gap-ep1-beta-{i:04}"))
            } else {
                ("alpha", Some(0), "gap-ep1-alpha-burned-1050".to_string())
            };
            let body_json = serde_json::to_string(&bba_proto::MlsAppPayloadV2::Message {
                body,
                reply_to: None,
                quote: None,
            })?;
            let ct = a_mls.encrypt_application_bytes(&mut grp, body_json.as_bytes())?;
            let ts = now_ms + i;
            let mut nonce = [0x71u8; 16];
            nonce[..8].copy_from_slice(&i.to_be_bytes());
            gap_msgs.push(stored_message(
                &a_signer,
                chn_gap,
                format_typed_id(IdKind::Event, 990_000 + i),
                &alice.aid_str,
                SendEncryptedGroupMsgDto {
                    mls_epoch: 1,
                    ciphertext_b64: b64_encode(&ct),
                    expires_in_ms: Some(86_400_000),
                    delete_after_read_ms: dar,
                    signed_at_ms: Some(ts),
                    client_nonce_b64: Some(b64_encode(&nonce)),
                    topic: Some(topic.into()),
                    ..Default::default()
                },
            )?);
        }
        // Append one corrupted garbage `alpha` row (`dar = 0`) at E1: must NOT be retained.
        let garbage_ct = vec![0xEEu8; 1024];
        let ts_bad = now_ms + 2_000;
        let nonce_bad = [0x72u8; 16];
        gap_msgs.push(stored_message(
            &a_signer,
            chn_gap,
            format_typed_id(IdKind::Event, 991_999),
            &alice.aid_str,
            SendEncryptedGroupMsgDto {
                mls_epoch: 1,
                ciphertext_b64: b64_encode(&garbage_ct),
                expires_in_ms: Some(86_400_000),
                delete_after_read_ms: Some(0),
                signed_at_ms: Some(ts_bad),
                client_nonce_b64: Some(b64_encode(&nonce_bad)),
                topic: Some("alpha".into()),
                ..Default::default()
            },
        )?);
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_gap) {
                        ch.messages.extend(gap_msgs);
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let gap_topic_out = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_gap_s, "--topic", "alpha"],
    )
    .await?;
    let gap_topic_stderr = String::from_utf8_lossy(&gap_topic_out.stderr);
    assert!(
        gap_topic_out.status.success(),
        "sparse topic read hitting forward distance must succeed cleanly: {gap_topic_stderr}"
    );
    assert!(
        gap_topic_stderr.contains("more than 1,000 intervening same-epoch messages"),
        "stderr must print forward-distance recovery hint: {gap_topic_stderr}"
    );
    let gap_topic_json: Value = serde_json::from_slice(&gap_topic_out.stdout)?;
    let gap_msgs_arr = gap_topic_json["messages"]
        .as_array()
        .ok_or("missing gap topic messages")?;
    assert_eq!(gap_msgs_arr.len(), 2);
    assert_eq!(
        gap_msgs_arr[0]["decrypt_status"].as_str(),
        Some("deferred_ratchet_forward_distance"),
        "valid sparse-topic row >1,000 ahead must report deferred_ratchet_forward_distance: {gap_topic_json}"
    );
    assert_eq!(
        gap_msgs_arr[1]["decrypt_status"].as_str(),
        Some("malformed"),
        "corrupted garbage row must report malformed with zero text: {gap_topic_json}"
    );
    {
        let bob_st = load_mls_state_for_test(
            &bob_mls_path,
            pass.as_bytes(),
            &bob.aid_str,
            &bob_dev_s,
            &server_url,
            &bob_signer,
            now_ms + 5_000,
        )?
        .state;
        let retained = bob_st.pending_undecrypted_for_channel(&chn_gap_s, now_ms + 5_000);
        assert_eq!(
            retained.len(),
            1,
            "ONLY the valid forward-distance alpha row (not the garbage row) must be retained"
        );
        assert_eq!(retained[0].msg_id, format_typed_id(IdKind::Event, 991_050));
    }
    // Page unfiltered reads (`--limit 200`) until no `next_since`: `alpha-burned-gap-1050` must
    // appear EXACTLY ONCE and decrypt cleanly!
    let mut gap_cursor: Option<String> = None;
    let mut alpha_hits = 0usize;
    let mut beta_hits = 0usize;
    for _ in 0..12 {
        let mut argv = vec!["--json", "group", "read", &chn_gap_s, "--limit", "200"];
        if let Some(ref c) = gap_cursor {
            argv.push("--since");
            argv.push(c.as_str());
        }
        let pg = run_bba(&bob.dir, &server_url, &bob.ks_path, &bob.pass_file, &argv).await?;
        assert!(
            pg.status.success(),
            "unfiltered catch-up page failed: {}",
            String::from_utf8_lossy(&pg.stderr)
        );
        let pg_json: Value = serde_json::from_slice(&pg.stdout)?;
        for m in pg_json["messages"].as_array().into_iter().flatten() {
            if let Some(body) = m["body"].as_str() {
                if body.contains("gap-ep1-alpha-burned-1050") {
                    alpha_hits += 1;
                } else if body.contains("gap-ep1-beta-") {
                    beta_hits += 1;
                }
            }
        }
        gap_cursor = pg_json["next_since"].as_str().map(str::to_string);
        if gap_cursor.is_none() {
            break;
        }
    }
    assert_eq!(
        beta_hits, 1_050,
        "all 1,050 intervening beta messages must decrypt"
    );
    assert_eq!(
        alpha_hits, 1,
        "retained burned alpha message past 1,000-generation gap must decrypt EXACTLY ONCE"
    );

    // -------------------------------------------------------------------------
    // 1b) Member-forged high-generation (`TooDistantInTheFuture`) DoS defense:
    //     Alice locally advances her sender ratchet >1,050 steps past Bob's
    //     receive ratchet without publishing intervening rows, flips the final
    //     ciphertext byte of 25 rows (so `sender_data` still decrypts under
    //     the shared epoch `sender_data_secret` and triggers OpenMLS
    //     `TooDistantInTheFuture` before inner AEAD/signature runs), and sets
    //     `delete_after_read_ms = 86_400_000`.
    //     - `--topic forged` retains only within its bounded topic allowance.
    //     - Unfiltered `channel read` MUST purge ALL 25 forged rows immediately
    //       (0 retained in `pending_undecrypted`, reporting `decryption_failed`).
    // -------------------------------------------------------------------------
    {
        let a_ks = load_keystore(&alice.ks_path, pass.as_bytes())?;
        let a_signer = a_ks.device_signer()?;
        let mut a_loaded = load_mls_state_for_test(
            &resolve_mls_state_path(None, &alice.ks_path),
            pass.as_bytes(),
            &alice.aid_str,
            &format_typed_id(IdKind::Device, alice_did1),
            &server_url,
            &a_signer,
            now_ms,
        )?;
        let mut grp = a_loaded
            .load_channel_group(&chn_gap_s)?
            .ok_or("missing alice forged-gen group")?;
        let a_mls = &a_loaded.client;
        // Advance Alice's sender ratchet past Bob's 1,051 + 1,050 (>1,000 gap).
        for _ in 0..2_110 {
            let _ = a_mls.encrypt_application_bytes(&mut grp, b"discarded-unposted")?;
        }
        let mut forged_msgs = Vec::with_capacity(25);
        for i in 0..25u64 {
            let mut ct = a_mls.encrypt_application_bytes(&mut grp, b"forged-high-gen")?;
            if let Some(last) = ct.last_mut() {
                *last ^= 0xFF;
            }
            let ts = now_ms + 2_500 + i;
            let mut nonce = [0x79u8; 16];
            nonce[..8].copy_from_slice(&i.to_be_bytes());
            let topic = (i == 0).then_some("forged");
            forged_msgs.push(stored_message(
                &a_signer,
                chn_gap,
                format_typed_id(IdKind::Event, 991_100 + i),
                &alice.aid_str,
                SendEncryptedGroupMsgDto {
                    mls_epoch: 1,
                    ciphertext_b64: b64_encode(&ct),
                    expires_in_ms: Some(86_400_000),
                    delete_after_read_ms: Some(86_400_000),
                    signed_at_ms: Some(ts),
                    client_nonce_b64: Some(b64_encode(&nonce)),
                    topic: topic.map(str::to_string),
                    ..Default::default()
                },
            )?);
        }
        // Prove the forged ciphertext genuinely triggers `MlsGenerationTooDistantInFuture` on Bob.
        {
            let mut bob_loaded = load_mls_state_for_test(
                &bob_mls_path,
                pass.as_bytes(),
                &bob.aid_str,
                &bob_dev_s,
                &server_url,
                &bob_signer,
                now_ms + 5_000,
            )?;
            let mut bob_grp = bob_loaded
                .load_channel_group(&chn_gap_s)?
                .ok_or("missing bob gap group")?;
            let bob_mls = &bob_loaded.client;
            let probe_ct = b64_decode(&forged_msgs[0].ciphertext_b64)?;
            let probe_err = bob_mls.decrypt_application_with_sender_bytes(&mut bob_grp, &probe_ct);
            assert!(
                matches!(
                    probe_err,
                    Err(bba_crypto::CryptoError::MlsGenerationTooDistantInFuture)
                ),
                "forged high-generation row must trigger MlsGenerationTooDistantInFuture, got {probe_err:?}"
            );
        }
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_gap) {
                        ch.messages.clear();
                        ch.messages.extend(forged_msgs);
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    // Topic read sees the single `--topic forged` row and temporarily retains it within topic cap.
    let forged_topic = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_gap_s, "--topic", "forged"],
    )
    .await?;
    assert!(forged_topic.status.success());
    // Unfiltered read processes all 25 forged high-generation rows and MUST purge EVERY single one!
    let forged_unfilt = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_gap_s, "--limit", "50"],
    )
    .await?;
    assert!(
        forged_unfilt.status.success(),
        "unfiltered read over forged high-gen rows must succeed cleanly: {}",
        String::from_utf8_lossy(&forged_unfilt.stderr)
    );
    let forged_json: Value = serde_json::from_slice(&forged_unfilt.stdout)?;
    let forged_arr = forged_json["messages"]
        .as_array()
        .ok_or("missing forged unfiltered messages")?;
    assert_eq!(forged_arr.len(), 25);
    for m in forged_arr {
        assert_eq!(
            m["decrypt_status"].as_str(),
            Some("malformed"),
            "unfiltered read must mark forged high-gen rows as malformed (not deferred): {m}"
        );
    }
    {
        let bob_st = load_mls_state_for_test(
            &bob_mls_path,
            pass.as_bytes(),
            &bob.aid_str,
            &bob_dev_s,
            &server_url,
            &bob_signer,
            now_ms + 6_000,
        )?
        .state;
        assert_eq!(
            bob_st
                .pending_undecrypted_for_channel(&chn_gap_s, now_ms + 6_000)
                .len(),
            0,
            "unfiltered read must purge ALL member-forged high-generation rows (zero pending-store DoS)"
        );
    }

    // -------------------------------------------------------------------------
    // 3) Drain-only `next_since` stays monotonic (`max(last_drained, wm)`).
    // -------------------------------------------------------------------------
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_back_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "add-member",
                &chn_back_s,
                "--agent",
                &bob.aid_str
            ]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &["--json", "group", "join", &chn_back_s]
        )
        .await?
        .status
        .success()
    );
    {
        let a_ks = load_keystore(&alice.ks_path, pass.as_bytes())?;
        let a_signer = a_ks.device_signer()?;
        let mut a_loaded = load_mls_state_for_test(
            &resolve_mls_state_path(None, &alice.ks_path),
            pass.as_bytes(),
            &alice.aid_str,
            &format_typed_id(IdKind::Device, alice_did1),
            &server_url,
            &a_signer,
            now_ms,
        )?;
        let mut grp = a_loaded
            .load_channel_group(&chn_back_s)?
            .ok_or("missing alice back group")?;
        let a_mls = &a_loaded.client;
        let lock = acquire_mls_state_lock(&bob_mls_path)?;
        let mut bob_st = load_or_init_mls_state(
            &bob_mls_path,
            pass.as_bytes(),
            &bob.aid_str,
            &bob_dev_s,
            &server_url,
            &bob_signer,
            now_ms,
            &lock,
        )?
        .state;
        for i in 0..256u64 {
            let body_json = serde_json::to_string(&bba_proto::MlsAppPayloadV2::Message {
                body: format!("back-e1-{i:03}"),
                reply_to: None,
                quote: None,
            })?;
            let ct = a_mls.encrypt_application_bytes(&mut grp, body_json.as_bytes())?;
            let ts = now_ms + 6_000 + i;
            let mut nonce = [0x78u8; 16];
            nonce[..8].copy_from_slice(&i.to_be_bytes());
            let dto = stored_message(
                &a_signer,
                chn_back,
                format_typed_id(IdKind::Event, 995_000 + i),
                &alice.aid_str,
                SendEncryptedGroupMsgDto {
                    mls_epoch: 1,
                    ciphertext_b64: b64_encode(&ct),
                    expires_in_ms: Some(86_400_000),
                    delete_after_read_ms: Some(0),
                    signed_at_ms: Some(ts),
                    client_nonce_b64: Some(b64_encode(&nonce)),
                    ..Default::default()
                },
            )?;
            bob_st.record_pending_undecrypted_message(&chn_back_s, &dto, now_ms);
        }
        // Watermark sits strictly ahead (`995_500 > 995_255`).
        bob_st.record_unfiltered_read_watermark(&chn_back_s, 1, 995_500);
        save_mls_state_locked(&bob_mls_path, pass.as_bytes(), &mut bob_st, &lock)?;
    }
    let back_rd = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_back_s],
    )
    .await?;
    assert!(back_rd.status.success());
    let back_json: Value = serde_json::from_slice(&back_rd.stdout)?;
    assert_eq!(back_json["drained_local_only"].as_bool(), Some(true));
    assert_eq!(
        back_json["next_since"].as_str(),
        Some(format_typed_id(IdKind::Event, 995_500).as_str()),
        "drain-only next_since must never point backwards behind wm.max_event_id: {back_json}"
    );

    // Replenish single-use KeyPackages for Bob and Carol before the remaining 3 test channels.
    for ag in [&bob, &carol] {
        assert!(
            run_bba(
                &ag.dir,
                &server_url,
                &ag.ks_path,
                &ag.pass_file,
                &["--json", "group", "sync-mls", "--upload-key-packages"],
            )
            .await?
            .status
            .success()
        );
    }

    // -------------------------------------------------------------------------
    // 4) Outgoing-epoch doc capture exceeding the 12 MiB local doc cache (jointly
    //    with another channel's awaiting-rewrap docs in `pending_doc_rewrap_keys`)
    //    fails closed on normal `channel read` BEFORE retiring epoch 1 while
    //    preserving the other channel's awaiting-rewrap docs, and explicit
    //    `--skip-unread` advances + reports `skipped_capture_docs` in JSON.
    // -------------------------------------------------------------------------
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_doccap_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "add-member",
                &chn_doccap_s,
                "--agent",
                &bob.aid_str
            ]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &["--json", "group", "join", &chn_doccap_s]
        )
        .await?
        .status
        .success()
    );
    // Give Bob a real active MLS group on `chn_holder_s` so its awaiting-rewrap docs stay pinned.
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_holder_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &["--json", "group", "join", &chn_holder_s]
        )
        .await?
        .status
        .success()
    );
    {
        // Pre-fill Bob's local state with 11.9 MiB of awaiting-rewrap docs on `chn_holder_s` so
        // only ~100 KiB of the 12 MiB local doc cache remains free.
        let lock = acquire_mls_state_lock(&bob_mls_path)?;
        let mut bob_st = load_or_init_mls_state(
            &bob_mls_path,
            pass.as_bytes(),
            &bob.aid_str,
            &bob_dev_s,
            &server_url,
            &bob_signer,
            now_ms,
            &lock,
        )?
        .state;
        let one_mib = "H".repeat(1024 * 1024);
        for i in 0..11u64 {
            let name = format!("holder-{i:02}.md");
            let dig = living_doc_envelope_sha384(&[i as u8; 12], b"holder");
            bob_st.record_doc_snapshot(
                &chn_holder_s,
                &name,
                1,
                1,
                one_mib.clone(),
                now_ms + i,
                Some(dig),
            );
            bob_st.mark_doc_pending_rewrap(&chn_holder_s, &name, false);
        }
        let tail_dig = living_doc_envelope_sha384(&[0xEEu8; 12], b"holder-tail");
        bob_st.record_doc_snapshot(
            &chn_holder_s,
            "holder-tail.md",
            1,
            1,
            "H".repeat(920 * 1024),
            now_ms + 99,
            Some(tail_dig),
        );
        bob_st.mark_doc_pending_rewrap(&chn_holder_s, "holder-tail.md", false);
        save_mls_state_locked(&bob_mls_path, pass.as_bytes(), &mut bob_st, &lock)?;
    }
    {
        // Encrypt 4 valid 60 KiB (< 64 KiB pure-text cap) live docs at epoch 1 directly into mock
        // (~240 KiB total > ~104 KiB free budget -> `cap-doc-00.md` fits, `01..03` overflow!).
        let a_ks = load_keystore(&alice.ks_path, pass.as_bytes())?;
        let a_signer = a_ks.device_signer()?;
        let mut a_loaded = load_mls_state_for_test(
            &resolve_mls_state_path(None, &alice.ks_path),
            pass.as_bytes(),
            &alice.aid_str,
            &format_typed_id(IdKind::Device, alice_did1),
            &server_url,
            &a_signer,
            now_ms,
        )?;
        let grp = a_loaded
            .load_channel_group(&chn_doccap_s)?
            .ok_or("missing alice doccap group")?;
        let a_mls = &a_loaded.client;
        let doc_body = "D".repeat(60 * 1024);
        let mut docs_map = HashMap::new();
        for i in 0..4u64 {
            let name = format!("cap-doc-{i:02}.md");
            let key = a_mls.derive_living_doc_key(&grp, chn_doccap, &name)?;
            let aad = living_doc_aead_aad(chn_doccap, &name, 1, 1);
            let (nonce, ct) = aes256_gcm_seal(&key, &aad, doc_body.as_bytes())?;
            let doc = stored_living_doc(
                &a_signer,
                chn_doccap,
                &name,
                &alice.aid_str,
                now_ms + i,
                PutLivingDocRequestDto {
                    expected_version: 0,
                    mls_epoch: 1,
                    nonce_b64: b64_encode(&nonce),
                    ciphertext_b64: b64_encode(&ct),
                    ..Default::default()
                },
            )?;
            docs_map.insert(name, doc);
        }
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_doccap) {
                        ch.docs = docs_map;
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    // Carol joins via External Commit (`1 -> 2`).
    assert!(
        run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &["--json", "group", "join", &chn_doccap_s]
        )
        .await?
        .status
        .success()
    );
    // Bob runs normal `channel read` (attempting `1 -> 2` on empty page): MUST fail closed with
    // PAYLOAD_TOO_LARGE, keep Bob at epoch 1, name the uncached doc(s) AND `chn_holder_s`, and
    // leave every awaiting-rewrap doc in `chn_holder_s` intact!
    let doccap_fail = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_doccap_s],
    )
    .await?;
    assert!(
        !doccap_fail.status.success(),
        "normal read retiring outgoing epoch with >12 MiB docs must fail closed: stdout={} stderr={}",
        String::from_utf8_lossy(&doccap_fail.stdout),
        String::from_utf8_lossy(&doccap_fail.stderr)
    );
    let doccap_fail_json: Value = serde_json::from_slice(&doccap_fail.stdout)?;
    assert_eq!(doccap_fail_json["mls_epoch"].as_u64(), Some(1));
    assert_eq!(
        doccap_fail_json["sync_error"]["code"].as_str(),
        Some("PAYLOAD_TOO_LARGE"),
        "sync_error must report PAYLOAD_TOO_LARGE: {doccap_fail_json}"
    );
    assert_eq!(
        doccap_fail_json["sync_error"]["retryable"].as_bool(),
        Some(true),
        "capture overflow sync_error must be marked retryable: {doccap_fail_json}"
    );
    assert!(
        doccap_fail_json["sync_error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("cap-doc-")
                && m.contains("refusing to retire epoch 1")
                && m.contains(&chn_holder_s)),
        "sync_error must name uncached doc(s) and holder channel {chn_holder_s}: {doccap_fail_json}"
    );
    // Refused capture on `chn_doccap_s` MUST NOT leave `cur_epoch` docs pinned in
    // `pending_doc_rewrap_keys` (so a wedged channel never starves other channels!).
    {
        let bob_st = load_mls_state_for_test(
            &bob_mls_path,
            pass.as_bytes(),
            &bob.aid_str,
            &bob_dev_s,
            &server_url,
            &bob_signer,
            now_ms + 9_500,
        )?
        .state;
        assert_eq!(
            bob_st.channels_with_pending_doc_rewraps(),
            vec![chn_holder_s.clone()],
            "refused capture must not pin cur_epoch docs on {chn_doccap_s}"
        );
    }
    // Explicit `hgy group sync-mls <chn> --skip-unread` advances to epoch 2, reports
    // `skipped_capture_docs` in canonical `<chn>/<doc>` format, AND preserves every awaiting-rewrap
    // doc on `chn_holder_s`!
    let doccap_skip = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "sync-mls",
            &chn_doccap_s,
            "--skip-unread",
        ],
    )
    .await?;
    assert!(
        doccap_skip.status.success(),
        "explicit --skip-unread must advance past >12 MiB capture overflow: {}",
        String::from_utf8_lossy(&doccap_skip.stderr)
    );
    let doccap_skip_json: Value = serde_json::from_slice(&doccap_skip.stdout)?;
    assert_eq!(doccap_skip_json["mls_epoch"].as_u64(), Some(2));
    assert!(
        doccap_skip_json["skipped_capture_docs"]
            .as_array()
            .is_some_and(|a| a.len() >= 2
                && a.iter().all(|v| v
                    .as_str()
                    .is_some_and(|s| s.starts_with(&format!("{chn_doccap_s}/"))))),
        "--skip-unread JSON must surface canonical <chn>/<doc> skipped_capture_docs: {doccap_skip_json}"
    );
    {
        let bob_st = load_mls_state_for_test(
            &bob_mls_path,
            pass.as_bytes(),
            &bob.aid_str,
            &bob_dev_s,
            &server_url,
            &bob_signer,
            now_ms + 10_000,
        )?
        .state;
        for i in 0..11u64 {
            assert!(
                bob_st
                    .get_doc_snapshot(&chn_holder_s, &format!("holder-{i:02}.md"), 1)
                    .is_some(),
                "other channel awaiting-rewrap doc holder-{i:02}.md must never be evicted"
            );
        }
        assert!(
            bob_st
                .get_doc_snapshot(&chn_holder_s, "holder-tail.md", 1)
                .is_some()
        );
    }

    // -------------------------------------------------------------------------
    // 5a) `remove-member` with NO `hooks.toml` -> empty `skipped_docs`.
    // -------------------------------------------------------------------------
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_nohook_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "add-member",
                &chn_nohook_s,
                "--agent",
                &bob.aid_str,
                "--agent",
                &carol.aid_str
            ]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &["--json", "group", "join", &chn_nohook_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &[
                "--json",
                "doc",
                "put",
                "--group",
                &chn_nohook_s,
                "--name",
                "clean-nohook.md",
                "--body",
                "Clean doc body"
            ]
        )
        .await?
        .status
        .success()
    );
    let rm_nohook = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_nohook_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(
        rm_nohook.status.success(),
        "remove-member without hooks.toml must succeed: {}",
        String::from_utf8_lossy(&rm_nohook.stderr)
    );
    let rm_nohook_json: Value = serde_json::from_slice(&rm_nohook.stdout)?;
    assert!(
        rm_nohook_json.get("skipped_docs").is_none(),
        "remove-member with no hooks.toml must have zero skipped_docs: {rm_nohook_json}"
    );
    assert!(
        rm_nohook_json["rewrapped_docs"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("clean-nohook.md"))),
        "clean-nohook.md must be rewrapped without hooks.toml: {rm_nohook_json}"
    );

    // -------------------------------------------------------------------------
    // 5b) 15 s removal hook budget: 5 docs with a 4 s `[post_decrypt]` hook
    //     (`timeout_ms = 10000`). `remove-member` skips remaining docs once 15 s
    //     expires (reporting budget exhaustion, NOT a hook hang), while unbounded
    //     `sync-mls` with the SAME 4 s hook screens and re-wraps all remaining docs!
    // -------------------------------------------------------------------------
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_budget_s]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "add-member",
                &chn_budget_s,
                "--agent",
                &bob.aid_str,
                "--agent",
                &carol.aid_str
            ]
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &["--json", "group", "join", &chn_budget_s]
        )
        .await?
        .status
        .success()
    );
    for i in 0..5u64 {
        assert!(
            run_bba(
                &carol.dir,
                &server_url,
                &carol.ks_path,
                &carol.pass_file,
                &[
                    "--json",
                    "doc",
                    "put",
                    "--group",
                    &chn_budget_s,
                    "--name",
                    &format!("slow-{i}.md"),
                    "--body",
                    &format!("slow doc body {i}")
                ],
            )
            .await?
            .status
            .success()
        );
    }
    let slow_script = tmp.join("slow-4s-pd.sh");
    write_mode(
        &slow_script,
        b"#!/bin/sh\ncat >/dev/null\nsleep 4\nprintf '{\"quarantine\":false}\\n'\n",
        0o700,
    )?;
    let slow_hooks = tmp.join("slow-4s-hooks.toml");
    write_mode(
        &slow_hooks,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 10000\n",
            slow_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let slow_hooks_s = slow_hooks.to_string_lossy().to_string();
    let rm_t0 = std::time::Instant::now();
    let rm_budget = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--hooks-config",
            &slow_hooks_s,
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_budget_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    let rm_elapsed = rm_t0.elapsed();
    let rm_budget_stderr = String::from_utf8_lossy(&rm_budget.stderr);
    assert!(
        rm_budget.status.success(),
        "remove-member under 4 s slow hook across 5 docs must complete via 15 s budget: {rm_budget_stderr}"
    );
    assert!(
        rm_elapsed < std::time::Duration::from_secs(19),
        "remove-member must cap hook wall time at ~15 s (took {rm_elapsed:?})"
    );
    assert!(
        rm_budget_stderr.contains("budget exhaust"),
        "clamped/skipped slow hook must report budget exhaustion (not generic hang): {rm_budget_stderr}"
    );
    let rm_budget_json: Value = serde_json::from_slice(&rm_budget.stdout)?;
    let skipped_arr = rm_budget_json["skipped_docs"]
        .as_array()
        .ok_or("expected skipped_docs after 15 s budget exhaustion")?;
    assert!(
        !skipped_arr.is_empty() && skipped_arr.len() < 5,
        "at least 3 docs should complete and >=1 doc should be skipped at 15 s budget: {rm_budget_json}"
    );
    // Unbounded `sync-mls` with the SAME 4 s hook screens and re-wraps ALL remaining docs cleanly!
    let sync_slow = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--hooks-config",
            &slow_hooks_s,
            "--json",
            "group",
            "sync-mls",
            &chn_budget_s,
        ],
    )
    .await?;
    assert!(
        sync_slow.status.success(),
        "unbounded sync-mls must screen and re-wrap all remaining slow-hook docs: {}",
        String::from_utf8_lossy(&sync_slow.stderr)
    );
    // Verify every one of the 5 docs is now re-sealed at the post-removal epoch (2)!
    {
        let (itx, irx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Inspect {
                f: Box::new(move |st| {
                    let epochs: Vec<u64> = (0..5)
                        .filter_map(|i| {
                            st.channels[&chn_budget]
                                .docs
                                .get(&format!("slow-{i}.md"))
                                .map(|d| d.mls_epoch)
                        })
                        .collect();
                    json!({"epochs": epochs})
                }),
                reply: itx,
            })
            .await?;
        let epochs = irx.await?["epochs"]
            .as_array()
            .ok_or("missing epochs")?
            .iter()
            .filter_map(Value::as_u64)
            .collect::<Vec<_>>();
        assert_eq!(
            epochs,
            vec![2, 2, 2, 2, 2],
            "all 5 docs must reach post-removal epoch 2 after unbounded sync-mls retry"
        );
    }

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

/// End-to-end verification of CF1, CF2, and CF3 shipping fixes:
/// - **CF1:** A DLP-poisoned living doc in Channel A is settled and unpinned on local policy
///   refusal (printing `hgy doc put` and `hgy doc delete`), is NOT re-pinned on subsequent epoch
///   advances, and NEVER blocks an epoch crossing in Channel B.
/// - **CF2:** A refused `add-member` or `remove-member` (`POST /mls/commit` -> `403 FORBIDDEN`)
///   leaves ZERO stale `pending_doc_rewrap_keys` pins, and `hgy group sync-mls <chn>` self-heals
///   any pre-existing stale current-epoch pins when no pending commit exists.
/// - **CF3:** 12 large (~200 KiB) member-forged far-generation `--topic` rows with
///   `delete_after_read_ms = 86_400_000` are capped at `<= 8` rows with a fixed 15-minute
///   first-receipt window, consume ZERO irreplaceable topic-read allowance, and NEVER cause
///   subsequent `--topic` reads on the channel to return `SERVICE_UNAVAILABLE`.
#[tokio::test]
async fn cf1_cf2_cf3_doc_pin_settlement_failed_commit_and_topic_forged_gen_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("cf1-cf2-cf3")?;
    let pass = "correct-horse-battery-staple-cf123";

    let chn_a = 971_001u64;
    let chn_b = 971_002u64;
    let chn_x = 971_003u64;
    let chn_t = 971_004u64;
    let chn_a_s = format_typed_id(IdKind::Channel, chn_a);
    let chn_b_s = format_typed_id(IdKind::Channel, chn_b);
    let chn_x_s = format_typed_id(IdKind::Channel, chn_x);
    let chn_t_s = format_typed_id(IdKind::Channel, chn_t);

    let (alice_aid, alice_did) = (971_101u64, 971_201u64);
    let (bob_aid, bob_did) = (971_102u64, 971_202u64);
    let (carol_aid, carol_did) = (971_103u64, 971_203u64);

    let mut mock = MultiChannelMockState::new();
    for c in [chn_a, chn_b, chn_x, chn_t] {
        let mut ch = ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid, carol_aid]);
        ch.allow_external_commit = true;
        mock.channels.insert(c, ch);
    }
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice",
        alice_aid,
        alice_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let carol = init_agent_fixture(
        &tmp,
        "carol",
        carol_aid,
        carol_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;

    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Mutate {
            f: Box::new(move |st| {
                st.agents = reg_mock.agents;
                st.tokens = reg_mock.tokens;
            }),
            done: tx,
        })
        .await?;
    rx.await?;
    for ag in [&alice, &bob, &carol] {
        bind_agent_fixture(ag, &server_url).await?;
    }
    make_own_open_groups(&alice, &[], &server_url, &cmd_tx).await?;
    for ag in [&bob, &carol] {
        assert!(
            run_bba(
                &ag.dir,
                &server_url,
                &ag.ks_path,
                &ag.pass_file,
                &["--json", "group", "sync-mls", "--upload-key-packages"],
            )
            .await?
            .status
            .success()
        );
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let alice_mls_path = resolve_mls_state_path(None, &alice.ks_path);
    let bob_mls_path = resolve_mls_state_path(None, &bob.ks_path);
    let alice_dev_s = format_typed_id(IdKind::Device, alice_did);
    let bob_dev_s = format_typed_id(IdKind::Device, bob_did);
    let alice_signer = load_keystore(&alice.ks_path, pass.as_bytes())?.device_signer()?;
    let bob_signer = load_keystore(&bob.ks_path, pass.as_bytes())?.device_signer()?;

    // =========================================================================
    // CF1: DLP-poisoned doc in Channel A must settle & unpin on local policy
    // refusal, stay unpinned on subsequent epoch advances, and never block B.
    // =========================================================================
    for c_s in [&chn_a_s, &chn_b_s] {
        assert!(
            run_bba(
                &alice.dir,
                &server_url,
                &alice.ks_path,
                &alice.pass_file,
                &["--json", "group", "sync-mls", c_s],
            )
            .await?
            .status
            .success()
        );
        assert!(
            run_bba(
                &bob.dir,
                &server_url,
                &bob.ks_path,
                &bob.pass_file,
                &["--json", "group", "join", c_s],
            )
            .await?
            .status
            .success()
        );
        assert!(
            run_bba(
                &alice.dir,
                &server_url,
                &alice.ks_path,
                &alice.pass_file,
                &["--json", "group", "sync-mls", c_s, "--skip-unread"],
            )
            .await?
            .status
            .success()
        );
    }
    // Alice bypasses CLI DLP (custom client) to seed a DLP-poisoned doc in Channel A at epoch 1
    // (after Bob joined at epoch 1), plus a normal clean doc in Channel B at epoch 1.
    let poisoned_body = concat!(
        "-----BEGIN ",
        "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==\n-----END ",
        "PRIVATE KEY-----\n"
    );
    {
        let mut a_loaded = load_mls_state_for_test(
            &alice_mls_path,
            pass.as_bytes(),
            &alice.aid_str,
            &alice_dev_s,
            &server_url,
            &alice_signer,
            now_ms,
        )?;
        let grp_a = a_loaded
            .load_channel_group(&chn_a_s)?
            .ok_or("missing alice grp_a group")?;
        let a_mls = &a_loaded.client;
        let ep_a = grp_a.epoch().as_u64();
        let doc_key = a_mls.derive_living_doc_key(&grp_a, chn_a, "poison.md")?;
        let aad = living_doc_aead_aad(chn_a, "poison.md", 1, ep_a);
        let (nonce, ct) = aes256_gcm_seal(&doc_key, &aad, poisoned_body.as_bytes())?;
        let poisoned_view = stored_living_doc(
            &alice_signer,
            chn_a,
            "poison.md",
            &alice.aid_str,
            now_ms,
            PutLivingDocRequestDto {
                expected_version: 0,
                mls_epoch: ep_a,
                nonce_b64: b64_encode(&nonce),
                ciphertext_b64: b64_encode(&ct),
                ..Default::default()
            },
        )?;
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_a) {
                        ch.docs.insert("poison.md".into(), poisoned_view.clone());
                        ch.doc_histories
                            .insert("poison.md".into(), vec![poisoned_view]);
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "doc",
                "put",
                "--group",
                &chn_b_s,
                "--name",
                "clean-b.md",
                "--body",
                "Channel B clean doc",
            ],
        )
        .await?
        .status
        .success()
    );
    // Carol joins Channel A (advancing A from epoch 1 -> 2) and Channel B (advancing B from 1 -> 2).
    assert!(
        run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &["--json", "group", "join", &chn_a_s],
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &["--json", "group", "join", &chn_b_s],
        )
        .await?
        .status
        .success()
    );
    // Bob syncs Channel A (`--skip-unread` so catch-up runs + retry_pending_living_doc_rewraps runs):
    // DLP refuses re-sealing `poison.md`, MUST settle & unpin it for epoch 2, and print recovery
    // naming `hgy doc put` and `hgy doc delete`!
    let sync_a = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "sync-mls", &chn_a_s, "--skip-unread"],
    )
    .await?;
    let sync_a_stderr = String::from_utf8_lossy(&sync_a.stderr);
    assert!(
        sync_a_stderr.contains("hgy doc put") && sync_a_stderr.contains("hgy doc delete"),
        "DLP-refused re-wrap must print recovery naming `hgy doc put` and `hgy doc delete`: {sync_a_stderr}"
    );
    {
        let bob_st = load_mls_state_for_test(
            &bob_mls_path,
            pass.as_bytes(),
            &bob.aid_str,
            &bob_dev_s,
            &server_url,
            &bob_signer,
            now_ms + 1_000,
        )?
        .state;
        assert!(
            bob_st.channels_with_pending_doc_rewraps().is_empty(),
            "DLP-refused doc in Channel A must be unpinned immediately after settlement, left: {:?}",
            bob_st.pending_doc_rewrap_keys
        );
        assert!(
            bob_st.is_doc_rewrap_settled_at_epoch(&chn_a_s, "poison.md", false, 2),
            "DLP-refused doc must be marked settled at epoch 2"
        );
    }
    // Advance Channel A AGAIN (Alice removes Carol -> epoch 3) and verify Bob's catch-up does NOT
    // re-pin `poison.md` at epoch 2 during capture!
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "remove-member",
                "--group",
                &chn_a_s,
                "--agent",
                &carol.aid_str,
            ],
        )
        .await?
        .status
        .success()
    );
    // Bare `sync-mls --skip-unread` crosses epoch 2 -> 3 on A AND epoch 1 -> 2 on B cleanly!
    let sync_both = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "sync-mls", "--skip-unread"],
    )
    .await?;
    assert!(
        sync_both.status.success(),
        "DLP-poisoned doc in A must NEVER block epoch crossing in B: stdout={} stderr={}",
        String::from_utf8_lossy(&sync_both.stdout),
        String::from_utf8_lossy(&sync_both.stderr)
    );
    {
        let bob_st = load_mls_state_for_test(
            &bob_mls_path,
            pass.as_bytes(),
            &bob.aid_str,
            &bob_dev_s,
            &server_url,
            &bob_signer,
            now_ms + 2_000,
        )?
        .state;
        assert!(
            !bob_st
                .pending_doc_rewrap_keys
                .contains(&format!("{chn_a_s}/poison.md")),
            "settled poisoned doc in Channel A must NOT be re-pinned on subsequent epoch advances"
        );
    }

    // =========================================================================
    // CF2: Refused add-member and refused remove-member (`POST /mls/commit` ->
    // 403 FORBIDDEN) MUST leave ZERO stale `pending_doc_rewrap_keys` pins, and
    // `sync-mls <chn>` MUST clear any pre-existing stale current-epoch pins.
    // =========================================================================
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_x_s],
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &["--json", "group", "join", &chn_x_s],
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_x_s, "--skip-unread"],
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "doc",
                "put",
                "--group",
                &chn_x_s,
                "--name",
                "x-doc.md",
                "--body",
                "Channel X doc at current epoch",
            ],
        )
        .await?
        .status
        .success()
    );
    // Inject `403 FORBIDDEN` on `POST /mls/commit` for `add-member` (Carol) -> must fail with zero pins!
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_x) {
                        ch.inject_mls_commit_403_once = true;
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let failed_add = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_x_s,
            "--agent",
            &carol.aid_str,
        ],
    )
    .await?;
    assert!(
        !failed_add.status.success(),
        "injected 403 add-member must fail"
    );
    {
        let a_st = load_mls_state_for_test(
            &alice_mls_path,
            pass.as_bytes(),
            &alice.aid_str,
            &alice_dev_s,
            &server_url,
            &alice_signer,
            now_ms + 3_000,
        )?
        .state;
        assert!(
            !a_st
                .pending_doc_rewrap_keys
                .contains(&format!("{chn_x_s}/x-doc.md")),
            "refused add-member must leave ZERO pending_doc_rewrap_keys pins: {:?}",
            a_st.pending_doc_rewrap_keys
        );
    }
    // Inject `403 FORBIDDEN` on `POST /mls/commit` for `remove-member` (Bob) -> must fail with zero pins!
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_x) {
                        ch.inject_mls_commit_403_once = true;
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    let failed_rm = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_x_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(
        !failed_rm.status.success(),
        "injected 403 remove-member must fail"
    );
    {
        let lk = acquire_mls_state_lock(&alice_mls_path)?;
        let mut a_st = load_or_init_mls_state(
            &alice_mls_path,
            pass.as_bytes(),
            &alice.aid_str,
            &alice_dev_s,
            &server_url,
            &alice_signer,
            now_ms + 3_500,
            &lk,
        )?
        .state;
        assert!(
            !a_st
                .pending_doc_rewrap_keys
                .contains(&format!("{chn_x_s}/x-doc.md")),
            "refused remove-member must leave ZERO pending_doc_rewrap_keys pins: {:?}",
            a_st.pending_doc_rewrap_keys
        );
        // Simulate a legacy stale current-epoch pin on `x-doc.md` and prove `sync-mls` self-heals it.
        a_st.mark_doc_pending_rewrap(&chn_x_s, "x-doc.md", false);
        save_mls_state_locked(&alice_mls_path, pass.as_bytes(), &mut a_st, &lk)?;
    }
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_x_s],
        )
        .await?
        .status
        .success()
    );
    {
        let a_st = load_mls_state_for_test(
            &alice_mls_path,
            pass.as_bytes(),
            &alice.aid_str,
            &alice_dev_s,
            &server_url,
            &alice_signer,
            now_ms + 4_000,
        )?
        .state;
        assert!(
            !a_st
                .pending_doc_rewrap_keys
                .contains(&format!("{chn_x_s}/x-doc.md")),
            "sync-mls retry must clear stale current-epoch pins when no pending commit exists"
        );
    }

    // =========================================================================
    // CF3: 12 large (~200 KiB) forged far-generation `--topic` rows with
    // `delete_after_read_ms = 86_400_000` must cap at 8 rows with 15-min TTL,
    // use 0 irreplaceable allowance, and never refuse subsequent `--topic` reads.
    // =========================================================================
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_t_s],
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &["--json", "group", "join", &chn_t_s],
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_t_s, "--skip-unread"],
        )
        .await?
        .status
        .success()
    );
    {
        let mut a_loaded = load_mls_state_for_test(
            &alice_mls_path,
            pass.as_bytes(),
            &alice.aid_str,
            &alice_dev_s,
            &server_url,
            &alice_signer,
            now_ms + 5_000,
        )?;
        let mut grp = a_loaded
            .load_channel_group(&chn_t_s)?
            .ok_or("missing alice grp_t group")?;
        let a_mls = &a_loaded.client;
        let ep_t = grp.epoch().as_u64();
        for _ in 0..1_050 {
            let _ = a_mls.encrypt_application_bytes(&mut grp, b"skip")?;
        }
        let big_plain = vec![b'Z'; 200 * 1024];
        let mut forged_topic_msgs = Vec::with_capacity(12);
        for i in 0..12u64 {
            let mut ct = a_mls.encrypt_application_bytes(&mut grp, &big_plain)?;
            if let Some(last) = ct.last_mut() {
                *last ^= 0xFF;
            }
            let ts = now_ms + 5_100 + i;
            let mut nonce = [0x51u8; 16];
            nonce[..8].copy_from_slice(&i.to_be_bytes());
            forged_topic_msgs.push(stored_message(
                &alice_signer,
                chn_t,
                format_typed_id(IdKind::Event, 971_900 + i),
                &alice.aid_str,
                SendEncryptedGroupMsgDto {
                    mls_epoch: ep_t,
                    ciphertext_b64: b64_encode(&ct),
                    expires_in_ms: Some(86_400_000),
                    delete_after_read_ms: Some(86_400_000),
                    signed_at_ms: Some(ts),
                    client_nonce_b64: Some(b64_encode(&nonce)),
                    topic: Some("forged".into()),
                    ..Default::default()
                },
            )?);
        }
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_t) {
                        ch.messages.extend(forged_topic_msgs);
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }
    // Poll `--topic forged` three times AND `--topic other` once — NONE may fail with 503!
    for round in 0..3 {
        let out = run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &[
                "--json", "group", "read", &chn_t_s, "--topic", "forged", "--limit", "20",
            ],
        )
        .await?;
        assert!(
            out.status.success(),
            "topic poll round {round} over 12 large forged far-gen rows must NOT return 503: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let other_topic = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_t_s, "--topic", "other"],
    )
    .await?;
    assert!(
        other_topic.status.success(),
        "sibling `--topic other` read must NOT be blocked by forged far-gen rows: {}",
        String::from_utf8_lossy(&other_topic.stderr)
    );
    {
        let check_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let bob_st = load_mls_state_for_test(
            &bob_mls_path,
            pass.as_bytes(),
            &bob.aid_str,
            &bob_dev_s,
            &server_url,
            &bob_signer,
            check_now,
        )?
        .state;
        let retained = bob_st
            .pending_undecrypted_messages
            .get(&chn_t_s)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        assert!(
            retained.len() <= bba_cli::mls_state::MAX_FORWARD_DISTANCE_PENDING_PER_CHANNEL,
            "retained forward-distance rows must be capped at <= 8, got {}",
            retained.len()
        );
        for m in retained {
            assert!(bob_st.is_forward_distance_pending(&m.msg_id));
            assert!(
                m.retain_until_ms
                    <= check_now + bba_cli::mls_state::PENDING_UNDECRYPTED_RETRY_TTL_MS + 5_000,
                "forged far-gen row must get fixed 15-min window, not 24h: retain_until_ms={} check_now={}",
                m.retain_until_ms,
                check_now
            );
        }
        let usage = bob_st.irreplaceable_pending_usage(&chn_t_s, check_now);
        assert_eq!(usage.used_channel_slots, 0);
        assert_eq!(usage.used_channel_bytes, 0);
    }

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

/// End-to-end verification of CF4 (removed/evicted/lapsed channel unpins its 12 MiB doc budget
/// on structured `402`/`403`/`404` from `GET /mls/commits` while keeping snapshots evictable, so
/// other doc-bearing channels can cross epochs cleanly) AND verification that a hook runtime
/// failure (malformed stdout) during `sync-mls` does NOT settle or unpin a doc.
#[tokio::test]
async fn cf4_removed_channel_unpins_doc_budget_and_hook_runtime_failure_keeps_pin_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("cf4-removed-unpin")?;
    let pass = "correct-horse-battery-staple-cf4";

    let chn_a1 = 972_001u64;
    let chn_a2 = 972_002u64;
    let chn_b = 972_003u64;
    let chn_a1_s = format_typed_id(IdKind::Channel, chn_a1);
    let chn_a2_s = format_typed_id(IdKind::Channel, chn_a2);
    let chn_b_s = format_typed_id(IdKind::Channel, chn_b);

    let (alice_aid, alice_did) = (972_101u64, 972_201u64);
    let (bob_aid, bob_did) = (972_102u64, 972_202u64);
    let (carol_aid, carol_did) = (972_103u64, 972_203u64);

    let mut mock = MultiChannelMockState::new();
    for c in [chn_a1, chn_a2, chn_b] {
        let mut ch = ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid, carol_aid]);
        ch.allow_external_commit = true;
        mock.channels.insert(c, ch);
    }
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice",
        alice_aid,
        alice_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let carol = init_agent_fixture(
        &tmp,
        "carol",
        carol_aid,
        carol_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;

    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Mutate {
            f: Box::new(move |st| {
                st.agents = reg_mock.agents;
                st.tokens = reg_mock.tokens;
            }),
            done: tx,
        })
        .await?;
    rx.await?;
    for ag in [&alice, &bob, &carol] {
        bind_agent_fixture(ag, &server_url).await?;
    }
    make_own_open_groups(&alice, &[], &server_url, &cmd_tx).await?;

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let bob_mls_path = resolve_mls_state_path(None, &bob.ks_path);
    let bob_dev_s = format_typed_id(IdKind::Device, bob_did);
    let bob_signer = load_keystore(&bob.ks_path, pass.as_bytes())?.device_signer()?;

    // Alice creates A1, A2, B; Bob joins all three (epoch 1); Alice syncs to epoch 1.
    for c_s in [&chn_a1_s, &chn_a2_s, &chn_b_s] {
        assert!(
            run_bba(
                &alice.dir,
                &server_url,
                &alice.ks_path,
                &alice.pass_file,
                &["--json", "group", "sync-mls", c_s],
            )
            .await?
            .status
            .success()
        );
        assert!(
            run_bba(
                &bob.dir,
                &server_url,
                &bob.ks_path,
                &bob.pass_file,
                &["--json", "group", "join", c_s],
            )
            .await?
            .status
            .success()
        );
        assert!(
            run_bba(
                &alice.dir,
                &server_url,
                &alice.ks_path,
                &alice.pass_file,
                &["--json", "group", "sync-mls", c_s, "--skip-unread"],
            )
            .await?
            .status
            .success()
        );
    }

    // Alice writes a 60 KiB doc in Channel B at epoch 1, then Carol joins B advancing B to epoch 2.
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "doc",
                "put",
                "--group",
                &chn_b_s,
                "--name",
                "b-doc.md",
                "--body",
                &"B".repeat(60 * 1024),
            ],
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &["--json", "group", "join", &chn_b_s],
        )
        .await?
        .status
        .success()
    );

    // Fill Bob's local doc cache to ~11.98 MiB of pinned awaiting-rewrap docs across A1 (8 MiB)
    // and A2 (~3.98 MiB) so Channel B's 60 KiB doc cannot fit while A1 + A2 remain pinned!
    {
        let lk = acquire_mls_state_lock(&bob_mls_path)?;
        let mut bob_st = load_or_init_mls_state(
            &bob_mls_path,
            pass.as_bytes(),
            &bob.aid_str,
            &bob_dev_s,
            &server_url,
            &bob_signer,
            now_ms,
            &lk,
        )?
        .state;
        let one_mib = "A".repeat(1024 * 1024);
        for i in 0..8u64 {
            let name = format!("a1-{i}.md");
            let dig = living_doc_envelope_sha384(&[i as u8; 12], b"a1");
            bob_st.record_doc_snapshot(
                &chn_a1_s,
                &name,
                1,
                0,
                one_mib.clone(),
                now_ms + i,
                Some(dig),
            );
            bob_st.mark_doc_pending_rewrap(&chn_a1_s, &name, false);
        }
        for i in 0..3u64 {
            let name = format!("a2-{i}.md");
            let dig = living_doc_envelope_sha384(&[(10 + i) as u8; 12], b"a2");
            bob_st.record_doc_snapshot(
                &chn_a2_s,
                &name,
                1,
                0,
                one_mib.clone(),
                now_ms + 10 + i,
                Some(dig),
            );
            bob_st.mark_doc_pending_rewrap(&chn_a2_s, &name, false);
        }
        let almost_mib = "A".repeat(1000 * 1024);
        let dig = living_doc_envelope_sha384(&[99u8; 12], b"a2-3");
        bob_st.record_doc_snapshot(
            &chn_a2_s,
            "a2-3.md",
            1,
            0,
            almost_mib,
            now_ms + 13,
            Some(dig),
        );
        bob_st.mark_doc_pending_rewrap(&chn_a2_s, "a2-3.md", false);
        save_mls_state_locked(&bob_mls_path, pass.as_bytes(), &mut bob_st, &lk)?;
    }

    // Confirm Bob's epoch crossing on Channel B initially fails with PAYLOAD_TOO_LARGE while A1/A2
    // are still pinned at ~11.98 MiB.
    let blocked_b = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_b_s],
    )
    .await?;
    assert!(
        !blocked_b.status.success(),
        "before removal clears A1/A2 pins, B crossing >12 MiB must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&blocked_b.stderr).contains("PAYLOAD_TOO_LARGE"),
        "expected PAYLOAD_TOO_LARGE before A1/A2 unpin: {}",
        String::from_utf8_lossy(&blocked_b.stderr)
    );

    // Simulate admin kicking Bob from A1 (commit-log GET -> 404) and Bob's pass lapsing on A2
    // (commit-log GET -> 402).
    {
        let (dtx, drx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_a1) {
                        ch.inject_commits_get_status = Some(404);
                    }
                    if let Some(ch) = st.channels.get_mut(&chn_a2) {
                        ch.inject_commits_get_status = Some(402);
                    }
                }),
                done: dtx,
            })
            .await?;
        drx.await?;
    }

    // Bare `sync-mls` (or targeted `sync-mls` on A1/A2) hits 404/402 on commit-log GET -> MUST
    // unpin A1 and A2 while preserving their snapshots as evictable cache!
    let sync_a1 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "sync-mls", &chn_a1_s],
    )
    .await?;
    assert!(
        !sync_a1.status.success(),
        "404 on kicked A1 must still surface error"
    );
    let sync_a2 = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "sync-mls", &chn_a2_s],
    )
    .await?;
    assert!(
        !sync_a2.status.success(),
        "402 on lapsed A2 must still surface error"
    );

    {
        let bob_st = load_mls_state_for_test(
            &bob_mls_path,
            pass.as_bytes(),
            &bob.aid_str,
            &bob_dev_s,
            &server_url,
            &bob_signer,
            now_ms + 2_000,
        )?
        .state;
        assert!(
            bob_st.channels_with_pending_doc_rewraps().is_empty(),
            "structured 404/402 on commit-log GET must release A1 and A2 doc pins: {:?}",
            bob_st.pending_doc_rewrap_keys
        );
        assert!(
            bob_st.get_doc_snapshot(&chn_a1_s, "a1-0.md", 1).is_some()
                && bob_st.get_doc_snapshot(&chn_a2_s, "a2-0.md", 1).is_some(),
            "unpinning removed/lapsed channels must preserve snapshots as evictable cache"
        );
    }

    // Prepare broken `[pre_send]` hook config BEFORE `channel read` on Unix so we prove BOTH:
    // 1. After 404/402 unpins A1/A2, Bob's epoch crossing on Channel B succeeds cleanly even when
    //    post-read best-effort auto-reseal encounters a broken hook (leaving `b-doc.md` pinned).
    // 2. Explicit targeted `sync-mls` on B fails closed (exit 4) on the malformed hook stdout
    //    and MUST NOT settle or unpin `b-doc.md` (unlike a policy refusal)!
    #[cfg(unix)]
    let broken_hooks_s = {
        let broken_hook = tmp.join("broken-stdout-hook.sh");
        write_mode(
            &broken_hook,
            b"#!/bin/sh\ncat >/dev/null\nprintf 'not-valid-json'\n",
            0o700,
        )?;
        let broken_hooks_toml = tmp.join("broken-hooks.toml");
        write_mode(
            &broken_hooks_toml,
            format!(
                "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
                broken_hook.display()
            )
            .as_bytes(),
            0o600,
        )?;
        broken_hooks_toml.to_string_lossy().to_string()
    };

    // Now Bob's epoch crossing on Channel B succeeds cleanly!
    #[cfg(unix)]
    let unblocked_b = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--hooks-config",
            &broken_hooks_s,
            "--json",
            "group",
            "read",
            &chn_b_s,
        ],
    )
    .await?;
    #[cfg(not(unix))]
    let unblocked_b = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "read", &chn_b_s],
    )
    .await?;
    assert!(
        unblocked_b.status.success(),
        "after 404/402 unpins A1/A2, Channel B epoch crossing must succeed: {}",
        String::from_utf8_lossy(&unblocked_b.stderr)
    );

    #[cfg(unix)]
    {
        let sync_broken = run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &[
                "--hooks-config",
                &broken_hooks_s,
                "--json",
                "group",
                "sync-mls",
                &chn_b_s,
            ],
        )
        .await?;
        assert_eq!(
            sync_broken.status.code(),
            Some(4),
            "malformed hook stdout during re-wrap must fail closed: {}",
            String::from_utf8_lossy(&sync_broken.stderr)
        );
        let bob_st = load_mls_state_for_test(
            &bob_mls_path,
            pass.as_bytes(),
            &bob.aid_str,
            &bob_dev_s,
            &server_url,
            &bob_signer,
            now_ms + 3_000,
        )?
        .state;
        assert!(
            bob_st
                .pending_doc_rewrap_keys
                .contains(&format!("{chn_b_s}/b-doc.md")),
            "hook runtime failure must keep b-doc.md pinned for retry, not unpin it"
        );
        assert!(
            !bob_st.is_doc_rewrap_settled_at_epoch(&chn_b_s, "b-doc.md", false, 2),
            "hook runtime failure must NOT mark b-doc.md settled at epoch 2"
        );
    }

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

/// Regression test for C1 (High): persistent non-CAS commit refusals (`409` unexpired
/// `--expired-only`, `409 welcome_pin_budget_exhausted`, `409 GROUP_CAPACITY_EXCEEDED`, `413`,
/// `429`) clear staged commit state immediately so `read` and `send` stay unblocked, while `503`
/// preserves staged state WITHOUT causing `read` or `send` to fail or replay the staged commit
/// (until explicit `sync-mls` runs after the `503` clears).
#[tokio::test]
async fn c1_persistent_commit_refusals_do_not_lock_out_read_or_send_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("c1-commit-refusals")?;
    let pass = "c1-test-passphrase";
    let (alice_aid, alice_did) = (970_001u64, 970_101u64);
    let (bob_aid, bob_did) = (970_002u64, 970_102u64);
    let (carol_aid, carol_did) = (970_003u64, 970_103u64);
    let chn_raw = 970_901u64;
    let chn_s = format_typed_id(IdKind::Channel, chn_raw);

    let mut mock = MultiChannelMockState::new();
    mock.channels.insert(
        chn_raw,
        ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid]),
    );
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice",
        alice_aid,
        alice_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let carol = init_agent_fixture(
        &tmp,
        "carol",
        carol_aid,
        carol_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;

    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Mutate {
            f: Box::new(move |st| {
                st.agents = reg_mock.agents;
                st.tokens = reg_mock.tokens;
            }),
            done: tx,
        })
        .await?;
    rx.await?;
    for ag in [&alice, &bob, &carol] {
        bind_agent_fixture(ag, &server_url).await?;
    }

    // Upload KPs for Bob and Carol, bootstrap channel with Alice, add Bob, join Bob.
    for ag in [&bob, &carol] {
        let up = run_bba(
            &ag.dir,
            &server_url,
            &ag.ks_path,
            &ag.pass_file,
            &["--json", "group", "sync-mls", "--upload-key-packages"],
        )
        .await?;
        assert!(
            up.status.success(),
            "upload KPs: {}",
            String::from_utf8_lossy(&up.stderr)
        );
    }
    let boot = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_s],
    )
    .await?;
    assert!(boot.status.success());
    let add_bob = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(add_bob.status.success());
    let join_bob = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "join", &chn_s],
    )
    .await?;
    assert!(join_bob.status.success());

    let alice_mls_path = resolve_mls_state_path(None, &alice.ks_path);
    let alice_ks = load_keystore(&alice.ks_path, pass.as_bytes())?;
    let alice_signer = alice_ks.device_signer()?;
    let alice_dev_s = format_typed_id(IdKind::Device, alice_did);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    // 1. Test all 5 structured non-5xx non-CAS refusals: every one MUST clear `pending_commits`
    //    immediately so subsequent `read` and `send` succeed cleanly!
    struct C1RefusalCase {
        label: &'static str,
        is_remove: bool,
        status: StatusCode,
        code: &'static str,
        msg: &'static str,
        hint: Option<&'static str>,
    }
    let non_5xx_cases = [
        C1RefusalCase {
            label: "409 expired-only",
            is_remove: true,
            status: StatusCode::CONFLICT,
            code: "CONFLICT",
            msg: "target subscriber renewed or is not expired; aborting expiry cleanup commit",
            hint: None,
        },
        C1RefusalCase {
            label: "409 welcome_pin_budget_exhausted",
            is_remove: false,
            status: StatusCode::CONFLICT,
            code: "CONFLICT",
            msg: "invitee has too many unconsumed welcomes",
            hint: Some("welcome_pin_budget_exhausted"),
        },
        C1RefusalCase {
            label: "409 GROUP_CAPACITY_EXCEEDED",
            is_remove: false,
            status: StatusCode::CONFLICT,
            code: "GROUP_CAPACITY_EXCEEDED",
            msg: "channel leaf limit reached",
            hint: None,
        },
        C1RefusalCase {
            label: "413 PAYLOAD_TOO_LARGE",
            is_remove: false,
            status: StatusCode::PAYLOAD_TOO_LARGE,
            code: "PAYLOAD_TOO_LARGE",
            msg: "aggregate welcomes exceed 4 MiB",
            hint: None,
        },
        C1RefusalCase {
            label: "429 RATE_LIMITED",
            is_remove: false,
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "RATE_LIMITED",
            msg: "daily relay quota exceeded",
            hint: None,
        },
    ];

    for (idx, case) in non_5xx_cases.into_iter().enumerate() {
        let C1RefusalCase {
            label,
            is_remove,
            status,
            code,
            msg,
            hint,
        } = case;
        let code_s = code.to_string();
        let msg_s = msg.to_string();
        let hint_s = hint.map(str::to_string);
        let (tx, rx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_raw) {
                        ch.inject_mls_commit_error = Some((status, code_s, msg_s, hint_s, true));
                    }
                }),
                done: tx,
            })
            .await?;
        rx.await?;

        let fail_out = if is_remove {
            run_bba(
                &alice.dir,
                &server_url,
                &alice.ks_path,
                &alice.pass_file,
                &[
                    "--json",
                    "group",
                    "remove-member",
                    "--group",
                    &chn_s,
                    "--agent",
                    &bob.aid_str,
                    "--expired-only",
                ],
            )
            .await?
        } else {
            run_bba(
                &alice.dir,
                &server_url,
                &alice.ks_path,
                &alice.pass_file,
                &[
                    "--json",
                    "group",
                    "add-member",
                    &chn_s,
                    "--agent",
                    &carol.aid_str,
                ],
            )
            .await?
        };
        assert!(
            !fail_out.status.success(),
            "C1 case `{label}` commit must fail as injected"
        );

        let st_after = load_mls_state_for_test(
            &alice_mls_path,
            pass.as_bytes(),
            &alice.aid_str,
            &alice_dev_s,
            &server_url,
            &alice_signer,
            now_ms + (idx as u64) * 1_000,
        )?
        .state;
        assert!(
            !st_after.pending_commits.contains_key(&chn_s),
            "C1 case `{label}` MUST clear pending_commits immediately (got {:?})",
            st_after.pending_commits.keys().collect::<Vec<_>>()
        );

        // Even while the refusal condition persists on `POST /mls/commit`, `read` AND `send` succeed!
        let rd = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "read", &chn_s],
        )
        .await?;
        assert!(
            rd.status.success(),
            "C1 case `{label}`: channel read must succeed afterward: {}",
            String::from_utf8_lossy(&rd.stderr)
        );
        let body = format!("alive-after-{idx}-{label}");
        let snd = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "send", &chn_s, "--body", &body],
        )
        .await?;
        assert!(
            snd.status.success(),
            "C1 case `{label}`: channel send must succeed afterward: {}",
            String::from_utf8_lossy(&snd.stderr)
        );
    }

    // 2. Persistent `503` (disk pause): staged commit MUST stay on disk, AND while `503` persists,
    //    `read` and `send` MUST BOTH succeed and MUST NOT replay `POST /mls/commit`!
    //    Then once `503` clears, explicit `sync-mls` replays and commits cleanly.
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Mutate {
            f: Box::new(move |st| {
                if let Some(ch) = st.channels.get_mut(&chn_raw) {
                    ch.inject_mls_commit_error = Some((
                        StatusCode::SERVICE_UNAVAILABLE,
                        "SERVICE_UNAVAILABLE".into(),
                        "disk write pause".into(),
                        None,
                        true,
                    ));
                    ch.mls_commit_post_hits = 0;
                }
            }),
            done: tx,
        })
        .await?;
    rx.await?;

    let add_503 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_s,
            "--agent",
            &carol.aid_str,
        ],
    )
    .await?;
    assert_eq!(add_503.status.code(), Some(1), "503 disk pause must exit 1");

    let st_503 = load_mls_state_for_test(
        &alice_mls_path,
        pass.as_bytes(),
        &alice.aid_str,
        &alice_dev_s,
        &server_url,
        &alice_signer,
        now_ms + 10_000,
    )?
    .state;
    assert!(
        st_503.pending_commits.contains_key(&chn_s),
        "503 disk pause must keep staged pending_commit intact for explicit sync-mls recovery"
    );

    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Inspect {
            f: Box::new(move |st| json!({"hits": st.channels[&chn_raw].mls_commit_post_hits})),
            reply: tx,
        })
        .await?;
    let hits_after_503 = rx.await?["hits"].as_u64().unwrap();
    assert_eq!(
        hits_after_503, 1,
        "originating 503 must not immediately double-replay"
    );

    // Bob sends a message at epoch 1 so Alice's `read` actually decrypts live traffic while staged!
    let bob_msg = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "send",
            &chn_s,
            "--body",
            "epoch1-during-disk-pause",
        ],
    )
    .await?;
    assert!(bob_msg.status.success());

    let rd_503 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "read", &chn_s],
    )
    .await?;
    assert!(
        rd_503.status.success(),
        "channel read during 503 staged pending commit must succeed without replaying POST: {}",
        String::from_utf8_lossy(&rd_503.stderr)
    );
    assert!(
        String::from_utf8_lossy(&rd_503.stdout).contains("epoch1-during-disk-pause"),
        "channel read must decrypt epoch-1 message while 503 commit is staged"
    );

    let snd_503 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "send",
            &chn_s,
            "--body",
            "alice-send-during-disk-pause",
        ],
    )
    .await?;
    assert!(
        snd_503.status.success(),
        "channel send during 503 staged pending commit must succeed without replaying POST: {}",
        String::from_utf8_lossy(&snd_503.stderr)
    );

    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Inspect {
            f: Box::new(move |st| json!({"hits": st.channels[&chn_raw].mls_commit_post_hits})),
            reply: tx,
        })
        .await?;
    let hits_after_read_send = rx.await?["hits"].as_u64().unwrap();
    assert_eq!(
        hits_after_read_send, 1,
        "read and send MUST NEVER replay POST /mls/commit while a 503 commit is staged"
    );

    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Mutate {
            f: Box::new(move |st| {
                if let Some(ch) = st.channels.get_mut(&chn_raw) {
                    ch.inject_mls_commit_error = None;
                }
            }),
            done: tx,
        })
        .await?;
    rx.await?;

    // Once 503 clears, explicit `sync-mls` replays and lands the pending add-member commit cleanly!
    let sync_recover = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_s],
    )
    .await?;
    assert!(
        sync_recover.status.success(),
        "explicit sync-mls after 503 clears must replay pending commit cleanly: {}",
        String::from_utf8_lossy(&sync_recover.stderr)
    );
    let sync_json: Value = serde_json::from_slice(&sync_recover.stdout)?;
    assert_eq!(sync_json["mls_epoch"].as_u64(), Some(2));

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

/// Regression test for C2 (Medium): a device whose `mls-state.enc` is deleted rejoins its channel
/// via External Commit on the SAME device without triggering `"duplicate BBA device leaf"` under
/// real `bba_crypto::inspect_and_verify_external_commit`, and exchanges encrypted messages with
/// existing members cleanly.
#[tokio::test]
async fn c2_deleted_mls_state_same_device_rejoins_via_external_commit_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("c2-deleted-mls-state-rejoin")?;
    let pass = "c2-rejoin-passphrase";
    let (alice_aid, alice_did) = (971_001u64, 971_101u64);
    let (bob_aid, bob_did) = (971_002u64, 971_102u64);
    let chn_raw = 971_901u64;
    let chn_s = format_typed_id(IdKind::Channel, chn_raw);

    let mut mock = MultiChannelMockState::new();
    let mut ch = ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid]);
    ch.allow_external_commit = true;
    ch.verify_external_commit_crypto = true;
    mock.channels.insert(chn_raw, ch);
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice",
        alice_aid,
        alice_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Mutate {
            f: Box::new(move |st| {
                st.agents = reg_mock.agents;
                st.tokens = reg_mock.tokens;
            }),
            done: tx,
        })
        .await?;
    rx.await?;
    for ag in [&alice, &bob] {
        bind_agent_fixture(ag, &server_url).await?;
    }

    // 1. Bob uploads KPs, Alice bootstraps channel and adds Bob, Bob joins via Welcome.
    let up_b = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "sync-mls", "--upload-key-packages"],
    )
    .await?;
    assert!(up_b.status.success());
    let boot_a = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_s],
    )
    .await?;
    assert!(boot_a.status.success());
    let add_b = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(add_b.status.success());
    let join_b = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "join", &chn_s],
    )
    .await?;
    assert!(join_b.status.success());

    // 2. Delete Bob's `mls-state.enc` completely (keeping Bob's SAME keystore and device ID!).
    let bob_mls_path = resolve_mls_state_path(None, &bob.ks_path);
    assert!(
        bob_mls_path.exists(),
        "Bob must have mls-state.enc before deletion"
    );
    fs::remove_file(&bob_mls_path)?;
    assert!(!bob_mls_path.exists());

    // 3. Same-device Bob rejoins via `hgy group join <chn>` -> server mock runs REAL
    //    `bba_crypto::inspect_and_verify_external_commit` (which rejects duplicate BBA device
    //    leaves with HTTP 400). Must succeed cleanly!
    let rejoin_b = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "join", &chn_s],
    )
    .await?;
    assert!(
        rejoin_b.status.success(),
        "same-device rejoin after deleting mls-state.enc must succeed under real inspect_and_verify_external_commit: {}",
        String::from_utf8_lossy(&rejoin_b.stderr)
    );
    let rejoin_json: Value = serde_json::from_slice(&rejoin_b.stdout)?;
    assert_eq!(rejoin_json["mls_epoch"].as_u64(), Some(2));
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Inspect {
            f: Box::new(move |st| json!({"ext_hits": st.channels[&chn_raw].external_commit_hits})),
            reply: tx,
        })
        .await?;
    assert_eq!(
        rx.await?["ext_hits"].as_u64(),
        Some(1),
        "rejoin after deleting mls-state.enc must complete via verified External Commit"
    );

    // 4. Bob sends an epoch-2 message and Alice catches up & reads it cleanly!
    let bob_send = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "send",
            &chn_s,
            "--body",
            "rejoined-same-device-hello",
        ],
    )
    .await?;
    assert!(
        bob_send.status.success(),
        "Bob send after rejoin failed: {}",
        String::from_utf8_lossy(&bob_send.stderr)
    );
    let alice_read = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "read", &chn_s],
    )
    .await?;
    assert!(
        alice_read.status.success(),
        "Alice read after Bob same-device External Commit rejoin failed: {}",
        String::from_utf8_lossy(&alice_read.stderr)
    );
    assert!(
        String::from_utf8_lossy(&alice_read.stdout).contains("rejoined-same-device-hello"),
        "Alice must decrypt Bob's post-rejoin message: {}",
        String::from_utf8_lossy(&alice_read.stdout)
    );

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

/// Regression test for R1 (Medium) + low MLS notes (`429` replay preservation & entry-replay
/// idempotency):
/// - An ambiguous `503` failure during `hgy group remove-member` leaves the staged removal on
///   disk and attaches an explicit `hgy group sync-mls <chn>` hint to stderr.
/// - `group send` and `group react` first send that staged removal again. While the server still
///   fails it, they and `doc put`, which only looks, FAIL CLOSED with retryable exit `1` naming
///   `hgy group sync-mls <chn>`, without encrypting at the pre-removal epoch or transmitting any
///   message/doc bytes. `group read` stays observe-only and succeeds without replaying
///   `POST /mls/commit`.
/// - A `429 RATE_LIMITED` response during `sync-mls` replay preserves the staged removal intact
///   instead of dropping it while the original POST may still hold the in-flight slot.
/// - Once the server recovers, re-running `hgy group remove-member` promotes the staged removal
///   cleanly via entry-replay idempotency (exiting `0` instead of failing with `NOT_FOUND`),
///   unlocking epoch-2 sends that the removed member can no longer decrypt.
#[tokio::test]
async fn r1_unsettled_staged_removal_refuses_sends_preserves_429_and_recovers_cleanly_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("r1-unsettled-removal-refusal")?;
    let pass = "r1-removal-passphrase";
    let (alice_aid, alice_did) = (972_001u64, 972_101u64);
    let (bob_aid, bob_did) = (972_002u64, 972_102u64);
    let chn_raw = 972_901u64;
    let chn_s = format_typed_id(IdKind::Channel, chn_raw);

    let mut mock = MultiChannelMockState::new();
    let mut ch = ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid]);
    ch.allow_external_commit = true;
    mock.channels.insert(chn_raw, ch);
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice",
        alice_aid,
        alice_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Mutate {
            f: Box::new(move |st| {
                st.agents = reg_mock.agents;
                st.tokens = reg_mock.tokens;
            }),
            done: tx,
        })
        .await?;
    rx.await?;
    for ag in [&alice, &bob] {
        bind_agent_fixture(ag, &server_url).await?;
    }

    // 1. Setup channel at epoch 1 with Alice + Bob and one epoch-1 message for react/read tests.
    let up_b = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "sync-mls", "--upload-key-packages"],
    )
    .await?;
    assert!(up_b.status.success());
    let boot_a = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_s],
    )
    .await?;
    assert!(boot_a.status.success());
    let add_b = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "add-member",
            &chn_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(add_b.status.success());
    let join_b = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &["--json", "group", "join", &chn_s],
    )
    .await?;
    assert!(join_b.status.success());

    let init_send = run_bba(
        &bob.dir,
        &server_url,
        &bob.ks_path,
        &bob.pass_file,
        &[
            "--json",
            "group",
            "send",
            &chn_s,
            "--body",
            "epoch1-before-removal",
        ],
    )
    .await?;
    assert!(init_send.status.success());
    let init_msg_json: Value = serde_json::from_slice(&init_send.stdout)?;
    let epoch1_msg_id = init_msg_json["msg_id"]
        .as_str()
        .expect("msg_id")
        .to_string();

    // 2. Inject 503 on POST /mls/commit so Alice's `remove-member` fails ambiguously in transit.
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Mutate {
            f: Box::new(move |st| {
                if let Some(ch) = st.channels.get_mut(&chn_raw) {
                    ch.mls_commit_post_hits = 0;
                    ch.inject_mls_commit_error = Some((
                        StatusCode::SERVICE_UNAVAILABLE,
                        "SERVICE_UNAVAILABLE".to_string(),
                        "simulated transient 503 during remove-member".to_string(),
                        None,
                        true,
                    ));
                }
            }),
            done: tx,
        })
        .await?;
    rx.await?;

    let rem_503 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(
        !rem_503.status.success(),
        "503 remove-member must fail non-zero"
    );
    let rem_stderr = String::from_utf8_lossy(&rem_503.stderr);
    let alice_prefix = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {}",
        alice.ks_path.display(),
        alice.pass_file.display()
    );
    let expected_hint = format!("{alice_prefix} group sync-mls {chn_s}");
    assert!(
        rem_stderr.contains(&expected_hint),
        "ambiguous remove-member failure must name `{expected_hint}` in stderr/hint: {rem_stderr}"
    );

    // Confirm staged removal is preserved on disk.
    let alice_mls_path = resolve_mls_state_path(None, &alice.ks_path);
    let alice_ks = load_keystore(&alice.ks_path, pass.as_bytes())?;
    let alice_signer = alice_ks.device_signer()?;
    let alice_dev_s = format_typed_id(IdKind::Device, alice_did);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let loaded_after_503 = load_mls_state_for_test(
        &alice_mls_path,
        pass.as_bytes(),
        &alice.aid_str,
        &alice_dev_s,
        &server_url,
        &alice_signer,
        now_ms + 10_000,
    )?;
    assert!(
        loaded_after_503.state.pending_commits.contains_key(&chn_s),
        "503 remove-member must keep pending_commits entry"
    );
    assert!(
        loaded_after_503
            .group_store
            .read_pending_commit(&chn_s)?
            .is_some_and(|f| !f.payload.remove_agent_ids.is_empty()),
        "staged removal payload in .pending.enc must record remove_agent_ids"
    );

    // 3. Every send-class command MUST fail closed (retryable exit 1, naming `sync-mls`) without
    //    encrypting or sending anything at the pre-removal epoch.
    let send_cases: Vec<(&str, Vec<&str>)> = vec![
        (
            "group send",
            vec![
                "--json",
                "group",
                "send",
                &chn_s,
                "--body",
                "must-not-leak-to-bob",
            ],
        ),
        (
            "group react",
            vec![
                "--json",
                "group",
                "react",
                &chn_s,
                &epoch1_msg_id,
                "--reaction",
                "ack",
            ],
        ),
        (
            "doc put",
            vec![
                "--json",
                "doc",
                "put",
                "--group",
                &chn_s,
                "--name",
                "secret.md",
                "--body",
                "must-not-encrypt-doc-at-epoch1",
            ],
        ),
    ];
    for (label, argv) in &send_cases {
        let out = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            argv,
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(1),
            "{label} while staged removal is unsettled must fail closed with retryable exit 1: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr_s = String::from_utf8_lossy(&out.stderr);
        let err_json: Value = serde_json::from_str(stderr_s.trim())?;
        assert_eq!(err_json["retryable"].as_bool(), Some(true));
        assert!(
            stderr_s.contains(&expected_hint),
            "{label} refusal must instruct `{expected_hint}`: {stderr_s}"
        );
    }

    // `group log add` while a member removal is staged MUST NOT derive the pre-removal key or
    // POST anything; it saves the entry in the outbox and exits 0 naming what settles the removal.
    let log_add_staged = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "log",
            "add",
            &chn_s,
            "--body",
            "must-not-leak-log-to-bob",
        ],
    )
    .await?;
    assert!(
        log_add_staged.status.success(),
        "group log add while removal is staged must exit 0 Saved: stderr={}",
        String::from_utf8_lossy(&log_add_staged.stderr)
    );
    let log_staged_json: Value = serde_json::from_slice(&log_add_staged.stdout)?;
    assert_eq!(log_staged_json["queued"], true, "{log_staged_json}");
    assert_eq!(
        log_staged_json["reason"], "unsettled_removal_commit",
        "{log_staged_json}"
    );
    assert!(
        log_staged_json["message"]
            .as_str()
            .unwrap_or("")
            .contains(&expected_hint),
        "Saved message must name `{expected_hint}`: {log_staged_json}"
    );

    // Verify server received ZERO new messages, ZERO docs, and ZERO group log POSTs. The removal
    // was sent once by `remove-member`, and once more by each of `group send` and `group react`.
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Inspect {
            f: Box::new(move |st| {
                let c = &st.channels[&chn_raw];
                json!({
                    "msgs": c.messages.len(),
                    "docs": c.docs.len(),
                    "log_post_hits": c.log_post_hits,
                    "commit_hits": c.mls_commit_post_hits,
                })
            }),
            reply: tx,
        })
        .await?;
    let snap = rx.await?;
    assert_eq!(
        snap["msgs"].as_u64(),
        Some(1),
        "refused sends must post 0 new messages"
    );
    assert_eq!(
        snap["docs"].as_u64(),
        Some(0),
        "refused doc put must post 0 docs"
    );
    assert_eq!(
        snap["log_post_hits"].as_u64(),
        Some(0),
        "group log add while removal is staged must post 0 log entries"
    );
    assert_eq!(
        snap["commit_hits"].as_u64(),
        Some(3),
        "`group send` and `group react` must each send the staged removal again, `doc put` and `group log add` must not"
    );

    // 4. `channel read` MUST remain observe-only, succeed cleanly, and decrypt epoch-1 messages
    //    without replaying POST /mls/commit.
    let rd = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "read", &chn_s],
    )
    .await?;
    assert!(
        rd.status.success(),
        "channel read must stay observe-only while removal is staged: {}",
        String::from_utf8_lossy(&rd.stderr)
    );
    assert!(
        String::from_utf8_lossy(&rd.stdout).contains("epoch1-before-removal"),
        "channel read must decrypt epoch-1 message cleanly"
    );
    // Background drain after `group read` must ALSO keep 0 log POSTs while removal is staged.
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Inspect {
            f: Box::new(move |st| json!({ "log_post_hits": st.channels[&chn_raw].log_post_hits })),
            reply: tx,
        })
        .await?;
    assert_eq!(
        rx.await?["log_post_hits"].as_u64(),
        Some(0),
        "group read background drain must post 0 log entries while removal is staged"
    );

    // 5. Inject `429 RATE_LIMITED` during `sync-mls` replay -> MUST preserve the staged removal
    //    (never clear it on 429 while the original POST may still hold the in-flight slot!).
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Mutate {
            f: Box::new(move |st| {
                if let Some(ch) = st.channels.get_mut(&chn_raw) {
                    ch.inject_mls_commit_error = Some((
                        StatusCode::TOO_MANY_REQUESTS,
                        "RATE_LIMITED".to_string(),
                        "in-flight commit slot busy".to_string(),
                        None,
                        true,
                    ));
                }
            }),
            done: tx,
        })
        .await?;
    rx.await?;

    let sync_429 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_s],
    )
    .await?;
    assert_eq!(
        sync_429.status.code(),
        Some(1),
        "429 during sync-mls replay must exit 1 (retryable): {}",
        String::from_utf8_lossy(&sync_429.stderr)
    );
    let sync_429_stderr = String::from_utf8_lossy(&sync_429.stderr);
    let sync_429_err = sync_429_stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["level"].as_str() == Some("error"))
        .ok_or_else(|| format!("expected JSON error line on 429 sync-mls: {sync_429_stderr}"))?;
    assert_eq!(sync_429_err["code"].as_str(), Some("RATE_LIMITED"));
    assert_eq!(sync_429_err["retryable"].as_bool(), Some(true));

    // Bare `hgy group sync-mls` (without group ID) also keeps a transient still-staged failure
    // retryable (`retryable: true`) while preserving the staged removal on disk.
    let bare_429 = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls"],
    )
    .await?;
    assert_eq!(
        bare_429.status.code(),
        Some(1),
        "bare sync-mls on 429 replay must exit 1 (retryable): {}",
        String::from_utf8_lossy(&bare_429.stderr)
    );
    let bare_429_stderr = String::from_utf8_lossy(&bare_429.stderr);
    let bare_429_err = bare_429_stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["level"].as_str() == Some("error"))
        .ok_or_else(|| {
            format!("expected JSON error line on bare 429 sync-mls: {bare_429_stderr}")
        })?;
    assert_eq!(bare_429_err["code"].as_str(), Some("RATE_LIMITED"));
    assert_eq!(bare_429_err["retryable"].as_bool(), Some(true));
    let st_after_429 = load_mls_state_for_test(
        &alice_mls_path,
        pass.as_bytes(),
        &alice.aid_str,
        &alice_dev_s,
        &server_url,
        &alice_signer,
        now_ms + 20_000,
    )?
    .state;
    assert!(
        st_after_429.pending_commits.contains_key(&chn_s),
        "429 on sync-mls replay MUST preserve staged removal instead of dropping it"
    );
    let still_blocked = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "send",
            &chn_s,
            "--body",
            "still-blocked-after-429",
        ],
    )
    .await?;
    assert_eq!(
        still_blocked.status.code(),
        Some(1),
        "channel send must stay refused after 429 replay failure"
    );

    // 6. Clear server fault and re-run `remove-member`: entry-replay promotes the staged removal
    //    to epoch 2 cleanly (exit 0 instead of spurious `NOT_FOUND`) and unlocks post-removal sends!
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Mutate {
            f: Box::new(move |st| {
                if let Some(ch) = st.channels.get_mut(&chn_raw) {
                    ch.inject_mls_commit_error = None;
                }
            }),
            done: tx,
        })
        .await?;
    rx.await?;

    let rem_retry = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(
        rem_retry.status.success(),
        "retried remove-member after 503/429 must succeed via entry-replay idempotency: {}",
        String::from_utf8_lossy(&rem_retry.stderr)
    );
    let rem_json: Value = serde_json::from_slice(&rem_retry.stdout)?;
    assert_eq!(rem_json["mls_epoch"].as_u64(), Some(2));

    let post_send = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "send",
            &chn_s,
            "--body",
            "post-removal-epoch2-secret",
        ],
    )
    .await?;
    assert!(
        post_send.status.success(),
        "channel send after removal settles must succeed at epoch 2: {}",
        String::from_utf8_lossy(&post_send.stderr)
    );
    let post_json: Value = serde_json::from_slice(&post_send.stdout)?;
    assert_eq!(post_json["mls_epoch"].as_u64(), Some(2));

    // Once the removal settled at epoch 2, the queued log entry landed ONCE under epoch 2,
    // Alice decrypts it with epoch 2's log key, and removed member Bob cannot decrypt it with
    // his epoch-1 log key.
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Inspect {
            f: Box::new(move |st| {
                let c = &st.channels[&chn_raw];
                json!({
                    "log_post_hits": c.log_post_hits,
                    "log_entries": c.log_entries,
                })
            }),
            reply: tx,
        })
        .await?;
    let log_snap = rx.await?;
    assert_eq!(
        log_snap["log_post_hits"].as_u64(),
        Some(1),
        "queued log entry must land ONCE after removal settles: {log_snap}"
    );
    let posted_entries: Vec<AddGroupLogEntryRequestDto> =
        serde_json::from_value(log_snap["log_entries"].clone())?;
    assert_eq!(posted_entries.len(), 1);
    let posted_log = &posted_entries[0];
    assert_eq!(posted_log.mls_epoch, 2);

    let entry_nonce: [u8; 16] = b64_decode(&posted_log.entry_nonce_b64)?
        .try_into()
        .map_err(|_| "16-byte entry_nonce")?;
    let aead_nonce: [u8; 12] = b64_decode(&posted_log.nonce_b64)?
        .try_into()
        .map_err(|_| "12-byte nonce")?;
    let ct = b64_decode(&posted_log.ciphertext_b64)?;

    // Derive Alice's post-removal epoch-2 log key and Bob's pre-removal epoch-1 log key.
    let mut alice_after = load_mls_state_for_test(
        &alice_mls_path,
        pass.as_bytes(),
        &alice.aid_str,
        &alice_dev_s,
        &server_url,
        &alice_signer,
        now_ms + 30_000,
    )?;
    let alice_grp = alice_after
        .load_channel_group(&chn_s)?
        .ok_or("alice epoch-2 group missing")?;
    assert_eq!(alice_grp.epoch().as_u64(), 2);
    let alice_epoch2_key = alice_after
        .client
        .derive_group_log_key(&alice_grp, chn_raw)?;
    let (_, decrypted_text) = open_group_log_entry(
        &alice_epoch2_key,
        chn_raw,
        alice_aid,
        &entry_nonce,
        2,
        &aead_nonce,
        &ct,
    )?;
    assert_eq!(decrypted_text, "must-not-leak-log-to-bob");

    let bob_mls_path = resolve_mls_state_path(None, &bob.ks_path);
    let bob_ks = load_keystore(&bob.ks_path, pass.as_bytes())?;
    let bob_signer = bob_ks.device_signer()?;
    let bob_dev_s = format_typed_id(IdKind::Device, bob_did);
    let mut bob_state = load_mls_state_for_test(
        &bob_mls_path,
        pass.as_bytes(),
        &bob.aid_str,
        &bob_dev_s,
        &server_url,
        &bob_signer,
        now_ms + 30_000,
    )?;
    let bob_grp = bob_state
        .load_channel_group(&chn_s)?
        .ok_or("bob epoch-1 group missing")?;
    assert_eq!(bob_grp.epoch().as_u64(), 1);
    let bob_epoch1_key = bob_state.client.derive_group_log_key(&bob_grp, chn_raw)?;
    assert!(
        open_group_log_entry(
            &bob_epoch1_key,
            chn_raw,
            alice_aid,
            &entry_nonce,
            2,
            &aead_nonce,
            &ct,
        )
        .is_err(),
        "removed member Bob must not be able to decrypt the post-removal epoch-2 log entry"
    );

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

/// Fable round-2 RR1 regression test: a staged REMOVE that loses its epoch to a rival commit
/// MUST NEVER be dropped silently (which would let `sync-mls` exit 0 and subsequent sends encrypt
/// to the still-present target member).
///
/// Verifies all three paths:
/// 1. Rival commit occupies `target_epoch` -> `hgy group sync-mls <chn>` warns on stderr naming
///    the target agent, clears the defeated staged removal, and fails ONCE with non-retryable
///    `CONFLICT` (exit 1) naming `hgy group remove-member --group <chn> --agent <target>`.
/// 2. Rival commit occupies `target_epoch` -> `hgy group send <chn>` warns on stderr, clears the
///    defeated staged removal, and fails ONCE with non-retryable `CONFLICT` (exit 1) sending 0
///    messages (never encrypting plaintext to the un-removed member).
/// 3. Rival commit occupies `target_epoch` -> re-running `hgy group remove-member --group <chn>
///    --agent <target>` warns on stderr, clears the defeated staged removal, catches up past the
///    rival commit, and commits the removal at the next epoch cleanly in ONE command (exit 0).
#[tokio::test]
async fn rr1_dropped_staged_removal_warns_fails_once_conflict_and_restages_on_remove_member_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = temp_dir("rr1-dropped-removal")?;
    let pass = "rr1-removal-passphrase";
    let (alice_aid, alice_did) = (973_001u64, 973_101u64);
    let (bob_aid, bob_did) = (973_002u64, 973_102u64);
    let (carol_aid, carol_did) = (973_003u64, 973_103u64);
    let chn_raw = 973_901u64;
    let chn_s = format_typed_id(IdKind::Channel, chn_raw);

    let mut mock = MultiChannelMockState::new();
    let mut ch = ChannelMockState::new(alice_aid, vec![alice_aid, bob_aid, carol_aid]);
    ch.allow_external_commit = true;
    mock.channels.insert(chn_raw, ch);
    let (server_url, cmd_tx, stop_tx, mut tasks) = spawn_mock_server(mock).await?;

    let mut reg_mock = MultiChannelMockState::new();
    let alice = init_agent_fixture(
        &tmp,
        "alice",
        alice_aid,
        alice_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let bob = init_agent_fixture(
        &tmp,
        "bob",
        bob_aid,
        bob_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let carol = init_agent_fixture(
        &tmp,
        "carol",
        carol_aid,
        carol_did,
        pass,
        &server_url,
        &mut reg_mock,
    )
    .await?;
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Mutate {
            f: Box::new(move |st| {
                st.agents = reg_mock.agents;
                st.tokens = reg_mock.tokens;
            }),
            done: tx,
        })
        .await?;
    rx.await?;
    for ag in [&alice, &bob, &carol] {
        bind_agent_fixture(ag, &server_url).await?;
    }
    make_own_open_groups(&alice, &[], &server_url, &cmd_tx).await?;

    // Bootstrap channel at epoch 1 with Alice + Bob.
    assert!(
        run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &["--json", "group", "sync-mls", "--upload-key-packages"],
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_s],
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "add-member",
                &chn_s,
                "--agent",
                &bob.aid_str
            ],
        )
        .await?
        .status
        .success()
    );
    assert!(
        run_bba(
            &bob.dir,
            &server_url,
            &bob.ks_path,
            &bob.pass_file,
            &["--json", "group", "join", &chn_s],
        )
        .await?
        .status
        .success()
    );

    let expected_rerun = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {} group remove-member --group {chn_s} --agent {}",
        alice.ks_path.display(),
        alice.pass_file.display(),
        bob.aid_str
    );

    // Helper: inject 503 so Alice's `remove-member --agent bob` stages locally without committing.
    let stage_remove_under_503 = || async {
        let (tx, rx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_raw) {
                        ch.inject_mls_commit_error = Some((
                            StatusCode::SERVICE_UNAVAILABLE,
                            "SERVICE_UNAVAILABLE".to_string(),
                            "simulated transient 503 during remove-member".to_string(),
                            None,
                            true,
                        ));
                    }
                }),
                done: tx,
            })
            .await?;
        rx.await?;
        let rem_503 = run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &[
                "--json",
                "group",
                "remove-member",
                "--group",
                &chn_s,
                "--agent",
                &bob.aid_str,
            ],
        )
        .await?;
        assert!(!rem_503.status.success());
        let stderr_503 = String::from_utf8_lossy(&rem_503.stderr);
        assert!(
            stderr_503.contains(&expected_rerun),
            "unsettled removal hint must recommend `{expected_rerun}`: {stderr_503}"
        );
        // Clear injected 503 so rival External Commit / subsequent calls succeed.
        let (tx, rx) = oneshot::channel();
        cmd_tx
            .send(ServerCmd::Mutate {
                f: Box::new(move |st| {
                    if let Some(ch) = st.channels.get_mut(&chn_raw) {
                        ch.inject_mls_commit_error = None;
                    }
                }),
                done: tx,
            })
            .await?;
        rx.await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    };

    // Case 1: Alice stages removal of Bob (1 -> 2), Carol wins epoch 2 via External Commit,
    // then Alice runs `hgy group sync-mls <chn>` -> MUST warn + fail ONCE with non-retryable CONFLICT!
    stage_remove_under_503().await?;
    assert!(
        run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &["--json", "group", "join", &chn_s],
        )
        .await?
        .status
        .success()
    );

    let sync_after_rival = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_s],
    )
    .await?;
    assert_eq!(
        sync_after_rival.status.code(),
        Some(1),
        "sync-mls observing a rival-defeated staged removal must fail ONCE with non-retryable CONFLICT (exit 1): stderr={}",
        String::from_utf8_lossy(&sync_after_rival.stderr)
    );
    let sync_stderr = String::from_utf8_lossy(&sync_after_rival.stderr);
    assert!(
        sync_stderr.contains(&bob.aid_str)
            && sync_stderr.contains("was NOT applied")
            && sync_stderr.contains(&expected_rerun),
        "sync-mls dropped-removal stderr must warn naming Bob and `{expected_rerun}`: {sync_stderr}"
    );
    let err_objs: Vec<Value> = sync_stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    let err_json = err_objs
        .iter()
        .find(|v| v["level"].as_str() == Some("error"))
        .ok_or_else(|| format!("expected JSON error line on stderr: {sync_stderr}"))?;
    assert_eq!(err_json["code"].as_str(), Some("CONFLICT"));
    assert_eq!(err_json["retryable"].as_bool(), Some(false));

    // Pending commit was cleared, so a follow-up `sync-mls` succeeds cleanly (failing only ONCE).
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_s],
        )
        .await?
        .status
        .success()
    );

    // Case 1b: Definitive non-CAS replay `409 CONFLICT` (for example a renewed pass defeating a
    // staged removal without advancing the epoch): `sync-mls <chn>` clears the staged removal,
    // warns on stderr, and marks the returned `CONFLICT` non-retryable (`retryable: false`).
    stage_remove_under_503().await?;
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Mutate {
            f: Box::new(move |st| {
                if let Some(ch) = st.channels.get_mut(&chn_raw) {
                    ch.inject_mls_commit_error = Some((
                        StatusCode::CONFLICT,
                        "CONFLICT".to_string(),
                        "member pass was renewed before removal replay".to_string(),
                        None,
                        true,
                    ));
                }
            }),
            done: tx,
        })
        .await?;
    rx.await?;
    let replay_conflict = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls", &chn_s],
    )
    .await?;
    assert_eq!(
        replay_conflict.status.code(),
        Some(1),
        "definitive replay CONFLICT after clearing staged removal must exit 1: stderr={}",
        String::from_utf8_lossy(&replay_conflict.stderr)
    );
    let replay_conflict_stderr = String::from_utf8_lossy(&replay_conflict.stderr);
    assert!(
        replay_conflict_stderr.contains(&bob.aid_str)
            && replay_conflict_stderr.contains("was NOT applied")
            && replay_conflict_stderr.contains(&expected_rerun),
        "definitive replay CONFLICT stderr must warn naming Bob and `{expected_rerun}`: {replay_conflict_stderr}"
    );
    let replay_conflict_err = replay_conflict_stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["level"].as_str() == Some("error"))
        .ok_or_else(|| {
            format!("expected JSON error line on replay CONFLICT: {replay_conflict_stderr}")
        })?;
    assert_eq!(replay_conflict_err["code"].as_str(), Some("CONFLICT"));
    assert_eq!(replay_conflict_err["retryable"].as_bool(), Some(false));
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Mutate {
            f: Box::new(move |st| {
                if let Some(ch) = st.channels.get_mut(&chn_raw) {
                    ch.inject_mls_commit_error = None;
                }
            }),
            done: tx,
        })
        .await?;
    rx.await?;
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_s],
        )
        .await?
        .status
        .success()
    );

    // Case 1c: Bare `hgy group sync-mls --json` (without a group ID) after a rival commit wins
    // `target_epoch`: must preserve `retryable: false` and the removal rerun hint on the aggregate
    // `CONFLICT` error, keep the `failed_groups` JSON row shape unchanged, and omit the generic
    // `(retry with \`hgy group sync-mls ...\`)` stderr suffix.
    stage_remove_under_503().await?;
    fs::remove_file(resolve_mls_state_path(None, &carol.ks_path))?;
    assert!(
        run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &["--json", "group", "join", &chn_s],
        )
        .await?
        .status
        .success()
    );
    let bare_after_rival = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &["--json", "group", "sync-mls"],
    )
    .await?;
    assert_eq!(
        bare_after_rival.status.code(),
        Some(1),
        "bare sync-mls observing a rival-defeated staged removal must exit 1: stderr={}",
        String::from_utf8_lossy(&bare_after_rival.stderr)
    );
    let bare_stdout: Value = serde_json::from_slice(&bare_after_rival.stdout)?;
    let failed_rows = bare_stdout["failed_groups"]
        .as_array()
        .ok_or_else(|| format!("expected failed_groups in bare sync-mls stdout: {bare_stdout}"))?;
    assert_eq!(failed_rows.len(), 1, "{bare_stdout}");
    assert_eq!(failed_rows[0]["group_id"].as_str(), Some(chn_s.as_str()));
    assert_eq!(failed_rows[0]["code"].as_str(), Some("CONFLICT"));
    assert!(
        failed_rows[0].get("retryable").is_none() && failed_rows[0].get("hint").is_none(),
        "failed_groups row JSON shape must remain unchanged: {}",
        failed_rows[0]
    );
    let bare_stderr = String::from_utf8_lossy(&bare_after_rival.stderr);
    assert!(
        bare_stderr.contains(&bob.aid_str)
            && bare_stderr.contains("was NOT applied")
            && bare_stderr.contains(&expected_rerun),
        "bare sync-mls stderr must warn naming Bob and `{expected_rerun}`: {bare_stderr}"
    );
    assert!(
        !bare_stderr.contains("(retry with `hgy "),
        "bare sync-mls must omit the generic retry suffix for non-retryable dropped removal: {bare_stderr}"
    );
    let bare_err = bare_stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["level"].as_str() == Some("error"))
        .ok_or_else(|| format!("expected JSON error line on bare sync-mls: {bare_stderr}"))?;
    assert_eq!(bare_err["code"].as_str(), Some("CONFLICT"));
    assert_eq!(bare_err["retryable"].as_bool(), Some(false));
    assert!(
        bare_err["hint"]
            .as_str()
            .is_some_and(|h| h.contains(&expected_rerun)),
        "bare sync-mls aggregate CONFLICT must preserve removal rerun hint: {bare_err}"
    );
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_s],
        )
        .await?
        .status
        .success()
    );

    // Case 2: Alice stages removal of Bob (3 -> 4), Carol deletes local MLS state and rejoins via
    // External Commit winning epoch 4, then Alice runs `hgy group send <chn>` -> MUST warn +
    // fail ONCE with non-retryable CONFLICT and post ZERO messages!
    stage_remove_under_503().await?;
    fs::remove_file(resolve_mls_state_path(None, &carol.ks_path))?;
    assert!(
        run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &["--json", "group", "join", &chn_s],
        )
        .await?
        .status
        .success()
    );

    let send_after_rival = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "send",
            &chn_s,
            "--body",
            "must-not-encrypt-while-bob-remains",
        ],
    )
    .await?;
    assert_eq!(
        send_after_rival.status.code(),
        Some(1),
        "channel send after rival-defeated removal must fail ONCE with non-retryable CONFLICT: stderr={}",
        String::from_utf8_lossy(&send_after_rival.stderr)
    );
    let send_stderr = String::from_utf8_lossy(&send_after_rival.stderr);
    assert!(
        send_stderr.contains(&bob.aid_str)
            && send_stderr.contains("was NOT applied")
            && send_stderr.contains(&expected_rerun),
        "send dropped-removal stderr must warn naming Bob and `{expected_rerun}`: {send_stderr}"
    );
    let send_err_objs: Vec<Value> = send_stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    let send_err_json = send_err_objs
        .iter()
        .find(|v| v["level"].as_str() == Some("error"))
        .ok_or_else(|| format!("expected JSON error line on stderr: {send_stderr}"))?;
    assert_eq!(send_err_json["code"].as_str(), Some("CONFLICT"));
    assert_eq!(send_err_json["retryable"].as_bool(), Some(false));
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Inspect {
            f: Box::new(move |st| json!({ "msgs": st.channels[&chn_raw].messages.len() })),
            reply: tx,
        })
        .await?;
    assert_eq!(
        rx.await?["msgs"].as_u64(),
        Some(0),
        "refused send after rival-defeated removal must post 0 messages"
    );

    // Sync Alice to epoch 4 before Case 3.
    assert!(
        run_bba(
            &alice.dir,
            &server_url,
            &alice.ks_path,
            &alice.pass_file,
            &["--json", "group", "sync-mls", &chn_s],
        )
        .await?
        .status
        .success()
    );

    // Case 3: Alice stages removal of Bob (4 -> 5), Carol wins epoch 5 via External Commit, then
    // Alice re-runs `hgy group remove-member --group <chn> --agent <bob>` -> MUST warn, clear,
    // catch up to epoch 5, and commit Bob's removal at epoch 6 cleanly in ONE shot!
    stage_remove_under_503().await?;
    fs::remove_file(resolve_mls_state_path(None, &carol.ks_path))?;
    assert!(
        run_bba(
            &carol.dir,
            &server_url,
            &carol.ks_path,
            &carol.pass_file,
            &["--json", "group", "join", &chn_s],
        )
        .await?
        .status
        .success()
    );

    let restage_rem = run_bba(
        &alice.dir,
        &server_url,
        &alice.ks_path,
        &alice.pass_file,
        &[
            "--json",
            "group",
            "remove-member",
            "--group",
            &chn_s,
            "--agent",
            &bob.aid_str,
        ],
    )
    .await?;
    assert!(
        restage_rem.status.success(),
        "re-running matching remove-member after rival commit must catch up and re-stage cleanly in one shot: {}",
        String::from_utf8_lossy(&restage_rem.stderr)
    );
    let restage_stderr = String::from_utf8_lossy(&restage_rem.stderr);
    assert!(
        restage_stderr.contains(&bob.aid_str) && restage_stderr.contains("was NOT applied"),
        "one-shot remove-member re-stage must still warn on stderr that prior staged removal lost: {restage_stderr}"
    );
    let restage_json: Value = serde_json::from_slice(&restage_rem.stdout)?;
    assert_eq!(restage_json["mls_epoch"].as_u64(), Some(6));

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}
