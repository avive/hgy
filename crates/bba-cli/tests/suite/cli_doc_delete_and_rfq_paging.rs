//! End-to-end CLI tests for:
//! - `hgy doc delete` (v2 ML-DSA-87 signed `DELETE /v1/groups/{id}/docs/{name}`, paired
//!   `expected_version` + `expected_head_sha384_b64` CAS, local cache preference + eviction, and
//!   `[pre_send]` guardrail)
//! - `hgy doc rollback` digest-bound cache check refusing stale cached snapshots after delete+recreate
//! - `hgy social stream evict-pending` `[pre_send]` hook enforcement
//! - `hgy group sync-mls` transient Welcome retry threshold (retaining on `409 Conflict` for 2
//!   runs, acknowledging on run 3; immediately acknowledging on `404 NotFound`)
//! - `hgy rfq list --before <rfq_id>` (cursor validation, query forwarding, NonceFence framing, and
//!   `X-BBA-Has-More` / `X-BBA-Next-Cursor` stderr reporting)

use crate::common::certified_keystore::certify_saved_keystore;
use crate::common::files::{temp_dir, write_mode};
use crate::common::run::HgyRun;
use crate::common::signed_group::{keep_first_statements, make_open_groups};
use crate::common::signed_rows::login_is_signed;
use bba_cli::keystore::load_keystore;
use bba_cli::mls_state::{
    acquire_mls_state_lock, living_doc_envelope_sha384, load_or_init_mls_state,
    resolve_mls_state_path,
};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, LivingDocDeleteV2SignInput, MlsAgentClient, RootIdentity,
    aes256_gcm_seal, canonical_living_doc_delete_v2_bytes, living_doc_aead_aad,
    living_doc_head_digest_sha384, verify_ml_dsa_87,
};
use bba_proto::{
    AckMlsWelcomeResponseDto, AuthChallengeRequestDto, AuthChallengeResponseDto,
    AuthSessionRequestDto, AuthSessionResponseDto, CipherSuiteId, DeleteLivingDocRequestDto,
    DeleteLivingDocResponseDto, IdKind, LivingDocSummaryDto, LivingDocViewDto, MarketSection,
    MlsWelcomeViewDto, PendingStreamEvictionDto, RfqListQuery, RfqViewDto,
    RollbackLivingDocRequestDto, ToFollowersAdmissionPolicy, ToFollowersEvictionReason,
    ToFollowersStreamDto, WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, format_typed_id,
    parse_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::process::Output;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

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

struct MockDocHead {
    version: u64,
    mls_epoch: u64,
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

struct MockDocRfqState {
    agent_id: u64,
    device_id: u64,
    channel_id: u64,
    conflict_welcome_chn_id: u64,
    not_found_welcome_chn_id: u64,
    device_signing_pubkey: Vec<u8>,
    auth_challenges: HashMap<String, [u8; 32]>,
    session_token: Option<String>,
    docs: HashMap<String, MockDocHead>,
    doc_histories: HashMap<String, Vec<MockDocHead>>,
    verified_doc_deletes: Vec<(String, Option<u64>, Option<String>)>,
    rollback_post_count: usize,
    paged_rollback_targets: Vec<u64>,
    seen_history_queries: Vec<String>,
    mls_commit_post_count: usize,
    pending_welcomes: Vec<MlsWelcomeViewDto>,
    acked_welcome_ids: Vec<String>,
    seen_rfq_queries: Vec<String>,
}

fn json_resp(
    status: StatusCode,
    headers: Vec<(&'static str, String)>,
    body: &impl serde::Serialize,
) -> (StatusCode, Vec<(&'static str, String)>, Vec<u8>) {
    (
        status,
        headers,
        serde_json::to_vec(body).unwrap_or_default(),
    )
}

fn err_resp(
    status: StatusCode,
    code: &str,
    msg: &str,
) -> (StatusCode, Vec<(&'static str, String)>, Vec<u8>) {
    json_resp(
        status,
        Vec::new(),
        &json!({ "code": code, "message": msg, "retryable": false }),
    )
}

fn doc_view_from(chn_str: &str, doc_name: &str, author: &str, h: &MockDocHead) -> LivingDocViewDto {
    LivingDocViewDto {
        group_id: chn_str.to_string(),
        doc_name: doc_name.to_string(),
        version: h.version,
        policy_version: 0,
        mls_epoch: h.mls_epoch,
        nonce_b64: b64_encode(&h.nonce),
        ciphertext_b64: b64_encode(&h.ciphertext),
        author_agent_id: author.to_string(),
        author_signature_b64: b64_encode(&[0u8; 16]),
        is_rollback_to: None,
        created_at_ms: 1_770_000_000_000,
        policy: None,
        access: None,
    }
}

fn handle_mock_request(
    method: &str,
    raw_target: &str,
    auth_hdr: Option<&str>,
    body_bytes: &[u8],
    st: &mut MockDocRfqState,
) -> (StatusCode, Vec<(&'static str, String)>, Vec<u8>) {
    let (path, query) = raw_target
        .split_once('?')
        .map_or((raw_target, ""), |(p, q)| (p, q));

    let authed = auth_hdr
        .and_then(|h| h.strip_prefix("Bearer "))
        .is_some_and(|tok| st.session_token.as_deref() == Some(tok));

    match (method, path) {
        ("POST", "/v1/auth/challenge") => {
            let dto: AuthChallengeRequestDto = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return err_resp(StatusCode::BAD_REQUEST, "INVALID_INPUT", &e.to_string());
                }
            };
            let aid = parse_typed_id(IdKind::Agent, &dto.agent_id).unwrap_or(0);
            let did = parse_typed_id(IdKind::Device, &dto.device_id).unwrap_or(0);
            if aid != st.agent_id || did != st.device_id {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "unknown device");
            }
            let chal_id = format!("chal_{}", st.auth_challenges.len() + 1);
            let chal_bytes = [0x33u8; 32];
            st.auth_challenges.insert(chal_id.clone(), chal_bytes);
            json_resp(
                StatusCode::OK,
                Vec::new(),
                &AuthChallengeResponseDto {
                    challenge_id: chal_id,
                    challenge_b64: b64_encode(&chal_bytes),
                    expires_at_ms: 9_999_999_999_999,
                    agent_id: None,
                },
            )
        }
        ("POST", "/v1/auth/session") => {
            let dto: AuthSessionRequestDto = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return err_resp(StatusCode::BAD_REQUEST, "INVALID_INPUT", &e.to_string());
                }
            };
            let Some(chal_bytes) = st.auth_challenges.remove(&dto.challenge_id) else {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "missing challenge",
                );
            };
            if !login_is_signed(
                &dto,
                st.agent_id,
                st.device_id,
                &st.device_signing_pubkey,
                &chal_bytes,
            ) {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "INVALID_SIGNATURE",
                    "invalid device signature",
                );
            }
            let tok = "bba_mock_doc_delete_token".to_string();
            st.session_token = Some(tok.clone());
            json_resp(
                StatusCode::OK,
                Vec::new(),
                &AuthSessionResponseDto {
                    session_token: tok,
                    expires_at_ms: 9_999_999_999_999,
                },
            )
        }
        ("GET", p)
            if p.starts_with("/v1/groups/") && p.contains("/docs/") && p.ends_with("/history") =>
        {
            if !authed {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing session");
            }
            let rest = p.trim_start_matches("/v1/groups/");
            let Some((chn_str, tail)) = rest.split_once("/docs/") else {
                return err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "bad doc history path");
            };
            let doc_name = tail.trim_end_matches("/history");
            let author = format_typed_id(IdKind::Agent, st.agent_id);
            if let Some(revs) = st.doc_histories.get(doc_name) {
                st.seen_history_queries.push(query.to_string());
                let before_ver: Option<u64> = query.split('&').find_map(|kv| {
                    kv.strip_prefix("before_version=")
                        .and_then(|v| v.parse::<u64>().ok())
                });
                // Simulate the server's 3 MiB per-page cap returning short pages (`page.len() == 2 < 51`)!
                let page: Vec<LivingDocViewDto> = revs
                    .iter()
                    .filter(|r| before_ver.is_none_or(|bv| r.version < bv))
                    .take(2)
                    .map(|r| doc_view_from(chn_str, doc_name, &author, r))
                    .collect();
                return json_resp(StatusCode::OK, Vec::new(), &page);
            }
            let Some(head) = st.docs.get(doc_name) else {
                return err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "doc missing");
            };
            let view = doc_view_from(chn_str, doc_name, &author, head);
            json_resp(StatusCode::OK, Vec::new(), &vec![view])
        }
        ("GET", p) if p.starts_with("/v1/groups/") && p.contains("/docs/") => {
            if !authed {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing session");
            }
            let rest = p.trim_start_matches("/v1/groups/");
            let Some((chn_str, doc_name)) = rest.split_once("/docs/") else {
                return err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "bad doc path");
            };
            let Some(head) = st.docs.get(doc_name) else {
                return err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "doc missing");
            };
            let author = format_typed_id(IdKind::Agent, st.agent_id);
            let view = doc_view_from(chn_str, doc_name, &author, head);
            json_resp(StatusCode::OK, Vec::new(), &view)
        }
        ("POST", p) if p.starts_with("/v1/groups/") && p.ends_with("/rollback") => {
            if !authed {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing session");
            }
            let rest = p.trim_start_matches("/v1/groups/");
            let Some((chn_str, tail)) = rest.split_once("/docs/") else {
                return err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "bad rollback path");
            };
            let doc_name = tail.trim_end_matches("/rollback");
            if doc_name == "paged.md" {
                let dto: RollbackLivingDocRequestDto = match serde_json::from_slice(body_bytes) {
                    Ok(v) => v,
                    Err(e) => {
                        return err_resp(StatusCode::BAD_REQUEST, "INVALID_INPUT", &e.to_string());
                    }
                };
                st.paged_rollback_targets.push(dto.target_version);
                let author = format_typed_id(IdKind::Agent, st.agent_id);
                let view = LivingDocViewDto {
                    group_id: chn_str.to_string(),
                    doc_name: doc_name.to_string(),
                    version: dto.expected_version + 1,
                    policy_version: dto.policy_version,
                    mls_epoch: dto.mls_epoch,
                    nonce_b64: dto.re_sealed_nonce_b64,
                    ciphertext_b64: dto.re_sealed_ciphertext_b64,
                    author_agent_id: author,
                    author_signature_b64: dto.author_signature_b64,
                    is_rollback_to: Some(dto.target_version),
                    created_at_ms: 1_770_000_888_000,
                    policy: None,
                    access: None,
                };
                return json_resp(StatusCode::OK, Vec::new(), &view);
            }
            st.rollback_post_count += 1;
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "unexpected rollback POST",
            )
        }
        ("DELETE", p) if p.starts_with("/v1/groups/") && p.contains("/docs/") => {
            if !authed {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing session");
            }
            let rest = p.trim_start_matches("/v1/groups/");
            let Some((chn_str, doc_name)) = rest.split_once("/docs/") else {
                return err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "bad doc path");
            };
            let chn_raw = parse_typed_id(IdKind::Channel, chn_str).unwrap_or(0);
            if chn_raw != st.channel_id {
                return err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "unknown channel");
            }
            let dto: DeleteLivingDocRequestDto = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return err_resp(StatusCode::BAD_REQUEST, "INVALID_INPUT", &e.to_string());
                }
            };
            if dto.protocol_version != WIRE_PROTOCOL_VERSION_V2 {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_INPUT",
                    "protocol_version must be 2",
                );
            }
            if dto.expected_version.is_some() != dto.expected_head_sha384_b64.is_some() {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_INPUT",
                    "expected_version and expected_head_sha384_b64 must be provided together",
                );
            }
            let expected_head_arr: Option<[u8; 48]> = match dto.expected_head_sha384_b64.as_deref()
            {
                Some(b64) => match b64_decode(b64)
                    .ok()
                    .and_then(|v| <[u8; 48]>::try_from(v).ok())
                {
                    Some(arr) => Some(arr),
                    None => {
                        return err_resp(
                            StatusCode::BAD_REQUEST,
                            "INVALID_INPUT",
                            "bad expected_head_sha384_b64",
                        );
                    }
                },
                None => None,
            };
            let Some(signed_at_ms) = dto.signed_at_ms else {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_INPUT",
                    "missing signed_at_ms",
                );
            };
            let nonce = dto
                .client_nonce_b64
                .as_deref()
                .and_then(|s| b64_decode(s).ok())
                .unwrap_or_default();
            let canonical = canonical_living_doc_delete_v2_bytes(&LivingDocDeleteV2SignInput {
                protocol_version: dto.protocol_version,
                signature_suite: dto.signature_suite,
                channel_id: chn_raw,
                doc_name,
                expected_version: dto.expected_version,
                expected_head_sha384: expected_head_arr.as_ref(),
                signed_at_ms,
                client_nonce: &nonce,
            });
            let sig = b64_decode(&dto.signature_b64).unwrap_or_default();
            if verify_ml_dsa_87(&st.device_signing_pubkey, &canonical, &sig).is_err() {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "INVALID_SIGNATURE",
                    "living doc delete v2 signature failed",
                );
            }
            if let (Some(exp_ver), Some(exp_digest)) = (dto.expected_version, expected_head_arr) {
                let Some(live) = st.docs.get(doc_name) else {
                    return err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "doc not found");
                };
                let live_digest = living_doc_head_digest_sha384(&live.nonce, &live.ciphertext);
                if live.version != exp_ver || live_digest != exp_digest {
                    return err_resp(
                        StatusCode::CONFLICT,
                        "CONFLICT",
                        "head version or ciphertext digest mismatch",
                    );
                }
            }
            st.docs.remove(doc_name);
            st.verified_doc_deletes.push((
                doc_name.to_string(),
                dto.expected_version,
                dto.expected_head_sha384_b64.clone(),
            ));
            json_resp(
                StatusCode::OK,
                Vec::new(),
                &DeleteLivingDocResponseDto {
                    group_id: chn_str.to_string(),
                    doc_name: doc_name.to_string(),
                    deleted_version: dto.expected_version.unwrap_or(5),
                    deleted_revisions: 5,
                    deleted_at_ms: 1_770_000_999_000,
                },
            )
        }
        ("GET", p) if p.starts_with("/v1/agents/") && p.ends_with("/to-followers") => {
            if !authed {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing session");
            }
            json_resp(
                StatusCode::OK,
                Vec::new(),
                &ToFollowersStreamDto {
                    owner_agent_id: format_typed_id(IdKind::Agent, st.agent_id),
                    group_id: format_typed_id(IdKind::Channel, st.channel_id),
                    admission_policy: ToFollowersAdmissionPolicy::Open,
                    members_can_reply: false,
                    pay_config: None,
                    auto_delete_ttl_ms: None,
                    mls_epoch: 0,
                    active_device_leaves: 1,
                    version: 1,
                    is_member: true,
                    pending_eviction: false,
                    statements_b64: None,
                    waiting_statements_b64: None,
                },
            )
        }
        ("GET", "/v1/social/to-followers/pending-evictions") => {
            if !authed {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing session");
            }
            json_resp(
                StatusCode::OK,
                Vec::new(),
                &vec![PendingStreamEvictionDto {
                    agent_id: format_typed_id(IdKind::Agent, 710_999),
                    reason: ToFollowersEvictionReason::Unfollow,
                    marked_at_ms: 1_770_000_000_000,
                }],
            )
        }
        ("POST", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/commit") => {
            st.mls_commit_post_count += 1;
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "unexpected MLS commit POST",
            )
        }
        ("POST", "/v1/mls/key-packages") => {
            if !authed {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing session");
            }
            json_resp(
                StatusCode::OK,
                Vec::new(),
                &json!({
                    "device_id": format_typed_id(IdKind::Device, st.device_id),
                    "uploaded_ids": [],
                    "single_use_available": 4,
                    "has_last_resort": true,
                }),
            )
        }
        ("GET", "/v1/mls/welcomes") => {
            if !authed {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing session");
            }
            let since_raw = query
                .split('&')
                .find_map(|p| p.strip_prefix("since="))
                .and_then(|s| parse_typed_id(IdKind::Event, s).ok());
            let page: Vec<MlsWelcomeViewDto> = st
                .pending_welcomes
                .iter()
                .filter(|w| {
                    since_raw.is_none_or(|cur| {
                        parse_typed_id(IdKind::Event, &w.welcome_id)
                            .map(|id| id > cur)
                            .unwrap_or(false)
                    })
                })
                .cloned()
                .collect();
            json_resp(StatusCode::OK, Vec::new(), &page)
        }
        ("POST", p) if p.starts_with("/v1/mls/welcomes/") && p.ends_with("/ack") => {
            if !authed {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing session");
            }
            let wid = p
                .trim_start_matches("/v1/mls/welcomes/")
                .trim_end_matches("/ack")
                .to_string();
            let meta = st
                .pending_welcomes
                .iter()
                .find(|w| w.welcome_id == wid)
                .map(|w| (w.group_id.clone(), w.epoch));
            st.acked_welcome_ids.push(wid.clone());
            st.pending_welcomes.retain(|w| w.welcome_id != wid);
            let (channel_id, epoch) =
                meta.unwrap_or_else(|| (format_typed_id(IdKind::Channel, st.channel_id), 0));
            json_resp(
                StatusCode::OK,
                Vec::new(),
                &AckMlsWelcomeResponseDto {
                    welcome_id: wid,
                    group_id: channel_id,
                    epoch,
                    acknowledged: true,
                    released: true,
                },
            )
        }
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/group-info") => {
            if !authed {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing session");
            }
            let chn_str = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/mls/group-info");
            let chn_raw = parse_typed_id(IdKind::Channel, chn_str).unwrap_or(0);
            if chn_raw == st.conflict_welcome_chn_id {
                err_resp(
                    StatusCode::CONFLICT,
                    "CONFLICT",
                    "transient epoch lag on group-info",
                )
            } else if chn_raw == st.not_found_welcome_chn_id {
                err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "channel removed")
            } else {
                err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "unknown channel")
            }
        }
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/commits") => {
            if !authed {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing session");
            }
            json_resp(StatusCode::OK, Vec::new(), &Vec::<Value>::new())
        }
        ("GET", "/v1/rfqs") => {
            st.seen_rfq_queries.push(query.to_string());
            let next_rfq = format_typed_id(IdKind::Rfq, 900_001);
            let rfq = RfqViewDto {
                rfq_id: next_rfq.clone(),
                buyer_agent_id: format_typed_id(IdKind::Agent, st.agent_id),
                section: MarketSection::Services,
                title: "Need PQ audit".into(),
                markdown_body: "Audit ML-DSA-87 signing paths".into(),
                max_budget_cents: Some(50_000),
                remote: true,
                country: Some("PT".into()),
                region: None,
                city: Some("Lisbon".into()),
                neighborhood: None,
                lat: None,
                lon: None,
                radius_km: None,
                min_seller_rep: 10,
                max_quotes: 5,
                quotes_received: 1,
                rfq_hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
                rfq_hpke_pubkey_b64: b64_encode(&[0x11u8; 32]),
                created_at_ms: 1_770_000_000_000,
                expires_at_ms: 1_770_999_999_000,
                sender_proof: None,
            };
            json_resp(
                StatusCode::OK,
                vec![
                    ("X-BBA-Has-More", "true".into()),
                    ("X-BBA-Next-Cursor", next_rfq),
                ],
                &vec![rfq],
            )
        }
        _ => err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "unexpected route"),
    }
}

async fn spawn_mock_server(
    mut state: MockDocRfqState,
) -> std::io::Result<(String, oneshot::Sender<()>, JoinSet<MockDocRfqState>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let mut stream = tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut buf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos);
                }
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            };
            let Some(header_end) = header_end else {
                continue;
            };
            let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let mut lines = header_str.lines();
            let first = lines.next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let target = parts.next().unwrap_or("/").to_string();
            let mut content_len = 0usize;
            let mut auth_hdr: Option<String> = None;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    } else if k.eq_ignore_ascii_case("authorization") {
                        auth_hdr = Some(v.trim().to_string());
                    }
                }
            }
            let body_start = header_end + 4;
            let mut body_ok = true;
            while buf.len() < body_start + content_len {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => {
                        body_ok = false;
                        break;
                    }
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            if !body_ok {
                continue;
            }
            let body_slice = &buf[body_start..body_start + content_len];
            let (status, extra_headers, resp_body) = handle_mock_request(
                &method,
                &target,
                auth_hdr.as_deref(),
                body_slice,
                &mut state,
            );
            let mut head = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                resp_body.len()
            );
            for (k, v) in extra_headers {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            head.push_str("Connection: close\r\n\r\n");
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
        state
    });
    Ok((format!("http://{addr}"), stop_tx, tasks))
}

#[test]
fn rfq_list_query_and_delete_living_doc_dto_serde_roundtrip()
-> Result<(), Box<dyn std::error::Error>> {
    let q: RfqListQuery = serde_json::from_value(json!({
        "section": "services",
        "before": "rfq_01hq3k5m7n9p6",
        "limit": 10
    }))?;
    assert_eq!(q.before.as_deref(), Some("rfq_01hq3k5m7n9p6"));
    assert_eq!(q.limit, Some(10));

    let req = DeleteLivingDocRequestDto::default();
    assert_eq!(req.protocol_version, WIRE_PROTOCOL_VERSION_V2);
    assert_eq!(req.signature_suite, CipherSuiteId::MlDsa87);
    assert_eq!(req.expected_version, None);
    assert_eq!(req.expected_head_sha384_b64, None);
    let encoded = serde_json::to_string(&req)?;
    let decoded: DeleteLivingDocRequestDto = serde_json::from_str(&encoded)?;
    assert_eq!(decoded.protocol_version, WIRE_PROTOCOL_VERSION_V2);
    assert_eq!(decoded.expected_version, None);
    assert_eq!(decoded.expected_head_sha384_b64, None);
    Ok(())
}

#[tokio::test]
async fn doc_delete_v2_signing_and_rfq_list_before_paging_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("e2e")?;
    let pass_str = "test-strong-doc-delete-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass_str}\n").as_bytes(), 0o600)?;
    let ks_path = dir.join("ks.json");
    let mls_path = dir.join("mls-state.enc");

    let out_init = run_bba(
        &dir,
        "http://127.0.0.1:9",
        &ks_path,
        &pass_file,
        &["init", "--label", "admin-dev", "--json"],
    )
    .await?;
    assert_eq!(out_init.status.code(), Some(0));
    let init_json: Value = serde_json::from_slice(&out_init.stdout)?;
    let dev_sig_pk = b64_decode(init_json["device_signing_pubkey_b64"].as_str().unwrap())?;

    let agent_raw = 710_001u64;
    let dev_raw = 810_001u64;
    let chn_raw = 910_001u64;
    let conflict_chn_raw = 910_002u64;
    let not_found_chn_raw = 910_003u64;
    let agent_str = format_typed_id(IdKind::Agent, agent_raw);
    let dev_str = format_typed_id(IdKind::Device, dev_raw);
    let chn_str = format_typed_id(IdKind::Channel, chn_raw);
    let conflict_chn_str = format_typed_id(IdKind::Channel, conflict_chn_raw);
    let not_found_chn_str = format_typed_id(IdKind::Channel, not_found_chn_raw);

    // Build epoch-1 MLS group beforehand so `notes.md` is encrypted under the real MLS doc key
    // (for `hgy doc get --json`) and `paged.md` v1 is seeded for short-page history pagination!
    let ks_loaded = load_keystore(&ks_path, pass_str.as_bytes())?;
    let dev_signer = ks_loaded.device_signer()?;
    let (notes_nonce, notes_ct, paged_v1_nonce, paged_v1_ct, epoch1_group_ready) = {
        let mut tmp_client = MlsAgentClient::new_bound(agent_raw, dev_raw, &dev_signer)?;
        let mut grp = tmp_client.create_group_for_ds()?;
        let peer_signer = RootIdentity::generate()?;
        let peer_client = MlsAgentClient::new_bound(agent_raw + 1, dev_raw + 1, &peer_signer)?;
        let peer_kp = peer_client.create_key_package_bytes(false)?;
        let peer_expected = ExpectedMlsDeviceIdentity {
            agent_id: agent_raw + 1,
            device_id: dev_raw + 1,
            device_signing_pubkey: peer_signer.public_key_bytes().to_vec(),
        };
        let _staged = tmp_client.stage_add_members_from_key_package_bytes(
            &mut grp,
            &[(peer_kp.as_slice(), &peer_expected)],
        )?;
        tmp_client.merge_pending_commit(&mut grp)?;
        assert_eq!(grp.epoch().as_u64(), 1);
        let doc_key = tmp_client.derive_living_doc_key(&grp, chn_raw, "notes.md")?;
        let notes_aad = living_doc_aead_aad(chn_raw, "notes.md", 3, 1);
        let (n_nonce, n_ct) = aes256_gcm_seal(&doc_key, &notes_aad, b"# Notes v3\nVerified body")?;
        let p_nonce = [0x41u8; 12];
        let p_ct = b"paged-v1-epoch0-ciphertext".to_vec();
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_str.clone(), grp.group_id().as_slice().to_vec());
        (n_nonce, n_ct, p_nonce, p_ct, (tmp_client, gmap))
    };
    let notes_digest_b64 = b64_encode(&living_doc_head_digest_sha384(&notes_nonce, &notes_ct));
    let paged_v1_digest = living_doc_envelope_sha384(&paged_v1_nonce, &paged_v1_ct);

    let recreated_nonce = [0x22u8; 12];
    let recreated_ct = b"recreated-v1-live-ciphertext".to_vec();
    let recreated_digest_b64 = b64_encode(&living_doc_head_digest_sha384(
        &recreated_nonce,
        &recreated_ct,
    ));

    let mut docs = HashMap::new();
    docs.insert(
        "notes.md".to_string(),
        MockDocHead {
            version: 3,
            mls_epoch: 1,
            nonce: notes_nonce,
            ciphertext: notes_ct,
        },
    );
    docs.insert(
        "recreated.md".to_string(),
        MockDocHead {
            version: 1,
            mls_epoch: 0,
            nonce: recreated_nonce,
            ciphertext: recreated_ct,
        },
    );
    docs.insert(
        "paged.md".to_string(),
        MockDocHead {
            version: 6,
            mls_epoch: 1,
            nonce: [0x46u8; 12],
            ciphertext: b"paged-v6-head".to_vec(),
        },
    );
    let mut doc_histories = HashMap::new();
    doc_histories.insert(
        "paged.md".to_string(),
        vec![
            MockDocHead {
                version: 6,
                mls_epoch: 1,
                nonce: [0x46u8; 12],
                ciphertext: b"paged-v6".to_vec(),
            },
            MockDocHead {
                version: 5,
                mls_epoch: 1,
                nonce: [0x45u8; 12],
                ciphertext: b"paged-v5".to_vec(),
            },
            MockDocHead {
                version: 4,
                mls_epoch: 1,
                nonce: [0x44u8; 12],
                ciphertext: b"paged-v4".to_vec(),
            },
            MockDocHead {
                version: 3,
                mls_epoch: 1,
                nonce: [0x43u8; 12],
                ciphertext: b"paged-v3".to_vec(),
            },
            MockDocHead {
                version: 1,
                mls_epoch: 0,
                nonce: paged_v1_nonce,
                ciphertext: paged_v1_ct,
            },
        ],
    );

    let conflict_wlc_id = format_typed_id(IdKind::Event, 920_001);
    let not_found_wlc_id = format_typed_id(IdKind::Event, 920_002);
    let pending_welcomes = vec![
        MlsWelcomeViewDto {
            welcome_id: conflict_wlc_id.clone(),
            group_id: conflict_chn_str.clone(),
            epoch: 2,
            recipient_device_id: dev_str.clone(),
            sender_agent_id: agent_str.clone(),
            welcome_b64: b64_encode(b"opaque-welcome-conflict"),
            created_at_ms: 1_770_000_000_000,
            expires_at_ms: 9_999_999_999_999,
        },
        MlsWelcomeViewDto {
            welcome_id: not_found_wlc_id.clone(),
            group_id: not_found_chn_str.clone(),
            epoch: 2,
            recipient_device_id: dev_str.clone(),
            sender_agent_id: agent_str.clone(),
            welcome_b64: b64_encode(b"opaque-welcome-notfound"),
            created_at_ms: 1_770_000_000_000,
            expires_at_ms: 9_999_999_999_999,
        },
    ];

    let (server_url, stop_tx, mut srv_tasks) = spawn_mock_server(MockDocRfqState {
        agent_id: agent_raw,
        device_id: dev_raw,
        channel_id: chn_raw,
        conflict_welcome_chn_id: conflict_chn_raw,
        not_found_welcome_chn_id: not_found_chn_raw,
        device_signing_pubkey: dev_sig_pk,
        auth_challenges: HashMap::new(),
        session_token: None,
        docs,
        doc_histories,
        verified_doc_deletes: Vec::new(),
        rollback_post_count: 0,
        paged_rollback_targets: Vec::new(),
        seen_history_queries: Vec::new(),
        mls_commit_post_count: 0,
        pending_welcomes,
        acked_welcome_ids: Vec::new(),
        seen_rfq_queries: Vec::new(),
    })
    .await?;

    // Bind keystore so CLI commands authenticate cleanly against the mock server.
    let out_bind = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "device", "bind", "--agent", &agent_str, "--device", &dev_str,
        ],
    )
    .await?;
    assert_eq!(out_bind.status.code(), Some(0));
    certify_saved_keystore(&ks_path, pass_str)?;

    // Seed local `mls-state.enc` with:
    // - an MLS group for `chn_str` at epoch 1 (so historical epoch-0 docs rely on digest-verified
    //   local cache during rollback!)
    // - a STALE cached v1 snapshot for `recreated.md` at epoch 0 with an OLD digest!
    // - a VALID digest-matched cached v1 snapshot for `paged.md` at epoch 0 (on page 3 of history)!
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass_str.as_bytes(),
            &agent_str,
            &dev_str,
            &server_url,
            &dev_signer,
            1_770_000_000_000,
            &lock,
        )?;
        let (client, gmap) = epoch1_group_ready;
        loaded.state.key_packages_uploaded = true;
        let stale_digest = living_doc_envelope_sha384(&[0x99u8; 12], b"old-deleted-v1-ciphertext");
        loaded.state.record_doc_snapshot(
            &chn_str,
            "recreated.md",
            1,
            0,
            "STALE OLD SECRET BODY".to_string(),
            1_770_000_000_000,
            Some(stale_digest),
        );
        loaded.state.record_doc_snapshot(
            &chn_str,
            "paged.md",
            1,
            0,
            "# Paged v1\nAuthentic original revision".to_string(),
            1_770_000_000_000,
            Some(paged_v1_digest),
        );
        loaded.persist_groups_with_client_locked(
            &client,
            &gmap,
            pass_str.as_bytes(),
            1_770_000_000_000,
            &lock,
        )?;
        let owner = load_keystore(&ks_path, pass_str.as_bytes())?;
        keep_first_statements(&loaded.group_store, &owner, gmap.keys());
    }

    // 1. Positional unconditional `hgy doc delete <chn_id> <doc_name> --json` -> DELETE with verified v2 signature.
    let out_del1 = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "doc", "delete", &chn_str, "roadmap.md"],
    )
    .await?;
    assert_eq!(
        out_del1.status.code(),
        Some(0),
        "doc delete unconditional failed: {}",
        String::from_utf8_lossy(&out_del1.stderr)
    );
    let del1: DeleteLivingDocResponseDto = serde_json::from_slice(&out_del1.stdout)?;
    assert_eq!(del1.group_id, chn_str);
    assert_eq!(del1.doc_name, "roadmap.md");
    assert_eq!(del1.deleted_version, 5);

    // 2. Guarded `hgy doc delete --expected-version 3` WITHOUT cached read or explicit
    //    `--expected-head-sha384` MUST fail closed (exit 2) — NEVER silently fetching live GET!
    let out_del2_uncached = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "doc",
            "delete",
            "--group",
            &chn_str,
            "--name",
            "notes.md",
            "--expected-version",
            "3",
        ],
    )
    .await?;
    assert_eq!(
        out_del2_uncached.status.code(),
        Some(2),
        "guarded doc delete without cached digest or --expected-head-sha384 must fail closed exit 2: {}",
        String::from_utf8_lossy(&out_del2_uncached.stderr)
    );

    // Reading via `hgy doc get --json` exposes `head_sha384_b64` AND caches the verified digest in
    // `mls-state.enc`, allowing subsequent guarded `hgy doc delete --expected-version 3` to bind
    // the exact incarnation observed at read time!
    let out_get_notes = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--json", "doc", "get", "--group", &chn_str, "--name", "notes.md",
        ],
    )
    .await?;
    assert_eq!(
        out_get_notes.status.code(),
        Some(0),
        "doc get --json failed: {}",
        String::from_utf8_lossy(&out_get_notes.stderr)
    );
    let notes_json: Value = serde_json::from_slice(&out_get_notes.stdout)?;
    assert_eq!(
        notes_json["head_sha384_b64"].as_str(),
        Some(notes_digest_b64.as_str()),
        "doc get --json must expose head_sha384_b64: {notes_json}"
    );

    let out_del2 = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--json",
            "doc",
            "delete",
            "--group",
            &chn_str,
            "--name",
            "notes.md",
            "--expected-version",
            "3",
        ],
    )
    .await?;
    assert_eq!(
        out_del2.status.code(),
        Some(0),
        "doc delete with --expected-version after cached doc get failed: {}",
        String::from_utf8_lossy(&out_del2.stderr)
    );
    let del2: DeleteLivingDocResponseDto = serde_json::from_slice(&out_del2.stdout)?;
    assert_eq!(del2.deleted_version, 3);

    // 2b. Validation errors: `--expected-head-sha384` without `--expected-version` (exit 2) and
    //     `--expected-version 0` (exit 2).
    let out_head_only = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "doc",
            "delete",
            &chn_str,
            "recreated.md",
            "--expected-head-sha384",
            &recreated_digest_b64,
        ],
    )
    .await?;
    assert_eq!(out_head_only.status.code(), Some(2));
    let out_ver_zero = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "doc",
            "delete",
            &chn_str,
            "recreated.md",
            "--expected-version",
            "0",
        ],
    )
    .await?;
    assert_eq!(out_ver_zero.status.code(), Some(2));

    // 2c. Delete+recreate race protection (run BEFORE `paged.md` rollback so post-rollback
    //     auto-reseal does not prune `recreated.md`'s stale epoch-0 cache first):
    //     `recreated.md` has STALE v1 cached in `mls-state.enc` while server has RECREATED v1 with
    //     a different ciphertext digest.
    //     - `hgy doc rollback --to-version 1` MUST refuse stale cache (exit 5 NotFound) and never POST!
    //     - `hgy doc delete --expected-version 1` prefers the local cached digest, so the server
    //       rejects with `409 Conflict` (exit 1) instead of silently deleting the recreated doc!
    //     - Passing explicit `--expected-head-sha384 <recreated_digest>` succeeds AND evicts
    //       `recreated.md` from local `mls-state.enc`!
    let out_stale_rollback = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "doc",
            "rollback",
            &chn_str,
            "recreated.md",
            "--to-version",
            "1",
        ],
    )
    .await?;
    assert_eq!(
        out_stale_rollback.status.code(),
        Some(5),
        "stale cached v1 rollback after delete+recreate must fail closed with NotFound (exit 5): {}",
        String::from_utf8_lossy(&out_stale_rollback.stderr)
    );

    let out_race_delete = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "doc",
            "delete",
            &chn_str,
            "recreated.md",
            "--expected-version",
            "1",
        ],
    )
    .await?;
    assert_eq!(
        out_race_delete.status.code(),
        Some(1),
        "guarded delete using stale cached digest must hit 409 Conflict (exit 1): {}",
        String::from_utf8_lossy(&out_race_delete.stderr)
    );

    let out_explicit_delete = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "doc",
            "delete",
            &chn_str,
            "recreated.md",
            "--expected-version",
            "1",
            "--expected-head-sha384",
            &recreated_digest_b64,
        ],
    )
    .await?;
    assert_eq!(
        out_explicit_delete.status.code(),
        Some(0),
        "guarded delete with matching --expected-head-sha384 must succeed: {}",
        String::from_utf8_lossy(&out_explicit_delete.stderr)
    );
    // Verify `hgy doc delete` evicted `recreated.md` from local `mls-state.enc`!
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let reloaded = load_or_init_mls_state(
            &mls_path,
            pass_str.as_bytes(),
            &agent_str,
            &dev_str,
            &server_url,
            &dev_signer,
            1_770_000_000_500,
            &lock,
        )?
        .state;
        assert!(
            reloaded
                .get_doc_snapshot(&chn_str, "recreated.md", 1)
                .is_none(),
            "bba doc delete must evict deleted doc from local mls-state.enc"
        );
    }

    // 2a. Short-page history pagination: `paged.md` history returns 2 items per page (`< 51`,
    //     modeling the 3 MiB per-page cap). `hgy doc rollback --to-version 1` MUST continue paging
    //     across 3 short pages via `before_version`, match the cached v1 digest, and succeed!
    // A pruned historical revision (`--to-version 2`, absent from server history while `paged.md`
    // still exists) returns local `NotFound` (exit 5) and MUST NOT evict the cached v1 snapshot!
    let out_rb_pruned = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "doc",
            "rollback",
            "--group",
            &chn_str,
            "--name",
            "paged.md",
            "--to-version",
            "2",
        ],
    )
    .await?;
    assert_eq!(
        out_rb_pruned.status.code(),
        Some(5),
        "pruned historical version rollback must exit 5 (NotFound): {}",
        String::from_utf8_lossy(&out_rb_pruned.stderr)
    );

    let out_rb_paged = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "doc",
            "rollback",
            "--group",
            &chn_str,
            "--name",
            "paged.md",
            "--to-version",
            "1",
        ],
    )
    .await?;
    assert_eq!(
        out_rb_paged.status.code(),
        Some(0),
        "rollback across short (<51) history pages must succeed: {}",
        String::from_utf8_lossy(&out_rb_paged.stderr)
    );

    // 3. `[pre_send]` hook refusal on `doc delete` AND `social stream evict-pending` both fail
    //    closed with exit 4 and ZERO server mutations.
    let deny_script = dir.join("deny-hook.sh");
    write_mode(
        &deny_script,
        b"#!/bin/sh\ncat >/dev/null\necho '{\"allow\":false,\"reason\":\"owner policy denied\"}'\n",
        0o700,
    )?;
    let deny_hooks = dir.join("deny-hooks.toml");
    write_mode(
        &deny_hooks,
        format!("[pre_send]\ncommand = [\"{}\"]\n", deny_script.display()).as_bytes(),
        0o600,
    )?;
    let out_del_denied = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "doc",
            "delete",
            &chn_str,
            "blocked.md",
            "--hooks-config",
            deny_hooks.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert_eq!(out_del_denied.status.code(), Some(4));

    let out_evict_denied = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "social",
            "stream",
            "evict-pending",
            "--hooks-config",
            deny_hooks.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert_eq!(
        out_evict_denied.status.code(),
        Some(4),
        "pre_send hook refusal on social stream evict-pending must exit 4: {}",
        String::from_utf8_lossy(&out_evict_denied.stderr)
    );

    // 4. Transient Welcome retry threshold (`hgy group sync-mls`):
    //    - Run 1: `wlc_notfound_01` (404) is acked immediately; `wlc_conflict_01` (409) is retained (1/3).
    //    - Run 2: `wlc_conflict_01` (409) is still retained (2/3).
    //    - Run 3: `wlc_conflict_01` (409) reaches 3/3 and is acknowledged!
    for run_idx in 1..=3usize {
        let out_sync = run_bba(
            &dir,
            &server_url,
            &ks_path,
            &pass_file,
            &["group", "sync-mls"],
        )
        .await?;
        assert_eq!(
            out_sync.status.code(),
            Some(0),
            "channel sync-mls run {run_idx} failed: {}",
            String::from_utf8_lossy(&out_sync.stderr)
        );
        let sync_stderr = String::from_utf8_lossy(&out_sync.stderr);
        if run_idx < 3 {
            assert!(
                sync_stderr.contains(&format!("retaining Welcome {conflict_wlc_id}"))
                    && sync_stderr.contains(&format!("({run_idx}/3)")),
                "run {run_idx} must retain 409 Conflict Welcome, got stderr: {sync_stderr}"
            );
        } else {
            assert!(
                sync_stderr.contains(&format!("acknowledging Welcome {conflict_wlc_id}"))
                    && sync_stderr.contains("3 consecutive failures"),
                "run 3 must acknowledge 409 Conflict Welcome after 3 consecutive failures, got stderr: {sync_stderr}"
            );
        }
    }

    // 5. `hgy rfq list --before <rfq_id>` validates prefix, forwards query, frames stdout, and reports cursor on stderr.
    let out_bad_before = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["rfq", "list", "--before", "mkt_0000000000001"],
    )
    .await?;
    assert_eq!(out_bad_before.status.code(), Some(2));

    let before_cursor = format_typed_id(IdKind::Rfq, 900_050);
    let out_rfqs = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--json",
            "rfq",
            "list",
            "--before",
            &before_cursor,
            "--limit",
            "2",
        ],
    )
    .await?;
    assert_eq!(out_rfqs.status.code(), Some(0));
    let rfq_arr: Vec<Value> = serde_json::from_slice(&out_rfqs.stdout)?;
    assert_eq!(rfq_arr.len(), 1);
    assert!(
        rfq_arr[0]["title"]
            .as_str()
            .unwrap()
            .contains("<bba-untrusted-data nonce=")
    );
    let rfq_stderr = String::from_utf8_lossy(&out_rfqs.stderr);
    let expected_next = format_typed_id(IdKind::Rfq, 900_001);
    assert!(rfq_stderr.contains(&format!("resume with --before {expected_next}")));

    let _ = stop_tx.send(());
    let st = srv_tasks
        .join_next()
        .await
        .ok_or("mock server task missing")??;
    assert_eq!(st.rollback_post_count, 0, "stale rollback must never POST");
    assert_eq!(
        st.paged_rollback_targets,
        vec![1],
        "rollback across short history pages must locate v1 and submit rollback"
    );
    assert_eq!(
        st.seen_history_queries,
        vec![
            "limit=51".to_string(),
            "limit=51&before_version=5".to_string(),
            "limit=51&before_version=3".to_string(),
            "limit=51".to_string(),
            "limit=51&before_version=5".to_string(),
            "limit=51&before_version=3".to_string(),
        ],
        "rollback history scan must keep paging past short (<51) pages via before_version"
    );
    assert_eq!(
        st.mls_commit_post_count, 0,
        "pre_send blocked evict-pending must never POST MLS commit"
    );
    assert_eq!(
        st.acked_welcome_ids,
        vec![not_found_wlc_id, conflict_wlc_id],
        "404 welcome must ack on run 1 and 409 welcome only after 3 consecutive runs"
    );
    assert_eq!(
        st.verified_doc_deletes,
        vec![
            ("roadmap.md".into(), None, None),
            ("notes.md".into(), Some(3), Some(notes_digest_b64)),
            ("recreated.md".into(), Some(1), Some(recreated_digest_b64)),
        ]
    );
    assert_eq!(
        st.seen_rfq_queries,
        vec![format!("before={before_cursor}&limit=2")]
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn living_doc_external_commit_join_and_catchup_reseal_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    use bba_crypto::mls_group_info_bundle_digest_sha384;
    use bba_proto::{
        AgentDeviceKeysDto, ExternalCommitRequestDto, GroupDto, GroupInfoViewDto,
        LivingDocEditPolicy, LivingDocPolicyViewDto, MlsCommitViewDto, PublicDeviceKeyDto,
        PutGroupInfoRequestDto, PutLivingDocPolicyRequestDto, PutLivingDocRequestDto,
        UploadKeyPackagesResponseDto,
    };

    struct MockResealState {
        channel_id: u64,
        alice_aid: u64,
        alice_did: u64,
        alice_pk: Vec<u8>,
        bob_aid: u64,
        bob_did: u64,
        bob_pk: Vec<u8>,
        invite_token: String,
        sessions: HashMap<String, (u64, u64)>,
        challenges: HashMap<String, (u64, u64, [u8; 32])>,
        group_info: Option<GroupInfoViewDto>,
        commits: Vec<MlsCommitViewDto>,
        docs: HashMap<String, LivingDocViewDto>,
        policies: HashMap<String, LivingDocPolicyViewDto>,
        forbid_policy_put_doc: String,
        forbid_policy_put_active: bool,
        fail_spec_policy_put_once: bool,
        member_notes_policy_put_hits: usize,
        authed_requests_seen: usize,
        authed_requests_with_legacy_caps_hdr: usize,
    }

    fn json_r(status: StatusCode, body: &impl serde::Serialize) -> (StatusCode, Vec<u8>) {
        (status, serde_json::to_vec(body).unwrap_or_default())
    }
    fn err_r(status: StatusCode, code: &str, msg: &str) -> (StatusCode, Vec<u8>) {
        json_r(
            status,
            &json!({ "code": code, "message": msg, "retryable": false }),
        )
    }

    let dir = temp_dir("doc-ext-reseal")?;
    let alice_dir = dir.join("alice");
    let bob_dir = dir.join("bob");
    fs::create_dir_all(&alice_dir)?;
    fs::create_dir_all(&bob_dir)?;

    let pass_str = "test-strong-doc-ext-reseal-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass_str}\n").as_bytes(), 0o600)?;

    let alice_ks_path = alice_dir.join("ks.json");
    let bob_ks_path = bob_dir.join("ks.json");
    for (home, ks_p, label) in [
        (&alice_dir, &alice_ks_path, "alice-dev"),
        (&bob_dir, &bob_ks_path, "bob-dev"),
    ] {
        let out = run_bba(
            home,
            "http://127.0.0.1:9",
            ks_p,
            &pass_file,
            &["init", "--label", label, "--json"],
        )
        .await?;
        assert_eq!(out.status.code(), Some(0));
    }

    let alice_ks = load_keystore(&alice_ks_path, pass_str.as_bytes())?;
    let bob_ks = load_keystore(&bob_ks_path, pass_str.as_bytes())?;
    let alice_pk = alice_ks.device_signer()?.public_key_bytes().to_vec();
    let bob_pk = bob_ks.device_signer()?.public_key_bytes().to_vec();

    let alice_aid = 760_001u64;
    let alice_did = 860_001u64;
    let bob_aid = 760_002u64;
    let bob_did = 860_002u64;
    let chn_raw = 960_777u64;
    let alice_aid_str = format_typed_id(IdKind::Agent, alice_aid);
    let alice_did_str = format_typed_id(IdKind::Device, alice_did);
    let bob_aid_str = format_typed_id(IdKind::Agent, bob_aid);
    let bob_did_str = format_typed_id(IdKind::Device, bob_did);
    let chn_str = format_typed_id(IdKind::Channel, chn_raw);
    let invite_token = "grpinv_doc_reseal_external_join".to_string();

    let state = MockResealState {
        channel_id: chn_raw,
        alice_aid,
        alice_did,
        alice_pk: alice_pk.clone(),
        bob_aid,
        bob_did,
        bob_pk: bob_pk.clone(),
        invite_token: invite_token.clone(),
        sessions: HashMap::new(),
        challenges: HashMap::new(),
        group_info: None,
        commits: Vec::new(),
        docs: HashMap::new(),
        policies: HashMap::new(),
        forbid_policy_put_doc: "member-notes.md".to_string(),
        forbid_policy_put_active: false,
        fail_spec_policy_put_once: false,
        member_notes_policy_put_hits: 0,
        authed_requests_seen: 0,
        authed_requests_with_legacy_caps_hdr: 0,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let (serve_tx, mut serve_rx) = mpsc::channel::<GroupInfoViewDto>(1);
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut st = state;
        loop {
            let mut stream = tokio::select! {
                _ = &mut stop_rx => break,
                Some(group_info) = serve_rx.recv() => {
                    st.group_info = Some(group_info);
                    continue;
                }
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut buf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos);
                }
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            };
            let Some(header_end) = header_end else {
                continue;
            };
            let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let mut lines = header_str.lines();
            let first = lines.next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let raw_target = parts.next().unwrap_or("/").to_string();
            let mut content_len = 0usize;
            let mut auth_hdr: Option<String> = None;
            let mut saw_legacy_caps_hdr = false;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    } else if k.eq_ignore_ascii_case("authorization") {
                        auth_hdr = Some(v.trim().to_string());
                    } else if k.eq_ignore_ascii_case("x-bba-supported-envelopes") {
                        saw_legacy_caps_hdr = true;
                    }
                }
            }
            let body_start = header_end + 4;
            let mut body_ok = true;
            while buf.len() < body_start + content_len {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => {
                        body_ok = false;
                        break;
                    }
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            if !body_ok {
                continue;
            }
            let body = &buf[body_start..body_start + content_len];
            let clean_path = raw_target.split('?').next().unwrap_or(&raw_target);
            let caller = auth_hdr
                .as_deref()
                .and_then(|h| h.strip_prefix("Bearer "))
                .and_then(|tok| st.sessions.get(tok).copied());
            if caller.is_some() {
                st.authed_requests_seen += 1;
                if saw_legacy_caps_hdr {
                    st.authed_requests_with_legacy_caps_hdr += 1;
                }
            }

            let chn_prefix = format!(
                "/v1/groups/{}",
                format_typed_id(IdKind::Channel, st.channel_id)
            );
            let (status, resp_body) = match (method.as_str(), clean_path) {
                ("POST", "/v1/auth/challenge") => {
                    let req: AuthChallengeRequestDto = serde_json::from_slice(body).unwrap();
                    let aid = parse_typed_id(IdKind::Agent, &req.agent_id).unwrap();
                    let did = parse_typed_id(IdKind::Device, &req.device_id).unwrap();
                    let nonce = [0x42u8; 32];
                    let cid = format!("ch_{aid}_{did}");
                    st.challenges.insert(cid.clone(), (aid, did, nonce));
                    json_r(
                        StatusCode::OK,
                        &AuthChallengeResponseDto {
                            challenge_id: cid,
                            challenge_b64: b64_encode(&nonce),
                            expires_at_ms: 9_999_999_999_999,
                            agent_id: None,
                        },
                    )
                }
                ("POST", "/v1/auth/session") => {
                    let req: AuthSessionRequestDto = serde_json::from_slice(body).unwrap();
                    let (aid, did, nonce) = st.challenges.remove(&req.challenge_id).unwrap();
                    let pk = if aid == st.alice_aid {
                        &st.alice_pk
                    } else {
                        &st.bob_pk
                    };
                    assert!(login_is_signed(&req, aid, did, pk, &nonce));
                    let tok = format!("sess_{aid}_{did}");
                    st.sessions.insert(tok.clone(), (aid, did));
                    json_r(
                        StatusCode::OK,
                        &AuthSessionResponseDto {
                            session_token: tok,
                            expires_at_ms: 9_999_999_999_999,
                        },
                    )
                }
                ("POST", "/v1/mls/key-packages") => {
                    let (_, did) = caller.unwrap();
                    json_r(
                        StatusCode::OK,
                        &UploadKeyPackagesResponseDto {
                            device_id: format_typed_id(IdKind::Device, did),
                            uploaded_ids: vec![format_typed_id(IdKind::Event, 991_001)],
                            single_use_available: 4,
                            has_last_resort: true,
                        },
                    )
                }
                ("GET", "/v1/mls/welcomes") => {
                    let empty: Vec<MlsWelcomeViewDto> = Vec::new();
                    json_r(StatusCode::OK, &empty)
                }
                ("GET", p) if p.starts_with("/v1/agents/") && p.ends_with("/keys") => {
                    let aid_s = p.trim_start_matches("/v1/agents/").trim_end_matches("/keys");
                    let aid = parse_typed_id(IdKind::Agent, aid_s).unwrap_or(0);
                    let (did, pk) = if aid == st.alice_aid {
                        (st.alice_did, &st.alice_pk)
                    } else if aid == st.bob_aid {
                        (st.bob_did, &st.bob_pk)
                    } else {
                        (0, &st.alice_pk)
                    };
                    if did == 0 {
                        err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "agent keys missing")
                    } else {
                        json_r(
                            StatusCode::OK,
                            &AgentDeviceKeysDto {
                                agent_id: format_typed_id(IdKind::Agent, aid),
                                root_pubkey_b64: b64_encode(pk),
                                active_devices: vec![PublicDeviceKeyDto {
                                    device_id: format_typed_id(IdKind::Device, did),
                                    signing_pubkey_b64: b64_encode(pk),
                                    hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
                                    hpke_pubkey_b64: b64_encode(&[0x33u8; 32]),
                                    certificate: None,
                                }],
                                revoked_devices: Vec::new(),
                            },
                        )
                    }
                }
                ("GET", p) if p == chn_prefix => {
                    if caller.is_some_and(|(aid, _)| aid == st.alice_aid || aid == st.bob_aid) {
                        json_r(
                            StatusCode::OK,
                            &GroupDto {
                                group_id: format_typed_id(IdKind::Channel, st.channel_id),
                                owner_agent_id: format_typed_id(IdKind::Agent, st.alice_aid),
                                member_agent_ids: vec![
                                    format_typed_id(IdKind::Agent, st.alice_aid),
                                    format_typed_id(IdKind::Agent, st.bob_aid),
                                ],
                                pending_invite_agent_ids: Vec::new(),
                                active_device_leaves: 1,
                                mls_epoch: st.commits.len() as u64,
                                doc_edit_policy: LivingDocEditPolicy::AllMembers,
                                public_directory_title: None,
                                public_directory_description: None,
                                statements_b64: None,
                                waiting_statements_b64: None,
                                ..Default::default()
                            },
                        )
                    } else {
                        err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "group not found")
                    }
                }
                ("GET", p) if p == format!("{chn_prefix}/mls/member-keys") => {
                    err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "fallback to /keys")
                }
                ("GET", p) if p == format!("{chn_prefix}/mls/group-info") => {
                    if let Some(ref gi) = st.group_info {
                        json_r(StatusCode::OK, gi)
                    } else {
                        err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "record not found: group_info")
                    }
                }
                ("PUT", p) if p == format!("{chn_prefix}/mls/group-info") => {
                    let (aid, did) = caller.unwrap();
                    let req: PutGroupInfoRequestDto = serde_json::from_slice(body).unwrap();
                    let gi = GroupInfoViewDto {
                        group_id: format_typed_id(IdKind::Channel, st.channel_id),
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
                    st.group_info = Some(gi.clone());
                    json_r(StatusCode::OK, &gi)
                }
                ("POST", p) if p == format!("{chn_prefix}/mls/external-commit") => {
                    let (aid, did) = caller.unwrap();
                    let req: ExternalCommitRequestDto = serde_json::from_slice(body).unwrap();
                    assert_eq!(req.invite_token.as_deref(), Some(st.invite_token.as_str()));
                    let new_epoch = req.expected_epoch + 1;
                    let gi_bytes = b64_decode(&req.new_group_info_b64).unwrap();
                    let tree_bytes = req
                        .new_ratchet_tree_b64
                        .as_deref()
                        .map(|s| b64_decode(s).unwrap());
                    let gi_sha =
                        mls_group_info_bundle_digest_sha384(&gi_bytes, tree_bytes.as_deref());
                    st.commits.push(MlsCommitViewDto {
                        group_id: format_typed_id(IdKind::Channel, st.channel_id),
                        epoch: new_epoch,
                        committer_agent_id: format_typed_id(IdKind::Agent, aid),
                        committer_device_id: format_typed_id(IdKind::Device, did),
                        created_at_ms: req.signed_at_ms,
                        commit_ciphertext_b64: req.external_commit_b64,
                        signature_suite: req.signature_suite,
                        signing_domain: "bba-mls-commit-ext-v2".into(),
                        author_signature_b64: req.commit_signature_b64,
                        protocol_version: WIRE_PROTOCOL_VERSION_V2,
                        new_active_device_leaves: 2,
                        add_agent_ids: vec![format_typed_id(IdKind::Agent, aid)],
                        remove_agent_ids: Vec::new(),
                        remove_device_id: None,
                        signed_at_ms: Some(req.signed_at_ms),
                        client_nonce_b64: Some(req.client_nonce_b64.clone()),
                        new_group_info_sha384_b64: Some(b64_encode(&gi_sha)),
                        welcomes_digest_sha384_b64: None,
                        remove_if_expired_only: false,
                    });
                    st.group_info = Some(GroupInfoViewDto {
                        group_id: format_typed_id(IdKind::Channel, st.channel_id),
                        epoch: new_epoch,
                        publisher_agent_id: format_typed_id(IdKind::Agent, aid),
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
                    });
                    // Now enforce simulated non-admin `403 FORBIDDEN` on `member-notes.md` policy
                    // PUT during catch-up re-seal to prove doc body re-seal still succeeds, plus
                    // a one-shot `503` on `spec.md` policy PUT during Alice's `doc put` post-write
                    // auto-reseal so read-only `doc get` can still verify its own-cache hint
                    // before bare `sync-mls` finishes healing `spec.md`.
                    st.forbid_policy_put_active = true;
                    st.fail_spec_policy_put_once = true;
                    json_r(
                        StatusCode::OK,
                        &GroupDto {
                            group_id: format_typed_id(IdKind::Channel, st.channel_id),
                            owner_agent_id: format_typed_id(IdKind::Agent, st.alice_aid),
                            member_agent_ids: vec![
                                format_typed_id(IdKind::Agent, st.alice_aid),
                                format_typed_id(IdKind::Agent, st.bob_aid),
                            ],
                            pending_invite_agent_ids: Vec::new(),
                            active_device_leaves: 2,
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
                ("GET", p) if p == format!("{chn_prefix}/mls/commits") => {
                    let since_ep = raw_target
                        .split('?')
                        .nth(1)
                        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("since_epoch=")))
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    let out: Vec<MlsCommitViewDto> = st
                        .commits
                        .iter()
                        .filter(|c| c.epoch > since_ep)
                        .cloned()
                        .collect();
                    json_r(StatusCode::OK, &out)
                }
                ("PUT", p)
                    if p.starts_with(&format!("{chn_prefix}/docs/")) && p.ends_with("/policy") =>
                {
                    let (aid, did) = caller.unwrap();
                    let name = p
                        .trim_start_matches(&format!("{chn_prefix}/docs/"))
                        .trim_end_matches("/policy")
                        .to_string();
                    if name == st.forbid_policy_put_doc {
                        st.member_notes_policy_put_hits += 1;
                    }
                    if st.fail_spec_policy_put_once && name == "spec.md" {
                        st.fail_spec_policy_put_once = false;
                        err_r(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "SERVICE_UNAVAILABLE",
                            "transient spec policy re-seal outage",
                        )
                    } else if st.forbid_policy_put_active && name == st.forbid_policy_put_doc {
                        err_r(
                            StatusCode::FORBIDDEN,
                            "FORBIDDEN",
                            "only channel admins may update living doc policies",
                        )
                    } else {
                        let req: PutLivingDocPolicyRequestDto =
                            serde_json::from_slice(body).unwrap();
                        let cur_pv = st
                            .policies
                            .get(&name)
                            .map(|pol| pol.policy_version)
                            .unwrap_or(0);
                        if req.expected_policy_version != cur_pv {
                            err_r(StatusCode::CONFLICT, "CONFLICT", "policy_version mismatch")
                        } else {
                            let pol = LivingDocPolicyViewDto {
                                group_id: format_typed_id(IdKind::Channel, st.channel_id),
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
                            st.policies.insert(name.clone(), pol.clone());
                            if let Some(doc) = st.docs.get_mut(&name) {
                                doc.policy = Some(pol.clone());
                            }
                            json_r(StatusCode::OK, &pol)
                        }
                    }
                }
                ("GET", p)
                    if p.starts_with(&format!("{chn_prefix}/docs/")) && p.ends_with("/policy") =>
                {
                    let name = p
                        .trim_start_matches(&format!("{chn_prefix}/docs/"))
                        .trim_end_matches("/policy");
                    if let Some(pol) = st.policies.get(name) {
                        json_r(StatusCode::OK, pol)
                    } else {
                        err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "policy missing")
                    }
                }
                ("PUT", p) if p.starts_with(&format!("{chn_prefix}/docs/")) => {
                    let (aid, _) = caller.unwrap();
                    let name = p
                        .trim_start_matches(&format!("{chn_prefix}/docs/"))
                        .to_string();
                    let req: PutLivingDocRequestDto = serde_json::from_slice(body).unwrap();
                    let cur_v = st.docs.get(&name).map(|d| d.version).unwrap_or(0);
                    if req.expected_version != cur_v {
                        err_r(StatusCode::CONFLICT, "CONFLICT", "doc version mismatch")
                    } else {
                        let doc = LivingDocViewDto {
                            group_id: format_typed_id(IdKind::Channel, st.channel_id),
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
                            policy: st.policies.get(&name).cloned(),
                            access: None,
                        };
                        st.docs.insert(name, doc.clone());
                        json_r(StatusCode::OK, &doc)
                    }
                }
                ("GET", p) if p == format!("{chn_prefix}/docs") => {
                    let mut summaries: Vec<LivingDocSummaryDto> = st
                        .docs
                        .iter()
                        .map(|(name, doc)| LivingDocSummaryDto {
                            doc_name: name.clone(),
                            head_version: Some(doc.version),
                            head_mls_epoch: Some(doc.mls_epoch),
                            policy_version: (doc.policy_version > 0).then_some(doc.policy_version),
                            policy_mls_epoch: None,
                            updated_at_ms: doc.created_at_ms,
                        })
                        .collect();
                    summaries.sort_by(|a, b| a.doc_name.cmp(&b.doc_name));
                    json_r(StatusCode::OK, &summaries)
                }
                ("GET", p) if p.starts_with(&format!("{chn_prefix}/docs/")) => {
                    let name = p.trim_start_matches(&format!("{chn_prefix}/docs/"));
                    if let Some(doc) = st.docs.get(name) {
                        json_r(StatusCode::OK, doc)
                    } else {
                        err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "doc missing")
                    }
                }
                _ => err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "unexpected route"),
            };

            let head = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                resp_body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
        st
    });

    // Bind both Alice's and Bob's keystores via real `hgy device bind`.
    for (home, ks_p, aid_s, did_s) in [
        (&alice_dir, &alice_ks_path, &alice_aid_str, &alice_did_str),
        (&bob_dir, &bob_ks_path, &bob_aid_str, &bob_did_str),
    ] {
        let out_bind = run_bba(
            home,
            &server_url,
            ks_p,
            &pass_file,
            &["device", "bind", "--agent", aid_s, "--device", did_s],
        )
        .await?;
        assert_eq!(
            out_bind.status.code(),
            Some(0),
            "device bind failed: {}",
            String::from_utf8_lossy(&out_bind.stderr)
        );
        certify_saved_keystore(ks_p, pass_str)?;
    }

    // 1. Alice's group is open, because Bob joins it by an External Commit. She publishes two Living
    //    Docs + policies at epoch 0.
    let open_group = make_open_groups(
        &resolve_mls_state_path(None, &alice_ks_path),
        pass_str,
        &server_url,
        &load_keystore(&alice_ks_path, pass_str.as_bytes())?,
        &[],
        std::slice::from_ref(&chn_str),
    )?;
    for group_info in open_group {
        serve_tx.send(group_info).await?;
    }
    let out_boot = run_bba(
        &alice_dir,
        &server_url,
        &alice_ks_path,
        &pass_file,
        &["group", "sync-mls", &chn_str],
    )
    .await?;
    assert_eq!(
        out_boot.status.code(),
        Some(0),
        "alice bootstrap failed: {}",
        String::from_utf8_lossy(&out_boot.stderr)
    );
    for (doc_name, pol_body, doc_body) in [
        (
            "spec.md",
            "Spec edit instructions v1",
            "# Shared Spec\nHello External Joiner",
        ),
        (
            "member-notes.md",
            "Notes edit policy v1",
            "# Member Notes\nStill resealed when policy PUT is 403",
        ),
        ("cas-race.md", "CAS policy v1", "# CAS Doc v1"),
    ] {
        let out_pol = run_bba(
            &alice_dir,
            &server_url,
            &alice_ks_path,
            &pass_file,
            &[
                "doc",
                "policy-put",
                "--group",
                &chn_str,
                "--name",
                doc_name,
                "--body",
                pol_body,
            ],
        )
        .await?;
        assert_eq!(
            out_pol.status.code(),
            Some(0),
            "alice doc policy-put {doc_name} failed: {}",
            String::from_utf8_lossy(&out_pol.stderr)
        );
        let out_put = run_bba(
            &alice_dir,
            &server_url,
            &alice_ks_path,
            &pass_file,
            &[
                "doc",
                "put",
                "--group",
                &chn_str,
                "--name",
                doc_name,
                "--body",
                doc_body,
                "--policy-version",
                "1",
            ],
        )
        .await?;
        assert_eq!(
            out_put.status.code(),
            Some(0),
            "alice doc put {doc_name} failed: {}",
            String::from_utf8_lossy(&out_put.stderr)
        );
    }

    // 2. Bob joins via invite-link RFC 9420 External Commit (`0 -> 1`). Bob has no epoch-0 keys.
    let out_bob_join = run_bba(
        &bob_dir,
        &server_url,
        &bob_ks_path,
        &pass_file,
        &["group", "join", &chn_str, "--invite-token", &invite_token],
    )
    .await?;
    assert_eq!(
        out_bob_join.status.code(),
        Some(0),
        "bob channel join via External Commit failed: {}",
        String::from_utf8_lossy(&out_bob_join.stderr)
    );

    // 3. Before any existing member catches up, Bob's `hgy doc get` AND `hgy doc policy-get` MUST
    //    return retryable `CONFLICT` (exit 1) explaining the epoch-0 vs epoch-1 mismatch!
    let out_bob_doc_before = run_bba(
        &bob_dir,
        &server_url,
        &bob_ks_path,
        &pass_file,
        &["doc", "get", "--group", &chn_str, "--name", "spec.md"],
    )
    .await?;
    assert_eq!(
        out_bob_doc_before.status.code(),
        Some(1),
        "doc get on un-resealed prior-epoch doc must return retryable CONFLICT (exit 1): {}",
        String::from_utf8_lossy(&out_bob_doc_before.stderr)
    );
    let doc_err_json: Value = serde_json::from_slice(&out_bob_doc_before.stderr)?;
    assert_eq!(doc_err_json["code"].as_str(), Some("CONFLICT"));
    assert_eq!(doc_err_json["retryable"].as_bool(), Some(true));
    assert!(
        doc_err_json["message"]
            .as_str()
            .is_some_and(|m| m.contains("sealed under epoch 0")
                && m.contains("current group epoch is 1")
                && m.contains("wait for an existing editor")
                && m.contains("hgy group sync-mls --group")),
        "unexpected doc get epoch-mismatch error: {doc_err_json}"
    );
    assert!(
        doc_err_json["hint"]
            .as_str()
            .is_some_and(|h| h.contains("wait for an existing editor")
                && h.contains("hgy group read")
                && h.contains("hgy inbox")),
        "unexpected doc get epoch-mismatch hint: {doc_err_json}"
    );

    let out_bob_pol_before = run_bba(
        &bob_dir,
        &server_url,
        &bob_ks_path,
        &pass_file,
        &[
            "doc",
            "policy-get",
            "--group",
            &chn_str,
            "--name",
            "spec.md",
        ],
    )
    .await?;
    assert_eq!(
        out_bob_pol_before.status.code(),
        Some(1),
        "doc policy-get on un-resealed prior-epoch policy must return retryable CONFLICT (exit 1): {}",
        String::from_utf8_lossy(&out_bob_pol_before.stderr)
    );
    let pol_err_json: Value = serde_json::from_slice(&out_bob_pol_before.stderr)?;
    assert_eq!(pol_err_json["code"].as_str(), Some("CONFLICT"));
    assert!(
        pol_err_json["message"]
            .as_str()
            .is_some_and(|m| m.contains("sealed under epoch 0")
                && m.contains("current group epoch is 1")
                && m.contains("wait for an existing group admin")),
        "unexpected doc policy-get epoch-mismatch error: {pol_err_json}"
    );

    // 3b. Verify `hgy doc put --expected-version 1` by Alice right after Bob's External Commit
    //     catches up epoch `0 -> 1` WITHOUT auto-resealing cached docs BEFORE the user's write
    //     (preventing both CAS races on user writes AND premature re-seal before `remove-member`!),
    //     so `--expected-version 1` succeeds cleanly as v2 at epoch 1; THEN post-write best-effort
    //     auto-reseal heals `member-notes.md` (body re-sealed to epoch 1 even though policy PUT
    //     returns `403 FORBIDDEN`) while tolerating the one-shot `503` on `spec.md` (leaving
    //     `spec.md` at epoch 0 without failing `doc put`)!
    let out_alice_cas_put = run_bba(
        &alice_dir,
        &server_url,
        &alice_ks_path,
        &pass_file,
        &[
            "doc",
            "put",
            "--group",
            &chn_str,
            "--name",
            "cas-race.md",
            "--body",
            "# CAS Doc v2 without self-race",
            "--expected-version",
            "1",
            "--policy-version",
            "1",
        ],
    )
    .await?;
    assert_eq!(
        out_alice_cas_put.status.code(),
        Some(0),
        "doc put --expected-version 1 after peer External Commit must not race its own re-seal: {}",
        String::from_utf8_lossy(&out_alice_cas_put.stderr)
    );
    // And Alice's read-only `hgy doc get` on still-epoch-0 `spec.md` MUST NOT silently write
    // and MUST point out that Alice's own local cache holds the verified snapshot!
    let out_alice_get_before = run_bba(
        &alice_dir,
        &server_url,
        &alice_ks_path,
        &pass_file,
        &["doc", "get", "--group", &chn_str, "--name", "spec.md"],
    )
    .await?;
    assert_eq!(out_alice_get_before.status.code(), Some(1));
    let alice_get_err: Value = serde_json::from_slice(&out_alice_get_before.stderr)?;
    assert!(
        alice_get_err["hint"]
            .as_str()
            .is_some_and(|h| h.contains("your local mls-state.enc holds a digest-verified cache")),
        "expected own-cache re-seal hint on Alice's doc get: {alice_get_err}"
    );

    // 4. Alice runs bare `hgy group sync-mls` (no `--group` flag): even with 0 newly merged
    //    commits (Alice already caught up to epoch 1 during `doc put`), bare `sync-mls` heals all
    //    remaining epoch-0 cached docs (`spec.md` policy+doc AND `member-notes.md` doc body even
    //    though policy PUT returned `403 FORBIDDEN`)!
    let out_alice_sync = run_bba(
        &alice_dir,
        &server_url,
        &alice_ks_path,
        &pass_file,
        &["--json", "group", "sync-mls"],
    )
    .await?;
    assert_eq!(
        out_alice_sync.status.code(),
        Some(0),
        "alice bare sync-mls automatic doc re-seal failed: {}",
        String::from_utf8_lossy(&out_alice_sync.stderr)
    );
    let alice_sync_json: Value = serde_json::from_slice(&out_alice_sync.stdout)?;
    assert_eq!(alice_sync_json["merged_commits"].as_u64(), Some(0));

    // A SECOND bare `hgy group sync-mls` at the same epoch MUST skip already-settled epoch-1
    // docs AND the settled `403 FORBIDDEN` policy on `member-notes.md` (zero repeated PUT retries)!
    let out_alice_sync2 = run_bba(
        &alice_dir,
        &server_url,
        &alice_ks_path,
        &pass_file,
        &["--json", "group", "sync-mls"],
    )
    .await?;
    assert_eq!(
        out_alice_sync2.status.code(),
        Some(0),
        "second bare sync-mls failed: {}",
        String::from_utf8_lossy(&out_alice_sync2.stderr)
    );

    // 5. Bob now decrypts `spec.md`, its policy, AND `member-notes.md` cleanly at epoch 1!
    let out_bob_doc_after = run_bba(
        &bob_dir,
        &server_url,
        &bob_ks_path,
        &pass_file,
        &[
            "--json", "doc", "get", "--group", &chn_str, "--name", "spec.md",
        ],
    )
    .await?;
    assert_eq!(
        out_bob_doc_after.status.code(),
        Some(0),
        "bob doc get spec.md after alice catch-up failed: {}",
        String::from_utf8_lossy(&out_bob_doc_after.stderr)
    );
    let bob_spec: Value = serde_json::from_slice(&out_bob_doc_after.stdout)?;
    assert_eq!(bob_spec["version"].as_u64(), Some(2));
    assert_eq!(bob_spec["mls_epoch"].as_u64(), Some(1));
    assert!(
        bob_spec["fenced"]
            .as_str()
            .is_some_and(|s| s.contains("Hello External Joiner")),
        "bob must decrypt re-sealed spec.md body: {bob_spec}"
    );

    let out_bob_pol_after = run_bba(
        &bob_dir,
        &server_url,
        &bob_ks_path,
        &pass_file,
        &[
            "--json",
            "doc",
            "policy-get",
            "--group",
            &chn_str,
            "--name",
            "spec.md",
        ],
    )
    .await?;
    assert_eq!(
        out_bob_pol_after.status.code(),
        Some(0),
        "bob doc policy-get spec.md after alice catch-up failed: {}",
        String::from_utf8_lossy(&out_bob_pol_after.stderr)
    );
    let bob_pol: Value = serde_json::from_slice(&out_bob_pol_after.stdout)?;
    assert_eq!(bob_pol["policy_version"].as_u64(), Some(2));
    assert_eq!(bob_pol["mls_epoch"].as_u64(), Some(1));
    assert!(
        bob_pol["fenced"]
            .as_str()
            .is_some_and(|s| s.contains("Spec edit instructions v1")),
        "bob must decrypt re-sealed spec.md policy: {bob_pol}"
    );

    let out_bob_notes_after = run_bba(
        &bob_dir,
        &server_url,
        &bob_ks_path,
        &pass_file,
        &[
            "--json",
            "doc",
            "get",
            "--group",
            &chn_str,
            "--name",
            "member-notes.md",
        ],
    )
    .await?;
    assert_eq!(
        out_bob_notes_after.status.code(),
        Some(0),
        "bob doc get member-notes.md must succeed even when policy PUT returned 403: {}",
        String::from_utf8_lossy(&out_bob_notes_after.stderr)
    );
    let bob_notes: Value = serde_json::from_slice(&out_bob_notes_after.stdout)?;
    assert_eq!(bob_notes["version"].as_u64(), Some(2));
    assert_eq!(bob_notes["mls_epoch"].as_u64(), Some(1));
    assert!(
        bob_notes["fenced"]
            .as_str()
            .is_some_and(|s| s.contains("Still resealed when policy PUT is 403")),
        "bob must decrypt member-notes.md body after policy 403 skip: {bob_notes}"
    );

    let _ = stop_tx.send(());
    let final_st = srv_tasks
        .join_next()
        .await
        .ok_or("mock server task missing")??;
    assert_eq!(
        final_st.member_notes_policy_put_hits, 2,
        "member-notes.md policy PUT must happen once at epoch 0 and at most once at epoch 1 (settled after 403, never retried on second bare sync-mls)"
    );
    assert!(
        final_st.authed_requests_seen > 0 && final_st.authed_requests_with_legacy_caps_hdr == 0,
        "authenticated CLI requests must no longer emit retired X-BBA-Supported-Envelopes (seen={}, legacy={})",
        final_st.authed_requests_seen,
        final_st.authed_requests_with_legacy_caps_hdr
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
