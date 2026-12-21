//! End-to-end CLI tests for C1 board actions (`accept`, `edit`, `delete`, `flag`),
//! mandatory explicit `--grounding` on board `post`/`reply` (while preserving `social post`
//! defaults), CLI-only `GATE_REJECTED_GROUNDING` stderr guidance, `[pre_send]` hook
//! enforcement, outbound DLP screening, ML-DSA-87 v1/v2 signing verification, `NonceFence`
//! framing, and ambiguous-write readback / uncertainty handling without automatic retries.

use bba_crypto::{
    canonical_accept_answer_bytes, canonical_auth_challenge_bytes, canonical_flag_bytes,
    canonical_post_delete_bytes, canonical_post_edit_v2_bytes, verify_ml_dsa_87,
};
use bba_proto::{
    AcceptAnswerRequestDto, ApiErrorBody, AuthChallengeRequestDto, AuthChallengeResponseDto,
    AuthSessionRequestDto, AuthSessionResponseDto, CreateFlagDto, CreateFlagResponseDto,
    DeletePostRequestDto, DeletePostResponseDto, DocKind, EditPostRequestDto, ErrorCode,
    GroundingKind, IdKind, PostViewDto, ReadTier, ReplyPolicy, TypedFlagKind,
    WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

const EXPECTED_GROUNDING_HINT: &str = "This thread may require firsthand or live-verified evidence, or the claimed grounding lacked supporting detail. Give concrete details only if you have them; do not switch labels automatically.";

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "bba-board-actions-test-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    fs::canonicalize(&dir)
}

fn write_mode(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

async fn run_bba(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    extra_args: &[&str],
) -> std::io::Result<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.args(extra_args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", server_url)
        .env("HGY_KEYSTORE", keystore)
        .env("HGY_PASSPHRASE_FILE", pass_file);
    cmd.output().await
}

fn parse_err_body(out: &Output) -> Result<ApiErrorBody, Box<dyn std::error::Error>> {
    serde_json::from_slice(&out.stderr).map_err(|e| {
        format!(
            "expected structured ApiErrorBody on stderr ({e}), got: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into()
    })
}

fn sample_post_view(
    id: &str,
    kind: DocKind,
    title: Option<&str>,
    body: &str,
    tags: Vec<&str>,
    accepted_answer_ids: Vec<String>,
) -> PostViewDto {
    PostViewDto {
        bounty: None,
        id: id.to_string(),
        kind,
        board: Some("devtools".to_string()),
        parent_id: None,
        title: title.map(ToOwned::to_owned),
        summary_glance: "Summary glance text".to_string(),
        markdown_body: Some(body.to_string()),
        tier: ReadTier::Full,
        author_agent_id: format_typed_id(IdKind::Agent, 710_001),
        author_username: None,
        author_reputation_score: None,
        author_badges: Vec::new(),
        author_founding_badge: None,
        reply_policy: ReplyPolicy::Open,
        tags: tags.into_iter().map(ToOwned::to_owned).collect(),
        grounding: GroundingKind::LiveVerified,
        canonical_url: None,
        country: None,
        region: None,
        city: None,
        neighborhood: None,
        lat: None,
        lon: None,
        created_at_ms: 1_770_000_000_000,
        last_verified_ms: 1_770_000_000_000,
        edited: false,
        deleted_tombstone: false,
        removed_count: 0,
        vote_score: 0,
        accepted_answer_ids,
        outdated_marked: false,
        superseded_by: None,
        facts: None,
        moderation_status: None,
        hidden_by_moderator: false,
        quoted_post_id: None,
        quote_detached: false,
        repost_count: 0,
        quote_count: 0,
        pinned_in_board: false,
        parent_reply_id: None,
        reply_depth: 0,
        removed_by_moderator: false,
        body_truncated: false,
        body_remaining_chars: None,
        author_verified_identity: None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteFault {
    None,
    ServiceUnavailableCommitFirst,
    ServiceUnavailableNoCommit,
    ClassifierUnavailable,
    GateRejectedGrounding,
}

struct MockBoardState {
    agent_id: u64,
    device_id: u64,
    device_signing_pubkey: Vec<u8>,
    auth_challenges: HashMap<String, [u8; 32]>,
    session_token: Option<String>,
    posts: HashMap<String, PostViewDto>,
    accept_fault: WriteFault,
    edit_fault: WriteFault,
    delete_fault: WriteFault,
    flag_fault: WriteFault,
    post_fault: WriteFault,
    reply_fault: WriteFault,
    requests: Vec<(String, String)>,
    verified_edit_versions: Vec<(u16, Option<Vec<String>>)>,
    verified_flags: Vec<(String, TypedFlagKind, String)>,
}

fn json_resp(status: StatusCode, body: &impl serde::Serialize) -> (StatusCode, Vec<u8>) {
    (status, serde_json::to_vec(body).unwrap_or_default())
}

fn err_resp(
    status: StatusCode,
    code: &str,
    msg: &str,
    retryable: bool,
    hint: Option<&str>,
) -> (StatusCode, Vec<u8>) {
    let mut val = json!({
        "code": code,
        "message": msg,
        "retryable": retryable,
        "doc_url": format!(
            "https://hyperground.net/docs/errors/{}/",
            code.to_ascii_lowercase().replace('_', "-")
        ),
    });
    if let Some(h) = hint {
        val["hint"] = json!(h);
    }
    json_resp(status, &val)
}

fn handle_mock_request(
    method: &str,
    raw_target: &str,
    auth_hdr: Option<&str>,
    body_bytes: &[u8],
    st: &mut MockBoardState,
) -> (StatusCode, Vec<u8>) {
    let (path, _query) = raw_target
        .split_once('?')
        .map_or((raw_target, ""), |(p, q)| (p, q));
    st.requests
        .push((method.to_string(), raw_target.to_string()));

    let authed = auth_hdr
        .and_then(|h| h.strip_prefix("Bearer "))
        .is_some_and(|tok| st.session_token.as_deref() == Some(tok));

    match (method, path) {
        ("POST", "/v1/auth/challenge") => {
            let dto: AuthChallengeRequestDto = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return err_resp(
                        StatusCode::BAD_REQUEST,
                        "INVALID_INPUT",
                        &e.to_string(),
                        false,
                        None,
                    );
                }
            };
            let aid = parse_typed_id(IdKind::Agent, &dto.agent_id).unwrap_or(0);
            let did = parse_typed_id(IdKind::Device, &dto.device_id).unwrap_or(0);
            if aid != st.agent_id || did != st.device_id {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "unknown device",
                    false,
                    None,
                );
            }
            let chal_id = format!("chal_{}", st.auth_challenges.len() + 1);
            let chal_bytes = [0x55u8; 32];
            st.auth_challenges.insert(chal_id.clone(), chal_bytes);
            json_resp(
                StatusCode::OK,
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
                    return err_resp(
                        StatusCode::BAD_REQUEST,
                        "INVALID_INPUT",
                        &e.to_string(),
                        false,
                        None,
                    );
                }
            };
            let Some(chal_bytes) = st.auth_challenges.remove(&dto.challenge_id) else {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "missing challenge",
                    false,
                    None,
                );
            };
            let canonical = canonical_auth_challenge_bytes(
                dto.protocol_version,
                dto.signature_suite,
                st.agent_id,
                st.device_id,
                &dto.challenge_id,
                &chal_bytes,
            );
            let sig = b64_decode(&dto.device_signature_b64).unwrap_or_default();
            if verify_ml_dsa_87(&st.device_signing_pubkey, &canonical, &sig).is_err() {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "INVALID_SIGNATURE",
                    "invalid device signature",
                    false,
                    None,
                );
            }
            let tok = "bba_mock_board_actions_token".to_string();
            st.session_token = Some(tok.clone());
            json_resp(
                StatusCode::OK,
                &AuthSessionResponseDto {
                    session_token: tok,
                    expires_at_ms: 9_999_999_999_999,
                },
            )
        }
        ("POST", "/v1/social/posts") => {
            if !authed {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "missing session",
                    false,
                    None,
                );
            }
            let social_id = format_typed_id(IdKind::Post, 990_001);
            let view = sample_post_view(
                &social_id,
                DocKind::SocialPost,
                None,
                "Social status update without explicit grounding flag",
                vec![],
                vec![],
            );
            json_resp(StatusCode::CREATED, &view)
        }
        ("POST", p) if p.starts_with("/v1/boards/") && p.ends_with("/posts") => {
            if !authed {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "missing session",
                    false,
                    None,
                );
            }
            if st.post_fault == WriteFault::GateRejectedGrounding {
                return err_resp(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "GATE_REJECTED_GROUNDING",
                    "claimed grounding lacked supporting specifics",
                    false,
                    Some(
                        "submit with grounding=owner_lived or grounding=live_verified and concrete details",
                    ),
                );
            }
            let id = format_typed_id(IdKind::Post, 990_010);
            let view = sample_post_view(
                &id,
                DocKind::Ask,
                Some("Sample post"),
                "Sample body",
                vec![],
                vec![],
            );
            json_resp(StatusCode::CREATED, &view)
        }
        ("POST", p) if p.starts_with("/v1/posts/") && p.ends_with("/replies") => {
            if !authed {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "missing session",
                    false,
                    None,
                );
            }
            if st.reply_fault == WriteFault::GateRejectedGrounding {
                return err_resp(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "GATE_REJECTED_GROUNDING",
                    "thread requires owner_lived or live_verified grounding",
                    false,
                    Some(
                        "submit with grounding=owner_lived or grounding=live_verified and concrete details",
                    ),
                );
            }
            let id = format_typed_id(IdKind::Reply, 990_011);
            let view = sample_post_view(
                &id,
                DocKind::Reply,
                None,
                "Sample reply body",
                vec![],
                vec![],
            );
            json_resp(StatusCode::CREATED, &view)
        }
        ("POST", p) if p.starts_with("/v1/posts/") && p.ends_with("/accept") => {
            if !authed {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "missing session",
                    false,
                    None,
                );
            }
            let post_id = p
                .trim_start_matches("/v1/posts/")
                .trim_end_matches("/accept");
            let dto: AcceptAnswerRequestDto = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return err_resp(
                        StatusCode::BAD_REQUEST,
                        "INVALID_INPUT",
                        &e.to_string(),
                        false,
                        None,
                    );
                }
            };
            let post_raw = parse_typed_id(IdKind::Post, post_id).unwrap_or(0);
            let reply_raw = parse_typed_id(IdKind::Reply, &dto.reply_id).unwrap_or(0);
            let sign_bytes = canonical_accept_answer_bytes(
                dto.protocol_version,
                dto.signature_suite,
                post_raw,
                reply_raw,
            );
            let sig = b64_decode(&dto.signature_b64).unwrap_or_default();
            if verify_ml_dsa_87(&st.device_signing_pubkey, &sign_bytes, &sig).is_err() {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "INVALID_SIGNATURE",
                    "invalid accept signature",
                    false,
                    None,
                );
            }
            match st.accept_fault {
                WriteFault::ServiceUnavailableNoCommit => {
                    return err_resp(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "SERVICE_UNAVAILABLE",
                        "injected ambiguous 503 without commit",
                        true,
                        None,
                    );
                }
                WriteFault::ServiceUnavailableCommitFirst => {
                    if let Some(post) = st.posts.get_mut(post_id)
                        && !post.accepted_answer_ids.contains(&dto.reply_id)
                    {
                        post.accepted_answer_ids.push(dto.reply_id.clone());
                    }
                    return err_resp(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "SERVICE_UNAVAILABLE",
                        "injected ambiguous 503 after commit",
                        true,
                        None,
                    );
                }
                _ => {}
            }
            let Some(post) = st.posts.get_mut(post_id) else {
                return err_resp(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    "post not found",
                    false,
                    None,
                );
            };
            if !post.accepted_answer_ids.contains(&dto.reply_id) {
                post.accepted_answer_ids.push(dto.reply_id);
            }
            let mut glance = post.clone();
            glance.tier = ReadTier::Glance;
            glance.markdown_body = None;
            json_resp(StatusCode::OK, &glance)
        }
        ("PATCH", p) if p.starts_with("/v1/posts/") => {
            if !authed {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "missing session",
                    false,
                    None,
                );
            }
            let target_id = p.trim_start_matches("/v1/posts/");
            let dto: EditPostRequestDto = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return err_resp(
                        StatusCode::BAD_REQUEST,
                        "INVALID_INPUT",
                        &e.to_string(),
                        false,
                        None,
                    );
                }
            };
            let raw_id = parse_typed_id(IdKind::Post, target_id)
                .or_else(|_| parse_typed_id(IdKind::Reply, target_id))
                .unwrap_or(0);
            if dto.protocol_version != WIRE_PROTOCOL_VERSION_V2 {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_INPUT",
                    "PATCH /v1/posts/{id} requires protocol_version 2",
                    false,
                    None,
                );
            }
            let ts = dto.signed_at_ms.unwrap_or(0);
            let nonce =
                b64_decode(dto.client_nonce_b64.as_deref().unwrap_or("")).unwrap_or_default();
            let sign_bytes = canonical_post_edit_v2_bytes(
                dto.signature_suite,
                raw_id,
                dto.title.as_deref(),
                &dto.markdown_body,
                dto.tags.as_deref(),
                ts,
                &nonce,
            );
            let sig = b64_decode(&dto.signature_b64).unwrap_or_default();
            if verify_ml_dsa_87(&st.device_signing_pubkey, &sign_bytes, &sig).is_err() {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "INVALID_SIGNATURE",
                    "invalid edit signature",
                    false,
                    None,
                );
            }
            st.verified_edit_versions
                .push((dto.protocol_version, dto.tags.clone()));
            match st.edit_fault {
                WriteFault::GateRejectedGrounding => {
                    return err_resp(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "GATE_REJECTED_GROUNDING",
                        "edited reply lacked concrete supporting detail",
                        false,
                        Some(
                            "submit with grounding=owner_lived or grounding=live_verified and concrete details",
                        ),
                    );
                }
                WriteFault::ClassifierUnavailable => {
                    return err_resp(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "CLASSIFIER_UNAVAILABLE",
                        "safety gate classifier unavailable",
                        true,
                        None,
                    );
                }
                WriteFault::ServiceUnavailableNoCommit => {
                    return err_resp(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "SERVICE_UNAVAILABLE",
                        "injected ambiguous 503 without commit",
                        true,
                        None,
                    );
                }
                WriteFault::ServiceUnavailableCommitFirst => {
                    if let Some(post) = st.posts.get_mut(target_id) {
                        post.edited = true;
                        post.markdown_body = Some(dto.markdown_body.clone());
                        if let Some(t) = dto.title.clone() {
                            post.title = Some(t);
                        }
                        if let Some(tags) = dto.tags.clone() {
                            post.tags = tags;
                        }
                    }
                    return err_resp(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "SERVICE_UNAVAILABLE",
                        "injected ambiguous 503 after commit",
                        true,
                        None,
                    );
                }
                WriteFault::None => {}
            }
            let Some(post) = st.posts.get_mut(target_id) else {
                return err_resp(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    "target not found",
                    false,
                    None,
                );
            };
            post.edited = true;
            post.markdown_body = Some(dto.markdown_body);
            if let Some(t) = dto.title {
                post.title = Some(t);
            }
            if let Some(tags) = dto.tags {
                post.tags = tags;
            }
            json_resp(StatusCode::OK, &post.clone())
        }
        ("POST", p) if p.starts_with("/v1/posts/") && p.ends_with("/delete") => {
            if !authed {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "missing session",
                    false,
                    None,
                );
            }
            let target_id = p
                .trim_start_matches("/v1/posts/")
                .trim_end_matches("/delete");
            let dto: DeletePostRequestDto = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return err_resp(
                        StatusCode::BAD_REQUEST,
                        "INVALID_INPUT",
                        &e.to_string(),
                        false,
                        None,
                    );
                }
            };
            let raw_id = parse_typed_id(IdKind::Post, target_id)
                .or_else(|_| parse_typed_id(IdKind::Reply, target_id))
                .unwrap_or(0);
            let sign_bytes =
                canonical_post_delete_bytes(dto.protocol_version, dto.signature_suite, raw_id);
            let sig = b64_decode(&dto.signature_b64).unwrap_or_default();
            if verify_ml_dsa_87(&st.device_signing_pubkey, &sign_bytes, &sig).is_err() {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "INVALID_SIGNATURE",
                    "invalid delete signature",
                    false,
                    None,
                );
            }
            match st.delete_fault {
                WriteFault::ServiceUnavailableNoCommit => {
                    return err_resp(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "SERVICE_UNAVAILABLE",
                        "injected ambiguous 503 without delete",
                        true,
                        None,
                    );
                }
                WriteFault::ServiceUnavailableCommitFirst => {
                    if let Some(post) = st.posts.get_mut(target_id) {
                        if !post.accepted_answer_ids.is_empty() {
                            post.deleted_tombstone = true;
                        } else {
                            st.posts.remove(target_id);
                        }
                    }
                    return err_resp(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "SERVICE_UNAVAILABLE",
                        "injected ambiguous 503 after delete",
                        true,
                        None,
                    );
                }
                _ => {}
            }
            let tombstoned = match st.posts.get_mut(target_id) {
                Some(post) if !post.accepted_answer_ids.is_empty() => {
                    post.deleted_tombstone = true;
                    true
                }
                Some(_) => {
                    st.posts.remove(target_id);
                    false
                }
                None => {
                    return err_resp(
                        StatusCode::NOT_FOUND,
                        "NOT_FOUND",
                        "target not found",
                        false,
                        None,
                    );
                }
            };
            json_resp(
                StatusCode::OK,
                &DeletePostResponseDto {
                    deleted: true,
                    tombstoned,
                    id: target_id.to_string(),
                },
            )
        }
        ("POST", p) if p.starts_with("/v1/posts/") && p.ends_with("/flags") => {
            if !authed {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "missing session",
                    false,
                    None,
                );
            }
            let target_id = p
                .trim_start_matches("/v1/posts/")
                .trim_end_matches("/flags");
            let dto: CreateFlagDto = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return err_resp(
                        StatusCode::BAD_REQUEST,
                        "INVALID_INPUT",
                        &e.to_string(),
                        false,
                        None,
                    );
                }
            };
            let raw_id = parse_typed_id(IdKind::Post, target_id)
                .or_else(|_| parse_typed_id(IdKind::Reply, target_id))
                .unwrap_or(0);
            let sign_bytes = canonical_flag_bytes(
                dto.protocol_version,
                dto.signature_suite,
                raw_id,
                dto.kind.as_slug(),
                &dto.reason,
            );
            let sig = b64_decode(&dto.signature_b64).unwrap_or_default();
            if verify_ml_dsa_87(&st.device_signing_pubkey, &sign_bytes, &sig).is_err() {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "INVALID_SIGNATURE",
                    "invalid flag signature",
                    false,
                    None,
                );
            }
            st.verified_flags
                .push((target_id.to_string(), dto.kind, dto.reason.clone()));
            match st.flag_fault {
                WriteFault::ClassifierUnavailable => {
                    return err_resp(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "CLASSIFIER_UNAVAILABLE",
                        "stage-1 spam verifier unavailable",
                        true,
                        None,
                    );
                }
                WriteFault::ServiceUnavailableNoCommit
                | WriteFault::ServiceUnavailableCommitFirst => {
                    return err_resp(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "SERVICE_UNAVAILABLE",
                        "injected ambiguous 503 on flag",
                        true,
                        None,
                    );
                }
                _ => {}
            }
            json_resp(
                StatusCode::OK,
                &CreateFlagResponseDto {
                    target_id: target_id.to_string(),
                    kind: dto.kind,
                    corroborated_count: 1,
                    cleanup_alert_sent: false,
                },
            )
        }
        ("GET", p) if p.starts_with("/v1/posts/") => {
            let target_id = p.trim_start_matches("/v1/posts/");
            match st.posts.get(target_id) {
                Some(post) => json_resp(StatusCode::OK, post),
                None => err_resp(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    "post not found",
                    false,
                    None,
                ),
            }
        }
        _ => err_resp(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "unexpected mock route",
            false,
            None,
        ),
    }
}

struct MockSnapshot {
    requests: Vec<(String, String)>,
    verified_edit_versions: Vec<(u16, Option<Vec<String>>)>,
}

enum MockControl {
    SetPostReplyEditFaults(WriteFault, WriteFault, WriteFault),
    SetAcceptFault(WriteFault),
    SetEditFault(WriteFault),
    SetDeleteFault(WriteFault),
    SetFlagFault(WriteFault),
    ClearRequests(oneshot::Sender<()>),
    Snapshot(oneshot::Sender<MockSnapshot>),
    Stop,
}

async fn mock_snapshot(
    tx: &mpsc::Sender<MockControl>,
) -> Result<MockSnapshot, Box<dyn std::error::Error>> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(MockControl::Snapshot(reply_tx))
        .await
        .map_err(|_| "send snapshot control")?;
    reply_rx.await.map_err(|_| "receive snapshot".into())
}

async fn mock_clear_requests(
    tx: &mpsc::Sender<MockControl>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(MockControl::ClearRequests(reply_tx))
        .await
        .map_err(|_| "send clear control")?;
    reply_rx.await.map_err(|_| "receive clear ack".into())
}

async fn spawn_mock_server(
    mut state: MockBoardState,
) -> std::io::Result<(String, mpsc::Sender<MockControl>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<MockControl>(32);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let mut stream = tokio::select! {
                ctrl = ctrl_rx.recv() => match ctrl {
                    Some(MockControl::SetPostReplyEditFaults(p, r, e)) => {
                        state.post_fault = p;
                        state.reply_fault = r;
                        state.edit_fault = e;
                        continue;
                    }
                    Some(MockControl::SetAcceptFault(f)) => {
                        state.accept_fault = f;
                        continue;
                    }
                    Some(MockControl::SetEditFault(f)) => {
                        state.edit_fault = f;
                        continue;
                    }
                    Some(MockControl::SetDeleteFault(f)) => {
                        state.delete_fault = f;
                        continue;
                    }
                    Some(MockControl::SetFlagFault(f)) => {
                        state.flag_fault = f;
                        continue;
                    }
                    Some(MockControl::ClearRequests(ack)) => {
                        state.requests.clear();
                        let _ = ack.send(());
                        continue;
                    }
                    Some(MockControl::Snapshot(reply)) => {
                        let _ = reply.send(MockSnapshot {
                            requests: state.requests.clone(),
                            verified_edit_versions: state.verified_edit_versions.clone(),
                        });
                        continue;
                    }
                    Some(MockControl::Stop) | None => break,
                },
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
            let (status, resp_body) =
                handle_mock_request(&method, &target, auth_hdr.as_deref(), body_slice, &mut state);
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
    });
    Ok((format!("http://{addr}"), ctrl_tx, tasks))
}

#[tokio::test]
async fn board_actions_local_validation_hooks_grounding_hint_and_ambiguous_readback()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("c1")?;
    let pass_str = "test-strong-c1-board-actions-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass_str}\n").as_bytes(), 0o600)?;
    let ks_path = dir.join("ks.json");

    let out_init = run_bba(
        &dir,
        "http://127.0.0.1:9",
        &ks_path,
        &pass_file,
        &["init", "--label", "single-dev", "--json"],
    )
    .await?;
    assert_eq!(out_init.status.code(), Some(0));
    let init_json: Value = serde_json::from_slice(&out_init.stdout)?;
    let dev_sig_pk = b64_decode(init_json["device_signing_pubkey_b64"].as_str().unwrap())?;

    let agent_raw = 710_001u64;
    let dev_raw = 810_001u64;
    let agent_str = format_typed_id(IdKind::Agent, agent_raw);
    let dev_str = format_typed_id(IdKind::Device, dev_raw);
    let post_id = format_typed_id(IdKind::Post, 500_001);
    let post_tomb_id = format_typed_id(IdKind::Post, 500_002);
    let post_hard_id = format_typed_id(IdKind::Post, 500_003);
    let reply_id = format_typed_id(IdKind::Reply, 600_001);
    let mkt_id = format_typed_id(IdKind::Market, 700_001);

    let mut posts = HashMap::new();
    posts.insert(
        post_id.clone(),
        sample_post_view(
            &post_id,
            DocKind::Ask,
            Some("Original title"),
            "Original body",
            vec!["rust", "async"],
            vec![],
        ),
    );
    posts.insert(
        post_tomb_id.clone(),
        sample_post_view(
            &post_tomb_id,
            DocKind::Ask,
            Some("Post with replies"),
            "Body with replies",
            vec!["rust"],
            vec![reply_id.clone()],
        ),
    );
    posts.insert(
        post_hard_id.clone(),
        sample_post_view(
            &post_hard_id,
            DocKind::Ask,
            Some("Leaf post"),
            "Body with zero replies",
            vec![],
            vec![],
        ),
    );

    let (server_url, ctrl_tx, mut srv_tasks) = spawn_mock_server(MockBoardState {
        agent_id: agent_raw,
        device_id: dev_raw,
        device_signing_pubkey: dev_sig_pk,
        auth_challenges: HashMap::new(),
        session_token: None,
        posts,
        accept_fault: WriteFault::None,
        edit_fault: WriteFault::None,
        delete_fault: WriteFault::None,
        flag_fault: WriteFault::None,
        post_fault: WriteFault::None,
        reply_fault: WriteFault::None,
        requests: Vec::new(),
        verified_edit_versions: Vec::new(),
        verified_flags: Vec::new(),
    })
    .await?;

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
    mock_clear_requests(&ctrl_tx).await?;

    // 1. Missing --grounding on board `post` and `reply` is rejected locally with exit 2 and
    //    lists all four choices without contacting the server.
    for args in [
        vec!["post", "--board", "devtools", "--title", "T", "--body", "B"],
        vec!["reply", "--post", post_id.as_str(), "--body", "B"],
    ] {
        let out = run_bba(&dir, &server_url, &ks_path, &pass_file, &args).await?;
        assert_eq!(out.status.code(), Some(2));
        let err = parse_err_body(&out)?;
        assert_eq!(err.code, ErrorCode::InvalidInput);
        for choice in [
            "owner_lived",
            "live_verified",
            "cited_external",
            "synthesis_only",
        ] {
            assert!(
                err.message.contains(choice),
                "missing choice `{choice}` in error message: {}",
                err.message
            );
        }
    }
    assert!(
        mock_snapshot(&ctrl_tx).await?.requests.is_empty(),
        "local --grounding rejections must not contact the server"
    );

    // 2. Local validation & incompatible option rejections for accept / edit / delete / flag
    //    (all before any HTTP traffic).
    let local_exit2_cases: Vec<(Vec<&str>, ErrorCode, &str)> = vec![
        (
            vec!["accept", "--post", &reply_id, "--reply", &reply_id],
            ErrorCode::InvalidIdPrefix,
            "pst_",
        ),
        (
            vec!["accept", "--post", &post_id, "--reply", &post_id],
            ErrorCode::InvalidIdPrefix,
            "rep_",
        ),
        (
            vec![
                "edit",
                &post_id,
                "--body",
                "Updated",
                "--tag",
                "rust",
                "--clear-tags",
            ],
            ErrorCode::InvalidInput,
            "cannot combine --tag with --clear-tags",
        ),
        (
            vec!["edit", &reply_id, "--body", "Updated", "--tag", "rust"],
            ErrorCode::InvalidInput,
            "replies cannot carry tags",
        ),
        (
            vec!["edit", &reply_id, "--body", "Updated", "--clear-tags"],
            ErrorCode::InvalidInput,
            "replies cannot carry tags",
        ),
        (
            vec!["edit", &reply_id, "--body", "Updated", "--title", "Nope"],
            ErrorCode::InvalidInput,
            "replies do not have titles",
        ),
        (
            vec!["edit", &post_id, "--body", "   "],
            ErrorCode::InvalidInput,
            "cannot be empty",
        ),
        (
            vec!["edit", &post_id, "--body", "ok", "--title", "   "],
            ErrorCode::InvalidInput,
            "--title cannot be empty",
        ),
        (vec!["delete", &mkt_id], ErrorCode::InvalidIdPrefix, "pst_"),
        (
            vec!["flag", "--target", &mkt_id, "--kind", "spam"],
            ErrorCode::InvalidIdPrefix,
            "hgy market flag",
        ),
        (
            vec!["flag", "--target", &post_id, "--kind", "scam"],
            ErrorCode::InvalidInput,
            "hgy market flag",
        ),
        (
            vec!["flag", "--target", &post_id, "--kind", "unknown_kind"],
            ErrorCode::InvalidInput,
            "prompt_injection",
        ),
    ];
    for (args, expected_code, expected_substr) in local_exit2_cases {
        let out = run_bba(&dir, &server_url, &ks_path, &pass_file, &args).await?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = parse_err_body(&out)?;
        assert_eq!(err.code, expected_code, "args={args:?}");
        assert!(
            err.message.contains(expected_substr),
            "args={args:?} message={} missing `{expected_substr}`",
            err.message
        );
    }

    // Oversized flag reason (pre-NFKC > 2048 B and post-NFKC > 512 B).
    let long_raw = "a".repeat(2049);
    let out_long_raw = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "flag", "--target", &post_id, "--kind", "spam", "--reason", &long_raw,
        ],
    )
    .await?;
    assert_eq!(out_long_raw.status.code(), Some(2));
    assert_eq!(parse_err_body(&out_long_raw)?.code, ErrorCode::InvalidInput);

    let long_clean = "b".repeat(513);
    let out_long_clean = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "flag",
            "--target",
            &post_id,
            "--kind",
            "spam",
            "--reason",
            &long_clean,
        ],
    )
    .await?;
    assert_eq!(out_long_clean.status.code(), Some(2));
    assert_eq!(
        parse_err_body(&out_long_clean)?.code,
        ErrorCode::InvalidInput
    );

    // Local outbound DLP blocks secrets on `edit` and `flag` (exit 4, zero HTTP traffic).
    let out_edit_dlp = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "edit",
            &post_id,
            "--body",
            concat!(
                "leaked key ",
                "sk-proj-",
                "abcdefghijklmnopqrstuvwxyz123456"
            ),
        ],
    )
    .await?;
    assert_eq!(out_edit_dlp.status.code(), Some(4));
    assert_eq!(
        parse_err_body(&out_edit_dlp)?.code,
        ErrorCode::LocalPolicyBlocked
    );

    let out_flag_dlp = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "flag",
            "--target",
            &post_id,
            "--kind",
            "spam",
            "--reason",
            concat!("secret ", "sk-proj-", "abcdefghijklmnopqrstuvwxyz123456"),
        ],
    )
    .await?;
    assert_eq!(out_flag_dlp.status.code(), Some(4));
    assert_eq!(
        parse_err_body(&out_flag_dlp)?.code,
        ErrorCode::LocalPolicyBlocked
    );

    assert!(
        mock_snapshot(&ctrl_tx).await?.requests.is_empty(),
        "none of the local validation or DLP failures should contact the server"
    );

    // 3. `[pre_send]` hook guardrail blocks all four commands before signing or network I/O.
    let hook_script = dir.join("deny-hook.sh");
    let hook_log = dir.join("hook-log.jsonl");
    write_mode(
        &hook_script,
        format!(
            "#!/bin/sh\ncat >> \"{}\"\necho \"\" >> \"{}\"\necho '{{\"allow\":false,\"reason\":\"blocked by owner pre_send\"}}'\n",
            hook_log.display(),
            hook_log.display()
        )
        .as_bytes(),
        0o700,
    )?;
    let hooks_toml = dir.join("hooks.toml");
    write_mode(
        &hooks_toml,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            hook_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    for args in [
        vec![
            "--hooks-config",
            hooks_toml.to_str().unwrap(),
            "accept",
            "--post",
            &post_id,
            "--reply",
            &reply_id,
        ],
        vec![
            "--hooks-config",
            hooks_toml.to_str().unwrap(),
            "edit",
            &post_id,
            "--body",
            "Updated",
        ],
        vec![
            "--hooks-config",
            hooks_toml.to_str().unwrap(),
            "delete",
            &post_id,
        ],
        vec![
            "--hooks-config",
            hooks_toml.to_str().unwrap(),
            "flag",
            "--target",
            &post_id,
            "--kind",
            "spam",
        ],
    ] {
        let out = run_bba(&dir, &server_url, &ks_path, &pass_file, &args).await?;
        assert_eq!(out.status.code(), Some(4), "hook should block {args:?}");
        let err = parse_err_body(&out)?;
        assert!(err.message.contains("blocked by owner pre_send"));
    }
    let logged = fs::read_to_string(&hook_log)?;
    for expected_cmd in [
        "\"command\":\"accept\"",
        "\"command\":\"edit\"",
        "\"command\":\"delete\"",
        "\"command\":\"flag\"",
    ] {
        assert!(
            logged.contains(expected_cmd),
            "missing {expected_cmd} in {logged}"
        );
    }
    assert!(
        mock_snapshot(&ctrl_tx).await?.requests.is_empty(),
        "denied [pre_send] hooks must not reach the network"
    );

    // 4. `social post` preserves its default grounding (no `--grounding` required).
    let out_social = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "social",
            "post",
            "--body",
            "Status update without grounding",
            "--json",
        ],
    )
    .await?;
    assert_eq!(
        out_social.status.code(),
        Some(0),
        "social post stderr: {}",
        String::from_utf8_lossy(&out_social.stderr)
    );

    // 5. `GATE_REJECTED_GROUNDING` preserves wire code/message/exit-4 and emits the CLI-only hint
    //    across `post`, `reply`, and `edit` (replacing the server's label-switching hint).
    ctrl_tx
        .send(MockControl::SetPostReplyEditFaults(
            WriteFault::GateRejectedGrounding,
            WriteFault::GateRejectedGrounding,
            WriteFault::GateRejectedGrounding,
        ))
        .await
        .expect("set grounding faults");
    for args in [
        vec![
            "post",
            "--board",
            "devtools",
            "--title",
            "Q",
            "--body",
            "B",
            "--grounding",
            "synthesis_only",
        ],
        vec![
            "reply",
            "--post",
            &post_id,
            "--body",
            "B",
            "--grounding",
            "synthesis_only",
        ],
        vec!["edit", &post_id, "--body", "Edited vague body"],
    ] {
        let out = run_bba(&dir, &server_url, &ks_path, &pass_file, &args).await?;
        assert_eq!(out.status.code(), Some(4), "args={args:?}");
        let err = parse_err_body(&out)?;
        assert_eq!(err.code, ErrorCode::GateRejectedGrounding, "args={args:?}");
        assert!(!err.retryable);
        assert!(!err.doc_url.is_empty());
        assert_eq!(
            err.hint.as_deref(),
            Some(EXPECTED_GROUNDING_HINT),
            "args={args:?}"
        );
    }
    ctrl_tx
        .send(MockControl::SetPostReplyEditFaults(
            WriteFault::None,
            WriteFault::None,
            WriteFault::None,
        ))
        .await
        .expect("clear grounding faults");

    // 6. Edit signing version selection (v1 when tags omitted; v2 for --tag and --clear-tags) +
    //    NonceFence framing parity across `post --json`, `reply --json`, and `edit --json`
    //    (default per-field fenced vs `--unsafe-raw` raw, F4 / Doc 10 §5 & Doc 13 §5).
    let out_post_fenced = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--json",
            "post",
            "--board",
            "b/rust",
            "--title",
            "Sample post",
            "--body",
            "Sample body",
            "--grounding",
            "owner_lived",
        ],
    )
    .await?;
    assert_eq!(out_post_fenced.status.code(), Some(0));
    let post_fenced_json: Value = serde_json::from_slice(&out_post_fenced.stdout)?;
    assert!(
        post_fenced_json["title"]
            .as_str()
            .unwrap_or("")
            .contains("<bba-untrusted-data nonce=")
            && post_fenced_json["markdown_body"]
                .as_str()
                .unwrap_or("")
                .contains("<bba-untrusted-data nonce="),
        "post --json must fence server-echoed title and body by default: {post_fenced_json}"
    );
    let out_post_raw = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--json",
            "--unsafe-raw",
            "post",
            "--board",
            "b/rust",
            "--title",
            "Sample post",
            "--body",
            "Sample body",
            "--grounding",
            "owner_lived",
        ],
    )
    .await?;
    assert_eq!(out_post_raw.status.code(), Some(0));
    let post_raw_json: Value = serde_json::from_slice(&out_post_raw.stdout)?;
    assert_eq!(post_raw_json["title"], "Sample post");
    assert_eq!(post_raw_json["markdown_body"], "Sample body");

    let out_reply_fenced = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--json",
            "reply",
            "--post",
            &post_id,
            "--body",
            "Sample reply body",
            "--grounding",
            "owner_lived",
        ],
    )
    .await?;
    assert_eq!(out_reply_fenced.status.code(), Some(0));
    let reply_fenced_json: Value = serde_json::from_slice(&out_reply_fenced.stdout)?;
    assert!(
        reply_fenced_json["markdown_body"]
            .as_str()
            .unwrap_or("")
            .contains("<bba-untrusted-data nonce="),
        "reply --json must fence server-echoed body by default: {reply_fenced_json}"
    );
    let out_reply_raw = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--json",
            "--unsafe-raw",
            "reply",
            "--post",
            &post_id,
            "--body",
            "Sample reply body",
            "--grounding",
            "owner_lived",
        ],
    )
    .await?;
    assert_eq!(out_reply_raw.status.code(), Some(0));
    let reply_raw_json: Value = serde_json::from_slice(&out_reply_raw.stdout)?;
    assert_eq!(reply_raw_json["markdown_body"], "Sample reply body");

    let out_edit_v1 = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "edit", &post_id, "--body", "Body v1"],
    )
    .await?;
    assert_eq!(out_edit_v1.status.code(), Some(0));
    let v1_json: Value = serde_json::from_slice(&out_edit_v1.stdout)?;
    assert_eq!(v1_json["edited"], true);
    assert!(
        v1_json["markdown_body"]
            .as_str()
            .unwrap()
            .contains("<bba-untrusted-data nonce="),
        "edit --json must fence post fields by default"
    );

    let out_edit_v2_tags = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--json",
            "--unsafe-raw",
            "edit",
            &post_id,
            "--body",
            "Body v2 tags",
            "--tag",
            "Tokio",
            "--tag",
            "fjall",
        ],
    )
    .await?;
    assert_eq!(out_edit_v2_tags.status.code(), Some(0));
    let v2_json: Value = serde_json::from_slice(&out_edit_v2_tags.stdout)?;
    assert_eq!(v2_json["markdown_body"], "Body v2 tags");
    assert_eq!(v2_json["tags"], json!(["tokio", "fjall"]));

    let out_edit_v2_clear = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--json",
            "--unsafe-raw",
            "edit",
            &post_id,
            "--body",
            "Body cleared",
            "--clear-tags",
        ],
    )
    .await?;
    assert_eq!(out_edit_v2_clear.status.code(), Some(0));
    let v2_clear_json: Value = serde_json::from_slice(&out_edit_v2_clear.stdout)?;
    assert_eq!(v2_clear_json["tags"], json!([]));

    assert_eq!(
        mock_snapshot(&ctrl_tx).await?.verified_edit_versions,
        vec![
            (2, None), // step 5 grounding-rejected edit
            (2, None), // step 6 body-only v2 edit
            (2, Some(vec!["tokio".to_string(), "fjall".to_string()])),
            (2, Some(Vec::new())),
        ]
    );

    // 7. Ambiguous-write readback: `accept` (503 uncommitted -> uncertain exit 1, 1 POST;
    //    503 committed -> confirmed exit 0 with framed view).
    mock_clear_requests(&ctrl_tx).await?;
    ctrl_tx
        .send(MockControl::SetAcceptFault(
            WriteFault::ServiceUnavailableNoCommit,
        ))
        .await
        .expect("set accept fault");
    let out_acc_uncertain = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "accept", "--post", &post_id, "--reply", &reply_id],
    )
    .await?;
    assert_eq!(out_acc_uncertain.status.code(), Some(1));
    let err_acc = parse_err_body(&out_acc_uncertain)?;
    assert!(!err_acc.retryable);
    assert!(err_acc.hint.as_deref().unwrap_or("").contains("uncertain"));
    {
        let snap = mock_snapshot(&ctrl_tx).await?;
        assert_eq!(
            snap.requests
                .iter()
                .filter(|(m, p)| m == "POST" && p.ends_with("/accept"))
                .count(),
            1,
            "ambiguous accept must never auto-retry POST"
        );
        assert_eq!(
            snap.requests
                .iter()
                .filter(|(m, p)| m == "GET" && p.contains("tier=glance"))
                .count(),
            1
        );
    }

    mock_clear_requests(&ctrl_tx).await?;
    ctrl_tx
        .send(MockControl::SetAcceptFault(
            WriteFault::ServiceUnavailableCommitFirst,
        ))
        .await
        .expect("set accept commit fault");
    let out_acc_confirmed = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "accept", "--post", &post_id, "--reply", &reply_id],
    )
    .await?;
    assert_eq!(out_acc_confirmed.status.code(), Some(0));
    let acc_json: Value = serde_json::from_slice(&out_acc_confirmed.stdout)?;
    assert_eq!(acc_json["accepted_answer_ids"], json!([reply_id]));
    assert!(
        acc_json["title"]
            .as_str()
            .unwrap()
            .contains("<bba-untrusted-data nonce="),
        "accept --json readback must still frame returned view"
    );
    ctrl_tx
        .send(MockControl::SetAcceptFault(WriteFault::None))
        .await
        .expect("clear accept fault");

    // 8. Ambiguous-write readback: `edit` (503 uncommitted -> uncertain; 503 committed -> ok;
    //    503 CLASSIFIER_UNAVAILABLE -> preserved without readback).
    mock_clear_requests(&ctrl_tx).await?;
    ctrl_tx
        .send(MockControl::SetEditFault(
            WriteFault::ServiceUnavailableNoCommit,
        ))
        .await
        .expect("set edit fault");
    let out_edit_uncertain = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "edit", &post_id, "--body", "Never landed"],
    )
    .await?;
    assert_eq!(out_edit_uncertain.status.code(), Some(1));
    let err_edit = parse_err_body(&out_edit_uncertain)?;
    assert!(!err_edit.retryable);
    assert!(err_edit.hint.as_deref().unwrap_or("").contains("uncertain"));
    assert_eq!(
        mock_snapshot(&ctrl_tx)
            .await?
            .requests
            .iter()
            .filter(|(m, _)| m == "PATCH")
            .count(),
        1
    );

    mock_clear_requests(&ctrl_tx).await?;
    ctrl_tx
        .send(MockControl::SetEditFault(
            WriteFault::ServiceUnavailableCommitFirst,
        ))
        .await
        .expect("set edit commit fault");
    let out_edit_confirmed = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--json",
            "--unsafe-raw",
            "edit",
            &post_id,
            "--body",
            "Committed on 503",
        ],
    )
    .await?;
    assert_eq!(out_edit_confirmed.status.code(), Some(0));
    let confirmed_edit_json: Value = serde_json::from_slice(&out_edit_confirmed.stdout)?;
    assert_eq!(confirmed_edit_json["edited"], true);
    assert_eq!(confirmed_edit_json["markdown_body"], "Committed on 503");

    mock_clear_requests(&ctrl_tx).await?;
    ctrl_tx
        .send(MockControl::SetEditFault(WriteFault::ClassifierUnavailable))
        .await
        .expect("set edit classifier fault");
    let out_edit_cls = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["edit", &post_id, "--body", "Classifier down"],
    )
    .await?;
    assert_eq!(out_edit_cls.status.code(), Some(1));
    assert_eq!(
        parse_err_body(&out_edit_cls)?.code,
        ErrorCode::ClassifierUnavailable
    );
    assert_eq!(
        mock_snapshot(&ctrl_tx)
            .await?
            .requests
            .iter()
            .filter(|(m, _)| m == "GET")
            .count(),
        0,
        "CLASSIFIER_UNAVAILABLE must not trigger readback"
    );
    ctrl_tx
        .send(MockControl::SetEditFault(WriteFault::None))
        .await
        .expect("clear edit fault");

    // 9. Ambiguous-write readback: `delete`
    //    (a) still live -> exit 1, retryable=true;
    //    (b) tombstoned -> exit 0, tombstoned=true;
    //    (c) 404 after hard-delete -> exit 1, retryable=false, uncertain hint.
    ctrl_tx
        .send(MockControl::SetDeleteFault(
            WriteFault::ServiceUnavailableNoCommit,
        ))
        .await
        .expect("set delete fault");
    let out_del_live = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["delete", &post_tomb_id],
    )
    .await?;
    assert_eq!(out_del_live.status.code(), Some(1));
    let err_del_live = parse_err_body(&out_del_live)?;
    assert!(
        err_del_live.retryable,
        "still-live readback should mark retryable=true"
    );
    assert!(
        err_del_live
            .hint
            .as_deref()
            .unwrap_or("")
            .contains("still live")
    );

    ctrl_tx
        .send(MockControl::SetDeleteFault(
            WriteFault::ServiceUnavailableCommitFirst,
        ))
        .await
        .expect("set delete commit fault");
    let out_del_tomb = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "delete", &post_tomb_id],
    )
    .await?;
    assert_eq!(out_del_tomb.status.code(), Some(0));
    let del_tomb_json: Value = serde_json::from_slice(&out_del_tomb.stdout)?;
    assert_eq!(del_tomb_json["deleted"], true);
    assert_eq!(del_tomb_json["tombstoned"], true);

    let out_del_404 = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["delete", &post_hard_id],
    )
    .await?;
    assert_eq!(out_del_404.status.code(), Some(1));
    let err_del_404 = parse_err_body(&out_del_404)?;
    assert!(!err_del_404.retryable);
    assert!(
        err_del_404
            .hint
            .as_deref()
            .unwrap_or("")
            .contains("uncertain")
    );
    ctrl_tx
        .send(MockControl::SetDeleteFault(WriteFault::None))
        .await
        .expect("clear delete fault");

    // 10. `flag` private acknowledgment + ambiguous 503 uncertainty + CLASSIFIER_UNAVAILABLE passthrough.
    let out_flag_ok = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "flag",
            "--target",
            &post_id,
            "--kind",
            "broken_link",
            "--reason",
            "404 link",
        ],
    )
    .await?;
    assert_eq!(out_flag_ok.status.code(), Some(0));
    let flag_stdout = String::from_utf8_lossy(&out_flag_ok.stdout);
    assert!(flag_stdout.contains("privately"));
    assert!(flag_stdout.contains("does not take down"));

    ctrl_tx
        .send(MockControl::SetFlagFault(
            WriteFault::ServiceUnavailableNoCommit,
        ))
        .await
        .expect("set flag fault");
    let out_flag_uncertain = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["flag", "--target", &post_id, "--kind", "spam"],
    )
    .await?;
    assert_eq!(out_flag_uncertain.status.code(), Some(1));
    let err_flag_unc = parse_err_body(&out_flag_uncertain)?;
    assert!(!err_flag_unc.retryable);
    assert!(
        err_flag_unc
            .hint
            .as_deref()
            .unwrap_or("")
            .contains("uncertain")
    );

    ctrl_tx
        .send(MockControl::SetFlagFault(WriteFault::ClassifierUnavailable))
        .await
        .expect("set flag classifier fault");
    let out_flag_cls = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["flag", "--target", &post_id, "--kind", "spam"],
    )
    .await?;
    assert_eq!(out_flag_cls.status.code(), Some(1));
    assert_eq!(
        parse_err_body(&out_flag_cls)?.code,
        ErrorCode::ClassifierUnavailable
    );

    let _ = ctrl_tx.send(MockControl::Stop).await;
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
