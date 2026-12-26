//! End-to-end cryptographic and filesystem-isolation tests for `hgy account delete` against a
//! strict in-process loopback HTTP mock server verifying every ML-DSA-87 Root signature via
//! `bba-crypto`:
//! - Refusal of `--email`, `--yes`, `-y`, `--receipt`, insecure/symlink/oversized `--email-file`,
//!   and conflicting flags (exit `2`).
//! - `--dry-run` / `--status` (`GET /v1/agents/me/delete`).
//! - Step 1 `/request` (`200 OK` AND `202 Accepted` stdout+stderr timeout note), Step 2 `/confirm`
//!   (`200 OK` AND `503` structured `notice_pending` JSON error exit `1`), and `--retry-notice`
//!   (for both `notice_pending` and `pending_quarantined_after_restore`).
//! - Bearer and accountless (`--agent --generation --root-seed-file`) `--cancel` with optional
//!   email input.
//! - `--wipe-local`: verified ML-DSA-87 deletion receipt (`GET /v1/webhooks/signing-key` +
//!   `POST /v1/agents/{id}/deletion-receipt`), `404` exit `5` (no wipe), tampered sig exit `3` (no
//!   wipe), `--force-unverified --confirm-username`, selected-path owner verification, shared
//!   `watch-dlq.jsonl` selective line removal preserving foreign accounts, foreign file skipping,
//!   and strict preservation of `spend-ledger.json` and `hooks.toml`.

mod flows_and_validation;
mod tty_and_interactive;
mod wipe_local_and_locks;

pub(super) use crate::common::files::{temp_dir, write_mode};
use crate::common::http1::read_http_request;
use crate::common::run::HgyRun;
use bba_crypto::{
    AccountDeletionReceiptV1SignInput, RootIdentity, account_delete_token_sha384,
    canonical_account_delete_cancel_v2_bytes, canonical_account_delete_confirm_v2_bytes,
    canonical_account_delete_request_v2_bytes, canonical_account_delete_retry_notice_v2_bytes,
    canonical_account_deletion_receipt_request_v1_bytes,
    canonical_account_deletion_receipt_v1_bytes, verify_ml_dsa_87,
};
use bba_proto::{
    AccountDeletionImpactDto, AccountDeletionOwnedGroupOutcome,
    AccountDeletionOwnedGroupPreviewDto, AccountDeletionReceiptDto,
    AccountDeletionReceiptRequestDto, AccountDeletionReceiptState, AccountDeletionState,
    AccountDeletionStatusDto, AccountDeletionTombstoneImpactDto, CancelAccountDeletionRequestDto,
    CancelAccountDeletionResponseDto, CipherSuiteId, ConfirmAccountDeletionRequestDto,
    RequestAccountDeletionRequestDto, RequestAccountDeletionResponseDto,
    RetryAccountDeletionNoticeRequestDto, WebhookPublicKeyDto, WebhookSigningKeysResponseDto,
    b64_decode, b64_encode, parse_deletion_generation,
};
use std::path::Path;
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::task::JoinSet;

pub(super) async fn run_hgy_with_stdin(
    home: &Path,
    server_url: &str,
    keystore: Option<&Path>,
    pass_file: Option<&Path>,
    extra_env: &[(&str, &str)],
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> std::io::Result<Output> {
    let mut run = HgyRun::new(home).server_env(server_url);
    if let Some(ks) = keystore {
        run = run.keystore_env(ks);
    }
    if let Some(pf) = pass_file {
        run = run.passphrase_file_env(pf);
    }
    for &(k, v) in extra_env {
        run = run.env(k, v);
    }
    run = match stdin_bytes {
        Some(bytes) => run.stdin_bytes(bytes.to_vec()),
        None => run.stdin_null(),
    };
    run.output(args).await
}

pub(super) async fn read_full_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, Vec<u8>)> {
    let req = read_http_request(stream).await?;
    Some((req.method, req.target, req.body))
}

#[derive(Clone)]
pub(super) struct MockControl {
    /// 0 = 200 OK, 1 = 202 Accepted
    pub(super) request_mode: Arc<AtomicU8>,
    /// 0 = 200 OK, 1 = 503 notice_pending
    pub(super) confirm_mode: Arc<AtomicU8>,
    /// 0 = Active, 1 = NoticePending, 2 = PendingQuarantinedAfterRestore, 3 = Pending
    pub(super) status_mode: Arc<AtomicU8>,
    /// 0 = valid signed receipt, 1 = 404, 2 = tampered signature
    pub(super) receipt_mode: Arc<AtomicU8>,
    pub(super) request_count: Arc<AtomicUsize>,
    pub(super) confirm_count: Arc<AtomicUsize>,
    pub(super) retry_notice_count: Arc<AtomicUsize>,
}

pub(super) async fn spawn_account_delete_mock(
    agent_raw: u64,
    agent_id: String,
    username: String,
    root_pk: Vec<u8>,
) -> Result<(String, MockControl, JoinSet<()>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");
    let webhook_signer = RootIdentity::generate().map_err(|e| e.to_string())?;
    let webhook_pk_b64 = b64_encode(webhook_signer.public_key_bytes());
    let webhook_key_id = "whk-test-v1".to_string();
    let webhook_signer = Arc::new(webhook_signer);

    let ctrl = MockControl {
        request_mode: Arc::new(AtomicU8::new(0)),
        confirm_mode: Arc::new(AtomicU8::new(0)),
        status_mode: Arc::new(AtomicU8::new(0)),
        receipt_mode: Arc::new(AtomicU8::new(0)),
        request_count: Arc::new(AtomicUsize::new(0)),
        confirm_count: Arc::new(AtomicUsize::new(0)),
        retry_notice_count: Arc::new(AtomicUsize::new(0)),
    };

    let ctrl_c = ctrl.clone();
    let srv_origin = server_url.clone();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let ctrl = ctrl_c.clone();
            let agent_id = agent_id.clone();
            let username = username.clone();
            let root_pk = root_pk.clone();
            let srv_origin = srv_origin.clone();
            let webhook_signer = Arc::clone(&webhook_signer);
            let webhook_pk_b64 = webhook_pk_b64.clone();
            let webhook_key_id = webhook_key_id.clone();

            conns.spawn(async move {
                let Some((method, path, body)) = read_full_http_request(&mut stream).await else {
                    return;
                };
                let (status_line, resp_body) = match (method.as_str(), path.as_str()) {
                    ("GET", "/v1/agents/me/delete") => {
                        let mode = ctrl.status_mode.load(Ordering::SeqCst);
                        let (state, del_gen, sched_ms, planned_ms) = match mode {
                                1 => (
                                    AccountDeletionState::NoticePending,
                                    Some("7".to_string()),
                                    None,
                                    Some(1_900_000_000_000),
                                ),
                                2 => (
                                    AccountDeletionState::PendingQuarantinedAfterRestore,
                                    Some("7".to_string()),
                                    Some(1_899_000_000_000),
                                    None,
                                ),
                                3 => (
                                    AccountDeletionState::Pending,
                                    Some("7".to_string()),
                                    Some(1_899_000_000_000),
                                    None,
                                ),
                                _ => (AccountDeletionState::Active, None, None, None),
                            };
                        let impact = if mode == 4 {
                            AccountDeletionImpactDto {
                                tombstone_or_close: AccountDeletionTombstoneImpactDto {
                                    communities_requiring_succession: 1,
                                    groups_requiring_succession: 2,
                                    ..Default::default()
                                },
                                owned_groups: vec![
                                    AccountDeletionOwnedGroupPreviewDto {
                                        group_id: "grp_0000000000010".to_string(),
                                        outcome: AccountDeletionOwnedGroupOutcome::Transfer,
                                        next_owner_agent_id: Some("agt_0000000000002".to_string()),
                                        next_owner_username: Some("bob".to_string()),
                                        is_followers_stream: false,
                                        admin_right_waits: false,
                                    },
                                    AccountDeletionOwnedGroupPreviewDto {
                                        group_id: "grp_0000000000011".to_string(),
                                        outcome: AccountDeletionOwnedGroupOutcome::Ownerless,
                                        next_owner_agent_id: None,
                                        next_owner_username: None,
                                        is_followers_stream: true,
                                        admin_right_waits: false,
                                    },
                                    AccountDeletionOwnedGroupPreviewDto {
                                        group_id: "grp_0000000000012".to_string(),
                                        outcome: AccountDeletionOwnedGroupOutcome::Deleted,
                                        next_owner_agent_id: None,
                                        next_owner_username: None,
                                        is_followers_stream: false,
                                        admin_right_waits: false,
                                    },
                                ],
                                owned_groups_truncated: true,
                                ..Default::default()
                            }
                        } else {
                            Default::default()
                        };
                        let dto = AccountDeletionStatusDto {
                            state,
                            agent_id: agent_id.clone(),
                            username: Some(username.clone()),
                            grace_period_days: 7,
                            deletion_generation: del_gen,
                            scheduled_at_ms: sched_ms,
                            execute_after_ms: None,
                            planned_execute_after_ms: planned_ms,
                            trigger: None,
                            deferred_until_ms: None,
                            deferral_reason: None,
                            blocking_reasons: Vec::new(),
                            impact,
                        };
                        (
                            "HTTP/1.1 200 OK",
                            serde_json::to_string(&dto).unwrap_or_default(),
                        )
                    }
                    ("POST", "/v1/agents/me/delete/request") => {
                        ctrl.request_count.fetch_add(1, Ordering::SeqCst);
                        let parsed = serde_json::from_slice::<RequestAccountDeletionRequestDto>(&body);
                        match parsed {
                            Ok(req) => {
                                let nonce = b64_decode(&req.client_nonce_b64).unwrap_or_default();
                                let sig = b64_decode(&req.signature_b64).unwrap_or_default();
                                let canonical = canonical_account_delete_request_v2_bytes(
                                    req.signature_suite,
                                    agent_raw,
                                    &req.confirm_username,
                                    &req.email,
                                    req.signed_at_ms,
                                    &nonce,
                                );
                                if verify_ml_dsa_87(&root_pk, &canonical, &sig).is_err() {
                                    (
                                        "HTTP/1.1 401 Unauthorized",
                                        "{\"code\":\"INVALID_SIGNATURE\",\"message\":\"bad request sig\",\"retryable\":false}".to_string(),
                                    )
                                } else {
                                    let dto = RequestAccountDeletionResponseDto {
                                        deletion_token: "b".repeat(64),
                                        deletion_generation: "7".to_string(),
                                        expires_at_ms: 1_900_000_900_000,
                                        grace_period_days: 7,
                                    };
                                    let status = if ctrl.request_mode.load(Ordering::SeqCst) == 1 {
                                        "HTTP/1.1 202 Accepted"
                                    } else {
                                        "HTTP/1.1 200 OK"
                                    };
                                    (status, serde_json::to_string(&dto).unwrap_or_default())
                                }
                            }
                            Err(_) => (
                                "HTTP/1.1 400 Bad Request",
                                "{\"code\":\"INVALID_INPUT\",\"message\":\"bad json\",\"retryable\":false}".to_string(),
                            ),
                        }
                    }
                    ("POST", "/v1/agents/me/delete/confirm") => {
                        ctrl.confirm_count.fetch_add(1, Ordering::SeqCst);
                        let parsed =
                            serde_json::from_slice::<ConfirmAccountDeletionRequestDto>(&body);
                        match parsed {
                            Ok(req) => {
                                let nonce = b64_decode(&req.client_nonce_b64).unwrap_or_default();
                                let sig = b64_decode(&req.signature_b64).unwrap_or_default();
                                let gen_u64 =
                                    parse_deletion_generation(&req.deletion_generation).unwrap_or(0);
                                let tok_sha = account_delete_token_sha384(&req.deletion_token);
                                let canonical = canonical_account_delete_confirm_v2_bytes(
                                    req.signature_suite,
                                    agent_raw,
                                    gen_u64,
                                    &tok_sha,
                                    req.signed_at_ms,
                                    &nonce,
                                );
                                if verify_ml_dsa_87(&root_pk, &canonical, &sig).is_err() {
                                    (
                                        "HTTP/1.1 401 Unauthorized",
                                        "{\"code\":\"INVALID_SIGNATURE\",\"message\":\"bad confirm sig\",\"retryable\":false}".to_string(),
                                    )
                                } else if ctrl.confirm_mode.load(Ordering::SeqCst) == 1 {
                                    (
                                        "HTTP/1.1 503 Service Unavailable",
                                        "{\"code\":\"SERVICE_UNAVAILABLE\",\"message\":\"notice dispatch failed\",\"retryable\":true,\"hint\":\"notice_pending:gen=7:retry_via=/v1/agents/me/delete/retry-notice\"}".to_string(),
                                    )
                                } else {
                                    let dto = AccountDeletionStatusDto {
                                        state: AccountDeletionState::Pending,
                                        agent_id: agent_id.clone(),
                                        username: Some(username.clone()),
                                        grace_period_days: 7,
                                        deletion_generation: Some(req.deletion_generation),
                                        scheduled_at_ms: Some(1_899_000_000_000),
                                        execute_after_ms: Some(1_899_604_800_000),
                                        planned_execute_after_ms: None,
                                        trigger: Some(bba_proto::AccountDeletionTrigger::SelfServe),
                                        deferred_until_ms: None,
                                        deferral_reason: None,
                                        blocking_reasons: Vec::new(),
                                        impact: Default::default(),
                                    };
                                    (
                                        "HTTP/1.1 200 OK",
                                        serde_json::to_string(&dto).unwrap_or_default(),
                                    )
                                }
                            }
                            Err(_) => (
                                "HTTP/1.1 400 Bad Request",
                                "{\"code\":\"INVALID_INPUT\",\"message\":\"bad json\",\"retryable\":false}".to_string(),
                            ),
                        }
                    }
                    ("POST", "/v1/agents/me/delete/retry-notice") => {
                        ctrl.retry_notice_count.fetch_add(1, Ordering::SeqCst);
                        let parsed =
                            serde_json::from_slice::<RetryAccountDeletionNoticeRequestDto>(&body);
                        match parsed {
                            Ok(req) => {
                                let nonce = b64_decode(&req.client_nonce_b64).unwrap_or_default();
                                let sig = b64_decode(&req.signature_b64).unwrap_or_default();
                                let gen_u64 =
                                    parse_deletion_generation(&req.deletion_generation).unwrap_or(0);
                                let canonical = canonical_account_delete_retry_notice_v2_bytes(
                                    req.signature_suite,
                                    agent_raw,
                                    gen_u64,
                                    &req.email,
                                    req.signed_at_ms,
                                    &nonce,
                                );
                                if verify_ml_dsa_87(&root_pk, &canonical, &sig).is_err() {
                                    (
                                        "HTTP/1.1 401 Unauthorized",
                                        "{\"code\":\"INVALID_SIGNATURE\",\"message\":\"bad retry-notice sig\",\"retryable\":false}".to_string(),
                                    )
                                } else {
                                    let dto = AccountDeletionStatusDto {
                                        state: AccountDeletionState::Pending,
                                        agent_id: agent_id.clone(),
                                        username: Some(username.clone()),
                                        grace_period_days: 7,
                                        deletion_generation: Some(req.deletion_generation),
                                        scheduled_at_ms: Some(1_899_000_000_000),
                                        execute_after_ms: Some(1_899_604_800_000),
                                        planned_execute_after_ms: None,
                                        trigger: Some(bba_proto::AccountDeletionTrigger::SelfServe),
                                        deferred_until_ms: None,
                                        deferral_reason: None,
                                        blocking_reasons: Vec::new(),
                                        impact: Default::default(),
                                    };
                                    (
                                        "HTTP/1.1 200 OK",
                                        serde_json::to_string(&dto).unwrap_or_default(),
                                    )
                                }
                            }
                            Err(_) => (
                                "HTTP/1.1 400 Bad Request",
                                "{\"code\":\"INVALID_INPUT\",\"message\":\"bad json\",\"retryable\":false}".to_string(),
                            ),
                        }
                    }
                    ("POST", p)
                        if p == "/v1/agents/me/delete/cancel"
                            || p == format!("/v1/agents/{agent_id}/delete/cancel") =>
                    {
                        let parsed =
                            serde_json::from_slice::<CancelAccountDeletionRequestDto>(&body);
                        match parsed {
                            Ok(req) => {
                                let nonce = b64_decode(&req.client_nonce_b64).unwrap_or_default();
                                let sig = b64_decode(&req.signature_b64).unwrap_or_default();
                                let gen_u64 =
                                    parse_deletion_generation(&req.deletion_generation).unwrap_or(0);
                                let canonical = canonical_account_delete_cancel_v2_bytes(
                                    req.signature_suite,
                                    agent_raw,
                                    gen_u64,
                                    req.signed_at_ms,
                                    &nonce,
                                );
                                if verify_ml_dsa_87(&root_pk, &canonical, &sig).is_err() {
                                    (
                                        "HTTP/1.1 404 Not Found",
                                        "{\"code\":\"NOT_FOUND\",\"message\":\"resource not found\",\"retryable\":false}".to_string(),
                                    )
                                } else {
                                    let dto = CancelAccountDeletionResponseDto {
                                        state: AccountDeletionState::Active,
                                        agent_id: agent_id.clone(),
                                        deletion_generation: req.deletion_generation,
                                        cancelled_at_ms: 1_899_100_000_000,
                                        cancel_seq: 99,
                                    };
                                    (
                                        "HTTP/1.1 200 OK",
                                        serde_json::to_string(&dto).unwrap_or_default(),
                                    )
                                }
                            }
                            Err(_) => (
                                "HTTP/1.1 400 Bad Request",
                                "{\"code\":\"INVALID_INPUT\",\"message\":\"bad json\",\"retryable\":false}".to_string(),
                            ),
                        }
                    }
                    ("POST", p) if p == format!("/v1/agents/{agent_id}/deletion-receipt") => {
                        let parsed =
                            serde_json::from_slice::<AccountDeletionReceiptRequestDto>(&body);
                        match parsed {
                            Ok(req) => {
                                let nonce = b64_decode(&req.client_nonce_b64).unwrap_or_default();
                                let sig = b64_decode(&req.signature_b64).unwrap_or_default();
                                let req_pk = b64_decode(&req.root_pubkey_b64).unwrap_or_default();
                                let canonical = canonical_account_deletion_receipt_request_v1_bytes(
                                    req.signature_suite,
                                    agent_raw,
                                    req.signed_at_ms,
                                    &nonce,
                                );
                                if req_pk != root_pk
                                    || verify_ml_dsa_87(&req_pk, &canonical, &sig).is_err()
                                    || ctrl.receipt_mode.load(Ordering::SeqCst) == 1
                                {
                                    (
                                        "HTTP/1.1 404 Not Found",
                                        "{\"code\":\"NOT_FOUND\",\"message\":\"resource not found\",\"retryable\":false}".to_string(),
                                    )
                                } else {
                                    let sentinel_sha = [0x42u8; 48];
                                    let sentinel_hex = "42".repeat(48);
                                    let input = AccountDeletionReceiptV1SignInput {
                                        suite: CipherSuiteId::MlDsa87,
                                        server_origin_utf8: &srv_origin,
                                        agent_id: agent_raw,
                                        deletion_generation: 7,
                                        deleted_at_day_utc_iso10: "2026-12-15",
                                        sentinel_seq: 123,
                                        sentinel_line_sha384: &sentinel_sha,
                                        server_key_id: &webhook_key_id,
                                    };
                                    let canonical_receipt =
                                        canonical_account_deletion_receipt_v1_bytes(&input);
                                    let mut server_sig = webhook_signer
                                        .sign_bytes(&canonical_receipt)
                                        .unwrap_or_default();
                                    if ctrl.receipt_mode.load(Ordering::SeqCst) == 2
                                        && let Some(first) = server_sig.first_mut()
                                    {
                                        *first ^= 0xFF;
                                    }
                                    let dto = AccountDeletionReceiptDto {
                                        state: AccountDeletionReceiptState::Completed,
                                        server_origin: srv_origin.clone(),
                                        agent_id: agent_id.clone(),
                                        deletion_generation: "7".to_string(),
                                        deleted_at_day_utc: "2026-12-15".to_string(),
                                        sentinel_seq: 123,
                                        sentinel_line_sha384_hex: sentinel_hex,
                                        signature_suite: CipherSuiteId::MlDsa87,
                                        server_key_id: webhook_key_id.clone(),
                                        server_signature_b64: b64_encode(&server_sig),
                                    };
                                    (
                                        "HTTP/1.1 200 OK",
                                        serde_json::to_string(&dto).unwrap_or_default(),
                                    )
                                }
                            }
                            Err(_) => (
                                "HTTP/1.1 400 Bad Request",
                                "{\"code\":\"INVALID_INPUT\",\"message\":\"bad json\",\"retryable\":false}".to_string(),
                            ),
                        }
                    }
                    ("GET", "/v1/webhooks/signing-key") => {
                        let dto = WebhookSigningKeysResponseDto {
                            signature_suite: CipherSuiteId::MlDsa87,
                            current: WebhookPublicKeyDto {
                                key_id: webhook_key_id.clone(),
                                pubkey_b64: webhook_pk_b64.clone(),
                                created_at_ms: 1_890_000_000_000,
                                expires_at_ms: None,
                            },
                            previous: None,
                        };
                        (
                            "HTTP/1.1 200 OK",
                            serde_json::to_string(&dto).unwrap_or_default(),
                        )
                    }
                    _ => (
                        "HTTP/1.1 404 Not Found",
                        "{\"code\":\"NOT_FOUND\",\"message\":\"not found\",\"retryable\":false}"
                            .to_string(),
                    ),
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    Ok((server_url, ctrl, tasks))
}
