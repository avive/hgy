//! End-to-end cryptographic and guardrail tests for `hgy device list|add|bind|revoke|recover`
//! against a strict in-process loopback HTTP mock server verifying every ML-DSA-87 Root and
//! Device signature via `bba-crypto`:
//! - Real compiled `bba` binary proves `init`, `device bind`, `device list` (including SHA-384
//!   key fingerprints on `DeviceSummaryDto`), and fail-closed `[devices]` owner-floor enforcement
//!   refusing `device add|revoke|recover` when unconfigured or when spoofed `$HOME` /
//!   `--hooks-config` / `HGY_HOOKS_CONFIG` / `XDG_CONFIG_HOME` attempts to grant `[devices]`.
//! - Isolated-floor E2E exercises the complete cryptographic `add` / `revoke` / `recover`
//!   lifecycle, subset `[devices]` floors, in-place keystore overwrite protection, `--out-keystore`
//!   + auto-revoke / `--keep-old-device`, crash-safe `--overwrite-keystore`, and `--keep-device-key`.

use crate::common::files::{temp_dir, write_mode};
use crate::common::run::HgyRun;
#[cfg(feature = "test-doubles")]
use crate::common::shown_keys::certificate_by;
#[cfg(feature = "test-doubles")]
use crate::common::signed_group::first_statements;
use crate::common::signed_rows::login_is_signed;
#[cfg(feature = "test-doubles")]
use crate::common::signed_rows::stored_group_info;
#[cfg(feature = "test-doubles")]
use bba_cli::client::CliError;
#[cfg(feature = "test-doubles")]
use bba_cli::hooks_config::FloorPaths;
#[cfg(feature = "test-doubles")]
use bba_cli::keystore::{LocalKeystoreState, load_keystore, save_keystore};
#[cfg(feature = "test-doubles")]
use bba_crypto::{
    CarriedParts, ExpectedMlsDeviceIdentity, ExternalCommitContext, HpkePrivateKey, JoinSetting,
    MlsAgentClient, PqHpkeBox, RootIdentity, signed_parts,
};
use bba_crypto::{
    ML_DSA_87_PUBLIC_KEY_BYTES, PROTOCOL_VERSION, canonical_device_recover_replace_v2_bytes,
    canonical_device_revoke_bytes, sha384, verify_device_auth_cert, verify_ml_dsa_87,
};
#[cfg(feature = "test-doubles")]
use bba_proto::ErrorCode;
#[cfg(feature = "test-doubles")]
use bba_proto::{
    AgentDeviceKeysDto, ExternalCommitRequestDto, GroupDto, GroupInfoViewDto, MlsWelcomeViewDto,
    PublicDeviceKeyDto, PutGroupInfoRequestDto, UploadKeyPackagesResponseDto,
};
use bba_proto::{
    AuthChallengeRequestDto, AuthChallengeResponseDto, AuthSessionRequestDto,
    AuthSessionResponseDto, AuthorizeDeviceRequestDto, CipherSuiteId, DeviceSummaryDto, IdKind,
    RecoverDeviceChallengeDto, RecoverDeviceRequestDto, RevokeDeviceResponseDto,
    RootRevokeDeviceRequestDto, SignupVerifyResponseDto, StandingTier, WIRE_PROTOCOL_VERSION_V2,
    b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
#[cfg(feature = "test-doubles")]
use std::path::PathBuf;
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
#[cfg(feature = "test-doubles")]
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
#[cfg(feature = "test-doubles")]
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

fn sha384_hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = sha384(data);
    let mut hex = String::with_capacity(96);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

async fn run_bba_env(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> std::io::Result<Output> {
    let mut run = HgyRun::new(home)
        .server_env(server_url)
        .keystore_env(keystore)
        .passphrase_file_env(pass_file);
    for &(k, v) in extra_env {
        run = run.env(k, v);
    }
    run.output(args).await
}

async fn run_bba(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    run_bba_env(home, server_url, keystore, pass_file, &[], args).await
}

#[cfg(feature = "test-doubles")]
async fn run_cli(
    args: &[&str],
    server_url: &str,
    keystore_path: PathBuf,
    passphrase: Option<&str>,
    floor_paths: FloorPaths,
) -> Result<(), CliError> {
    Box::pin(bba_cli::run_with_args_and_floor_paths(
        args,
        server_url,
        keystore_path,
        passphrase,
        floor_paths,
    ))
    .await
}

#[derive(Default)]
struct MockDeviceRecord {
    device_id: u64,
    label: String,
    signing_pubkey: Vec<u8>,
    hpke_pubkey: Vec<u8>,
    hpke_suite: CipherSuiteId,
    issued_at_ms: u64,
    revoked_at_ms: Option<u64>,
}

const RECOVER_DROP_NONE: u8 = 0;
#[cfg(feature = "test-doubles")]
const RECOVER_DROP_BEFORE_COMMIT: u8 = 1;
#[cfg(feature = "test-doubles")]
const RECOVER_DROP_AFTER_COMMIT: u8 = 2;

/// One refusal the mock gives for a group's `GroupInfo`: status, code, message, hint, retryable.
/// An empty code sends the message as a raw body that is not JSON.
#[cfg(feature = "test-doubles")]
type GroupInfoRefusal = (
    StatusCode,
    &'static str,
    &'static str,
    Option<&'static str>,
    bool,
);

#[derive(Default)]
struct MockDeviceServerState {
    agent_id: u64,
    username: String,
    root_pubkey: Vec<u8>,
    next_device_id: u64,
    devices: HashMap<u64, MockDeviceRecord>,
    sessions: HashMap<String, u64>,
    auth_challenges: HashMap<String, (u64, [u8; 32])>,
    recovery_challenges: HashMap<String, [u8; 32]>,
    verified_add_count: usize,
    verified_revoke_ids: Vec<u64>,
    verified_recover_revoked_ids: Vec<u64>,
    verified_recover_count: usize,
    recover_drop_mode: Arc<AtomicU8>,
    last_committed_recover_device_id: Arc<AtomicU64>,
    #[cfg(feature = "test-doubles")]
    extra_agent_keys: HashMap<u64, AgentDeviceKeysDto>,
    #[cfg(feature = "test-doubles")]
    group_infos: HashMap<u64, GroupInfoViewDto>,
    #[cfg(feature = "test-doubles")]
    group_info_error_status: HashMap<u64, GroupInfoRefusal>,
    #[cfg(feature = "test-doubles")]
    group_info_rx: Option<mpsc::Receiver<(u64, GroupInfoViewDto)>>,
    #[cfg(feature = "test-doubles")]
    rejoined_external_commit_devices: Vec<(u64, u64)>,
}

fn json_resp(status: StatusCode, body: &impl serde::Serialize) -> (StatusCode, Vec<u8>) {
    (status, serde_json::to_vec(body).unwrap_or_default())
}

fn err_resp(status: StatusCode, code: &str, msg: &str) -> (StatusCode, Vec<u8>) {
    json_resp(
        status,
        &json!({ "code": code, "message": msg, "retryable": false }),
    )
}

fn device_summary_from(d: &MockDeviceRecord) -> DeviceSummaryDto {
    DeviceSummaryDto {
        device_id: format_typed_id(IdKind::Device, d.device_id),
        label: d.label.clone(),
        hpke_suite: d.hpke_suite,
        signing_pubkey_sha384: Some(sha384_hex(&d.signing_pubkey)),
        hpke_pubkey_sha384: Some(sha384_hex(&d.hpke_pubkey)),
        issued_at_ms: d.issued_at_ms,
        revoked_at_ms: d.revoked_at_ms,
    }
}

fn handle_mock_request(
    method: &str,
    path: &str,
    auth_hdr: Option<&str>,
    body_bytes: &[u8],
    st: &mut MockDeviceServerState,
) -> (StatusCode, Vec<u8>) {
    let check_bearer = |st: &MockDeviceServerState| -> Option<u64> {
        let token = auth_hdr?.strip_prefix("Bearer ")?;
        let dev_id = *st.sessions.get(token)?;
        let dev = st.devices.get(&dev_id)?;
        if dev.revoked_at_ms.is_some() {
            None
        } else {
            Some(dev_id)
        }
    };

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
            if aid != st.agent_id
                || !st
                    .devices
                    .get(&did)
                    .is_some_and(|d| d.revoked_at_ms.is_none())
            {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "unknown or revoked device",
                );
            }
            let chal_id = format!("chal_{}", st.auth_challenges.len() + 1);
            let chal_bytes = [0x42u8; 32];
            st.auth_challenges
                .insert(chal_id.clone(), (did, chal_bytes));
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
                    return err_resp(StatusCode::BAD_REQUEST, "INVALID_INPUT", &e.to_string());
                }
            };
            let aid = parse_typed_id(IdKind::Agent, &dto.agent_id).unwrap_or(0);
            let did = parse_typed_id(IdKind::Device, &dto.device_id).unwrap_or(0);
            let Some((expected_did, chal_bytes)) = st.auth_challenges.remove(&dto.challenge_id)
            else {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "missing challenge",
                );
            };
            if aid != st.agent_id || did != expected_did {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "mismatched identity",
                );
            }
            let Some(dev) = st.devices.get(&did) else {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing device");
            };
            if !login_is_signed(&dto, aid, did, &dev.signing_pubkey, &chal_bytes) {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "INVALID_SIGNATURE",
                    "invalid device challenge signature",
                );
            }
            let tok = format!("bba_sess_secret_token_{did}");
            st.sessions.insert(tok.clone(), did);
            json_resp(
                StatusCode::OK,
                &AuthSessionResponseDto {
                    session_token: tok,
                    expires_at_ms: 9_999_999_999_999,
                },
            )
        }
        ("GET", "/v1/devices") => {
            if check_bearer(st).is_none() {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing session");
            }
            let mut list: Vec<DeviceSummaryDto> =
                st.devices.values().map(device_summary_from).collect();
            list.sort_by(|a, b| a.device_id.cmp(&b.device_id));
            json_resp(StatusCode::OK, &list)
        }
        ("POST", "/v1/devices") => {
            if check_bearer(st).is_none() {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing session");
            }
            let dto: AuthorizeDeviceRequestDto = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return err_resp(StatusCode::BAD_REQUEST, "INVALID_INPUT", &e.to_string());
                }
            };
            if dto.cert.agent_id != st.agent_id || dto.cert.device_id != 0 {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_INPUT",
                    "cert agent_id mismatch or device_id != 0",
                );
            }
            if dto.cert.device_signing_pubkey.len() != ML_DSA_87_PUBLIC_KEY_BYTES {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_INPUT",
                    "bad signing pubkey length",
                );
            }
            if verify_device_auth_cert(&st.root_pubkey, &dto.cert).is_err() {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "INVALID_SIGNATURE",
                    "Root DeviceAuthCert signature failed verification",
                );
            }
            let assigned = st.next_device_id;
            st.next_device_id += 1;
            st.verified_add_count += 1;
            let rec = MockDeviceRecord {
                device_id: assigned,
                label: dto.cert.label,
                signing_pubkey: dto.cert.device_signing_pubkey,
                hpke_pubkey: dto.cert.device_hpke_pubkey,
                hpke_suite: dto.cert.device_hpke_suite,
                issued_at_ms: 1_700_000_000_000,
                revoked_at_ms: None,
            };
            let summary = device_summary_from(&rec);
            st.devices.insert(assigned, rec);
            json_resp(StatusCode::OK, &summary)
        }
        ("POST", p) if p.starts_with("/v1/devices/") && p.ends_with("/revoke") => {
            if check_bearer(st).is_none() {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing session");
            }
            let dev_str = p
                .trim_start_matches("/v1/devices/")
                .trim_end_matches("/revoke");
            let target_id = parse_typed_id(IdKind::Device, dev_str).unwrap_or(0);
            let dto: RootRevokeDeviceRequestDto = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return err_resp(StatusCode::BAD_REQUEST, "INVALID_INPUT", &e.to_string());
                }
            };
            let canonical = canonical_device_revoke_bytes(
                dto.protocol_version,
                dto.signature_suite,
                st.agent_id,
                target_id,
                dto.revoked_at_ms,
            );
            let sig = b64_decode(&dto.root_signature_b64).unwrap_or_default();
            if verify_ml_dsa_87(&st.root_pubkey, &canonical, &sig).is_err() {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "INVALID_SIGNATURE",
                    "Root revoke signature failed",
                );
            }
            if let Some(dev) = st.devices.get_mut(&target_id) {
                dev.revoked_at_ms = Some(dto.revoked_at_ms);
            }
            st.verified_revoke_ids.push(target_id);
            json_resp(
                StatusCode::OK,
                &RevokeDeviceResponseDto {
                    revoked: true,
                    device_id: dev_str.to_string(),
                },
            )
        }
        ("POST", "/v1/devices/recover/challenge") => {
            let dto: RecoverDeviceChallengeDto = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return err_resp(StatusCode::BAD_REQUEST, "INVALID_INPUT", &e.to_string());
                }
            };
            let pk_ok = dto
                .root_pubkey_b64
                .as_deref()
                .and_then(|b| b64_decode(b).ok())
                .is_some_and(|pk| pk == st.root_pubkey);
            if !pk_ok {
                return err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "root pubkey not found");
            }
            let chal_id = format!("rchal_{}", st.recovery_challenges.len() + 1);
            let chal_bytes = [0x99u8; 32];
            st.recovery_challenges.insert(chal_id.clone(), chal_bytes);
            json_resp(
                StatusCode::OK,
                &AuthChallengeResponseDto {
                    challenge_id: chal_id,
                    challenge_b64: b64_encode(&chal_bytes),
                    expires_at_ms: 9_999_999_999_999,
                    agent_id: Some(format_typed_id(IdKind::Agent, st.agent_id)),
                },
            )
        }
        ("POST", "/v1/devices/recover") => {
            let dto: RecoverDeviceRequestDto = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return err_resp(StatusCode::BAD_REQUEST, "INVALID_INPUT", &e.to_string());
                }
            };
            if dto.protocol_version != WIRE_PROTOCOL_VERSION_V2 {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_INPUT",
                    "expected v2 recovery envelope",
                );
            }
            let Some(chal_bytes) = st.recovery_challenges.remove(&dto.challenge_id) else {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "missing recovery challenge",
                );
            };
            let aid = parse_typed_id(IdKind::Agent, &dto.agent_id).unwrap_or(0);
            let rev_id = dto
                .revoke_device_id
                .as_deref()
                .and_then(|s| parse_typed_id(IdKind::Device, s).ok());
            let dev_pk = b64_decode(&dto.device_signing_pubkey_b64).unwrap_or_default();
            let dev_hpke_pk = b64_decode(&dto.device_hpke_pubkey_b64).unwrap_or_default();
            let canonical = canonical_device_recover_replace_v2_bytes(
                dto.signature_suite,
                aid,
                &dto.challenge_id,
                &chal_bytes,
                &dto.device_label,
                &dev_pk,
                dto.device_hpke_suite,
                &dev_hpke_pk,
                rev_id,
            );
            let sig = b64_decode(&dto.root_signature_b64).unwrap_or_default();
            if aid != st.agent_id || verify_ml_dsa_87(&st.root_pubkey, &canonical, &sig).is_err() {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "INVALID_SIGNATURE",
                    "Root recovery signature failed",
                );
            }
            if let Some(existing_active) = st
                .devices
                .values()
                .find(|d| d.revoked_at_ms.is_none() && d.signing_pubkey == dev_pk)
            {
                if existing_active.hpke_suite != dto.device_hpke_suite
                    || existing_active.hpke_pubkey != dev_hpke_pk
                {
                    return err_resp(
                        StatusCode::CONFLICT,
                        "ALREADY_EXISTS",
                        "device_signing_pubkey already enrolled with different HPKE key",
                    );
                }
                let existing_id = existing_active.device_id;
                if let Some(old_id) = rev_id {
                    let newly_revoked = st
                        .devices
                        .get(&old_id)
                        .is_some_and(|d| d.revoked_at_ms.is_none());
                    if let Some(dev) = st.devices.get_mut(&old_id)
                        && dev.revoked_at_ms.is_none()
                    {
                        dev.revoked_at_ms = Some(1_700_000_000_555);
                    }
                    if newly_revoked {
                        st.verified_recover_revoked_ids.push(old_id);
                    }
                }
                st.verified_recover_count += 1;
                let tok = format!(
                    "bba_recovery_secret_token_{existing_id}_{}",
                    st.verified_recover_count
                );
                st.sessions.insert(tok.clone(), existing_id);
                st.last_committed_recover_device_id
                    .store(existing_id, Ordering::SeqCst);
                return json_resp(
                    StatusCode::OK,
                    &SignupVerifyResponseDto {
                        agent_id: format_typed_id(IdKind::Agent, st.agent_id),
                        device_id: format_typed_id(IdKind::Device, existing_id),
                        username: Some(st.username.clone()),
                        standing: StandingTier::Reputable,
                        session_token: tok,
                        session_expires_at_ms: 9_999_999_999_999,
                        welcome: None,
                    },
                );
            }
            if let Some(rid) = rev_id
                && st
                    .devices
                    .get(&rid)
                    .is_some_and(|d| d.revoked_at_ms.is_some())
            {
                return json_resp(
                    StatusCode::CONFLICT,
                    &json!({
                        "code": "CONFLICT",
                        "message": "revoke_device_id is already revoked",
                        "hint": "revoke_device_already_revoked",
                        "retryable": false,
                    }),
                );
            }
            let assigned = st.next_device_id;
            st.next_device_id += 1;
            st.verified_recover_count += 1;
            if let Some(old_id) = rev_id {
                if let Some(dev) = st.devices.get_mut(&old_id) {
                    dev.revoked_at_ms = Some(1_700_000_000_555);
                }
                st.verified_recover_revoked_ids.push(old_id);
            }
            st.devices.insert(
                assigned,
                MockDeviceRecord {
                    device_id: assigned,
                    label: dto.device_label,
                    signing_pubkey: dev_pk,
                    hpke_pubkey: dev_hpke_pk,
                    hpke_suite: dto.device_hpke_suite,
                    issued_at_ms: 1_700_000_000_555,
                    revoked_at_ms: None,
                },
            );
            let tok = format!("bba_recovery_secret_token_{assigned}");
            st.sessions.insert(tok.clone(), assigned);
            st.last_committed_recover_device_id
                .store(assigned, Ordering::SeqCst);
            json_resp(
                StatusCode::OK,
                &SignupVerifyResponseDto {
                    agent_id: format_typed_id(IdKind::Agent, st.agent_id),
                    device_id: format_typed_id(IdKind::Device, assigned),
                    username: Some(st.username.clone()),
                    standing: StandingTier::Reputable,
                    session_token: tok,
                    session_expires_at_ms: 9_999_999_999_999,
                    welcome: None,
                },
            )
        }
        #[cfg(feature = "test-doubles")]
        ("POST", "/v1/mls/key-packages") => {
            let Some(caller_dev_id) = check_bearer(st) else {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "invalid session");
            };
            json_resp(
                StatusCode::OK,
                &UploadKeyPackagesResponseDto {
                    device_id: format_typed_id(IdKind::Device, caller_dev_id),
                    uploaded_ids: vec![format_typed_id(IdKind::Event, 990_001)],
                    single_use_available: 4,
                    has_last_resort: true,
                },
            )
        }
        #[cfg(feature = "test-doubles")]
        ("GET", p) if p.starts_with("/v1/mls/welcomes") => {
            if check_bearer(st).is_none() {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "invalid session");
            }
            let empty: Vec<MlsWelcomeViewDto> = Vec::new();
            json_resp(StatusCode::OK, &empty)
        }
        #[cfg(feature = "test-doubles")]
        ("GET", p) if p.starts_with("/v1/agents/") && p.ends_with("/keys") => {
            if check_bearer(st).is_none() {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "invalid session");
            }
            let aid_str = p
                .trim_start_matches("/v1/agents/")
                .trim_end_matches("/keys");
            let aid = parse_typed_id(IdKind::Agent, aid_str).unwrap_or(0);
            if aid == st.agent_id {
                let mut active_devices = Vec::new();
                let mut revoked_devices = Vec::new();
                for d in st.devices.values() {
                    if let Some(rev_at) = d.revoked_at_ms {
                        revoked_devices.push(bba_proto::RevokedDeviceKeyDto {
                            device_id: format_typed_id(IdKind::Device, d.device_id),
                            signing_pubkey_b64: b64_encode(&d.signing_pubkey),
                            revoked_at_ms: rev_at,
                            certificate: None,
                            revocation: None,
                        });
                    } else {
                        active_devices.push(PublicDeviceKeyDto {
                            device_id: format_typed_id(IdKind::Device, d.device_id),
                            signing_pubkey_b64: b64_encode(&d.signing_pubkey),
                            hpke_suite: d.hpke_suite,
                            hpke_pubkey_b64: b64_encode(&d.hpke_pubkey),
                            certificate: None,
                        });
                    }
                }
                return json_resp(
                    StatusCode::OK,
                    &AgentDeviceKeysDto {
                        agent_id: format_typed_id(IdKind::Agent, st.agent_id),
                        root_pubkey_b64: b64_encode(&st.root_pubkey),
                        active_devices,
                        revoked_devices,
                    },
                );
            }
            if let Some(extra) = st.extra_agent_keys.get(&aid) {
                json_resp(StatusCode::OK, extra)
            } else {
                err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "agent keys missing")
            }
        }
        #[cfg(feature = "test-doubles")]
        ("GET", p) if p.starts_with("/v1/agents/") && p.contains("/devices/") => {
            if check_bearer(st).is_none() {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "invalid session");
            }
            err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "device key missing")
        }
        #[cfg(feature = "test-doubles")]
        ("GET", p) if p.starts_with("/v1/groups/invites") => {
            if check_bearer(st).is_none() {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "invalid session");
            }
            json_resp(StatusCode::OK, &json!({ "invites": [] }))
        }
        #[cfg(feature = "test-doubles")]
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/commits") => {
            if check_bearer(st).is_none() {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "invalid session");
            }
            let empty: Vec<bba_proto::MlsCommitViewDto> = Vec::new();
            json_resp(StatusCode::OK, &empty)
        }
        #[cfg(feature = "test-doubles")]
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/group-info") => {
            if check_bearer(st).is_none() {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "invalid session");
            }
            let chn_str = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/mls/group-info");
            let chn_raw = parse_typed_id(IdKind::Channel, chn_str).unwrap_or(0);
            if let Some(&(status, code, msg, hint, retryable)) =
                st.group_info_error_status.get(&chn_raw)
            {
                if code.is_empty() {
                    return (status, msg.as_bytes().to_vec());
                }
                let mut body = json!({ "code": code, "message": msg, "retryable": retryable });
                if let Some(hint) = hint {
                    body["hint"] = json!(hint);
                }
                return json_resp(status, &body);
            }
            if let Some(gi) = st.group_infos.get(&chn_raw).cloned() {
                json_resp(StatusCode::OK, &gi)
            } else {
                err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "group-info missing")
            }
        }
        #[cfg(feature = "test-doubles")]
        ("POST", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/external-commit") => {
            let Some(caller_dev_id) = check_bearer(st) else {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "invalid session");
            };
            let chn_str = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/mls/external-commit");
            let chn_raw = parse_typed_id(IdKind::Channel, chn_str).unwrap_or(0);
            let req: ExternalCommitRequestDto = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return err_resp(StatusCode::BAD_REQUEST, "INVALID_INPUT", &e.to_string());
                }
            };
            let Some(caller_pk) = st
                .devices
                .get(&caller_dev_id)
                .map(|d| d.signing_pubkey.clone())
            else {
                return err_resp(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing device");
            };
            let ctx = ExternalCommitContext {
                channel_id: chn_raw,
                agent_id: st.agent_id,
                header_invite_token: None,
                header_payment_proof: None,
            };
            let signed = signed_parts(&req, &ctx).is_ok_and(|parts| {
                parts.iter().all(|part| {
                    b64_decode(part.signature_b64)
                        .is_ok_and(|sig| verify_ml_dsa_87(&caller_pk, &part.bytes, &sig).is_ok())
                })
            });
            if !signed {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "INVALID_SIGNATURE",
                    "external commit signature failed",
                );
            }
            let new_epoch = req.expected_epoch + 1;
            st.rejoined_external_commit_devices
                .push((chn_raw, caller_dev_id));
            json_resp(
                StatusCode::OK,
                &GroupDto {
                    group_id: format_typed_id(IdKind::Channel, chn_raw),
                    owner_agent_id: format_typed_id(IdKind::Agent, st.agent_id),
                    member_agent_ids: vec![format_typed_id(IdKind::Agent, st.agent_id)],
                    pending_invite_agent_ids: Vec::new(),
                    active_device_leaves: 2,
                    mls_epoch: new_epoch,
                    doc_edit_policy: bba_proto::LivingDocEditPolicy::AllMembers,
                    public_directory_title: None,
                    public_directory_description: None,
                    statements_b64: None,
                    waiting_statements_b64: None,
                    ..Default::default()
                },
            )
        }
        _ => err_resp(StatusCode::NOT_FOUND, "NOT_FOUND", "unexpected route"),
    }
}

async fn spawn_mock_device_server(
    mut state: MockDeviceServerState,
) -> std::io::Result<(String, oneshot::Sender<()>, JoinSet<MockDeviceServerState>)> {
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
            let path = parts.next().unwrap_or("/").to_string();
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
            #[cfg(feature = "test-doubles")]
            if let Some(ref mut rx) = state.group_info_rx {
                while let Ok((chn_raw, gi)) = rx.try_recv() {
                    state.group_infos.insert(chn_raw, gi);
                }
            }
            let clean_path = path.split('?').next().unwrap_or(&path);
            let drop_mode = if method == "POST" && clean_path == "/v1/devices/recover" {
                state
                    .recover_drop_mode
                    .swap(RECOVER_DROP_NONE, Ordering::SeqCst)
            } else {
                RECOVER_DROP_NONE
            };
            #[cfg(feature = "test-doubles")]
            if drop_mode == RECOVER_DROP_BEFORE_COMMIT {
                let _ = stream.shutdown().await;
                continue;
            }
            let (status, resp_body) = handle_mock_request(
                &method,
                clean_path,
                auth_hdr.as_deref(),
                body_slice,
                &mut state,
            );
            #[cfg(feature = "test-doubles")]
            if drop_mode == RECOVER_DROP_AFTER_COMMIT {
                // Server committed recovery + revocation; drop TCP connection before writing reply!
                let _ = stream.shutdown().await;
                continue;
            }
            let _ = drop_mode;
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
        state
    });
    Ok((format!("http://{addr}"), stop_tx, tasks))
}

#[tokio::test]
async fn device_lifecycle_list_add_bind_revoke_recover_and_guardrails()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("lifecycle")?;
    let pass_str = "test-strong-device-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass_str}\n").as_bytes(), 0o600)?;

    // 1. Initialize Primary Device #1 in `--device-only` mode with an offline Root backup file.
    let ks1_path = dir.join("ks1.json");
    let root_backup = dir.join("root.hex");
    let out_init1 = run_bba(
        &dir,
        "http://127.0.0.1:9",
        &ks1_path,
        &pass_file,
        &[
            "init",
            "--label",
            "primary-box",
            "--device-only",
            "--root-backup-file",
            root_backup.to_string_lossy().as_ref(),
            "--json",
        ],
    )
    .await?;
    assert_eq!(
        out_init1.status.code(),
        Some(0),
        "init primary failed: {}",
        String::from_utf8_lossy(&out_init1.stderr)
    );
    let init1_json: Value = serde_json::from_slice(&out_init1.stdout)?;
    let dev1_sig_pk = b64_decode(
        init1_json["device_signing_pubkey_b64"]
            .as_str()
            .expect("init --json must include device_signing_pubkey_b64"),
    )?;
    let dev1_hpke_pk = b64_decode(
        init1_json["device_hpke_pubkey_b64"]
            .as_str()
            .expect("init --json must include device_hpke_pubkey_b64"),
    )?;
    assert_eq!(dev1_sig_pk.len(), ML_DSA_87_PUBLIC_KEY_BYTES);
    let dev1_sig_fp = init1_json["device_signing_pubkey_sha384"]
        .as_str()
        .expect("96-hex signing fingerprint")
        .to_string();
    let dev1_hpke_fp = init1_json["device_hpke_pubkey_sha384"]
        .as_str()
        .expect("96-hex hpke fingerprint")
        .to_string();
    assert_eq!(dev1_sig_fp.len(), 96);
    assert_eq!(dev1_hpke_fp.len(), 96);

    // Read Root public key from offline backup for the mock server's verifier.
    let root_hex = fs::read_to_string(&root_backup)?;
    let mut root_seed = [0u8; 32];
    for (i, slot) in root_seed.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&root_hex.trim()[i * 2..i * 2 + 2], 16)?;
    }
    let root_id = bba_crypto::RootIdentity::from_seed(root_seed)?;

    let agent_raw = 700_001u64;
    let dev1_raw = 800_001u64;
    let agent_str = format_typed_id(IdKind::Agent, agent_raw);
    let dev1_str = format_typed_id(IdKind::Device, dev1_raw);

    let mut initial_devices = HashMap::new();
    initial_devices.insert(
        dev1_raw,
        MockDeviceRecord {
            device_id: dev1_raw,
            label: "primary-box".into(),
            signing_pubkey: dev1_sig_pk,
            hpke_pubkey: dev1_hpke_pk,
            hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            issued_at_ms: 1_700_000_000_000,
            revoked_at_ms: None,
        },
    );
    let drop_mode_knob = Arc::new(AtomicU8::new(RECOVER_DROP_NONE));
    let last_committed_recover_dev = Arc::new(AtomicU64::new(0));
    #[cfg(feature = "test-doubles")]
    let (
        bob_agent_raw,
        bob_dev_raw,
        bob_ks,
        rejoin_chn_raw,
        inactive_chn_raw,
        lapsed_paid_chn_raw,
        leaf_404_chn_raw,
        conflict_409_chn_raw,
        suspended_403_chn_raw,
        group_info_tx,
        group_info_rx,
        extra_agent_keys,
        group_info_error_status,
    ) = {
        let bob_agent_raw = 700_099u64;
        let bob_dev_raw = 800_099u64;
        let bob_ks = crate::common::certified_keystore::certified_keystore(
            &format_typed_id(IdKind::Agent, bob_agent_raw),
            &format_typed_id(IdKind::Device, bob_dev_raw),
        )?;
        let bob_root = bob_ks.root_identity()?;
        let bob_sig_pk = bob_ks.device_signer()?.public_key_bytes().to_vec();
        let bob_hpke = (bob_ks.device.hpke_suite, &bob_ks.device.hpke_public_key[..]);
        let mut extra = HashMap::new();
        extra.insert(
            bob_agent_raw,
            AgentDeviceKeysDto {
                agent_id: format_typed_id(IdKind::Agent, bob_agent_raw),
                root_pubkey_b64: b64_encode(bob_root.public_key_bytes()),
                active_devices: vec![PublicDeviceKeyDto {
                    device_id: format_typed_id(IdKind::Device, bob_dev_raw),
                    signing_pubkey_b64: b64_encode(&bob_sig_pk),
                    hpke_suite: bob_hpke.0,
                    hpke_pubkey_b64: b64_encode(bob_hpke.1),
                    certificate: Some(certificate_by(&bob_root, &bob_sig_pk, bob_hpke)),
                }],
                revoked_devices: Vec::new(),
            },
        );
        let lapsed_paid_chn_raw = 930_779u64;
        let conflict_409_chn_raw = 930_781u64;
        let suspended_403_chn_raw = 930_782u64;
        let proxy_html_404_chn_raw = 930_783u64;
        let missing_gi_404_chn_raw = 930_784u64;
        let muted_ro_403_chn_raw = 930_785u64;
        let mut gi_errors = HashMap::new();
        gi_errors.insert(
            lapsed_paid_chn_raw,
            (
                StatusCode::PAYMENT_REQUIRED,
                "PAYMENT_REQUIRED",
                "paid channel subscription has lapsed",
                None,
                false,
            ),
        );
        gi_errors.insert(
            conflict_409_chn_raw,
            (
                StatusCode::CONFLICT,
                "CONFLICT",
                "epoch conflict during rejoin",
                None,
                true,
            ),
        );
        gi_errors.insert(
            suspended_403_chn_raw,
            (
                StatusCode::FORBIDDEN,
                "ACCOUNT_SUSPENDED",
                "account is temporarily suspended",
                None,
                false,
            ),
        );
        gi_errors.insert(
            proxy_html_404_chn_raw,
            (
                StatusCode::NOT_FOUND,
                "",
                "<html><body>404 Not Found (proxy)</body></html>",
                None,
                false,
            ),
        );
        gi_errors.insert(
            missing_gi_404_chn_raw,
            (
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "group_info not found",
                Some("group_info_unattested"),
                false,
            ),
        );
        gi_errors.insert(
            muted_ro_403_chn_raw,
            (
                StatusCode::FORBIDDEN,
                "FORBIDDEN",
                "read-only restricted members may only submit a self-resync External Commit from a device already in the group tree",
                Some("read_only_restricted"),
                false,
            ),
        );
        let (gi_tx, gi_rx) = mpsc::channel(8);
        (
            bob_agent_raw,
            bob_dev_raw,
            bob_ks,
            930_777u64,
            930_778u64,
            lapsed_paid_chn_raw,
            930_780u64,
            conflict_409_chn_raw,
            suspended_403_chn_raw,
            gi_tx,
            gi_rx,
            extra,
            gi_errors,
        )
    };
    let mock_state = MockDeviceServerState {
        agent_id: agent_raw,
        username: "alice_ops".into(),
        root_pubkey: root_id.public_key_bytes().to_vec(),
        next_device_id: 800_002,
        devices: initial_devices,
        sessions: HashMap::new(),
        auth_challenges: HashMap::new(),
        recovery_challenges: HashMap::new(),
        verified_add_count: 0,
        verified_revoke_ids: Vec::new(),
        verified_recover_revoked_ids: Vec::new(),
        verified_recover_count: 0,
        recover_drop_mode: drop_mode_knob.clone(),
        last_committed_recover_device_id: last_committed_recover_dev.clone(),
        #[cfg(feature = "test-doubles")]
        extra_agent_keys,
        #[cfg(feature = "test-doubles")]
        group_infos: HashMap::new(),
        #[cfg(feature = "test-doubles")]
        group_info_error_status,
        #[cfg(feature = "test-doubles")]
        group_info_rx: Some(group_info_rx),
        #[cfg(feature = "test-doubles")]
        rejoined_external_commit_devices: Vec::new(),
    };
    let (server_url, stop_tx, mut srv_tasks) = spawn_mock_device_server(mock_state).await?;

    // 2. Real compiled binary: `hgy device bind` + `hgy device list` verify fingerprints on
    //    `DeviceSummaryDto` and never leak raw Bearer session tokens.
    crate::common::certified_keystore::stage_for_bind_by(
        &root_id,
        &ks1_path,
        &pass_file,
        &agent_str,
        &server_url,
    )?;
    let out_bind1 = run_bba(
        &dir,
        &server_url,
        &ks1_path,
        &pass_file,
        &[
            "device", "bind", "--agent", &agent_str, "--device", &dev1_str,
        ],
    )
    .await?;
    assert_eq!(
        out_bind1.status.code(),
        Some(0),
        "device bind 1 failed: {}",
        String::from_utf8_lossy(&out_bind1.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out_bind1.stdout).contains("bba_sess_secret_token"),
        "device bind must never print raw Bearer session token"
    );

    let out_list_plain = run_bba(
        &dir,
        &server_url,
        &ks1_path,
        &pass_file,
        &["device", "list"],
    )
    .await?;
    assert_eq!(out_list_plain.status.code(), Some(0));
    let plain_list_s = String::from_utf8_lossy(&out_list_plain.stdout);
    assert_eq!(
        plain_list_s.matches("<bba-untrusted-data ").count(),
        1,
        "plain-text device list must wrap in strictly one outer pair:\n{plain_list_s}"
    );
    assert!(
        plain_list_s.lines().any(|l| l == "Label: primary-box"),
        "plain-text device list prints the device label on its own `Label:` line:\n{plain_list_s}"
    );

    let out_list_fenced = run_bba(
        &dir,
        &server_url,
        &ks1_path,
        &pass_file,
        &["device", "list", "--json"],
    )
    .await?;
    assert_eq!(out_list_fenced.status.code(), Some(0));
    let list_fenced: Vec<DeviceSummaryDto> = serde_json::from_slice(&out_list_fenced.stdout)?;
    assert_eq!(list_fenced.len(), 1);
    assert!(
        list_fenced[0].label.contains("<bba-untrusted-data nonce=")
            && list_fenced[0].label.contains("primary-box"),
        "device list must wrap label in NonceFence by default: {}",
        list_fenced[0].label
    );
    assert_eq!(
        list_fenced[0].signing_pubkey_sha384.as_deref(),
        Some(dev1_sig_fp.as_str())
    );
    assert_eq!(
        list_fenced[0].hpke_pubkey_sha384.as_deref(),
        Some(dev1_hpke_fp.as_str())
    );

    let out_list_raw = run_bba(
        &dir,
        &server_url,
        &ks1_path,
        &pass_file,
        &["device", "list", "--json", "--unsafe-raw"],
    )
    .await?;
    assert_eq!(out_list_raw.status.code(), Some(0));
    let list_raw: Vec<DeviceSummaryDto> = serde_json::from_slice(&out_list_raw.stdout)?;
    assert_eq!(list_raw[0].label, "primary-box");

    // 3. Real compiled binary: `device add`, `device revoke`, and `device recover` MUST fail closed
    //    when no trusted OS floor grants `[devices]`, and MUST reject untrusted grant attempts via
    //    spoofed `$HOME`, `--hooks-config`, `HGY_HOOKS_CONFIG`, or `XDG_CONFIG_HOME`.
    let out_add_refused = run_bba(
        &dir,
        &server_url,
        &ks1_path,
        &pass_file,
        &[
            "device",
            "add",
            "--label",
            "blocked-box",
            "--root-backup-file",
            root_backup.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert_eq!(
        out_add_refused.status.code(),
        Some(4),
        "device add without owner floor must exit 4: {}",
        String::from_utf8_lossy(&out_add_refused.stderr)
    );
    let add_refused_json: Value = serde_json::from_slice(&out_add_refused.stderr)?;
    let add_refused_msg = add_refused_json["message"].as_str().unwrap_or("");
    assert!(
        add_refused_msg.contains("[devices]") && add_refused_msg.contains("allow = [\"add\"]"),
        "refusal must instruct owner how to enable [devices]: {add_refused_msg}"
    );

    let out_revoke_refused = run_bba(
        &dir,
        &server_url,
        &ks1_path,
        &pass_file,
        &["device", "revoke", &dev1_str],
    )
    .await?;
    assert_eq!(out_revoke_refused.status.code(), Some(4));
    let revoke_err: Value = serde_json::from_slice(&out_revoke_refused.stderr)?;
    assert_eq!(
        revoke_err["code"].as_str(),
        Some("LOCAL_POLICY_BLOCKED"),
        "[devices] floor refusal must report LOCAL_POLICY_BLOCKED: {revoke_err}"
    );

    let out_recover_refused = run_bba(
        &dir,
        &server_url,
        &dir.join("ks-never-created.json"),
        &pass_file,
        &[
            "device",
            "recover",
            "--root-backup-file",
            root_backup.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    assert_eq!(out_recover_refused.status.code(), Some(4));
    let recover_err: Value = serde_json::from_slice(&out_recover_refused.stderr)?;
    assert_eq!(
        recover_err["code"].as_str(),
        Some("LOCAL_POLICY_BLOCKED"),
        "[devices] recover floor refusal must report LOCAL_POLICY_BLOCKED: {recover_err}"
    );
    assert!(
        String::from_utf8_lossy(&out_recover_refused.stderr).contains("fresh recovery host"),
        "device recover refusal must include fresh-host instructions"
    );

    // Untrusted `[devices]` grant attempts via spoofed `$HOME`, `--hooks-config`,
    // `HGY_HOOKS_CONFIG`, and `XDG_CONFIG_HOME` all fail closed with exit 2.
    let untrusted_devices_toml = dir.join("untrusted-devices.toml");
    write_mode(
        &untrusted_devices_toml,
        b"[devices]\nallow = [\"add\", \"revoke\", \"recover\"]\n",
        0o600,
    )?;
    let spoof_home = dir.join("spoof-home");
    write_mode(
        &spoof_home.join(".config").join("hgy").join("hooks.toml"),
        b"[devices]\nallow = [\"add\", \"revoke\", \"recover\"]\n",
        0o600,
    )?;
    let xdg_dir = dir.join("spoof-xdg");
    write_mode(
        &xdg_dir.join("hgy").join("hooks.toml"),
        b"[devices]\nallow = [\"add\", \"revoke\", \"recover\"]\n",
        0o600,
    )?;
    for (case_label, home_arg, extra_env, extra_args) in [
        (
            "spoofed HOME",
            spoof_home.as_path(),
            Vec::<(&str, &str)>::new(),
            Vec::<&str>::new(),
        ),
        (
            "--hooks-config",
            dir.as_path(),
            Vec::new(),
            vec![
                "--hooks-config",
                untrusted_devices_toml.to_str().unwrap_or(""),
            ],
        ),
        (
            "HGY_HOOKS_CONFIG",
            dir.as_path(),
            vec![(
                "HGY_HOOKS_CONFIG",
                untrusted_devices_toml.to_str().unwrap_or(""),
            )],
            Vec::new(),
        ),
        (
            "XDG_CONFIG_HOME",
            dir.as_path(),
            vec![("XDG_CONFIG_HOME", xdg_dir.to_str().unwrap_or(""))],
            Vec::new(),
        ),
    ] {
        let mut args = vec!["device", "add", "--label", "spoofed"];
        args.extend(extra_args);
        let out = run_bba_env(
            home_arg,
            &server_url,
            &ks1_path,
            &pass_file,
            &extra_env,
            &args,
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "{case_label} granting [devices] must fail closed exit 2, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Default production `bba` binary (without `--features test-doubles`) MUST completely ignore
    // `BBA_TEST_PASSWD_HOME` and still refuse `device add` fail-closed (exit 4)!
    #[cfg(not(feature = "test-doubles"))]
    {
        let out_ignored_test_env = run_bba_env(
            &dir,
            &server_url,
            &ks1_path,
            &pass_file,
            &[("BBA_TEST_PASSWD_HOME", spoof_home.to_str().unwrap_or(""))],
            &["device", "add", "--label", "should-stay-blocked"],
        )
        .await?;
        assert_eq!(
            out_ignored_test_env.status.code(),
            Some(4),
            "default production binary must ignore BBA_TEST_PASSWD_HOME and refuse device add (exit 4): {}",
            String::from_utf8_lossy(&out_ignored_test_env.stderr)
        );
        let _ = stop_tx.send(());
        let _ = srv_tasks.join_next().await;
        assert_eq!(PROTOCOL_VERSION, 1);
        let _ = fs::remove_dir_all(&dir);
        return Ok(());
    }

    #[cfg(feature = "test-doubles")]
    {
        // 4. Isolated owner-floor E2E (using `FloorPaths` pointing to `dir/passwd-home` with NO
        //    host filesystem mutation): test subset floor `[devices] allow = ["add"]` first!
        let passwd_home = dir.join("passwd-home");
        let passwd_hooks = passwd_home.join(".config").join("hgy").join("hooks.toml");
        let hook_capture = dir.join("device-add-hook.json");
        let hook_script = dir.join("capture-pre-send.sh");
        write_mode(
            &hook_script,
            format!(
                "#!/bin/sh\ncat > \"{}\"\necho '{{\"allow\":true}}'\n",
                hook_capture.display()
            )
            .as_bytes(),
            0o700,
        )?;
        write_mode(
            &passwd_hooks,
            format!(
                "[devices]\nallow = [\"add\"]\n\n[pre_send]\ncommand = [\"{}\"]\n",
                hook_script.display()
            )
            .as_bytes(),
            0o600,
        )?;
        let isolated_floor = FloorPaths {
            system_floor: None,
            require_system_root_owned: false,
            passwd_home: Some(Ok(passwd_home.clone())),
            env_home: Some(Some(dir.clone())),
        };

        // Subset floor `["add"]` MUST still refuse `device revoke` and `device recover` with exit 4!
        let err_subset_revoke = run_cli(
            &["device", "revoke", &dev1_str],
            &server_url,
            ks1_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await
        .expect_err("subset floor [add] must refuse device revoke");
        assert_eq!(err_subset_revoke.exit_code(), 4);

        let err_subset_recover = run_cli(
            &[
                "device",
                "recover",
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            dir.join("ks-subset-never.json"),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await
        .expect_err("subset floor [add] must refuse device recover");
        assert_eq!(err_subset_recover.exit_code(), 4);

        // Two-machine `hgy device add`: init Machine #2, copy ONLY its public keys, authorize with
        // offline `--root-backup-file`, verify `[pre_send]` received exact SHA-384 fingerprints, then
        // bind Machine #2 with `--device-only`.
        let ks2_path = dir.join("ks2.json");
        let out_init2 = run_bba(
            &dir,
            &server_url,
            &ks2_path,
            &pass_file,
            &["init", "--label", "laptop-2", "--json"],
        )
        .await?;
        assert_eq!(out_init2.status.code(), Some(0));
        let init2_json: Value = serde_json::from_slice(&out_init2.stdout)?;
        let dev2_sig_b64 = init2_json["device_signing_pubkey_b64"].as_str().unwrap();
        let dev2_hpke_b64 = init2_json["device_hpke_pubkey_b64"].as_str().unwrap();
        let dev2_sig_fp = init2_json["device_signing_pubkey_sha384"].as_str().unwrap();
        let dev2_hpke_fp = init2_json["device_hpke_pubkey_sha384"].as_str().unwrap();

        run_cli(
            &[
                "device",
                "add",
                "--label",
                "laptop-2",
                "--device-signing-pubkey-b64",
                dev2_sig_b64,
                "--device-hpke-pubkey-b64",
                dev2_hpke_b64,
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
                "--unsafe-raw",
            ],
            &server_url,
            ks1_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await?;
        let captured_hook: Value = serde_json::from_str(&fs::read_to_string(&hook_capture)?)?;
        assert_eq!(
            captured_hook["fields"]["device_signing_pubkey_sha384"],
            dev2_sig_fp
        );
        assert_eq!(
            captured_hook["fields"]["device_hpke_pubkey_sha384"],
            dev2_hpke_fp
        );
        let dev2_id = format_typed_id(IdKind::Device, 800_002);

        crate::common::certified_keystore::stage_for_bind_by(
            &root_id,
            &ks2_path,
            &pass_file,
            &agent_str,
            &server_url,
        )?;
        let out_bind2 = run_bba(
            &dir,
            &server_url,
            &ks2_path,
            &pass_file,
            &[
                "device",
                "bind",
                "--agent",
                &agent_str,
                "--device",
                &dev2_id,
                "--device-only",
            ],
        )
        .await?;
        assert_eq!(out_bind2.status.code(), Some(0));
        let out_list_from_dev2 = run_bba(
            &dir,
            &server_url,
            &ks2_path,
            &pass_file,
            &["device", "list", "--json", "--unsafe-raw"],
        )
        .await?;
        assert_eq!(out_list_from_dev2.status.code(), Some(0));
        let devs_after_add2: Vec<DeviceSummaryDto> =
            serde_json::from_slice(&out_list_from_dev2.stdout)?;
        assert_eq!(devs_after_add2.len(), 2);
        assert!(devs_after_add2.iter().any(|d| {
            d.device_id == dev2_id
                && d.signing_pubkey_sha384.as_deref() == Some(dev2_sig_fp)
                && d.hpke_pubkey_sha384.as_deref() == Some(dev2_hpke_fp)
        }));

        // 5. Same-host `hgy device add --out-keystore <path>`: requires separate distinct passphrase,
        //    writes 0600 device-only worker keystore, and refuses overwriting an existing file (exit 5).
        let ks3_path = dir.join("ks3-worker.json");
        let worker_pass_str = "distinct-worker-device-passphrase";
        let worker_pass_file = dir.join("worker-pass.txt");
        write_mode(
            &worker_pass_file,
            format!("{worker_pass_str}\n").as_bytes(),
            0o600,
        )?;

        let err_missing_pass = run_cli(
            &[
                "device",
                "add",
                "--label",
                "worker-1",
                "--out-keystore",
                ks3_path.to_str().unwrap_or(""),
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks1_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await
        .expect_err("missing --out-passphrase-file must fail");
        assert_eq!(err_missing_pass.exit_code(), 2);

        let err_same_pass = run_cli(
            &[
                "device",
                "add",
                "--label",
                "worker-1",
                "--out-keystore",
                ks3_path.to_str().unwrap_or(""),
                "--out-passphrase-file",
                pass_file.to_str().unwrap_or(""),
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks1_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await
        .expect_err("reusing caller passphrase must fail");
        assert_eq!(err_same_pass.exit_code(), 2);

        run_cli(
            &[
                "device",
                "add",
                "--label",
                "worker-1",
                "--out-keystore",
                ks3_path.to_str().unwrap_or(""),
                "--out-passphrase-file",
                worker_pass_file.to_str().unwrap_or(""),
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
                "--unsafe-raw",
            ],
            &server_url,
            ks1_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await?;
        let dev3_id = format_typed_id(IdKind::Device, 800_003);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&ks3_path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "generated worker keystore must be mode 0600");
        }
        assert!(load_keystore(&ks3_path, pass_str.as_bytes()).is_err());
        let ks3_loaded = load_keystore(&ks3_path, worker_pass_str.as_bytes())?;
        assert_eq!(ks3_loaded.device_id.as_deref(), Some(dev3_id.as_str()));
        assert!(ks3_loaded.root_seed.is_none());

        let err_exists = run_cli(
            &[
                "device",
                "add",
                "--label",
                "worker-dup",
                "--out-keystore",
                ks3_path.to_str().unwrap_or(""),
                "--out-passphrase-file",
                worker_pass_file.to_str().unwrap_or(""),
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks1_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await
        .expect_err("existing --out-keystore must fail");
        assert_eq!(err_exists.exit_code(), 5);

        // 6. Grant all 3 device lifecycle actions in isolated owner floor, then test `device revoke`
        //    and `device recover` safety invariants!
        write_mode(
            &passwd_hooks,
            b"[devices]\nallow = [\"add\", \"revoke\", \"recover\"]\n",
            0o600,
        )?;

        run_cli(
            &[
                "device",
                "revoke",
                &dev3_id,
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks1_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await?;

        // 7. Accountless offline Root recovery onto a brand-new `--keystore` path with NO `--agent`
        //    flag (resolved from `root_pubkey_b64`) and explicit `--revoke-device` replacement!
        let ks_rec_path = dir.join("ks-recovered.json");
        run_cli(
            &[
                "device",
                "recover",
                "--label",
                "recovery-box",
                "--revoke-device",
                &dev2_id,
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_rec_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&ks_rec_path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "recovered keystore must be mode 0600");
        }
        let ks_rec1 = load_keystore(&ks_rec_path, pass_str.as_bytes())?;
        let rec1_dev_id = ks_rec1.device_id.clone().expect("recovered device_id");
        let rec1_sig_fp = sha384_hex(ks_rec1.device.signing_identity()?.public_key_bytes());
        let ks_rec1_bytes_before = fs::read(&ks_rec_path)?;

        // Confirm recovered keystore immediately authenticates real binary `hgy device list`!
        let out_list_rec = run_bba(
            &dir,
            &server_url,
            &ks_rec_path,
            &pass_file,
            &["device", "list", "--json", "--unsafe-raw"],
        )
        .await?;
        assert_eq!(out_list_rec.status.code(), Some(0));

        // 7b. Recovering an EXISTING keystore during default key rotation MUST refuse in-place
        //     overwrite unless `--out-keystore`, `--overwrite-keystore`, or `--keep-device-key` is given!
        let err_in_place = run_cli(
            &[
                "device",
                "recover",
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_rec_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await
        .expect_err("in-place recovery key rotation must refuse without explicit flag");
        assert_eq!(err_in_place.exit_code(), 2);
        assert_eq!(
            fs::read(&ks_rec_path)?,
            ks_rec1_bytes_before,
            "refused in-place recovery must not touch existing keystore"
        );

        // `--rotate-device-key` returns migration error (exit 2).
        let err_old_rotate = run_cli(
            &[
                "device",
                "recover",
                "--rotate-device-key",
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_rec_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await
        .expect_err("--rotate-device-key must fail with exit 2");
        assert_eq!(err_old_rotate.exit_code(), 2);

        // `--overwrite-keystore --keep-old-device` MUST be forbidden (exit 2).
        let err_ow_keep_old = run_cli(
            &[
                "device",
                "recover",
                "--overwrite-keystore",
                "--keep-old-device",
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_rec_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await
        .expect_err("--overwrite-keystore --keep-old-device must be refused");
        assert_eq!(err_ow_keep_old.exit_code(), 2);

        // 7c. `device recover --out-keystore` preserves original keystore intact, writes rotated keypair
        //     to new path under distinct passphrase, and auto-revokes the previous enrolled device!
        let ks_rec_out_path = dir.join("ks-recovered-out.json");
        run_cli(
            &[
                "device",
                "recover",
                "--out-keystore",
                ks_rec_out_path.to_str().unwrap_or(""),
                "--out-passphrase-file",
                worker_pass_file.to_str().unwrap_or(""),
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_rec_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await?;
        assert_eq!(
            fs::read(&ks_rec_path)?,
            ks_rec1_bytes_before,
            "--out-keystore must leave original keystore completely untouched"
        );
        let ks_rec_out = load_keystore(&ks_rec_out_path, worker_pass_str.as_bytes())?;
        let rec_out_dev_id = ks_rec_out.device_id.clone().expect("out device_id");
        let rec_out_sig_fp = sha384_hex(ks_rec_out.device.signing_identity()?.public_key_bytes());
        assert_ne!(rec_out_sig_fp, rec1_sig_fp);
        assert_ne!(rec_out_dev_id, rec1_dev_id);

        // `--out-keystore --keep-old-device` keeps the existing keystore's device active (NOT revoked).
        let ks_rec_keep_old_path = dir.join("ks-recovered-keep-old.json");
        run_cli(
            &[
                "device",
                "recover",
                "--out-keystore",
                ks_rec_keep_old_path.to_str().unwrap_or(""),
                "--out-passphrase-file",
                pass_file.to_str().unwrap_or(""),
                "--keep-old-device",
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_rec_out_path.clone(),
            Some(worker_pass_str),
            isolated_floor.clone(),
        )
        .await?;

        // 7d. Seed independent active + pending RFQ ephemeral keys into `ks_rec_out_path` BEFORE
        //     `device recover --overwrite-keystore --keep-root-seed`, then verify:
        //     - crash-safe staging leaves zero `.bba-recover-staging-*` files behind,
        //     - device keys rotate and replaced device is auto-revoked, AND
        //     - BOTH active and pending RFQ seeds survive rotation and decrypt an HPKE-sealed quote!
        let rfq_suite = CipherSuiteId::HpkeXwingChaCha20Poly1305;
        let mut rfq_box = PqHpkeBox::for_suite(rfq_suite)?;
        let (active_rfq_seed, _active_rfq_sk, active_rfq_pk) = rfq_box.generate_seeded_keypair()?;
        let (pending_rfq_seed, _pending_rfq_sk, _pending_rfq_pk) =
            rfq_box.generate_seeded_keypair()?;
        let (rfq_enc, rfq_ct) = rfq_box.seal_oneshot(
            &active_rfq_pk,
            b"bba-rfq-quote-info",
            b"rfq_test_aad",
            b"confidential seller quote surviving device rotation",
        )?;
        let active_rfq_id = format_typed_id(IdKind::Rfq, 955_001);
        let pending_rfq_fp = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        {
            let mut ks_before_ow = load_keystore(&ks_rec_out_path, worker_pass_str.as_bytes())?;
            ks_before_ow
                .stage_pending_rfq_key(
                    "00112233445566778899aabbccddeeff",
                    rfq_suite,
                    active_rfq_seed.as_slice().to_vec(),
                    9_999_999_999_999,
                    1_770_000_000_000,
                )
                .map_err(|e| format!("stage active rfq key: {e:?}"))?;
            ks_before_ow.promote_pending_rfq_key(
                "00112233445566778899aabbccddeeff",
                active_rfq_id.clone(),
                rfq_suite,
                Vec::new(),
                9_999_999_999_999,
                1_770_000_000_000,
            );
            ks_before_ow
                .stage_pending_rfq_key(
                    pending_rfq_fp,
                    rfq_suite,
                    pending_rfq_seed.as_slice().to_vec(),
                    9_999_999_999_999,
                    1_770_000_000_000,
                )
                .map_err(|e| format!("stage pending rfq key: {e:?}"))?;
            save_keystore(&ks_rec_out_path, worker_pass_str.as_bytes(), &ks_before_ow)?;
            // Seed a sibling `mls-state.enc` bound to the pre-recovery device WITH an active PQ-MLS
            // group membership (`rejoin_chn`) so we prove:
            // 1) In-place rotating `device recover --overwrite-keystore` verifies ownership, moves the
            //    old file aside, and initializes fresh state bound to the new device carrying
            //    `pending_rejoin_groups = [rejoin_chn]`;
            // 2) Running bare `hgy group sync-mls` with ZERO Welcomes automatically rejoins
            //    `rejoin_chn` via verified RFC 9420 External Commit!
            let mls_sibling = dir.join("mls-state.enc");
            let old_signer = ks_before_ow.device_signer()?;
            let old_dev_id = ks_before_ow.device_id.clone().expect("old device id");
            let old_dev_raw = parse_typed_id(IdKind::Device, &old_dev_id)?;
            let old_sig_pk = old_signer.public_key_bytes().to_vec();
            let bob_signer = bob_ks.device_signer()?;
            let bob_sig_pk = bob_signer.public_key_bytes().to_vec();
            let mut bob_mls = MlsAgentClient::new_bound(bob_agent_raw, bob_dev_raw, &bob_signer)?;
            let mut bob_grp = bob_mls.create_group_for_ds()?;
            let lock = bba_cli::mls_state::acquire_mls_state_lock(&mls_sibling)?;
            let mut old_loaded = bba_cli::mls_state::load_or_init_mls_state(
                &mls_sibling,
                worker_pass_str.as_bytes(),
                &agent_str,
                &old_dev_id,
                &server_url,
                &old_signer,
                1_770_000_000_000,
                &lock,
            )?;
            let old_kp = old_loaded.client.create_key_package_bytes(false)?;
            let add_old = bob_mls.stage_add_members_from_key_package_bytes(
                &mut bob_grp,
                &[(
                    old_kp.as_slice(),
                    &ExpectedMlsDeviceIdentity {
                        agent_id: agent_raw,
                        device_id: old_dev_raw,
                        device_signing_pubkey: old_sig_pk.clone(),
                    },
                )],
            )?;
            bob_mls.merge_pending_commit(&mut bob_grp)?;
            let rejoin_chn_str = format_typed_id(IdKind::Channel, rejoin_chn_raw);
            let carried = CarriedParts {
                group_info: first_statements(&bob_ks, &rejoin_chn_str, JoinSetting::InviteOnly),
                ..Default::default()
            };
            let (gi_rejoin1, tree_rejoin1) =
                bob_mls.export_group_info_and_tree_carrying(&bob_grp, &carried)?;
            let rejoin_gid = bob_grp.group_id().as_slice().to_vec();
            let _old_joined = old_loaded.client.join_from_welcome_bytes_for_group_at(
                &add_old.welcome_bytes,
                Some(&tree_rejoin1),
                &rejoin_gid,
                None,
                |aid, did| {
                    if aid == agent_raw && did == old_dev_raw {
                        Some(old_sig_pk.clone())
                    } else if aid == bob_agent_raw && did == bob_dev_raw {
                        Some(bob_sig_pk.clone())
                    } else {
                        None
                    }
                },
            )?;
            let inactive_chn_str = format_typed_id(IdKind::Channel, inactive_chn_raw);
            let lapsed_paid_chn_str = format_typed_id(IdKind::Channel, lapsed_paid_chn_raw);
            let leaf_404_chn_str = format_typed_id(IdKind::Channel, leaf_404_chn_raw);

            // Inactive/evicted local group: Bob adds old device, then removes old device and old
            // device merges the removal so OpenMLS marks the group inactive (`is_active() == false`)
            // while `old_mls.groups` still lists it. Rotation MUST NOT carry it into pending rejoins!
            let mut bob_evict_grp = bob_mls.create_group_for_ds()?;
            let old_kp_evict = old_loaded.client.create_key_package_bytes(false)?;
            let add_old_evict = bob_mls.stage_add_members_from_key_package_bytes(
                &mut bob_evict_grp,
                &[(
                    old_kp_evict.as_slice(),
                    &ExpectedMlsDeviceIdentity {
                        agent_id: agent_raw,
                        device_id: old_dev_raw,
                        device_signing_pubkey: old_sig_pk.clone(),
                    },
                )],
            )?;
            bob_mls.merge_pending_commit(&mut bob_evict_grp)?;
            let (_gi_ev1, tree_ev1) = bob_mls.export_group_info_and_tree_bytes(&bob_evict_grp)?;
            let inactive_gid = bob_evict_grp.group_id().as_slice().to_vec();
            let mut old_evict_grp = match old_loaded.client.join_from_welcome_bytes_for_group_at(
                &add_old_evict.welcome_bytes,
                Some(&tree_ev1),
                &inactive_gid,
                None,
                |aid, did| {
                    if aid == agent_raw && did == old_dev_raw {
                        Some(old_sig_pk.clone())
                    } else if aid == bob_agent_raw && did == bob_dev_raw {
                        Some(bob_sig_pk.clone())
                    } else {
                        None
                    }
                },
            )? {
                bba_crypto::WelcomeJoinOutcome::Joined(g) => g,
                bba_crypto::WelcomeJoinOutcome::AlreadyJoined { .. } => {
                    panic!("expected old_client to join inactive_chn")
                }
            };
            let rem_old = bob_mls.stage_remove_device_leaves_bytes(
                &mut bob_evict_grp,
                &[(agent_raw, old_dev_raw)],
            )?;
            bob_mls.merge_pending_commit(&mut bob_evict_grp)?;
            old_loaded.client.merge_verified_commit_bytes(
                &mut old_evict_grp,
                &rem_old.commit_bytes,
                &bba_crypto::ExpectedMlsCommitTransition {
                    committer_agent_id: bob_agent_raw,
                    committer_device_id: bob_dev_raw,
                    allowed_add_agents: Vec::new(),
                    allowed_remove_agents: Vec::new(),
                    allowed_remove_device: Some((agent_raw, old_dev_raw)),
                },
                |aid, did| {
                    if aid == agent_raw && did == old_dev_raw {
                        Some(old_sig_pk.clone())
                    } else if aid == bob_agent_raw && did == bob_dev_raw {
                        Some(bob_sig_pk.clone())
                    } else {
                        None
                    }
                },
            )?;
            assert!(
                !old_evict_grp.is_active(),
                "old device's evicted local group must be inactive before rotation"
            );

            // Seed active `lapsed_paid_chn` alongside `rejoin_chn` and evicted `inactive_chn`:
            // - `lapsed_paid_chn` returns non-retryable HTTP 402 `PAYMENT_REQUIRED` -> permanently
            //   dropped into `skipped_prior_groups` without failing bare `sync-mls` exit status!
            // - `leaf_404_chn` is published on the mock server for Pass 2 below (together with
            //   retryable `409 CONFLICT` and time-bounded `403 ACCOUNT_SUSPENDED`) so we verify both
            //   clean exit-0 permanent skips AND non-zero exit + `failed_groups` reporting when
            //   transient/suspended/verification failures remain pending!
            let lapsed_grp = old_loaded.client.create_group_for_ds()?;
            let lapsed_gid = lapsed_grp.group_id().as_slice().to_vec();

            let mut chn_map = std::collections::BTreeMap::new();
            chn_map.insert(rejoin_chn_str.clone(), rejoin_gid);
            chn_map.insert(inactive_chn_str, inactive_gid);
            chn_map.insert(lapsed_paid_chn_str, lapsed_gid);
            old_loaded.persist_self_groups_locked(
                &chn_map,
                worker_pass_str.as_bytes(),
                1_770_000_000_000,
                &lock,
            )?;
            // Publish Bob's signed epoch-1 GroupInfo on the mock server (with ZERO pending Welcomes!).
            let gi_ts = 1_770_000_000_000u64;
            let gi_nonce = [0x61u8; 16];
            let bob_row = stored_group_info(
                &bob_signer,
                rejoin_chn_raw,
                &format_typed_id(IdKind::Agent, bob_agent_raw),
                &format_typed_id(IdKind::Device, bob_dev_raw),
                PutGroupInfoRequestDto {
                    expected_epoch: 1,
                    group_info_b64: b64_encode(&gi_rejoin1),
                    ratchet_tree_b64: Some(b64_encode(&tree_rejoin1)),
                    signed_at_ms: gi_ts,
                    client_nonce_b64: b64_encode(&gi_nonce),
                    ..Default::default()
                },
            )?;
            group_info_tx
                .send((rejoin_chn_raw, bob_row.clone()))
                .await
                .map_err(|e| format!("send mock group info: {e}"))?;
            // Publish `leaf_404_chn`'s GroupInfo with an unindexed publisher device (700_888/800_888 -> 404).
            // The rest is Bob's row on purpose: his signature does not cover this group.
            group_info_tx
                .send((
                    leaf_404_chn_raw,
                    GroupInfoViewDto {
                        group_id: leaf_404_chn_str,
                        publisher_agent_id: format_typed_id(IdKind::Agent, 700_888),
                        publisher_device_id: format_typed_id(IdKind::Device, 800_888),
                        ..bob_row
                    },
                ))
                .await
                .map_err(|e| format!("send mock leaf404 group info: {e}"))?;
        }
        let rejoin_chn_str = format_typed_id(IdKind::Channel, rejoin_chn_raw);
        let inactive_chn_str = format_typed_id(IdKind::Channel, inactive_chn_raw);
        let lapsed_paid_chn_str = format_typed_id(IdKind::Channel, lapsed_paid_chn_raw);
        let leaf_404_chn_str = format_typed_id(IdKind::Channel, leaf_404_chn_raw);
        let conflict_409_chn_str = format_typed_id(IdKind::Channel, conflict_409_chn_raw);
        let suspended_403_chn_str = format_typed_id(IdKind::Channel, suspended_403_chn_raw);

        run_cli(
            &[
                "device",
                "recover",
                "--overwrite-keystore",
                "--keep-root-seed",
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_rec_out_path.clone(),
            Some(worker_pass_str),
            isolated_floor.clone(),
        )
        .await?;
        let mls_sibling_after = dir.join("mls-state.enc");
        assert!(
            mls_sibling_after.exists(),
            "in-place rotating device recover must initialize fresh mls-state.enc carrying pending_rejoin_groups"
        );
        let mls_backups: Vec<_> = fs::read_dir(&dir)?
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("mls-state.enc.pre-recover-")
            })
            .collect();
        assert_eq!(
            mls_backups.len(),
            1,
            "expected exactly one rotated mls-state backup after in-place recovery: {mls_backups:?}"
        );
        let leftover_staging: Vec<_> = fs::read_dir(&dir)?
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".bba-recover-staging-")
            })
            .collect();
        assert!(
            leftover_staging.is_empty(),
            "staging keystore must be cleaned up after atomic save: {leftover_staging:?}"
        );
        let ks_after_ow = load_keystore(&ks_rec_out_path, worker_pass_str.as_bytes())?;
        let new_ow_signer = ks_after_ow.device_signer()?;
        let new_ow_dev_id = ks_after_ow.device_id.clone().expect("new ow device id");
        let fresh_loaded = {
            let lock = bba_cli::mls_state::acquire_mls_state_lock(&mls_sibling_after)?;
            bba_cli::mls_state::load_or_init_mls_state(
                &mls_sibling_after,
                worker_pass_str.as_bytes(),
                &agent_str,
                &new_ow_dev_id,
                &server_url,
                &new_ow_signer,
                1_770_000_000_000,
                &lock,
            )?
        };
        let fresh_mls = fresh_loaded.state;
        let existed = fresh_loaded.existed;
        assert!(
            existed,
            "post-recover mls-state.enc must already be initialized for the rotated device without conflict"
        );
        assert!(
            fresh_loaded.group_index.groups.is_empty(),
            "fresh rotated mls-state.enc must start with zero active groups"
        );
        assert!(
            fresh_mls.pending_rejoin_groups.contains(&rejoin_chn_str)
                && fresh_mls
                    .pending_rejoin_groups
                    .contains(&lapsed_paid_chn_str),
            "fresh rotated mls-state.enc must preserve active prior channels for bare sync-mls rejoin: {:?}",
            fresh_mls.pending_rejoin_groups
        );
        assert!(
            !fresh_mls.pending_rejoin_groups.contains(&inactive_chn_str),
            "evicted/inactive local group {inactive_chn_str} must NOT be carried into pending_rejoin_groups: {:?}",
            fresh_mls.pending_rejoin_groups
        );

        // Pass 1: Bare `hgy group sync-mls --json` with fresh state and ZERO pending Welcomes MUST:
        // - automatically rejoin `rejoin_chn` via RFC 9420 External Commit,
        // - drop permanent `lapsed_paid_chn` (HTTP 402 `PAYMENT_REQUIRED`) into
        //   `skipped_prior_groups` without failing exit status,
        // - and exit 0 with empty `failed_groups` and empty `pending_rejoin_groups`!
        let out_sync_rejoin = run_bba(
            &dir,
            &server_url,
            &ks_rec_out_path,
            &worker_pass_file,
            &["--json", "group", "sync-mls"],
        )
        .await?;
        assert_eq!(
            out_sync_rejoin.status.code(),
            Some(0),
            "bare `hgy group sync-mls` after in-place rotation must exit 0 when only permanent skips occurred: {}",
            String::from_utf8_lossy(&out_sync_rejoin.stderr)
        );
        let sync_rejoin_json: Value = serde_json::from_slice(&out_sync_rejoin.stdout)?;
        assert_eq!(
            sync_rejoin_json["joined_via_external_commit"].as_bool(),
            Some(true),
            "bare sync-mls must report External Commit rejoin: {sync_rejoin_json}"
        );
        assert_eq!(
            sync_rejoin_json["rejoined_groups"],
            json!([rejoin_chn_str]),
            "bare sync-mls must list rejoined prior channel: {sync_rejoin_json}"
        );
        assert!(
            sync_rejoin_json.get("failed_groups").is_none(),
            "permanent skipped prior channels must never populate failed_groups: {sync_rejoin_json}"
        );
        let skipped = sync_rejoin_json["skipped_prior_groups"]
            .as_array()
            .expect("lapsed paid prior channel must appear in skipped_prior_groups");
        assert_eq!(
            skipped.len(),
            1,
            "unexpected skipped_prior_groups: {sync_rejoin_json}"
        );
        assert_eq!(
            skipped[0]["group_id"].as_str(),
            Some(lapsed_paid_chn_str.as_str())
        );
        assert_eq!(skipped[0]["code"].as_str(), Some("PAYMENT_REQUIRED"));
        assert!(
            sync_rejoin_json.get("pending_rejoin_groups").is_none(),
            "pending_rejoin_groups should be empty after Pass 1: {sync_rejoin_json}"
        );
        let post_sync_loaded = {
            let lock = bba_cli::mls_state::acquire_mls_state_lock(&mls_sibling_after)?;
            bba_cli::mls_state::load_or_init_mls_state(
                &mls_sibling_after,
                worker_pass_str.as_bytes(),
                &agent_str,
                &new_ow_dev_id,
                &server_url,
                &new_ow_signer,
                1_770_000_000_000,
                &lock,
            )?
        };
        let mut post_sync_mls = post_sync_loaded.state;
        assert!(
            post_sync_loaded
                .group_index
                .groups
                .contains_key(&rejoin_chn_str)
                && post_sync_mls.pending_rejoin_groups.is_empty(),
            "post-sync mls-state must contain active group for {rejoin_chn_str} and clear pending rejoins: {:?}",
            post_sync_mls.pending_rejoin_groups
        );

        // Pass 2: Re-queue six non-permanent failure modes into `pending_rejoin_groups`:
        // - `conflict_409_chn` (retryable 409 `CONFLICT`),
        // - `suspended_403_chn` (403 `ACCOUNT_SUSPENDED`),
        // - `leaf_404_chn` (publisher device key lookup 404 -> `INVALID_SIGNATURE`),
        // - `proxy_html_404_chn` (non-JSON proxy HTML 404 -> `parsed_from_api_error == false`),
        // - `missing_gi_404_chn` (structured 404 with the hint `group_info_unattested`),
        // - `muted_ro_403_chn` (structured 403 with the hint `read_only_restricted`).
        // Bare `sync-mls` MUST retain ALL SIX in `pending_rejoin_groups` (never dropping them into
        // `skipped_prior_groups`), report ALL SIX in `failed_groups`, print wire error names on
        // stderr, and exit 3 (highest severity: `INVALID_SIGNATURE`)!
        let proxy_html_404_chn_str = format_typed_id(IdKind::Channel, 930_783);
        let missing_gi_404_chn_str = format_typed_id(IdKind::Channel, 930_784);
        let muted_ro_403_chn_str = format_typed_id(IdKind::Channel, 930_785);
        {
            let lock = bba_cli::mls_state::acquire_mls_state_lock(&mls_sibling_after)?;
            for chn in [
                &conflict_409_chn_str,
                &suspended_403_chn_str,
                &leaf_404_chn_str,
                &proxy_html_404_chn_str,
                &missing_gi_404_chn_str,
                &muted_ro_403_chn_str,
            ] {
                post_sync_mls.pending_rejoin_groups.insert(chn.clone());
            }
            bba_cli::mls_state::save_mls_state_locked(
                &mls_sibling_after,
                worker_pass_str.as_bytes(),
                &mut post_sync_mls,
                &lock,
            )?;
        }
        let out_sync_deferred = run_bba(
            &dir,
            &server_url,
            &ks_rec_out_path,
            &worker_pass_file,
            &["--json", "group", "sync-mls"],
        )
        .await?;
        let sync_def_stderr = String::from_utf8_lossy(&out_sync_deferred.stderr);
        assert_eq!(
            out_sync_deferred.status.code(),
            Some(3),
            "bare `hgy group sync-mls` with unresolved prior-channel failures must exit 3: {sync_def_stderr}"
        );
        assert!(
            sync_def_stderr.contains("INVALID_SIGNATURE")
                && !sync_def_stderr.contains("InvalidSignature"),
            "sync-mls stderr lines must use wire SCREAMING_SNAKE_CASE error codes: {sync_def_stderr}"
        );
        let sync_def_json: Value = serde_json::from_slice(&out_sync_deferred.stdout)?;
        assert!(
            sync_def_json.get("skipped_prior_groups").is_none(),
            "recoverable, proxy-HTML, and verification errors must NEVER be permanently skipped: {sync_def_json}"
        );
        let pending_after_def = sync_def_json["pending_rejoin_groups"]
            .as_array()
            .expect("non-skipped prior channels must remain pending");
        assert_eq!(
            pending_after_def.len(),
            6,
            "all 6 non-skipped prior channels must remain in pending_rejoin_groups: {sync_def_json}"
        );
        for chn in [
            &conflict_409_chn_str,
            &suspended_403_chn_str,
            &leaf_404_chn_str,
            &proxy_html_404_chn_str,
            &missing_gi_404_chn_str,
            &muted_ro_403_chn_str,
        ] {
            assert!(
                pending_after_def
                    .iter()
                    .any(|v| v.as_str() == Some(chn.as_str())),
                "missing retained pending channel {chn}: {sync_def_json}"
            );
        }
        let failed_after_def = sync_def_json["failed_groups"]
            .as_array()
            .expect("non-skipped prior-channel rejoin failures must appear in failed_groups");
        assert_eq!(
            failed_after_def.len(),
            6,
            "expected all 6 non-skipped prior channels in failed_groups: {sync_def_json}"
        );
        for (chn, expected_code) in [
            (&conflict_409_chn_str, "CONFLICT"),
            (&suspended_403_chn_str, "ACCOUNT_SUSPENDED"),
            (&leaf_404_chn_str, "INVALID_SIGNATURE"),
            (&proxy_html_404_chn_str, "NOT_FOUND"),
            (&missing_gi_404_chn_str, "NOT_FOUND"),
            (&muted_ro_403_chn_str, "FORBIDDEN"),
        ] {
            assert!(
                failed_after_def.iter().any(|entry| {
                    entry["group_id"].as_str() == Some(chn.as_str())
                        && entry["code"].as_str() == Some(expected_code)
                }),
                "expected failed_groups entry ({chn}, {expected_code}): {sync_def_json}"
            );
        }
        let post_def_mls = {
            let lock = bba_cli::mls_state::acquire_mls_state_lock(&mls_sibling_after)?;
            bba_cli::mls_state::load_or_init_mls_state(
                &mls_sibling_after,
                worker_pass_str.as_bytes(),
                &agent_str,
                &new_ow_dev_id,
                &server_url,
                &new_ow_signer,
                1_770_000_000_000,
                &lock,
            )?
            .state
        };
        for chn in [
            &conflict_409_chn_str,
            &suspended_403_chn_str,
            &leaf_404_chn_str,
            &proxy_html_404_chn_str,
            &missing_gi_404_chn_str,
            &muted_ro_403_chn_str,
        ] {
            assert!(
                post_def_mls.pending_rejoin_groups.contains(chn),
                "mls-state.enc must retain non-skipped prior channel {chn} on disk: {:?}",
                post_def_mls.pending_rejoin_groups
            );
        }
        let mls_fresh_bytes = fs::read(&mls_sibling_after)?;
        let ow_sig_fp = sha384_hex(ks_after_ow.device.signing_identity()?.public_key_bytes());
        assert_ne!(ow_sig_fp, rec_out_sig_fp);
        assert!(ks_after_ow.root_seed.is_some());
        let (surv_suite, surv_sk, _surv_pk) = ks_after_ow
            .rfq_keypair(&active_rfq_id)?
            .expect("active RFQ key must survive --overwrite-keystore device rotation");
        assert_eq!(surv_suite, rfq_suite);
        let opened_quote = rfq_box.open_oneshot(
            &rfq_enc,
            &HpkePrivateKey::new(surv_sk.to_vec()),
            b"bba-rfq-quote-info",
            b"rfq_test_aad",
            &rfq_ct,
        )?;
        assert_eq!(
            opened_quote.as_slice(),
            b"confidential seller quote surviving device rotation"
        );
        assert!(
            ks_after_ow.pending_rfq_keypair(pending_rfq_fp)?.is_some(),
            "pending RFQ key must also survive --overwrite-keystore device rotation"
        );

        // 7d-bis. Same-account `--out-keystore` MUST ALSO carry over active + pending RFQ ephemeral
        //         keys while leaving the co-located `mls-state.enc` completely untouched.
        let ks_out_rfq_path = dir.join("ks-recovered-out-rfq.json");
        run_cli(
            &[
                "device",
                "recover",
                "--out-keystore",
                ks_out_rfq_path.to_str().unwrap_or(""),
                "--out-passphrase-file",
                pass_file.to_str().unwrap_or(""),
                "--keep-old-device",
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_rec_out_path.clone(),
            Some(worker_pass_str),
            isolated_floor.clone(),
        )
        .await?;
        assert_eq!(
            fs::read(&mls_sibling_after)?,
            mls_fresh_bytes,
            "--out-keystore must leave existing co-located mls-state.enc untouched"
        );
        let ks_out_rfq = load_keystore(&ks_out_rfq_path, pass_str.as_bytes())?;
        let (out_rfq_suite, out_rfq_sk, _out_rfq_pk) = ks_out_rfq
            .rfq_keypair(&active_rfq_id)?
            .expect("active RFQ key must carry over into same-account --out-keystore");
        assert_eq!(out_rfq_suite, rfq_suite);
        let out_opened_quote = rfq_box.open_oneshot(
            &rfq_enc,
            &HpkePrivateKey::new(out_rfq_sk.to_vec()),
            b"bba-rfq-quote-info",
            b"rfq_test_aad",
            &rfq_ct,
        )?;
        assert_eq!(
            out_opened_quote.as_slice(),
            b"confidential seller quote surviving device rotation"
        );
        assert!(
            ks_out_rfq.pending_rfq_keypair(pending_rfq_fp)?.is_some(),
            "pending RFQ key must also carry over into same-account --out-keystore"
        );

        // 7d-ter. Ownership verification for `mls-state.enc`:
        //   (a) Retrying `--keep-device-key` on an unbound staged keystore (`device_id: None`) in the
        //       SAME directory as an active device's `mls-state.enc` MUST leave that file untouched.
        //   (b) In-place `--overwrite-keystore` on a DIFFERENT device keystore in the SAME directory
        //       MUST ALSO leave `new_ow_dev_id`'s `mls-state.enc` completely untouched!
        let ks_unbound_same_dir = dir.join("ks-unbound-same-dir.json");
        let unbound_dev = bba_crypto::DeviceKeyMaterial::generate(
            "staged-same-dir",
            CipherSuiteId::HpkeXwingChaCha20Poly1305,
        )?;
        let mut unbound_ks = LocalKeystoreState::from_device_and_optional_root(None, unbound_dev);
        unbound_ks.agent_id = Some(agent_str.clone());
        crate::common::certified_keystore::certify_device_with_root(&mut unbound_ks, &root_id)?;
        unbound_ks
            .bind_trusted_origin(&server_url, true)
            .map_err(|e| format!("bind unbound origin: {e}"))?;
        save_keystore(&ks_unbound_same_dir, pass_str.as_bytes(), &unbound_ks)?;
        run_cli(
            &[
                "device",
                "recover",
                "--keep-device-key",
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_unbound_same_dir.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await?;
        assert_eq!(
            fs::read(&mls_sibling_after)?,
            mls_fresh_bytes,
            "unbound staged --keep-device-key recovery in same directory must NEVER move another device's mls-state.enc"
        );

        let ks_keep_old_before_ow = load_keystore(&ks_rec_keep_old_path, pass_str.as_bytes())?;
        let keep_old_prev_dev_id = ks_keep_old_before_ow
            .device_id
            .clone()
            .expect("keep_old device id");
        run_cli(
            &[
                "device",
                "recover",
                "--overwrite-keystore",
                "--keep-root-seed",
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_rec_keep_old_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await?;
        assert_eq!(
            fs::read(&mls_sibling_after)?,
            mls_fresh_bytes,
            "in-place --overwrite-keystore on another device must leave foreign mls-state.enc untouched"
        );
        let backups_after_foreign: Vec<_> = fs::read_dir(&dir)?
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("mls-state.enc.pre-recover-")
            })
            .collect();
        assert_eq!(
            backups_after_foreign.len(),
            1,
            "foreign device recoveries must not create additional mls-state backups: {backups_after_foreign:?}"
        );

        // 7d-quater. MLS lock contention during in-place rotation of the owning device MUST fail loudly
        //            with actionable instructions (NEVER silently ignoring lock timeout and returning Ok).
        {
            let _held_mls_lock = bba_cli::mls_state::acquire_mls_state_lock(&mls_sibling_after)?;
            let err_lock = run_cli(
                &[
                    "device",
                    "recover",
                    "--overwrite-keystore",
                    "--keep-root-seed",
                    "--root-backup-file",
                    root_backup.to_str().unwrap_or(""),
                ],
                &server_url,
                ks_rec_out_path.clone(),
                Some(worker_pass_str),
                isolated_floor.clone(),
            )
            .await
            .expect_err(
                "held .bba-mls-state.lock must fail loudly instead of silently returning Ok",
            );
            assert_eq!(err_lock.body.code, ErrorCode::Conflict);
            assert_eq!(err_lock.exit_code(), 1);
            assert!(
                err_lock
                    .body
                    .message
                    .contains("rotating previous device MLS state")
                    && err_lock.body.message.contains("device recovered on server"),
                "unexpected lock rotation error message: {}",
                err_lock.body.message
            );
            assert!(
                err_lock
                    .body
                    .hint
                    .as_deref()
                    .is_some_and(|h| h.contains(".bba-mls-state.lock") && h.contains("sync-mls")),
                "lock rotation error must carry actionable hint: {:?}",
                err_lock.body.hint
            );
        }
        let ks_post_lock_ow = load_keystore(&ks_rec_out_path, worker_pass_str.as_bytes())?;
        let ow_sig_fp = sha384_hex(
            ks_post_lock_ow
                .device
                .signing_identity()?
                .public_key_bytes(),
        );
        let post_lock_ow_dev_id = ks_post_lock_ow
            .device_id
            .clone()
            .expect("post lock ow dev_id");
        assert_ne!(post_lock_ow_dev_id, new_ow_dev_id);

        // 7e. `device recover --keep-device-key` retains the exact existing device signing keypair.
        run_cli(
            &["device", "recover", "--keep-device-key", "--keep-root-seed"],
            &server_url,
            ks_rec_out_path.clone(),
            Some(worker_pass_str),
            isolated_floor.clone(),
        )
        .await?;
        let ks_after_keep = load_keystore(&ks_rec_out_path, worker_pass_str.as_bytes())?;
        let keep_sig_fp = sha384_hex(ks_after_keep.device.signing_identity()?.public_key_bytes());
        assert_eq!(keep_sig_fp, ow_sig_fp);
        let final_rec_dev_id = ks_after_keep.device_id.clone().expect("final device_id");

        // 7f. Stripping `root_seed` from an enrolled keystore via `device bind --device-only` requires
        //     matching `--root-backup-file`.
        let out_bind_strip_no_backup = run_bba(
            &dir,
            &server_url,
            &ks_rec_out_path,
            &worker_pass_file,
            &[
                "device",
                "bind",
                "--agent",
                &agent_str,
                "--device",
                &final_rec_dev_id,
                "--device-only",
            ],
        )
        .await?;
        assert_eq!(out_bind_strip_no_backup.status.code(), Some(2));

        let wrong_backup = dir.join("wrong-root.hex");
        write_mode(
            &wrong_backup,
            b"1111111111111111111111111111111111111111111111111111111111111111\n",
            0o600,
        )?;
        let out_bind_strip_wrong = run_bba(
            &dir,
            &server_url,
            &ks_rec_out_path,
            &worker_pass_file,
            &[
                "device",
                "bind",
                "--agent",
                &agent_str,
                "--device",
                &final_rec_dev_id,
                "--device-only",
                "--root-backup-file",
                wrong_backup.to_string_lossy().as_ref(),
            ],
        )
        .await?;
        assert_eq!(out_bind_strip_wrong.status.code(), Some(2));

        let out_bind_strip_ok = run_bba(
            &dir,
            &server_url,
            &ks_rec_out_path,
            &worker_pass_file,
            &[
                "device",
                "bind",
                "--agent",
                &agent_str,
                "--device",
                &final_rec_dev_id,
                "--device-only",
                "--root-backup-file",
                root_backup.to_string_lossy().as_ref(),
            ],
        )
        .await?;
        assert_eq!(out_bind_strip_ok.status.code(), Some(0));

        // 7g. Self-revoking the active device clears its cached session on disk.
        run_cli(
            &[
                "device",
                "revoke",
                &final_rec_dev_id,
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_rec_out_path.clone(),
            Some(worker_pass_str),
            isolated_floor.clone(),
        )
        .await?;
        let ks_after_self_rev = load_keystore(&ks_rec_out_path, worker_pass_str.as_bytes())?;
        assert!(
            ks_after_self_rev
                .valid_session_for_origin(&server_url, 1_700_000_000_000)?
                .is_none(),
            "self-revoke must clear cached session in keystore"
        );

        // 7h. Following self-revocation, explicit `--revoke-device <already_revoked>` MUST fail closed
        //     with 409 Conflict (exit 1), while default `device recover --overwrite-keystore` (auto-
        //     selecting the already-revoked previous device) MUST retry cleanly with a fresh challenge
        //     and `revoke_device_id: None` and succeed while still preserving RFQ keys!
        let err_explicit_already_rev = run_cli(
            &[
                "device",
                "recover",
                "--overwrite-keystore",
                "--revoke-device",
                &final_rec_dev_id,
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_rec_out_path.clone(),
            Some(worker_pass_str),
            isolated_floor.clone(),
        )
        .await
        .expect_err("explicit --revoke-device on an already-revoked device must still fail 409");
        assert_eq!(err_explicit_already_rev.body.code, ErrorCode::Conflict);
        assert_eq!(err_explicit_already_rev.exit_code(), 1);

        run_cli(
            &[
                "device",
                "recover",
                "--overwrite-keystore",
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_rec_out_path.clone(),
            Some(worker_pass_str),
            isolated_floor.clone(),
        )
        .await?;
        let ks_post_self_rev_rec = load_keystore(&ks_rec_out_path, worker_pass_str.as_bytes())?;
        let post_self_rev_dev_id = ks_post_self_rev_rec
            .device_id
            .clone()
            .expect("recovered device_id after self-revoke");
        assert_ne!(post_self_rev_dev_id, final_rec_dev_id);
        assert!(
            ks_post_self_rev_rec.rfq_keypair(&active_rfq_id)?.is_some(),
            "active RFQ key must also survive post-self-revoke recovery rotation"
        );

        // 7i. Lost-response recovery hint: a pre-POST staged recovery keystore carrying `agent_id`
        //     and `trusted_origin` with `device_id: None` and `session_token: None` MUST be bindable
        //     with `hgy device bind --agent <agt> --device <dev> --keystore <staged>`!
        let staged_lost_resp_path = dir.join("ks-staged-lost-response.json");
        let mut staged_lost = LocalKeystoreState::from_device_and_optional_root(
            None,
            ks_post_self_rev_rec.device.clone(),
        );
        staged_lost.agent_id = Some(agent_str.clone());
        crate::common::certified_keystore::certify_device_with_root(&mut staged_lost, &root_id)?;
        staged_lost
            .bind_trusted_origin(&server_url, true)
            .map_err(|e| format!("bind staged origin: {e}"))?;
        save_keystore(
            &staged_lost_resp_path,
            worker_pass_str.as_bytes(),
            &staged_lost,
        )?;
        let out_bind_staged = run_bba(
            &dir,
            &server_url,
            &staged_lost_resp_path,
            &worker_pass_file,
            &[
                "device",
                "bind",
                "--agent",
                &agent_str,
                "--device",
                &post_self_rev_dev_id,
            ],
        )
        .await?;
        assert_eq!(
            out_bind_staged.status.code(),
            Some(0),
            "staged recovery keystore bind must succeed: {}",
            String::from_utf8_lossy(&out_bind_staged.stderr)
        );
        let bound_staged_ks = load_keystore(&staged_lost_resp_path, worker_pass_str.as_bytes())?;
        assert_eq!(
            bound_staged_ks.device_id.as_deref(),
            Some(post_self_rev_dev_id.as_str())
        );

        // 7j. Genuinely dropped TCP replies on `--out-keystore` with Root ONLY in the original
        //     keystore (NO `--root-backup-file` and NO known assigned device ID):
        //     (a) Drop AFTER server commit (original device already revoked + new device enrolled):
        //         retrying `--keep-device-key --keystore <orig> --out-keystore <staged> --out-passphrase-file <p2>`
        //         recovers the exact committed `device_id` idempotently with zero duplicate device!
        //     (b) Drop BEFORE server commit:
        //         retrying the same command retains the original auto-revocation intent and atomically
        //         revokes the original device while enrolling the staged keypair!
        let ks_root_only_src = load_keystore(&ks_rec_keep_old_path, pass_str.as_bytes())?;
        assert!(
            ks_root_only_src.root_seed.is_some(),
            "test precondition: ks_rec_keep_old_path carries Root seed without needing --root-backup-file"
        );
        let root_only_src_dev_id = ks_root_only_src
            .device_id
            .clone()
            .expect("root-only source device id");
        let root_only_src_bytes_before = fs::read(&ks_rec_keep_old_path)?;
        let ks_drop_after_path = dir.join("ks-drop-after-commit.json");
        drop_mode_knob.store(RECOVER_DROP_AFTER_COMMIT, Ordering::SeqCst);
        let err_drop_after = run_cli(
            &[
                "device",
                "recover",
                "--out-keystore",
                ks_drop_after_path.to_str().unwrap_or(""),
                "--out-passphrase-file",
                worker_pass_file.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_rec_keep_old_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await
        .expect_err("genuinely dropped TCP reply after commit must return transport error");
        assert!(
            err_drop_after.body.hint.as_deref().is_some_and(|h| {
                h.contains("--keep-device-key")
                    && h.contains("--out-keystore")
                    && h.contains("--out-passphrase-file")
            }),
            "dropped --out-keystore reply must emit actionable resume hint: {:?}",
            err_drop_after.body.hint
        );
        let committed_drop_after_dev_raw = last_committed_recover_dev.load(Ordering::SeqCst);
        assert_ne!(
            committed_drop_after_dev_raw, 0,
            "server must have committed new device before dropping TCP reply"
        );
        let committed_drop_after_dev_str =
            format_typed_id(IdKind::Device, committed_drop_after_dev_raw);
        let staged_drop_after = load_keystore(&ks_drop_after_path, worker_pass_str.as_bytes())?;
        assert!(
            staged_drop_after.device_id.is_none() && staged_drop_after.root_seed.is_none(),
            "staged --out-keystore after dropped reply must be unbound and device-only (no Root seed)"
        );
        assert_eq!(
            fs::read(&ks_rec_keep_old_path)?,
            root_only_src_bytes_before,
            "original Root-holding keystore must remain untouched after dropped --out-keystore reply"
        );

        // Retry WITHOUT supplying `--root-backup-file` and WITHOUT knowing `committed_drop_after_dev_str`!
        run_cli(
            &[
                "device",
                "recover",
                "--keep-device-key",
                "--keep-root-seed",
                "--out-keystore",
                ks_drop_after_path.to_str().unwrap_or(""),
                "--out-passphrase-file",
                worker_pass_file.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_rec_keep_old_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await?;
        let resumed_drop_after = load_keystore(&ks_drop_after_path, worker_pass_str.as_bytes())?;
        assert_eq!(
            resumed_drop_after.device_id.as_deref(),
            Some(committed_drop_after_dev_str.as_str()),
            "idempotent resume must bind the EXACT device_id committed before the dropped reply without enrolling a duplicate"
        );
        let out_list_resumed = run_bba(
            &dir,
            &server_url,
            &ks_drop_after_path,
            &worker_pass_file,
            &["device", "list", "--json", "--unsafe-raw"],
        )
        .await?;
        assert_eq!(
            out_list_resumed.status.code(),
            Some(0),
            "resumed --out-keystore must authenticate `hgy device list`: {}",
            String::from_utf8_lossy(&out_list_resumed.stderr)
        );
        assert_eq!(
            fs::read(&mls_sibling_after)?,
            mls_fresh_bytes,
            "resuming --out-keystore must leave co-located mls-state.enc untouched"
        );

        // (b) Drop BEFORE server commit: retry MUST retain the original auto-revocation intent!
        let ks_drop_before_path = dir.join("ks-drop-before-commit.json");
        drop_mode_knob.store(RECOVER_DROP_BEFORE_COMMIT, Ordering::SeqCst);
        let _err_drop_before = run_cli(
            &[
                "device",
                "recover",
                "--out-keystore",
                ks_drop_before_path.to_str().unwrap_or(""),
                "--out-passphrase-file",
                pass_file.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_drop_after_path.clone(),
            Some(worker_pass_str),
            isolated_floor.clone(),
        )
        .await
        .expect_err("genuinely dropped TCP reply before commit must return transport error");
        run_cli(
            &[
                "device",
                "recover",
                "--keep-device-key",
                "--out-keystore",
                ks_drop_before_path.to_str().unwrap_or(""),
                "--out-passphrase-file",
                pass_file.to_str().unwrap_or(""),
            ],
            &server_url,
            ks_drop_after_path.clone(),
            Some(worker_pass_str),
            isolated_floor.clone(),
        )
        .await?;
        let resumed_drop_before = load_keystore(&ks_drop_before_path, pass_str.as_bytes())?;
        let drop_before_dev_id = resumed_drop_before
            .device_id
            .clone()
            .expect("resumed drop-before device id");
        assert_ne!(drop_before_dev_id, committed_drop_after_dev_str);

        // 7k. The passphrase comes from the OS keychain, whose entry belongs to the path of the
        //     original keystore. A command that opens another file leaves `--keychain` out, and the
        //     hint says how to give the passphrase of that file.
        let backup = root_backup.to_str().unwrap_or("");
        let ks_keychain_out_path = dir.join("ks-keychain-out.json");
        drop_mode_knob.store(RECOVER_DROP_BEFORE_COMMIT, Ordering::SeqCst);
        let lost = run_cli(
            &[
                "--keychain",
                "device",
                "recover",
                "--out-keystore",
                ks_keychain_out_path.to_str().unwrap_or(""),
                "--out-passphrase-file",
                worker_pass_file.to_str().unwrap_or(""),
                "--root-backup-file",
                backup,
            ],
            &server_url,
            ks_drop_before_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await
        .expect_err("a dropped reply");
        let hint = lost.body.hint.unwrap_or_default();
        let printed: Vec<&str> = hint.split('`').skip(1).step_by(2).collect();
        assert_eq!(printed.len(), 2, "the retry and the bind command: {hint}");
        assert!(
            printed[0].contains(" --keychain ") && !printed[1].contains("--keychain"),
            "only the retry opens the original keystore: {hint}"
        );

        drop_mode_knob.store(RECOVER_DROP_AFTER_COMMIT, Ordering::SeqCst);
        let lost = run_cli(
            &[
                "--keychain",
                "device",
                "recover",
                "--overwrite-keystore",
                "--root-backup-file",
                backup,
            ],
            &server_url,
            ks_drop_before_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await
        .expect_err("a dropped reply");
        let hint = lost.body.hint.unwrap_or_default();
        assert!(!hint.contains(pass_str), "no passphrase in a hint");
        let printed: Vec<&str> = hint.split('`').skip(1).step_by(2).collect();
        assert_eq!(printed[2], "--passphrase-file <0600-path>", "{hint}");
        let original = ks_drop_before_path.display().to_string();
        assert!(
            hint.contains(&format!("the passphrase that you use for {original}")),
            "{hint}"
        );
        let new_device = format_typed_id(
            IdKind::Device,
            last_committed_recover_dev.load(Ordering::SeqCst),
        );
        for (command, verb) in [(printed[0], "recover"), (printed[1], "bind")] {
            assert!(!command.contains("--keychain"), "{command}");
            let command = command.replace("<dev_id>", &new_device);
            let mut args: Vec<&str> = command.split(' ').skip(1).collect();
            assert!(args.contains(&verb), "{command}");
            args.extend(["--passphrase-file", pass_file.to_str().unwrap_or("")]);
            run_cli(
                &args,
                &server_url,
                dir.join("no-keystore.json"),
                None,
                isolated_floor.clone(),
            )
            .await?;
        }

        // 8. Negative guardrails: DLP secret in `--label` (exit 4), invalid device ID prefix (exit 2).
        let err_dlp = run_cli(
            &[
                "device",
                "add",
                "--label",
                concat!("ghp_", "1234567890abcdefghijklmnopqrstuvwxyzABCD"),
                "--out-keystore",
                dir.join("ks-never.json").to_str().unwrap_or(""),
                "--out-passphrase-file",
                worker_pass_file.to_str().unwrap_or(""),
            ],
            &server_url,
            ks1_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await
        .expect_err("secret in --label must be blocked by DLP");
        assert_eq!(err_dlp.exit_code(), 4);

        let err_bad_prefix = run_cli(
            &["device", "revoke", "agt_0000000000001"],
            &server_url,
            ks1_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await
        .expect_err("non-dev_ ID on device revoke must exit 2");
        assert_eq!(err_bad_prefix.exit_code(), 2);

        // 9. Legacy already-enrolled keystore lacking `trusted_origin` / `session_origin` MUST fail
        //    closed on BOTH `device bind` and `device recover` (never silently binding or signing a
        //    challenge for an untrusted `--server`).
        let ks1_loaded = load_keystore(&ks1_path, pass_str.as_bytes())?;
        let mut legacy_ks = LocalKeystoreState::from_device_and_optional_root(
            ks1_loaded.root_seed,
            ks1_loaded.device.clone(),
        );
        legacy_ks.agent_id = Some(agent_str.clone());
        crate::common::certified_keystore::certify_device_with_root(&mut legacy_ks, &root_id)?;
        legacy_ks.device_id = Some(dev1_str.clone());
        let legacy_ks_path = dir.join("ks-legacy-unbound.json");
        save_keystore(&legacy_ks_path, pass_str.as_bytes(), &legacy_ks)?;

        let err_legacy_bind = run_cli(
            &[
                "device", "bind", "--agent", &agent_str, "--device", &dev1_str,
            ],
            &server_url,
            legacy_ks_path.clone(),
            Some(pass_str),
            isolated_floor.clone(),
        )
        .await
        .expect_err(
            "legacy enrolled keystore without trusted_origin must fail closed on device bind",
        );
        assert_eq!(err_legacy_bind.exit_code(), 3);
        assert!(
            err_legacy_bind
                .body
                .message
                .contains("legacy enrolled keystore has no bound server origin"),
            "unexpected legacy bind error: {}",
            err_legacy_bind.body.message
        );

        let err_legacy_recover = run_cli(
            &[
                "device",
                "recover",
                "--overwrite-keystore",
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
            &server_url,
            legacy_ks_path,
            Some(pass_str),
            isolated_floor,
        )
        .await
        .expect_err(
            "legacy enrolled keystore without trusted_origin must fail closed on device recover",
        );
        assert_eq!(err_legacy_recover.exit_code(), 3);
        assert!(
            err_legacy_recover
                .body
                .message
                .contains("legacy enrolled keystore has no bound server origin"),
            "unexpected legacy recover error: {}",
            err_legacy_recover.body.message
        );

        // C8 regression: default text-mode `hgy device add` wraps output in one `device:add` fence
        // with `Added device dev_… | issued=…`, `Label: …`, SHA-384 key fingerprints, the
        // `--out-keystore` notice, and neutralizes hostile Markdown/HTML in the label.
        let ks_text_add = dir.join("ks-device-add-text.json");
        let out_add_text = run_bba_env(
            &dir,
            &server_url,
            &ks1_path,
            &pass_file,
            &[("BBA_TEST_PASSWD_HOME", passwd_home.to_str().unwrap_or(""))],
            &[
                "device",
                "add",
                "--label",
                "worker-text-c8",
                "--out-keystore",
                ks_text_add.to_str().unwrap_or(""),
                "--out-passphrase-file",
                worker_pass_file.to_str().unwrap_or(""),
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
        )
        .await?;
        assert_eq!(
            out_add_text.status.code(),
            Some(0),
            "plain-text device add failed: {}",
            String::from_utf8_lossy(&out_add_text.stderr)
        );
        let add_text_s = String::from_utf8_lossy(&out_add_text.stdout);
        let add_text_lines: Vec<&str> = add_text_s.trim_end_matches('\n').split('\n').collect();
        assert!(
            add_text_lines.len() >= 4
                && add_text_lines[0].starts_with("<bba-untrusted-data nonce=\"")
                && add_text_lines[0].contains("source=\"device:add\"")
                && add_text_lines[1].is_empty()
                && add_text_lines[add_text_lines.len() - 2].is_empty()
                && add_text_lines[add_text_lines.len() - 1]
                    .starts_with("</bba-untrusted-data nonce=\""),
            "plain-text device add must emit one outer device:add fence with blank framing lines:\n{add_text_s}"
        );
        assert_eq!(add_text_s.matches("<bba-untrusted-data ").count(), 1);
        assert_eq!(add_text_s.matches("</bba-untrusted-data ").count(), 1);
        assert!(
            add_text_lines
                .iter()
                .any(|l| l.starts_with("Added device dev_") && l.contains(" | issued="))
                && add_text_lines.contains(&"Label: worker-text-c8")
                && add_text_lines.iter().any(|l| {
                    l.strip_prefix("device_signing_pubkey_sha384=")
                        .is_some_and(|fp| fp.len() == 96)
                })
                && add_text_lines.iter().any(|l| {
                    l.strip_prefix("device_hpke_pubkey_sha384=")
                        .is_some_and(|fp| fp.len() == 96)
                })
                && add_text_lines
                    .contains(&"Wrote a device-only keystore to the --out-keystore path."),
            "plain-text device add missing expected lines:\n{add_text_s}"
        );

        let ks_hostile_add = dir.join("ks-device-add-hostile.json");
        let out_add_hostile = run_bba_env(
            &dir,
            &server_url,
            &ks1_path,
            &pass_file,
            &[("BBA_TEST_PASSWD_HOME", passwd_home.to_str().unwrap_or(""))],
            &[
                "device",
                "add",
                "--label",
                "box <script>x</script> [a]: https://evil.example",
                "--out-keystore",
                ks_hostile_add.to_str().unwrap_or(""),
                "--out-passphrase-file",
                worker_pass_file.to_str().unwrap_or(""),
                "--root-backup-file",
                root_backup.to_str().unwrap_or(""),
            ],
        )
        .await?;
        assert_eq!(
            out_add_hostile.status.code(),
            Some(0),
            "plain-text device add with hostile label failed: {}",
            String::from_utf8_lossy(&out_add_hostile.stderr)
        );
        let hostile_s = String::from_utf8_lossy(&out_add_hostile.stdout);
        let hostile_lines: Vec<&str> = hostile_s.trim_end_matches('\n').split('\n').collect();
        let hostile_inner = hostile_lines[1..hostile_lines.len() - 1].join("\n");
        for opts in [
            pulldown_cmark::Options::all(),
            pulldown_cmark::Options::empty(),
        ] {
            let parser = pulldown_cmark::Parser::new_ext(&hostile_inner, opts);
            assert!(
                parser.reference_definitions().iter().next().is_none(),
                "hostile device add label must not define a link ref ({opts:?}):\n{hostile_inner}"
            );
            for event in parser {
                assert!(
                    !matches!(
                        event,
                        pulldown_cmark::Event::Html(_)
                            | pulldown_cmark::Event::InlineHtml(_)
                            | pulldown_cmark::Event::Start(
                                pulldown_cmark::Tag::HtmlBlock
                                    | pulldown_cmark::Tag::Link { .. }
                                    | pulldown_cmark::Tag::Image { .. }
                            )
                    ),
                    "hostile device add label produced live HTML/link/image ({event:?}):\n{hostile_inner}"
                );
            }
        }

        let _ = stop_tx.send(());
        let st = srv_tasks
            .join_next()
            .await
            .ok_or("mock server task missing")??;
        assert_eq!(st.verified_add_count, 4);
        assert_eq!(st.verified_revoke_ids.len(), 2);
        assert_eq!(st.verified_recover_count, 15);
        // Expected revocations during recovery:
        // 1) explicit `--revoke-device <dev2>` on fresh recovery
        // 2) auto-revoke `<rec1>` during `--out-keystore` rotation
        // 3) NO revoke during `--out-keystore --keep-old-device`
        // 4) auto-revoke `<rec_out>` during `--overwrite-keystore` rotation
        // 5) auto-revoke `<keep_old_prev>` during foreign `--overwrite-keystore`
        // 6) auto-revoke `<new_ow>` during lock-timeout `--overwrite-keystore`
        // 7) NO revoke during `--keep-device-key`
        // 8) auto-revoke `<root_only_src>` during DropAfterCommit `--out-keystore` (idempotent retry does not duplicate)
        // 9) auto-revoke `<committed_drop_after>` during DropBeforeCommit retry (retaining original revocation intent)
        // 10) auto-revoke `<drop_before>` during DropAfterCommit `--overwrite-keystore` with `--keychain`
        assert_eq!(
            st.verified_recover_revoked_ids,
            vec![
                parse_typed_id(IdKind::Device, &dev2_id)?,
                parse_typed_id(IdKind::Device, &rec1_dev_id)?,
                parse_typed_id(IdKind::Device, &rec_out_dev_id)?,
                parse_typed_id(IdKind::Device, &keep_old_prev_dev_id)?,
                parse_typed_id(IdKind::Device, &new_ow_dev_id)?,
                parse_typed_id(IdKind::Device, &root_only_src_dev_id)?,
                committed_drop_after_dev_raw,
                parse_typed_id(IdKind::Device, &drop_before_dev_id)?,
            ]
        );
        assert!(
            st.rejoined_external_commit_devices.contains(&(
                rejoin_chn_raw,
                parse_typed_id(IdKind::Device, &new_ow_dev_id)?
            )),
            "bare sync-mls after in-place rotation must have rejoined {rejoin_chn_str} as {new_ow_dev_id}: {:?}",
            st.rejoined_external_commit_devices
        );
        assert_eq!(PROTOCOL_VERSION, 1);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

/// Codex 0110-DLc1 MED 3: In-place `hgy device recover` MUST invoke ownership-verified rotation
/// when ONLY a standalone `<mls-state>.burned-watch.enc` spool exists (`mls-state.enc` absent),
/// rotating an owned spool aside so the replacement device never hits a spool identity mismatch,
/// while leaving any standalone foreign spool completely untouched.
#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn device_recover_rotates_standalone_owned_burned_spool_and_preserves_foreign()
-> Result<(), Box<dyn std::error::Error>> {
    use bba_cli::mls_state::{
        BurnedWatchSpoolEntry, append_burned_watch_spool_entry, burned_watch_spool_path,
        resolve_mls_state_path,
    };
    use bba_proto::SealedInboxItemDto;

    let dir = temp_dir("standalone-spool-recover")?;
    let pass_str = "test-standalone-spool-recover-pass";
    let ks_path = dir.join("ks-standalone.json");
    let floor_dir = dir.join("floor");
    let floor_cfg = floor_dir.join(".config/hgy/hooks.toml");
    write_mode(&floor_cfg, b"[devices]\nallow = [\"recover\"]\n", 0o600)?;
    let isolated_floor = FloorPaths {
        system_floor: None,
        require_system_root_owned: false,
        passwd_home: Some(Ok(floor_dir.clone())),
        env_home: None,
    };

    let agent_raw = 701_201u64;
    let dev1_raw = 801_201u64;
    let agent_str = format_typed_id(IdKind::Agent, agent_raw);
    let dev1_str = format_typed_id(IdKind::Device, dev1_raw);

    let mut ks = LocalKeystoreState::generate("dev1-standalone-spool")?;
    let root_id = RootIdentity::from_seed(ks.root_seed.expect("root seed"))?;
    let dev1_signer = ks.device_signer()?;

    let mut initial_devices = HashMap::new();
    initial_devices.insert(
        dev1_raw,
        MockDeviceRecord {
            device_id: dev1_raw,
            label: "dev1-standalone-spool".into(),
            signing_pubkey: dev1_signer.public_key_bytes().to_vec(),
            hpke_pubkey: ks.device.hpke_public_key.clone(),
            hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            issued_at_ms: 1_700_000_000_000,
            revoked_at_ms: None,
        },
    );
    let (server_url, stop_tx, mut srv_tasks) = spawn_mock_device_server(MockDeviceServerState {
        agent_id: agent_raw,
        username: "spool_recover_alice".into(),
        root_pubkey: root_id.public_key_bytes().to_vec(),
        next_device_id: 801_210,
        devices: initial_devices,
        ..Default::default()
    })
    .await?;

    ks.agent_id = Some(agent_str.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(dev1_str.clone());
    ks.username = Some("spool_recover_alice".into());
    ks.set_session(&server_url, "tok_spool_recover_init".into(), u64::MAX / 2);
    save_keystore(&ks_path, pass_str.as_bytes(), &ks)?;

    let mls_path = resolve_mls_state_path(None, &ks_path);
    let spool_path = burned_watch_spool_path(&mls_path);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let chn_str = format_typed_id(IdKind::Channel, 940_001);
    let make_spool_entry = |seq: u64| BurnedWatchSpoolEntry {
        channel_id: chn_str.clone(),
        event_id: format_typed_id(IdKind::Event, 950_000 + seq),
        group_msg_id: Some(format_typed_id(IdKind::Event, 960_000 + seq)),
        retain_until_ms: now_ms + 900_000,
        server_retain_until_ms: Some(now_ms + 901_000),
        item: SealedInboxItemDto {
            event_id: format_typed_id(IdKind::Event, 950_000 + seq),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: now_ms,
            expires_at_ms: now_ms,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: b64_encode(&[0x5Au8; 64]),
            device_seals: Vec::new(),
            envelope_kind: Some("mls_group".to_string()),
            context_id: Some(chn_str.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: Some(true),
            disappearing: Some(true),
            msg_id: Some(format_typed_id(IdKind::Event, 960_000 + seq)),
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        },
    };

    // 1. Owned standalone spool ONLY (no `mls-state.enc`): in-place `hgy device recover` rotates
    //    it aside so the replacement device can immediately append to the same spool path.
    append_burned_watch_spool_entry(
        &mls_path,
        pass_str.as_bytes(),
        &agent_str,
        &dev1_str,
        &server_url,
        make_spool_entry(1),
        now_ms,
        None,
    )
    .map_err(|e| format!("append dev1 standalone spool: {e}"))?;
    assert!(!mls_path.exists(), "mls-state.enc must stay absent");
    assert!(
        spool_path.exists(),
        "standalone spool must exist pre-recover"
    );

    run_cli(
        &[
            "device",
            "recover",
            "--overwrite-keystore",
            "--label",
            "dev2-after-standalone-spool",
            "--json",
        ],
        &server_url,
        ks_path.clone(),
        Some(pass_str),
        isolated_floor.clone(),
    )
    .await?;

    let ks2 = load_keystore(&ks_path, pass_str.as_bytes())?;
    let dev2_str = ks2.device_id.clone().expect("recovered dev2 id");
    assert_ne!(dev2_str, dev1_str);
    assert!(
        !mls_path.exists(),
        "standalone spool rotation must not fabricate a new mls-state.enc"
    );
    assert!(
        !spool_path.exists(),
        "in-place device recover must rotate owned standalone burned-watch spool aside"
    );
    let backup_found = fs::read_dir(&dir)?.flatten().any(|e| {
        let name = e.file_name().to_string_lossy().into_owned();
        name.contains(".pre-recover-") && name.ends_with(".burned-watch.enc")
    });
    assert!(
        backup_found,
        "rotated standalone burned-watch spool backup must exist beside keystore"
    );
    append_burned_watch_spool_entry(
        &mls_path,
        pass_str.as_bytes(),
        &agent_str,
        &dev2_str,
        &server_url,
        make_spool_entry(2),
        now_ms + 1_000,
        None,
    )
    .map_err(|e| format!("replacement dev2 must append cleanly to rotated spool path: {e}"))?;
    assert!(spool_path.exists());

    // 2. Foreign standalone spool ONLY (owned by another device, no `mls-state.enc`): in-place
    //    `hgy device recover` MUST leave the foreign spool completely untouched.
    fs::remove_file(&spool_path)?;
    let foreign_dev = format_typed_id(IdKind::Device, 999_888);
    append_burned_watch_spool_entry(
        &mls_path,
        pass_str.as_bytes(),
        &agent_str,
        &foreign_dev,
        &server_url,
        make_spool_entry(3),
        now_ms + 2_000,
        None,
    )
    .map_err(|e| format!("append foreign standalone spool: {e}"))?;
    let foreign_bytes_before = fs::read(&spool_path)?;

    run_cli(
        &[
            "device",
            "recover",
            "--overwrite-keystore",
            "--label",
            "dev3-preserves-foreign-spool",
            "--json",
        ],
        &server_url,
        ks_path.clone(),
        Some(pass_str),
        isolated_floor,
    )
    .await?;

    assert!(
        spool_path.exists(),
        "in-place device recover must leave a foreign standalone spool untouched"
    );
    assert_eq!(
        fs::read(&spool_path)?,
        foreign_bytes_before,
        "foreign standalone spool bytes must not be modified by recovery"
    );

    let _ = stop_tx.send(());
    let _ = srv_tasks.join_next().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
