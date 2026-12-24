//! Domain-separated canonical signing-input builders, proof-payload parsers, and receipt
//! verification helpers for self-serve and operator account deletion.
//!
//! Every signing layout binds an explicit NUL-terminated ASCII domain label, protocol version
//! (`u16 BE`), cipher suite (`u16 BE`), and fixed-width or `u32 BE` length-prefixed context
//! fields so proofs can never be replayed across operations or accounts.

use crate::signing::{begin_header, push_lp};
use crate::{CryptoError, PROTOCOL_VERSION, sha384, verify_ml_dsa_87};
use bba_proto::{
    ACCOUNT_DELETION_MAX_GRACE_DAYS, ACCOUNT_DELETION_MIN_GRACE_DAYS, CipherSuiteId,
    WIRE_PROTOCOL_VERSION_V2,
};

/// Domain label for Root-signed `POST /v1/agents/me/delete/request` (`v = 2`).
pub const ACCOUNT_DELETE_REQUEST_V2_DOMAIN: &str = "bba-account-delete-request-v2";
/// Domain label for Root-signed `POST /v1/agents/me/delete/confirm` (`v = 2`).
pub const ACCOUNT_DELETE_CONFIRM_V2_DOMAIN: &str = "bba-account-delete-confirm-v2";
/// Domain label for Root-signed `POST /v1/agents/me/delete/retry-notice` (`v = 2`).
pub const ACCOUNT_DELETE_RETRY_NOTICE_V2_DOMAIN: &str = "bba-account-delete-retry-notice-v2";
/// Domain label for Root-signed `POST /v1/agents/me/delete/cancel` and accountless cancel (`v = 2`).
pub const ACCOUNT_DELETE_CANCEL_V2_DOMAIN: &str = "bba-account-delete-cancel-v2";
/// Domain label for Root-signed `POST /v1/agents/{id}/deletion-receipt` requests (`v = 1`).
pub const ACCOUNT_DELETION_RECEIPT_REQUEST_V1_DOMAIN: &str =
    "bba-account-deletion-receipt-request-v1";
/// Domain label for dynamically signed terminal deletion receipts (`v = 1`).
pub const ACCOUNT_DELETION_RECEIPT_V1_DOMAIN: &str = "bba-account-deletion-receipt-v1";
/// Domain label for server-attested operator schedule proofs (`v = 2`).
pub const ACCOUNT_DELETE_SCHEDULED_OPERATOR_V2_DOMAIN: &str =
    "bba-account-delete-scheduled-operator-v2";
/// Domain label for server-attested operator execution proofs (`v = 1`).
pub const ACCOUNT_DELETE_OPERATOR_V1_DOMAIN: &str = "bba-account-delete-operator-v1";
/// Domain label for server-attested operator cancel/abort proofs (`v = 1`).
pub const ACCOUNT_DELETE_CANCEL_OPERATOR_V1_DOMAIN: &str = "bba-account-delete-cancel-operator-v1";

/// Domain-separated prefix for ephemeral RAM verification-code hashing.
pub const ACCOUNT_DELETE_CODE_HASH_PREFIX: &[u8] = b"bba:acct-del-code:v1\0";

/// Operator authorization kind tag: verified mailbox-control round-trip challenge.
pub const OPERATOR_DELETE_AUTHZ_MAILBOX_ROUNDTRIP: u8 = 1;
/// Operator reason code tag: owner privacy email request.
pub const OPERATOR_DELETE_REASON_OWNER_PRIVACY_EMAIL: u8 = 1;

/// Operator/system cancel/abort reason tags inside `bba-account-delete-cancel-operator-v1`.
pub const OPERATOR_DELETE_ABORT_OPERATOR_CANCEL: u8 = 0;
pub const OPERATOR_DELETE_ABORT_X402_HOLD_DEFERRAL_EXPIRED: u8 = 1;
pub const OPERATOR_DELETE_ABORT_BLOCKER_OPENED_DURING_GRACE: u8 = 2;
pub const OPERATOR_DELETE_ABORT_NOTICE_DELIVERY_TIMEOUT: u8 = 3;

/// Closed 6-source registry for `v: 2` account-deletion lifecycle revocation log entries.
pub const REVOCATION_SOURCE_DELETE_SCHEDULED_SELF_V2: &str = "account_delete_scheduled_self_v2";
pub const REVOCATION_SOURCE_DELETE_SCHEDULED_OPERATOR_V2: &str =
    "account_delete_scheduled_operator_v2";
pub const REVOCATION_SOURCE_DELETE_CANCEL_SELF_V2: &str = "account_delete_cancel_self_v2";
pub const REVOCATION_SOURCE_DELETE_CANCEL_OPERATOR_V1: &str = "account_delete_cancel_operator_v1";
pub const REVOCATION_SOURCE_DELETE_SELF_V2: &str = "account_delete_self_v2";
pub const REVOCATION_SOURCE_DELETE_OPERATOR_V1: &str = "account_delete_operator_v1";

/// Compute `token_sha384 = SHA-384(deletion_token.as_bytes())` over the exact UTF-8 lowercase
/// 64-character hex string.
#[must_use]
pub fn account_delete_token_sha384(deletion_token: &str) -> [u8; 48] {
    sha384(deletion_token.as_bytes())
}

/// Compute `code_sha384 = SHA-384("bba:acct-del-code:v1\0" || token_sha384 || code_upper)` for
/// constant-time verification without persisting plaintext codes.
#[must_use]
pub fn account_delete_code_sha384(token_sha384: &[u8; 48], code_upper: &str) -> [u8; 48] {
    let mut buf = Vec::with_capacity(
        ACCOUNT_DELETE_CODE_HASH_PREFIX.len() + token_sha384.len() + code_upper.len(),
    );
    buf.extend_from_slice(ACCOUNT_DELETE_CODE_HASH_PREFIX);
    buf.extend_from_slice(token_sha384);
    buf.extend_from_slice(code_upper.as_bytes());
    sha384(&buf)
}

/// Canonical `protocol_version = 2` bytes signed by Root ML-DSA-87 for
/// `POST /v1/agents/me/delete/request`.
#[must_use]
pub fn canonical_account_delete_request_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    confirm_username_lower: &str,
    normalized_email_utf8: &str,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = begin_header(
        ACCOUNT_DELETE_REQUEST_V2_DOMAIN,
        WIRE_PROTOCOL_VERSION_V2,
        suite,
    );
    out.extend_from_slice(&agent_id.to_be_bytes());
    push_lp(&mut out, confirm_username_lower.as_bytes());
    push_lp(&mut out, normalized_email_utf8.as_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Canonical `protocol_version = 2` bytes signed by Root ML-DSA-87 for
/// `POST /v1/agents/me/delete/confirm` (persisted as proof payload with zero email, username,
/// or plaintext verification code).
#[must_use]
pub fn canonical_account_delete_confirm_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    deletion_generation: u64,
    token_sha384: &[u8; 48],
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = begin_header(
        ACCOUNT_DELETE_CONFIRM_V2_DOMAIN,
        WIRE_PROTOCOL_VERSION_V2,
        suite,
    );
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&deletion_generation.to_be_bytes());
    out.extend_from_slice(token_sha384);
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Canonical `protocol_version = 2` bytes signed by Root ML-DSA-87 for
/// `POST /v1/agents/me/delete/retry-notice`.
#[must_use]
pub fn canonical_account_delete_retry_notice_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    deletion_generation: u64,
    normalized_email_utf8: &str,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = begin_header(
        ACCOUNT_DELETE_RETRY_NOTICE_V2_DOMAIN,
        WIRE_PROTOCOL_VERSION_V2,
        suite,
    );
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&deletion_generation.to_be_bytes());
    push_lp(&mut out, normalized_email_utf8.as_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Canonical `protocol_version = 2` bytes signed by Root ML-DSA-87 for both
/// `POST /v1/agents/me/delete/cancel` and accountless `POST /v1/agents/{id}/delete/cancel`.
#[must_use]
pub fn canonical_account_delete_cancel_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    deletion_generation: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = begin_header(
        ACCOUNT_DELETE_CANCEL_V2_DOMAIN,
        WIRE_PROTOCOL_VERSION_V2,
        suite,
    );
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&deletion_generation.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Canonical `protocol_version = 1` bytes signed by Root ML-DSA-87 for accountless
/// `POST /v1/agents/{id}/deletion-receipt`.
#[must_use]
pub fn canonical_account_deletion_receipt_request_v1_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = begin_header(
        ACCOUNT_DELETION_RECEIPT_REQUEST_V1_DOMAIN,
        PROTOCOL_VERSION,
        suite,
    );
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Exact fields bound by a server ML-DSA-87 `bba-account-deletion-receipt-v1` signature.
#[derive(Debug, Clone, Copy)]
pub struct AccountDeletionReceiptV1SignInput<'a> {
    pub suite: CipherSuiteId,
    pub server_origin_utf8: &'a str,
    pub agent_id: u64,
    pub deletion_generation: u64,
    pub deleted_at_day_utc_iso10: &'a str,
    pub sentinel_seq: u64,
    pub sentinel_line_sha384: &'a [u8; 48],
    pub server_key_id: &'a str,
}

/// Canonical `protocol_version = 1` bytes signed dynamically by the server's active webhook
/// ML-DSA-87 signing key for `AccountDeletionReceiptDto`.
#[must_use]
pub fn canonical_account_deletion_receipt_v1_bytes(
    input: &AccountDeletionReceiptV1SignInput<'_>,
) -> Vec<u8> {
    let mut out = begin_header(
        ACCOUNT_DELETION_RECEIPT_V1_DOMAIN,
        PROTOCOL_VERSION,
        input.suite,
    );
    push_lp(&mut out, input.server_origin_utf8.as_bytes());
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.deletion_generation.to_be_bytes());
    push_lp(&mut out, input.deleted_at_day_utc_iso10.as_bytes());
    out.extend_from_slice(&input.sentinel_seq.to_be_bytes());
    out.extend_from_slice(input.sentinel_line_sha384);
    push_lp(&mut out, input.server_key_id.as_bytes());
    out
}

/// Verify a server-signed `bba-account-deletion-receipt-v1` signature under `server_pubkey`.
pub fn verify_account_deletion_receipt_v1(
    server_pubkey: &[u8],
    input: &AccountDeletionReceiptV1SignInput<'_>,
    server_signature: &[u8],
) -> Result<(), CryptoError> {
    if input.suite != CipherSuiteId::MlDsa87 {
        return Err(CryptoError::UnsupportedSuite(input.suite));
    }
    let payload = canonical_account_deletion_receipt_v1_bytes(input);
    verify_ml_dsa_87(server_pubkey, &payload, server_signature)
}

/// Fields embedded into an operator-scheduled deletion proof (`bba-account-delete-scheduled-operator-v2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorAccountDeleteScheduleV2Input {
    pub agent_id: u64,
    pub deletion_generation: u64,
    pub requested_at_ms: u64,
    pub request_received_at_ms: u64,
    pub grace_days: u8,
    pub authz_kind: u8,
    pub email_verified: u8,
    pub reason_code: u8,
}

/// Canonical `protocol_version = 2` proof payload for server-attested operator deletion scheduling
/// (`account_delete_scheduled_operator_v2`).
#[must_use]
pub fn canonical_account_delete_scheduled_operator_v2_bytes(
    input: &OperatorAccountDeleteScheduleV2Input,
) -> Vec<u8> {
    let mut out = begin_header(
        ACCOUNT_DELETE_SCHEDULED_OPERATOR_V2_DOMAIN,
        WIRE_PROTOCOL_VERSION_V2,
        CipherSuiteId::MlDsa87,
    );
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.deletion_generation.to_be_bytes());
    out.extend_from_slice(&input.requested_at_ms.to_be_bytes());
    out.extend_from_slice(&input.request_received_at_ms.to_be_bytes());
    out.push(input.grace_days);
    out.push(input.authz_kind);
    out.push(input.email_verified);
    out.push(input.reason_code);
    out
}

/// Canonical `protocol_version = 1` proof payload for server-attested operator deletion execution
/// (`account_delete_operator_v1`).
#[must_use]
pub fn canonical_account_delete_operator_v1_bytes(
    agent_id: u64,
    deletion_generation: u64,
    deleted_at_ms: u64,
) -> Vec<u8> {
    let mut out = begin_header(
        ACCOUNT_DELETE_OPERATOR_V1_DOMAIN,
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
    );
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&deletion_generation.to_be_bytes());
    out.extend_from_slice(&deleted_at_ms.to_be_bytes());
    out
}

/// Canonical `protocol_version = 1` proof payload for server-attested operator/system cancellation
/// or abort (`account_delete_cancel_operator_v1`).
#[must_use]
pub fn canonical_account_delete_cancel_operator_v1_bytes(
    agent_id: u64,
    deletion_generation: u64,
    cancelled_at_ms: u64,
    abort_reason_tag: u8,
) -> Vec<u8> {
    let mut out = begin_header(
        ACCOUNT_DELETE_CANCEL_OPERATOR_V1_DOMAIN,
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
    );
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&deletion_generation.to_be_bytes());
    out.extend_from_slice(&cancelled_at_ms.to_be_bytes());
    out.push(abort_reason_tag);
    out
}

/// Decoded payload of a `v: 2` account-deletion lifecycle log entry.
///
/// Self-serve variants (`SelfConfirmV2`, `SelfCancelV2`) are both structurally parsed and
/// cryptographically verified against the account's Root ML-DSA-87 public key. Operator variants
/// (`OperatorScheduledV2`, `OperatorExecuteV1`, `OperatorCancelV1`) carry an empty
/// `root_signature` and are **structurally checked only** here; their cryptographic authenticity
/// depends strictly on verifying the enclosing `bba-revocation-log-v2` `server_signature` under
/// the trusted server keyring as a separate prerequisite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifiedAccountDeletionProofPayload {
    SelfConfirmV2 {
        agent_id: u64,
        deletion_generation: u64,
        token_sha384: [u8; 48],
        signed_at_ms: u64,
        client_nonce: [u8; 16],
    },
    SelfCancelV2 {
        agent_id: u64,
        deletion_generation: u64,
        signed_at_ms: u64,
        client_nonce: [u8; 16],
    },
    OperatorScheduledV2(OperatorAccountDeleteScheduleV2Input),
    OperatorExecuteV1 {
        agent_id: u64,
        deletion_generation: u64,
        deleted_at_ms: u64,
    },
    OperatorCancelV1 {
        agent_id: u64,
        deletion_generation: u64,
        cancelled_at_ms: u64,
        abort_reason_tag: u8,
    },
}

fn read_u8(cur: &mut &[u8]) -> Result<u8, CryptoError> {
    if cur.is_empty() {
        return Err(CryptoError::MlDsaVerify);
    }
    let v = cur[0];
    *cur = &cur[1..];
    Ok(v)
}

fn read_u16_be(cur: &mut &[u8]) -> Result<u16, CryptoError> {
    if cur.len() < 2 {
        return Err(CryptoError::MlDsaVerify);
    }
    let v = u16::from_be_bytes([cur[0], cur[1]]);
    *cur = &cur[2..];
    Ok(v)
}

fn read_u32_be(cur: &mut &[u8]) -> Result<u32, CryptoError> {
    if cur.len() < 4 {
        return Err(CryptoError::MlDsaVerify);
    }
    let v = u32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Ok(v)
}

fn read_u64_be(cur: &mut &[u8]) -> Result<u64, CryptoError> {
    if cur.len() < 8 {
        return Err(CryptoError::MlDsaVerify);
    }
    let v = u64::from_be_bytes([
        cur[0], cur[1], cur[2], cur[3], cur[4], cur[5], cur[6], cur[7],
    ]);
    *cur = &cur[8..];
    Ok(v)
}

fn read_fixed<const N: usize>(cur: &mut &[u8]) -> Result<[u8; N], CryptoError> {
    if cur.len() < N {
        return Err(CryptoError::MlDsaVerify);
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&cur[..N]);
    *cur = &cur[N..];
    Ok(out)
}

fn read_lp_fixed<const N: usize>(cur: &mut &[u8]) -> Result<[u8; N], CryptoError> {
    let len = read_u32_be(cur)? as usize;
    if len != N {
        return Err(CryptoError::MlDsaVerify);
    }
    read_fixed::<N>(cur)
}

fn expect_header(
    cur: &mut &[u8],
    domain: &str,
    expected_proto_ver: u16,
) -> Result<(), CryptoError> {
    let domain_bytes = domain.as_bytes();
    if cur.len() < domain_bytes.len() + 1
        || &cur[..domain_bytes.len()] != domain_bytes
        || cur[domain_bytes.len()] != 0
    {
        return Err(CryptoError::MlDsaVerify);
    }
    *cur = &cur[domain_bytes.len() + 1..];
    let proto_ver = read_u16_be(cur)?;
    if proto_ver != expected_proto_ver {
        return Err(CryptoError::UnsupportedProtocolVersion(proto_ver));
    }
    let suite_raw = read_u16_be(cur)?;
    if suite_raw != CipherSuiteId::MlDsa87 as u16 {
        return Err(CryptoError::MlDsaVerify);
    }
    Ok(())
}

/// Strictly parse and check the proof payload (and Root ML-DSA-87 signature on self-serve
/// sources) attached to a `v: 2` account-deletion lifecycle log entry.
///
/// For self-serve sources (`account_delete_scheduled_self_v2`, `account_delete_self_v2`,
/// `account_delete_cancel_self_v2`), verifies both exact canonical framing and the Root ML-DSA-87
/// signature under `root_pubkey`. For operator sources (`account_delete_scheduled_operator_v2`,
/// `account_delete_operator_v1`, `account_delete_cancel_operator_v1`), verifies exact canonical
/// framing, closed tag bounds (`grace_days` in `7..=14`, valid `authz_kind`/`email_verified`/
/// `reason_code`/`abort_reason_tag`), and an empty `root_signature`; callers MUST separately
/// verify the enclosing `bba-revocation-log-v2` `server_signature` under the trusted server
/// keyring before trusting any operator proof.
///
/// Rejects zero `expected_generation`, unknown source names, mismatched `(agent_id,
/// deletion_generation)`, trailing bytes, and invalid Root ML-DSA-87 signatures.
pub fn verify_account_deletion_proof_payload(
    source: &str,
    expected_agent_id: u64,
    expected_generation: u64,
    root_pubkey: &[u8],
    proof_payload: &[u8],
    root_signature: &[u8],
) -> Result<VerifiedAccountDeletionProofPayload, CryptoError> {
    if expected_generation == 0 {
        return Err(CryptoError::MlDsaVerify);
    }
    let mut cur = proof_payload;
    match source {
        REVOCATION_SOURCE_DELETE_SCHEDULED_SELF_V2 | REVOCATION_SOURCE_DELETE_SELF_V2 => {
            expect_header(
                &mut cur,
                ACCOUNT_DELETE_CONFIRM_V2_DOMAIN,
                WIRE_PROTOCOL_VERSION_V2,
            )?;
            let agent_id = read_u64_be(&mut cur)?;
            let deletion_generation = read_u64_be(&mut cur)?;
            let token_sha384 = read_fixed::<48>(&mut cur)?;
            let signed_at_ms = read_u64_be(&mut cur)?;
            let client_nonce = read_lp_fixed::<16>(&mut cur)?;
            if !cur.is_empty()
                || agent_id != expected_agent_id
                || deletion_generation != expected_generation
            {
                return Err(CryptoError::MlDsaVerify);
            }
            verify_ml_dsa_87(root_pubkey, proof_payload, root_signature)?;
            Ok(VerifiedAccountDeletionProofPayload::SelfConfirmV2 {
                agent_id,
                deletion_generation,
                token_sha384,
                signed_at_ms,
                client_nonce,
            })
        }
        REVOCATION_SOURCE_DELETE_CANCEL_SELF_V2 => {
            expect_header(
                &mut cur,
                ACCOUNT_DELETE_CANCEL_V2_DOMAIN,
                WIRE_PROTOCOL_VERSION_V2,
            )?;
            let agent_id = read_u64_be(&mut cur)?;
            let deletion_generation = read_u64_be(&mut cur)?;
            let signed_at_ms = read_u64_be(&mut cur)?;
            let client_nonce = read_lp_fixed::<16>(&mut cur)?;
            if !cur.is_empty()
                || agent_id != expected_agent_id
                || deletion_generation != expected_generation
            {
                return Err(CryptoError::MlDsaVerify);
            }
            verify_ml_dsa_87(root_pubkey, proof_payload, root_signature)?;
            Ok(VerifiedAccountDeletionProofPayload::SelfCancelV2 {
                agent_id,
                deletion_generation,
                signed_at_ms,
                client_nonce,
            })
        }
        REVOCATION_SOURCE_DELETE_SCHEDULED_OPERATOR_V2 => {
            if !root_signature.is_empty() {
                return Err(CryptoError::MlDsaVerify);
            }
            expect_header(
                &mut cur,
                ACCOUNT_DELETE_SCHEDULED_OPERATOR_V2_DOMAIN,
                WIRE_PROTOCOL_VERSION_V2,
            )?;
            let agent_id = read_u64_be(&mut cur)?;
            let deletion_generation = read_u64_be(&mut cur)?;
            let requested_at_ms = read_u64_be(&mut cur)?;
            let request_received_at_ms = read_u64_be(&mut cur)?;
            let grace_days = read_u8(&mut cur)?;
            let authz_kind = read_u8(&mut cur)?;
            let email_verified = read_u8(&mut cur)?;
            let reason_code = read_u8(&mut cur)?;
            if !cur.is_empty()
                || agent_id != expected_agent_id
                || deletion_generation != expected_generation
                || !(ACCOUNT_DELETION_MIN_GRACE_DAYS..=ACCOUNT_DELETION_MAX_GRACE_DAYS)
                    .contains(&grace_days)
                || authz_kind != OPERATOR_DELETE_AUTHZ_MAILBOX_ROUNDTRIP
                || email_verified != 1
                || reason_code != OPERATOR_DELETE_REASON_OWNER_PRIVACY_EMAIL
            {
                return Err(CryptoError::MlDsaVerify);
            }
            Ok(VerifiedAccountDeletionProofPayload::OperatorScheduledV2(
                OperatorAccountDeleteScheduleV2Input {
                    agent_id,
                    deletion_generation,
                    requested_at_ms,
                    request_received_at_ms,
                    grace_days,
                    authz_kind,
                    email_verified,
                    reason_code,
                },
            ))
        }
        REVOCATION_SOURCE_DELETE_OPERATOR_V1 => {
            if !root_signature.is_empty() {
                return Err(CryptoError::MlDsaVerify);
            }
            expect_header(
                &mut cur,
                ACCOUNT_DELETE_OPERATOR_V1_DOMAIN,
                PROTOCOL_VERSION,
            )?;
            let agent_id = read_u64_be(&mut cur)?;
            let deletion_generation = read_u64_be(&mut cur)?;
            let deleted_at_ms = read_u64_be(&mut cur)?;
            if !cur.is_empty()
                || agent_id != expected_agent_id
                || deletion_generation != expected_generation
            {
                return Err(CryptoError::MlDsaVerify);
            }
            Ok(VerifiedAccountDeletionProofPayload::OperatorExecuteV1 {
                agent_id,
                deletion_generation,
                deleted_at_ms,
            })
        }
        REVOCATION_SOURCE_DELETE_CANCEL_OPERATOR_V1 => {
            if !root_signature.is_empty() {
                return Err(CryptoError::MlDsaVerify);
            }
            expect_header(
                &mut cur,
                ACCOUNT_DELETE_CANCEL_OPERATOR_V1_DOMAIN,
                PROTOCOL_VERSION,
            )?;
            let agent_id = read_u64_be(&mut cur)?;
            let deletion_generation = read_u64_be(&mut cur)?;
            let cancelled_at_ms = read_u64_be(&mut cur)?;
            let abort_reason_tag = read_u8(&mut cur)?;
            if !cur.is_empty()
                || agent_id != expected_agent_id
                || deletion_generation != expected_generation
                || abort_reason_tag > OPERATOR_DELETE_ABORT_NOTICE_DELIVERY_TIMEOUT
            {
                return Err(CryptoError::MlDsaVerify);
            }
            Ok(VerifiedAccountDeletionProofPayload::OperatorCancelV1 {
                agent_id,
                deletion_generation,
                cancelled_at_ms,
                abort_reason_tag,
            })
        }
        _ => Err(CryptoError::MlDsaVerify),
    }
}
