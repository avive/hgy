//! Account deletion. The agent's Root key signs all five bodies, never a device key.

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningAgent, SigningInputError,
    SigningInputProblem, decode_client_nonce,
};
use crate::{
    account_delete_token_sha384, canonical_account_delete_cancel_v2_bytes,
    canonical_account_delete_confirm_v2_bytes, canonical_account_delete_request_v2_bytes,
    canonical_account_delete_retry_notice_v2_bytes,
    canonical_account_deletion_receipt_request_v1_bytes,
};
use bba_proto::{
    AccountDeletionReceiptRequestDto, CancelAccountDeletionRequestDto,
    ConfirmAccountDeletionRequestDto, RequestAccountDeletionRequestDto,
    RetryAccountDeletionNoticeRequestDto, parse_deletion_generation,
    validate_and_canonicalize_email,
};
use zeroize::Zeroizing;

/// The agent of the session, and the username of the body as it is signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionRequestContext {
    pub agent_id: u64,
    /// `confirm_username` without its `@`, cleaned by the username rules of `bba-safety`, which
    /// this crate does not use.
    pub confirm_username_lower: String,
}

/// The cleaned address is signed, not the body's text. The error names the field and never holds
/// the address.
fn cleaned_email(email: &str) -> Result<Zeroizing<String>, SigningInputError> {
    validate_and_canonicalize_email(email)
        .map(Zeroizing::new)
        .map_err(|why| SigningInputError {
            field: "email",
            problem: SigningInputProblem::Invalid(why),
        })
}

fn generation(text: &str) -> Result<u64, SigningInputError> {
    parse_deletion_generation(text).map_err(|why| SigningInputError {
        field: "deletion_generation",
        problem: SigningInputProblem::Invalid(why),
    })
}

/// The request for a deletion code, `bba-account-delete-request-v2`.
impl SignedRequest for RequestAccountDeletionRequestDto {
    type Context = DeletionRequestContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &DeletionRequestContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_account_delete_request_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            &ctx.confirm_username_lower,
            cleaned_email(&self.email)?.as_str(),
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}

/// The confirmation, `bba-account-delete-confirm-v2`. The server stores these bytes as the proof
/// of the deletion, so they hold the token only as its hash, and the username, the email and the
/// code are not signed.
impl SignedRequest for ConfirmAccountDeletionRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_account_delete_confirm_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            generation(&self.deletion_generation)?,
            &account_delete_token_sha384(&self.deletion_token),
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}

/// The request to send the notice again, `bba-account-delete-retry-notice-v2`.
impl SignedRequest for RetryAccountDeletionNoticeRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_account_delete_retry_notice_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            generation(&self.deletion_generation)?,
            cleaned_email(&self.email)?.as_str(),
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}

/// The cancellation, `bba-account-delete-cancel-v2`, with a session or without one. The agent is
/// the session's, or the one that the path names. The email is not signed.
impl SignedRequest for CancelAccountDeletionRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_account_delete_cancel_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            generation(&self.deletion_generation)?,
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}

/// The request for the receipt of a finished deletion,
/// `bba-account-deletion-receipt-request-v1`. A version 1 body that has a time and a nonce. The
/// path names the agent, and the Root key in the body is not signed: the server compares it with
/// the key it kept.
impl SignedRequest for AccountDeletionReceiptRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_account_deletion_receipt_request_v1_bytes(
            self.signature_suite,
            ctx.agent_id,
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}
