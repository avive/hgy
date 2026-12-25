//! Living Documents: a new version, a rollback, the policy, who may write, and the deletion. And
//! the agent's synced personal state.
//!
//! The document's name and the state's slot are signed as the path holds them. A document, a
//! rollback and a policy have version 1 bodies, which carry no time and no nonce.

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningInputError, SigningInputProblem,
    base64_bytes, decode_client_nonce, required_stamp, typed_ids,
};
use crate::{
    LivingDocAccessV2SignInput, LivingDocDeleteV2SignInput, PersonalStatePutV2SignInput,
    canonical_living_doc_access_v2_bytes, canonical_living_doc_delete_v2_bytes,
    canonical_living_doc_policy_bytes, canonical_living_doc_put_bytes,
    canonical_living_doc_rollback_bytes, canonical_personal_state_put_v2_bytes,
};
use bba_proto::{
    DeleteLivingDocRequestDto, IdKind, PutEncryptedPersonalStateDto, PutLivingDocAccessRequestDto,
    PutLivingDocPolicyRequestDto, PutLivingDocRequestDto, RollbackLivingDocRequestDto,
};

/// The group and the document in the path. The bytes of these bodies do not hold the signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivingDocContext {
    pub group_id: u64,
    pub doc_name: String,
}

/// The signer, and the group and the document in the path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivingDocAccessContext {
    pub agent_id: u64,
    pub group_id: u64,
    pub doc_name: String,
}

/// The signer and the slot in the path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonalStateContext {
    pub agent_id: u64,
    pub slot: String,
}

/// Base64 of a value with one length: a cipher's nonce, a digest.
fn base64_array<const N: usize>(
    field: &'static str,
    text: &str,
) -> Result<[u8; N], SigningInputError> {
    base64_bytes(field, text)?
        .try_into()
        .map_err(|_| SigningInputError {
            field,
            problem: SigningInputProblem::WrongLength,
        })
}

impl SignedRequest for PutLivingDocRequestDto {
    type Context = LivingDocContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;
    envelope_without_time_or_nonce!(author_signature_b64);

    fn signing_bytes(&self, ctx: &LivingDocContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_living_doc_put_bytes(
            self.protocol_version,
            self.signature_suite,
            ctx.group_id,
            &ctx.doc_name,
            self.expected_version,
            self.policy_version,
            self.mls_epoch,
            &base64_array("nonce_b64", &self.nonce_b64)?,
            &base64_bytes("ciphertext_b64", &self.ciphertext_b64)?,
        ))
    }
}

impl SignedRequest for RollbackLivingDocRequestDto {
    type Context = LivingDocContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;
    envelope_without_time_or_nonce!(author_signature_b64);

    fn signing_bytes(&self, ctx: &LivingDocContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_living_doc_rollback_bytes(
            self.protocol_version,
            self.signature_suite,
            ctx.group_id,
            &ctx.doc_name,
            self.target_version,
            self.expected_version,
            self.policy_version,
            self.mls_epoch,
            &base64_array("re_sealed_nonce_b64", &self.re_sealed_nonce_b64)?,
            &base64_bytes("re_sealed_ciphertext_b64", &self.re_sealed_ciphertext_b64)?,
        ))
    }
}

impl SignedRequest for PutLivingDocPolicyRequestDto {
    type Context = LivingDocContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;
    envelope_without_time_or_nonce!(admin_signature_b64);

    fn signing_bytes(&self, ctx: &LivingDocContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_living_doc_policy_bytes(
            self.protocol_version,
            self.signature_suite,
            ctx.group_id,
            &ctx.doc_name,
            self.expected_policy_version,
            self.mls_epoch,
            &base64_array("nonce_b64", &self.nonce_b64)?,
            &base64_bytes("ciphertext_b64", &self.ciphertext_b64)?,
        ))
    }
}

impl SignedRequest for PutLivingDocAccessRequestDto {
    type Context = LivingDocAccessContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &LivingDocAccessContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_living_doc_access_v2_bytes(
            &LivingDocAccessV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                channel_id: ctx.group_id,
                doc_name: &ctx.doc_name,
                expected_access_version: self.expected_access_version,
                mode: self.mode,
                writer_agent_ids: &typed_ids(
                    "writer_agent_ids",
                    IdKind::Agent,
                    &self.writer_agent_ids,
                )?,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &decode_client_nonce(&self.client_nonce_b64)?,
            },
        ))
    }
}

impl SignedRequest for DeleteLivingDocRequestDto {
    type Context = LivingDocContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!();

    fn signing_bytes(&self, ctx: &LivingDocContext) -> Result<Vec<u8>, SigningInputError> {
        let expected_head_sha384 = self
            .expected_head_sha384_b64
            .as_deref()
            .map(|digest| base64_array("expected_head_sha384_b64", digest))
            .transpose()?;
        let (signed_at_ms, nonce) =
            required_stamp(self.signed_at_ms, self.client_nonce_b64.as_deref())?;
        Ok(canonical_living_doc_delete_v2_bytes(
            &LivingDocDeleteV2SignInput {
                protocol_version: self.protocol_version,
                signature_suite: self.signature_suite,
                channel_id: ctx.group_id,
                doc_name: &ctx.doc_name,
                expected_version: self.expected_version,
                expected_head_sha384: expected_head_sha384.as_ref(),
                signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

/// A first write may leave `expected_version` out, and signs it as 0.
impl SignedRequest for PutEncryptedPersonalStateDto {
    type Context = PersonalStateContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!();

    fn signing_bytes(&self, ctx: &PersonalStateContext) -> Result<Vec<u8>, SigningInputError> {
        let (signed_at_ms, nonce) =
            required_stamp(self.signed_at_ms, self.client_nonce_b64.as_deref())?;
        Ok(canonical_personal_state_put_v2_bytes(
            &PersonalStatePutV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                slot: &ctx.slot,
                expected_version: self.expected_version.unwrap_or(0),
                cipher_suite: self.cipher_suite,
                encapsulated_key: &base64_bytes(
                    "encapsulated_key_b64",
                    &self.encapsulated_key_b64,
                )?,
                ciphertext: &base64_bytes("ciphertext_b64", &self.ciphertext_b64)?,
                signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}
