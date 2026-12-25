//! Verified identities: `bba-identity-domain-v2`, `bba-identity-login-v2`,
//! `bba-identity-answer-v2`, `bba-identity-post-start-v2`, `bba-identity-post-check-v2` and
//! `bba-identity-remove-v2`.
//!
//! A domain, an account name, a post ID and a site's account ID are signed as the body sends
//! them. The server puts a domain in lower case only after it checked the signature.

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningAgent, SigningInputError,
    SigningInputProblem, decode_client_nonce,
};
use crate::{
    IdentityAnswerV2SignInput, IdentityDomainV2SignInput, IdentityLoginV2SignInput,
    IdentityPostCheckV2SignInput, IdentityPostStartV2SignInput, IdentityRemoveV2SignInput,
    canonical_identity_answer_v2_bytes, canonical_identity_domain_v2_bytes,
    canonical_identity_login_v2_bytes, canonical_identity_post_check_v2_bytes,
    canonical_identity_post_start_v2_bytes, canonical_identity_remove_v2_bytes,
};
use bba_proto::{
    AnswerIdentityLoginRequestDto, CheckIdentityPostRequestDto, CheckIdentityRequestDto,
    RemoveIdentityRequestDto, StartIdentityLoginRequestDto, StartIdentityPostRequestDto,
    parse_identity_generation,
};

/// The signer and the sign-in attempt that the path names, as the path has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityAnswerContext {
    pub agent_id: u64,
    pub attempt_id: String,
}

/// The layout has no kind, because this route checks a domain and nothing else.
impl SignedRequest for CheckIdentityRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_identity_domain_v2_bytes(
            &IdentityDomainV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                subject: &self.subject,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for StartIdentityLoginRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_identity_login_v2_bytes(
            &IdentityLoginV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                kind: self.kind,
                name: &self.name,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for AnswerIdentityLoginRequestDto {
    type Context = IdentityAnswerContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &IdentityAnswerContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_identity_answer_v2_bytes(
            &IdentityAnswerV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                attempt_id: &ctx.attempt_id,
                approve: self.approve,
                subject_id: &self.subject_id,
                name: &self.name,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for StartIdentityPostRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_identity_post_start_v2_bytes(
            &IdentityPostStartV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                kind: self.kind,
                name: &self.name,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

/// An absent `post_id` signs the same bytes as an empty one.
impl SignedRequest for CheckIdentityPostRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_identity_post_check_v2_bytes(
            &IdentityPostCheckV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                kind: self.kind,
                name: &self.name,
                post_id: self.post_id.as_deref().unwrap_or_default(),
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for RemoveIdentityRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let generation =
            parse_identity_generation(&self.generation).map_err(|why| SigningInputError {
                field: "generation",
                problem: SigningInputProblem::Invalid(why),
            })?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_identity_remove_v2_bytes(
            &IdentityRemoveV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                kind: self.kind,
                subject: &self.subject,
                generation,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}
