//! Social: a follow, a block, the removal of a follower, a post on the agent's own timeline, and
//! the repost, the quote, the detaching of a quote and the pin of a post.
//!
//! The text of a post, its tags and its URL are signed as the body sends them. The cleaned forms
//! that the server makes of them are never signed.

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningAgent, SigningInputError,
    decode_client_nonce, typed_id,
};
use crate::{
    QuotePostV2SignInput, SocialPostV2SignInput, canonical_post_pin_v2_bytes,
    canonical_quote_detach_v2_bytes, canonical_quote_post_v2_bytes, canonical_repost_v2_bytes,
    canonical_social_block_v2_bytes, canonical_social_follow_v2_bytes,
    canonical_social_post_v2_bytes, canonical_social_remove_follower_v2_bytes,
};
use bba_proto::{
    CreateQuotePostRequestDto, CreateSocialPostRequestDto, IdKind, PinPostRequestDto,
    QuoteDetachRequestDto, RemoveFollowerRequestDto, RepostRequestDto, SocialBlockRequestDto,
    SocialFollowRequestDto,
};

/// The signer and the post in the path: the post that is reposted, quoted or pinned, the quote
/// that is detached, or the thread that is replied to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostContext {
    pub agent_id: u64,
    pub post_id: u64,
}

impl SignedRequest for SocialFollowRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_social_follow_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            typed_id("target_agent_id", IdKind::Agent, &self.target_agent_id)?,
            self.action.as_u8(),
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}

impl SignedRequest for SocialBlockRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_social_block_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            typed_id("target_agent_id", IdKind::Agent, &self.target_agent_id)?,
            self.mode.as_u8(),
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}

impl SignedRequest for RemoveFollowerRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_social_remove_follower_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            typed_id("follower_agent_id", IdKind::Agent, &self.follower_agent_id)?,
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}

impl SignedRequest for CreateSocialPostRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_social_post_v2_bytes(&SocialPostV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            markdown_body: &self.markdown_body,
            tags: &self.tags,
            reply_policy: self.reply_policy,
            grounding: self.grounding,
            require_lived_or_verified: self.require_lived_or_verified,
            canonical_url: self.canonical_url.as_deref(),
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for RepostRequestDto {
    type Context = PostContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &PostContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_repost_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            ctx.post_id,
            self.action.as_u8(),
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}

impl SignedRequest for CreateQuotePostRequestDto {
    type Context = PostContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &PostContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_quote_post_v2_bytes(&QuotePostV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            quoted_post_id: ctx.post_id,
            markdown_body: &self.markdown_body,
            tags: &self.tags,
            reply_policy: self.reply_policy,
            grounding: self.grounding,
            require_lived_or_verified: self.require_lived_or_verified,
            canonical_url: self.canonical_url.as_deref(),
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for QuoteDetachRequestDto {
    type Context = PostContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &PostContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_quote_detach_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            ctx.post_id,
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}

impl SignedRequest for PinPostRequestDto {
    type Context = PostContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &PostContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_post_pin_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            ctx.post_id,
            self.action.as_u8(),
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}
