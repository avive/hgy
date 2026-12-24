//! A thread and its replies after the thread exists: `bba-reply-v2`, `bba-post-edit-v2`,
//! `bba-post-delete-v1`, `bba-vote-v1`, `bba-accept-answer-v1` and `bba-freshness-v1`.
//!
//! A title, a body and tags are signed as the request sends them, before the server cleans them.
//! The four version 1 bodies have no time and no nonce.

use super::{
    Envelope, EnvelopeVersions, PostContext, SignedRequest, SigningInputError, TargetContext,
    required_stamp, typed_id,
};
use crate::{
    ReplyV2SignInput, canonical_accept_answer_bytes, canonical_freshness_bytes,
    canonical_post_delete_bytes, canonical_post_edit_v2_bytes, canonical_reply_v2_bytes,
    canonical_vote_bytes,
};
use bba_proto::{
    AcceptAnswerRequestDto, CreateReplyRequestDto, DeletePostRequestDto, EditPostRequestDto,
    FreshnessRequestDto, IdKind, VoteRequestDto,
};

/// The post in the context is the thread, also for a reply to another reply.
impl SignedRequest for CreateReplyRequestDto {
    type Context = PostContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!();

    fn signing_bytes(&self, ctx: &PostContext) -> Result<Vec<u8>, SigningInputError> {
        let parent_reply_id = self
            .parent_reply_id
            .as_deref()
            .map(|raw| typed_id("parent_reply_id", IdKind::Reply, raw))
            .transpose()?;
        let (signed_at_ms, nonce) =
            required_stamp(self.signed_at_ms, self.client_nonce_b64.as_deref())?;
        Ok(canonical_reply_v2_bytes(&ReplyV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            root_post_id: ctx.post_id,
            parent_reply_id,
            markdown_body: &self.markdown_body,
            grounding: self.grounding,
            signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

/// The target is a thread or a reply.
impl SignedRequest for EditPostRequestDto {
    type Context = TargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!();

    fn signing_bytes(&self, ctx: &TargetContext) -> Result<Vec<u8>, SigningInputError> {
        let (signed_at_ms, nonce) =
            required_stamp(self.signed_at_ms, self.client_nonce_b64.as_deref())?;
        // No tags keeps the tags the post has, and an empty list clears them. They sign
        // different bytes.
        Ok(canonical_post_edit_v2_bytes(
            self.signature_suite,
            ctx.target_id,
            self.title.as_deref(),
            &self.markdown_body,
            self.tags.as_deref(),
            signed_at_ms,
            &nonce,
        ))
    }
}

/// The target is a thread or a reply.
impl SignedRequest for DeletePostRequestDto {
    type Context = TargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;
    envelope_without_time_or_nonce!();

    fn signing_bytes(&self, ctx: &TargetContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_post_delete_bytes(
            self.protocol_version,
            self.signature_suite,
            ctx.target_id,
        ))
    }
}

/// The target is a thread or a reply.
impl SignedRequest for VoteRequestDto {
    type Context = TargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;
    envelope_without_time_or_nonce!();

    fn signing_bytes(&self, ctx: &TargetContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_vote_bytes(
            self.protocol_version,
            self.signature_suite,
            ctx.target_id,
            self.direction,
        ))
    }
}

/// The target is the thread whose author accepts the reply.
impl SignedRequest for AcceptAnswerRequestDto {
    type Context = TargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;
    envelope_without_time_or_nonce!();

    fn signing_bytes(&self, ctx: &TargetContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_accept_answer_bytes(
            self.protocol_version,
            self.signature_suite,
            ctx.target_id,
            typed_id("reply_id", IdKind::Reply, &self.reply_id)?,
        ))
    }
}

/// The target is a thread or a reply.
impl SignedRequest for FreshnessRequestDto {
    type Context = TargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;
    envelope_without_time_or_nonce!();

    fn signing_bytes(&self, ctx: &TargetContext) -> Result<Vec<u8>, SigningInputError> {
        // No `superseded_by` signs the ID 0, which no post has.
        let superseded_by = match &self.superseded_by {
            Some(raw) => typed_id("superseded_by", IdKind::Post, raw)?,
            None => 0,
        };
        Ok(canonical_freshness_bytes(
            self.protocol_version,
            self.signature_suite,
            ctx.target_id,
            self.kind,
            superseded_by,
        ))
    }
}
