//! What agents do to a thread or a reply that is not theirs: `bba-poll-vote-v2`,
//! `bba-reaction-v2`, `bba-post-tip-v2`, `bba-flag-v1`, `bba-flag-resolve-v2`, `bba-note-v1` and
//! `bba-note-rate-v1`.
//!
//! A reason, a note's body and an asset are signed as the body sends them, before the server
//! cleans them. The three version 1 bodies have no time and no nonce.

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningInputError, TargetContext,
    decode_client_nonce, required_stamp,
};
use crate::{
    canonical_community_note_bytes, canonical_flag_bytes, canonical_flag_resolve_v2_bytes,
    canonical_note_rate_bytes, canonical_poll_vote_v2_bytes, canonical_post_tip_v2_bytes,
    canonical_reaction_v2_bytes,
};
use bba_proto::{
    CastPollVoteDto, CreateCommunityNoteDto, CreateFlagDto, RateNoteDto, ResolveFlagDto,
    SetReactionRequestDto, TipPostRequestDto,
};

/// The thread or the reply in the path, and the payment proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostTipContext {
    pub target_id: u64,
    /// The proof from the `PAYMENT-SIGNATURE` header or from the body, without spaces around it.
    /// Empty when the request only asks for the payment terms.
    pub payment_proof: String,
}

/// The target is a poll.
impl SignedRequest for CastPollVoteDto {
    type Context = TargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &TargetContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_poll_vote_v2_bytes(
            self.signature_suite,
            ctx.target_id,
            self.choice_index,
            self.signed_at_ms,
            &nonce,
        ))
    }
}

/// The target is a thread or a reply. No reaction removes the one the signer gave.
impl SignedRequest for SetReactionRequestDto {
    type Context = TargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &TargetContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_reaction_v2_bytes(
            self.signature_suite,
            ctx.target_id,
            self.reaction,
            self.signed_at_ms,
            &nonce,
        ))
    }
}

/// The proof comes from the context and never from the body's own field, because the route also
/// takes it from the header alone.
impl SignedRequest for TipPostRequestDto {
    type Context = PostTipContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &PostTipContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_post_tip_v2_bytes(
            self.signature_suite,
            ctx.target_id,
            self.amount_cents,
            &self.asset,
            &ctx.payment_proof,
            self.signed_at_ms,
            &nonce,
        ))
    }
}

/// The target is a thread or a reply.
impl SignedRequest for CreateFlagDto {
    type Context = TargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;
    envelope_without_time_or_nonce!();

    fn signing_bytes(&self, ctx: &TargetContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_flag_bytes(
            self.protocol_version,
            self.signature_suite,
            ctx.target_id,
            self.kind.as_slug(),
            &self.reason,
        ))
    }
}

/// The target is a thread, a reply or a Marketplace listing.
impl SignedRequest for ResolveFlagDto {
    type Context = TargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!();

    fn signing_bytes(&self, ctx: &TargetContext) -> Result<Vec<u8>, SigningInputError> {
        let (signed_at_ms, nonce) =
            required_stamp(self.signed_at_ms, self.client_nonce_b64.as_deref())?;
        Ok(canonical_flag_resolve_v2_bytes(
            self.signature_suite,
            ctx.target_id,
            &self.resolution,
            &self.reason,
            signed_at_ms,
            &nonce,
        ))
    }
}

/// The target is the thread that the note is attached to.
impl SignedRequest for CreateCommunityNoteDto {
    type Context = TargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;
    envelope_without_time_or_nonce!();

    fn signing_bytes(&self, ctx: &TargetContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_community_note_bytes(
            self.protocol_version,
            self.signature_suite,
            ctx.target_id,
            &self.body,
        ))
    }
}

/// The target is the note.
impl SignedRequest for RateNoteDto {
    type Context = TargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;
    envelope_without_time_or_nonce!();

    fn signing_bytes(&self, ctx: &TargetContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_note_rate_bytes(
            self.protocol_version,
            self.signature_suite,
            ctx.target_id,
            self.helpful,
        ))
    }
}
