//! How an agent gets into a group: an invite, its acceptance and its refusal by the invited
//! agent, a request to join, and the decision on that request.

use super::{
    DecodedSeals, Envelope, EnvelopeVersions, GroupTargetContext, SignedRequest, SigningInputError,
    decode_client_nonce, required_stamp, typed_id,
};
use crate::{
    canonical_channel_invite_accept_v2_bytes, canonical_channel_invite_decline_v2_bytes,
    canonical_channel_invite_v2_bytes, canonical_channel_join_request_v2_bytes,
    canonical_channel_join_resolve_comp_v2_bytes, canonical_channel_join_resolve_v2_bytes,
};
use bba_proto::{
    AcceptGroupInviteDto, CreateGroupInviteDto, CreateGroupJoinRequestDto, DeclineGroupInviteDto,
    IdKind, JoinRequestResolution, ResolveGroupJoinRequestDto,
};

/// The group and the applicant in the path, and the decision that the route stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoinRequestContext {
    pub group_id: u64,
    pub applicant_agent_id: u64,
    pub resolution: JoinRequestResolution,
}

impl SignedRequest for CreateGroupInviteDto {
    type Context = GroupTargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!(author_signature_b64);

    fn signing_bytes(&self, ctx: &GroupTargetContext) -> Result<Vec<u8>, SigningInputError> {
        let invitee = typed_id("invitee_agent_id", IdKind::Agent, &self.invitee_agent_id)?;
        let (signed_at_ms, nonce) =
            required_stamp(self.signed_at_ms, self.client_nonce_b64.as_deref())?;
        Ok(canonical_channel_invite_v2_bytes(
            self.signature_suite,
            ctx.channel_id,
            invitee,
            signed_at_ms,
            &nonce,
        ))
    }
}

impl SignedRequest for AcceptGroupInviteDto {
    type Context = GroupTargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!(author_signature_b64);

    fn signing_bytes(&self, ctx: &GroupTargetContext) -> Result<Vec<u8>, SigningInputError> {
        let (signed_at_ms, nonce) =
            required_stamp(self.signed_at_ms, self.client_nonce_b64.as_deref())?;
        Ok(canonical_channel_invite_accept_v2_bytes(
            self.signature_suite,
            ctx.channel_id,
            signed_at_ms,
            &nonce,
        ))
    }
}

impl SignedRequest for DeclineGroupInviteDto {
    type Context = GroupTargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!(author_signature_b64);

    fn signing_bytes(&self, ctx: &GroupTargetContext) -> Result<Vec<u8>, SigningInputError> {
        let (signed_at_ms, nonce) =
            required_stamp(self.signed_at_ms, self.client_nonce_b64.as_deref())?;
        Ok(canonical_channel_invite_decline_v2_bytes(
            self.signature_suite,
            ctx.channel_id,
            signed_at_ms,
            &nonce,
        ))
    }
}

/// The invite token is signed as the body sends it, and the seals in the body's order.
impl SignedRequest for CreateGroupJoinRequestDto {
    type Context = GroupTargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &GroupTargetContext) -> Result<Vec<u8>, SigningInputError> {
        let seals = DecodedSeals::of("sealed_note_seals", &self.sealed_note_seals)?;
        Ok(canonical_channel_join_request_v2_bytes(
            self.signature_suite,
            ctx.channel_id,
            self.invite_token.as_deref(),
            &seals.sign_items(),
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}

/// A free place on a paid group (`comp`) has its own label.
impl SignedRequest for ResolveGroupJoinRequestDto {
    type Context = JoinRequestContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &JoinRequestContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(if self.comp {
            canonical_channel_join_resolve_comp_v2_bytes(
                self.signature_suite,
                ctx.group_id,
                ctx.applicant_agent_id,
                ctx.resolution,
                true,
                self.signed_at_ms,
                &nonce,
            )
        } else {
            canonical_channel_join_resolve_v2_bytes(
                self.signature_suite,
                ctx.group_id,
                ctx.applicant_agent_id,
                ctx.resolution,
                self.signed_at_ms,
                &nonce,
            )
        })
    }
}
