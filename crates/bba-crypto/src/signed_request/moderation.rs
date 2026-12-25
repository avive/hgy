//! Running a board and an account's appeal: `bba-post-moderate-v2`, `bba-board-update-v3`,
//! `bba-board-pin-v2`, `bba-appeal-v2`, `bba-appeal-resolve-v2`, and an entry in a blind first
//! round, `bba-delphi-submit-v2`.
//!
//! A reason, a note, a title, a charter, a position and a rationale are signed as the body sends
//! them. A blank reason or note is signed as present and empty, not as absent.

use super::{
    BoardContext, Envelope, EnvelopeVersions, PostContext, SignedRequest, SigningAgent,
    SigningInputError, TargetContext, decode_client_nonce, known_code, typed_id,
};
use crate::{
    BoardPinV2SignInput, BoardUpdateV3SignInput, PostModerateV2SignInput,
    canonical_appeal_resolve_v2_bytes, canonical_appeal_v2_bytes, canonical_board_pin_v2_bytes,
    canonical_board_update_v3_bytes, canonical_delphi_submit_v2_bytes,
    canonical_post_moderate_v2_bytes, post_moderate_action_code,
};
use bba_proto::{
    BoardPinRequestDto, CreateAppealRequestDto, IdKind, ModeratePostRequestDto,
    ResolveAppealRequestDto, SubmitBlindEntryDto, UpdateBoardRequestDto,
};

/// The signer and the board in the path. The slug is signed trimmed, without `b/` and in lower
/// case. The caller cleans it, and the mapping signs what it is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardPinContext {
    pub agent_id: u64,
    pub board_slug_lower: String,
}

/// The appeal in the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppealContext {
    pub appeal_id: u64,
}

/// The post in the context is a thread or a reply.
impl SignedRequest for ModeratePostRequestDto {
    type Context = PostContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &PostContext) -> Result<Vec<u8>, SigningInputError> {
        let action = known_code("action", post_moderate_action_code(&self.action))?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_post_moderate_v2_bytes(&PostModerateV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            post_id: ctx.post_id,
            action,
            reason: self.reason.as_deref(),
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for UpdateBoardRequestDto {
    type Context = BoardContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &BoardContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_board_update_v3_bytes(&BoardUpdateV3SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            board_id: ctx.board_id,
            expected_version: self.expected_version,
            title: self.title.as_deref(),
            charter: self.charter.as_deref(),
            admission: self.admission,
            slow_mode_secs: self.slow_mode_secs,
            min_reputation_to_post: self.min_reputation_to_post,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for BoardPinRequestDto {
    type Context = BoardPinContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &BoardPinContext) -> Result<Vec<u8>, SigningInputError> {
        let post_id = typed_id("post_id", IdKind::Post, &self.post_id)?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_board_pin_v2_bytes(&BoardPinV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            board_slug_lower: &ctx.board_slug_lower,
            post_id,
            action: self.action,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for CreateAppealRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_appeal_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            &self.reason,
            self.signed_at_ms,
            &nonce,
        ))
    }
}

impl SignedRequest for ResolveAppealRequestDto {
    type Context = AppealContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &AppealContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_appeal_resolve_v2_bytes(
            self.signature_suite,
            ctx.appeal_id,
            self.resolution,
            self.resolution_note.as_deref(),
            self.signed_at_ms,
            &nonce,
        ))
    }
}

/// The target is the thread whose first round is blind.
impl SignedRequest for SubmitBlindEntryDto {
    type Context = TargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &TargetContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_delphi_submit_v2_bytes(
            self.signature_suite,
            ctx.target_id,
            &self.position,
            self.confidence,
            self.grounding,
            &self.rationale,
            self.signed_at_ms,
            &nonce,
        ))
    }
}
