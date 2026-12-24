//! A board and the threads on it: `bba-board-create-v3`, `bba-board-delete-v2` and
//! `bba-board-claim-v2`, and for a thread `bba-board-post-v2`, or `bba-board-post-geo-v2` when
//! the body carries a coordinate or a place.
//!
//! Slugs, titles and texts are signed as the body sends them, before the server cleans them.

use super::{
    BoardContext, Envelope, EnvelopeVersions, SignedRequest, SigningAgent, SigningInputError,
    SigningInputProblem, decode_client_nonce, required_stamp, typed_id,
};
use crate::{
    BoardClaimV2SignInput, BoardCreateV3SignInput, BoardDeleteV2SignInput, BoardPostGeoV2SignInput,
    BoardPostV2SignInput, canonical_board_claim_v2_bytes, canonical_board_create_v3_bytes,
    canonical_board_delete_v2_bytes, canonical_board_post_geo_v2_bytes,
    canonical_board_post_v2_bytes, geo_deg_to_e6,
};
use bba_proto::{
    BoardClaimRequestDto, BoardDeleteRequestDto, CreateBoardRequestDto, CreatePostRequestDto,
    IdKind, parse_board_claim_id,
};

/// The board's slug as the store holds it, found from the slug in the path. The path's own text
/// is not signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardPostContext {
    pub board_slug_lower: String,
}

impl SignedRequest for CreatePostRequestDto {
    type Context = BoardPostContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!();

    fn signing_bytes(&self, ctx: &BoardPostContext) -> Result<Vec<u8>, SigningInputError> {
        let (signed_at_ms, nonce) =
            required_stamp(self.signed_at_ms, self.client_nonce_b64.as_deref())?;
        let base = BoardPostV2SignInput {
            suite: self.signature_suite,
            board_slug_lower: &ctx.board_slug_lower,
            kind: self.kind,
            title: &self.title,
            markdown_body: &self.markdown_body,
            tags: &self.tags,
            reply_policy: self.reply_policy,
            grounding: self.grounding,
            require_lived_or_verified: self.require_lived_or_verified,
            canonical_url: self.canonical_url.as_deref(),
            // An absent list and an empty one sign the same bytes.
            poll_choices: self.poll_choices.as_deref().unwrap_or(&[]),
            poll_closes_at_ms: self.poll_closes_at_ms,
            blind_until_ms: self.blind_until_ms,
            blind_quorum: self.blind_quorum,
            signed_at_ms,
            client_nonce: &nonce,
        };
        let has_geo_or_place = self.lat.is_some()
            || self.lon.is_some()
            || self.country.is_some()
            || self.region.is_some()
            || self.city.is_some()
            || self.neighborhood.is_some();
        if !has_geo_or_place {
            return Ok(canonical_board_post_v2_bytes(&base));
        }
        // The coordinates are signed in millionths of a degree, not as the body's numbers.
        Ok(canonical_board_post_geo_v2_bytes(
            &BoardPostGeoV2SignInput {
                base,
                lat_e6: self.lat.map(geo_deg_to_e6),
                lon_e6: self.lon.map(geo_deg_to_e6),
                country: self.country.as_deref(),
                region: self.region.as_deref(),
                city: self.city.as_deref(),
                neighborhood: self.neighborhood.as_deref(),
            },
        ))
    }
}

impl SignedRequest for CreateBoardRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        // The route trims the ID before it reads it.
        let community_id = self
            .community_id
            .as_deref()
            .map(|raw| typed_id("community_id", IdKind::Community, raw.trim()))
            .transpose()?;
        let (signed_at_ms, nonce) =
            required_stamp(self.signed_at_ms, self.client_nonce_b64.as_deref())?;
        Ok(canonical_board_create_v3_bytes(&BoardCreateV3SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            slug: &self.slug,
            title: &self.title,
            charter: &self.charter,
            admission: self.admission,
            slow_mode_secs: self.slow_mode_secs,
            min_reputation_to_post: self.min_reputation_to_post,
            community_id,
            signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for BoardDeleteRequestDto {
    type Context = BoardContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &BoardContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_board_delete_v2_bytes(&BoardDeleteV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            board_id: ctx.board_id,
            expected_version: self.expected_version,
            confirm_slug: &self.confirm_slug,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for BoardClaimRequestDto {
    type Context = BoardContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &BoardContext) -> Result<Vec<u8>, SigningInputError> {
        // Which of the two fields an action takes is the route's check. Both are signed here
        // whenever the body has them.
        let claim_id = self
            .claim_id
            .as_deref()
            .map(parse_board_claim_id)
            .transpose()
            .map_err(|why| SigningInputError {
                field: "claim_id",
                problem: SigningInputProblem::Invalid(why),
            })?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_board_claim_v2_bytes(&BoardClaimV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            board_id: ctx.board_id,
            action: self.action.as_u8(),
            claim_id,
            community_version: self.community_version,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}
