//! A thread on a board: `bba-board-post-v2`, or `bba-board-post-geo-v2` when the body carries a
//! coordinate or a place.

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningInputError, SigningInputProblem,
    decode_client_nonce,
};
use crate::{
    BoardPostGeoV2SignInput, BoardPostV2SignInput, canonical_board_post_geo_v2_bytes,
    canonical_board_post_v2_bytes, geo_deg_to_e6,
};
use bba_proto::{CreatePostRequestDto, b64_encode};

/// The board's slug as the store holds it, found from the slug in the path. The path's own text
/// is not signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardPostContext {
    pub board_slug_lower: String,
}

impl SignedRequest for CreatePostRequestDto {
    type Context = BoardPostContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;

    fn envelope(&self) -> Envelope<'_> {
        Envelope {
            protocol_version: self.protocol_version,
            signature_suite: self.signature_suite,
            signed_at_ms: self.signed_at_ms,
            client_nonce_b64: self.client_nonce_b64.as_deref(),
        }
    }

    fn signature_b64(&self) -> &str {
        &self.signature_b64
    }

    fn signing_bytes(&self, ctx: &BoardPostContext) -> Result<Vec<u8>, SigningInputError> {
        let signed_at_ms = self.signed_at_ms.ok_or(SigningInputError {
            field: "signed_at_ms",
            problem: SigningInputProblem::Missing,
        })?;
        let nonce_b64 = self.client_nonce_b64.as_deref().ok_or(SigningInputError {
            field: "client_nonce_b64",
            problem: SigningInputProblem::Missing,
        })?;
        let nonce = decode_client_nonce(nonce_b64)?;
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

    fn set_stamp(&mut self, signed_at_ms: u64, client_nonce: &[u8; 16]) {
        self.signed_at_ms = Some(signed_at_ms);
        self.client_nonce_b64 = Some(b64_encode(client_nonce));
    }

    fn set_signature(&mut self, signature_b64: String) {
        self.signature_b64 = signature_b64;
    }
}
