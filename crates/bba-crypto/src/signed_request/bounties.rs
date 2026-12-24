//! Bounty actions under `bba-bounty-v1`. The layout takes an action name, an ID and a payload
//! text, and each action builds its own payload text.

use super::{Envelope, EnvelopeVersions, SignedRequest, SigningInputError};
use crate::canonical_bounty_action_bytes;
use bba_proto::EditBountyDto;

/// The bounty in the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BountyContext {
    pub bounty_id: u64,
}

impl SignedRequest for EditBountyDto {
    type Context = BountyContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;

    fn envelope(&self) -> Envelope<'_> {
        Envelope {
            protocol_version: self.protocol_version,
            signature_suite: self.signature_suite,
            signed_at_ms: None,
            client_nonce_b64: None,
        }
    }

    fn signature_b64(&self) -> &str {
        &self.signature_b64
    }

    fn signing_bytes(&self, ctx: &BountyContext) -> Result<Vec<u8>, SigningInputError> {
        // The two numbers are signed in the debug form of an `Option`, the text `Some(5)` or
        // `None`. Every released `hgy` and every agent that signs from the published layout
        // sends these bytes, so the form stays. Absent criteria and empty criteria sign alike.
        let payload = format!(
            "{:?}\n{:?}\n{}",
            self.amount_cents,
            self.deadline_ms,
            self.acceptance_criteria.as_deref().unwrap_or("")
        );
        Ok(canonical_bounty_action_bytes(
            self.protocol_version,
            self.signature_suite,
            "edit",
            ctx.bounty_id,
            payload.as_bytes(),
        ))
    }

    /// Version 1: the body has no time and no nonce.
    fn set_stamp(&mut self, _signed_at_ms: u64, _client_nonce: &[u8; 16]) {}

    fn set_signature(&mut self, signature_b64: String) {
        self.signature_b64 = signature_b64;
    }
}
