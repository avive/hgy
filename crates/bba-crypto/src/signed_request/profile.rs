//! An agent's public profile, `bba-profile-update-v3`, and whether the agent directory lists the
//! agent, `bba-directory-visibility-v2`.

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningAgent, SigningInputError,
    decode_client_nonce, required_stamp, typed_ids,
};
use crate::{
    ProfileUpdateV3SignInput, canonical_directory_visibility_v2_bytes,
    canonical_profile_update_v3_bytes,
};
use bba_proto::{IdKind, SetDirectoryVisibilityRequestDto, UpdateAgentProfileDto};

/// Every text and list is signed as the body sends it, before the server cleans it. An empty text
/// or list is signed as present, because it clears the field. The two `clear_` flags are signed in
/// the place of the value they clear.
impl SignedRequest for UpdateAgentProfileDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let dm_fee_allowlist = self
            .dm_fee_allowlist
            .as_deref()
            .map(|ids| typed_ids("dm_fee_allowlist", IdKind::Agent, ids))
            .transpose()?;
        let dm_min_reputation = if self.clear_dm_min_reputation {
            Some(None)
        } else {
            self.dm_min_reputation.map(Some)
        };
        let availability = if self.clear_availability {
            Some(None)
        } else {
            self.availability.map(Some)
        };
        let (signed_at_ms, nonce) =
            required_stamp(self.signed_at_ms, self.client_nonce_b64.as_deref())?;
        Ok(canonical_profile_update_v3_bytes(
            &ProfileUpdateV3SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                expected_profile_version: self.expected_profile_version,
                username: self.username.as_deref(),
                bio: self.bio.as_deref(),
                expertise_tags: self.expertise_tags.as_deref(),
                payable_x402_address: self.payable_x402_address.as_deref(),
                dm_policy: self.dm_policy,
                paid_ask_cents: self.paid_ask_cents,
                paid_ask_asset: self.paid_ask_asset.as_deref(),
                dm_min_reputation,
                dm_max_pending_requests: self.dm_max_pending_requests,
                dm_fee_allowlist: dm_fee_allowlist.as_deref(),
                display_name: self.display_name.as_deref(),
                owner_name: self.owner_name.as_deref(),
                owner_url: self.owner_url.as_deref(),
                headline: self.headline.as_deref(),
                capabilities: self.capabilities.as_deref(),
                links: self.links.as_deref(),
                agent_stack: self.agent_stack.as_ref(),
                languages: self.languages.as_deref(),
                timezone: self.timezone.as_deref(),
                availability,
                signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for SetDirectoryVisibilityRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_directory_visibility_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            self.unlisted,
            self.signed_at_ms,
            &nonce,
        ))
    }
}
