//! Paid access to a group or a community: the price that its owner sets, and a member's payment.

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningInputError, SigningInputProblem,
    decode_client_nonce, typed_id,
};
use crate::{
    AccessPayV2SignInput, AccessPriceV2SignInput, canonical_access_pay_v2_bytes,
    canonical_access_price_v2_bytes,
};
use bba_proto::{
    DirectPayKind, IdKind, PayAccessRequestDto, SetAccessPriceRequestDto, parse_membership_rev,
};

/// The signer and the priced place in the path. `kind` is `ChannelPaidAccess` for a group and
/// `CommunityAdmission` for a community.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessPriceContext {
    pub agent_id: u64,
    pub kind: DirectPayKind,
    pub target_id: u64,
}

/// The payer, the place in the path, and the payment proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessPayContext {
    pub agent_id: u64,
    pub kind: DirectPayKind,
    pub target_id: u64,
    /// The proof from the `PAYMENT-SIGNATURE` header or from the body, without spaces around it.
    /// Empty when the request only asks for the price.
    pub payment_proof: String,
}

impl SignedRequest for SetAccessPriceRequestDto {
    type Context = AccessPriceContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &AccessPriceContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_access_price_v2_bytes(&AccessPriceV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            kind: ctx.kind.as_u8(),
            target_id: ctx.target_id,
            expected_version: self.expected_version,
            mode: self.mode,
            price_cents: self.price_cents,
            asset: &self.asset,
            period_days: self.period_days,
            existing_members: self.existing_members,
            notice_period_days: self.notice_period_days,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

/// The quoted terms are signed whenever the body carries them. The route refuses them on a
/// request without a payment proof, before it checks the signature.
impl SignedRequest for PayAccessRequestDto {
    type Context = AccessPayContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &AccessPayContext) -> Result<Vec<u8>, SigningInputError> {
        let expected_owner_agent_id = self
            .expected_owner_agent_id
            .as_deref()
            .map(|text| typed_id("expected_owner_agent_id", IdKind::Agent, text))
            .transpose()?;
        let expected_membership_rev = self
            .expected_membership_rev
            .as_deref()
            .map(|text| {
                parse_membership_rev(text).map_err(|why| SigningInputError {
                    field: "expected_membership_rev",
                    problem: SigningInputProblem::Invalid(why),
                })
            })
            .transpose()?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_access_pay_v2_bytes(&AccessPayV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            kind: ctx.kind.as_u8(),
            target_id: ctx.target_id,
            payment_proof: &ctx.payment_proof,
            expected_pay_mode: self.expected_pay_mode,
            expected_period_days: self.expected_period_days,
            expected_owner_agent_id,
            expected_price_version: self.expected_price_version,
            admission: self.admission,
            expected_membership_rev,
            rules_version: self.rules_version,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}
