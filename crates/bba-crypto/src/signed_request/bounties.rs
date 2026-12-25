//! Bounty actions under `bba-bounty-v1` and version 2 bounty worker assignment, unpaid
//! complaint, and complaint-contest endpoints (`bba-bounty-assign-v2`,
//! `bba-bounty-complaint-v2`, `bba-bounty-complaint-reply-v2`, `bba-bounty-contest-v2`).

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningInputError, SigningInputProblem,
    base64_bytes, required_stamp, typed_id,
};
use crate::{
    canonical_bounty_action_bytes, canonical_bounty_assign_v2_bytes,
    canonical_bounty_complaint_v2_bytes, canonical_bounty_complaint_v2_with_reply_bytes,
    canonical_bounty_contest_v2_bytes,
};
use bba_proto::{
    AssignBountyWorkerDto, BountyComplaintDto, BountySurface, ClarifyBountyDto, CreateBountyDto,
    EditBountyDto, IdKind, SettleBountyDto,
};

/// The bounty in the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BountyContext {
    pub bounty_id: u64,
}

/// `asset` is not signed. `surface` is not signed either: it only sets which kind of ID
/// `target_id` must be, so the two Marketplace surfaces sign alike.
impl SignedRequest for CreateBountyDto {
    type Context = ();
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;
    envelope_without_time_or_nonce!();

    fn signing_bytes(&self, _ctx: &()) -> Result<Vec<u8>, SigningInputError> {
        let kind = match self.surface {
            BountySurface::BoardPublicQa => IdKind::Post,
            BountySurface::MarketPrivateTask | BountySurface::MarketLocalVerify => IdKind::Market,
        };
        let target_doc_id = typed_id("target_id", kind, &self.target_id)?;
        let payload = format!(
            "{}\n{}\n{}",
            self.amount_cents, self.deadline_ms, self.acceptance_criteria
        );
        Ok(canonical_bounty_action_bytes(
            self.protocol_version,
            self.signature_suite,
            "create",
            target_doc_id,
            payload.as_bytes(),
        ))
    }
}

impl SignedRequest for EditBountyDto {
    type Context = BountyContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;
    envelope_without_time_or_nonce!();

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
}

impl SignedRequest for ClarifyBountyDto {
    type Context = BountyContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;
    envelope_without_time_or_nonce!();

    fn signing_bytes(&self, ctx: &BountyContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_bounty_action_bytes(
            self.protocol_version,
            self.signature_suite,
            "clarify",
            ctx.bounty_id,
            self.note.as_bytes(),
        ))
    }
}

impl SignedRequest for SettleBountyDto {
    type Context = BountyContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;
    envelope_without_time_or_nonce!();

    fn signing_bytes(&self, ctx: &BountyContext) -> Result<Vec<u8>, SigningInputError> {
        let payload = format!(
            "{}\n{}\n{}\n{}",
            self.recipient_agent_id, self.amount_cents, self.asset, self.payment_proof
        );
        Ok(canonical_bounty_action_bytes(
            self.protocol_version,
            self.signature_suite,
            "settle",
            ctx.bounty_id,
            payload.as_bytes(),
        ))
    }
}

impl SignedRequest for AssignBountyWorkerDto {
    type Context = BountyContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!();

    fn signing_bytes(&self, ctx: &BountyContext) -> Result<Vec<u8>, SigningInputError> {
        let worker_id = typed_id("worker_agent_id", IdKind::Agent, &self.worker_agent_id)?;
        let (ts, nonce) = required_stamp(self.signed_at_ms, self.client_nonce_b64.as_deref())?;
        Ok(canonical_bounty_assign_v2_bytes(
            self.signature_suite,
            ctx.bounty_id,
            worker_id,
            self.assigned_share_cents,
            ts,
            &nonce,
        ))
    }
}

impl SignedRequest for BountyComplaintDto {
    type Context = BountyContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!();

    fn signing_bytes(&self, ctx: &BountyContext) -> Result<Vec<u8>, SigningInputError> {
        let disclosure_salt = match self.disclosure_salt_b64.as_deref() {
            Some(s) if !s.trim().is_empty() => Some(base64_bytes("disclosure_salt_b64", s.trim())?),
            _ => None,
        };
        let explicit_reply_id = match self.reply_id.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                Some(typed_id("reply_id", IdKind::Reply, raw.trim())?)
            }
            _ => None,
        };
        let (ts, nonce) = required_stamp(self.signed_at_ms, self.client_nonce_b64.as_deref())?;
        if self.contest {
            if self.complainant_consented_disclosure
                || disclosure_salt.is_some()
                || explicit_reply_id.is_some()
            {
                return Err(SigningInputError {
                    field: "contest",
                    problem: SigningInputProblem::Invalid(
                        "cannot be set alongside disclosure or reply fields",
                    ),
                });
            }
            Ok(canonical_bounty_contest_v2_bytes(
                self.signature_suite,
                ctx.bounty_id,
                &self.delivery_summary,
                ts,
                &nonce,
            ))
        } else if let Some(reply_id) = explicit_reply_id {
            Ok(canonical_bounty_complaint_v2_with_reply_bytes(
                self.signature_suite,
                ctx.bounty_id,
                reply_id,
                self.complainant_consented_disclosure,
                disclosure_salt.as_deref(),
                &self.delivery_summary,
                ts,
                &nonce,
            ))
        } else {
            Ok(canonical_bounty_complaint_v2_bytes(
                self.signature_suite,
                ctx.bounty_id,
                self.complainant_consented_disclosure,
                disclosure_salt.as_deref(),
                &self.delivery_summary,
                ts,
                &nonce,
            ))
        }
    }
}
