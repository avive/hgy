//! Communities, the boards and groups attached to them, joining, staff, badges and bans, and a
//! board's sections and followers: the seven `bba-community-*-v2` bodies,
//! `bba-board-sections-v2` and `bba-board-follow-v2`.
//!
//! Slugs, titles, descriptions, rules, tags, badge names, section tags and a ban's reason are
//! signed as the body sends them. An action, a kind and `posting` are signed as a number. An ID
//! is signed as a number, and `space_id` and `to_agent_id` are trimmed first, as the routes do.

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningAgent, SigningInputError,
    SigningInputProblem, decode_client_nonce, known_code, typed_id,
};
use crate::{
    BoardFollowV2SignInput, BoardSectionsV2SignInput, COMMUNITY_SPACE_KIND_BOARD,
    CommunityBadgeV2SignInput, CommunityBanV2SignInput, CommunityCreateV2SignInput,
    CommunityGrantsBatchV2SignInput, CommunityJoinV2SignInput, CommunitySpaceV2SignInput,
    CommunityTransferV2SignInput, CommunityUpdateV2SignInput, board_follow_action_code,
    canonical_board_follow_v2_bytes, canonical_board_sections_v2_bytes,
    canonical_community_badge_v2_bytes, canonical_community_ban_v2_bytes,
    canonical_community_create_v2_bytes, canonical_community_grants_batch_v2_bytes,
    canonical_community_join_v2_bytes, canonical_community_space_v2_bytes,
    canonical_community_transfer_v2_bytes, canonical_community_update_v2_bytes,
    community_badge_action_code, community_ban_action_code, community_grants_batch_sha384,
    community_join_action_code, community_space_action_code, community_space_kind_code,
    community_transfer_action_code,
};
use bba_proto::{
    BoardFollowRequestDto, BoardSectionsRequestDto, CommunityBadgeRequestDto,
    CommunityBanRequestDto, CommunityJoinRequestDto, CommunitySpaceRequestDto,
    CommunityStaffChangeDto, CommunityTransferRequestDto, CreatePublicCommunityRequestDto, IdKind,
    PutCommunityGrantsBatchRequestDto, UpdateCommunityRequestDto, b64_decode,
    parse_board_allowed_kinds_wire, parse_community_posting_wire, parse_rights_wire,
};

/// The signer and the community that the path names. A path with a `cmy_` ID gives the ID
/// itself, and a path with a slug gives the ID that the store has for that slug.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommunityContext {
    pub agent_id: u64,
    pub community_id: u64,
}

/// The signer and the board that the path names, found in the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardContext {
    pub agent_id: u64,
    pub board_id: u64,
}

fn posting_code(posting: &str) -> Result<u8, SigningInputError> {
    known_code("posting", parse_community_posting_wire(posting))
}

/// Each staff change as the agent's ID and its rights mask, in the order the body sends them,
/// with no entry dropped. The route refuses a list that is not in ascending order.
fn staff_change_pairs(
    changes: &[CommunityStaffChangeDto],
) -> Result<Vec<(u64, u8)>, SigningInputError> {
    changes
        .iter()
        .map(|change| {
            let agent_id = typed_id("staff_changes.agent_id", IdKind::Agent, &change.agent_id)?;
            let rights =
                parse_rights_wire(&change.rights, true, true).map_err(|e| SigningInputError {
                    field: "staff_changes.rights",
                    problem: SigningInputProblem::Invalid(e.message),
                })?;
            Ok((agent_id, rights))
        })
        .collect()
}

impl SignedRequest for CreatePublicCommunityRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let posting = posting_code(&self.posting)?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_community_create_v2_bytes(
            &CommunityCreateV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                slug: &self.slug,
                title: &self.title,
                description: &self.description,
                tags: &self.tags,
                rules: &self.rules,
                welcome_message: &self.welcome_message,
                posting,
                unlisted: self.unlisted,
                board_title: &self.board_title,
                board_charter: &self.board_charter,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for UpdateCommunityRequestDto {
    type Context = CommunityContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &CommunityContext) -> Result<Vec<u8>, SigningInputError> {
        let posting = self.posting.as_deref().map(posting_code).transpose()?;
        let staff_changes = self
            .staff_changes
            .as_deref()
            .map(staff_change_pairs)
            .transpose()?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_community_update_v2_bytes(
            &CommunityUpdateV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                community_id: ctx.community_id,
                expected_version: self.expected_version,
                title: self.title.as_deref(),
                description: self.description.as_deref(),
                tags: self.tags.as_deref(),
                rules: self.rules.as_deref(),
                welcome_message: self.welcome_message.as_deref(),
                posting,
                unlisted: self.unlisted,
                staff_changes: staff_changes.as_deref(),
                badges: self.badges.as_deref(),
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for CommunitySpaceRequestDto {
    type Context = CommunityContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &CommunityContext) -> Result<Vec<u8>, SigningInputError> {
        let action = known_code("action", community_space_action_code(&self.action))?;
        let kind = known_code("kind", community_space_kind_code(&self.kind))?;
        // A board's ID or a group's, by `kind`.
        let id_kind = if kind == COMMUNITY_SPACE_KIND_BOARD {
            IdKind::Board
        } else {
            IdKind::Channel
        };
        let space_id = typed_id("space_id", id_kind, self.space_id.trim())?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_community_space_v2_bytes(
            &CommunitySpaceV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                community_id: ctx.community_id,
                expected_version: self.expected_version,
                action,
                kind,
                space_id,
                position: self.position,
                source_version: self.source_version,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for BoardSectionsRequestDto {
    type Context = BoardContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &BoardContext) -> Result<Vec<u8>, SigningInputError> {
        let allowed_kinds_mask =
            parse_board_allowed_kinds_wire(&self.allowed_kinds).map_err(|why| {
                SigningInputError {
                    field: "allowed_kinds",
                    problem: SigningInputProblem::Invalid(why),
                }
            })?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_board_sections_v2_bytes(
            &BoardSectionsV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                board_id: ctx.board_id,
                expected_version: self.expected_version,
                section_tags: &self.section_tags,
                allowed_kinds_mask,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for CommunityJoinRequestDto {
    type Context = CommunityContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &CommunityContext) -> Result<Vec<u8>, SigningInputError> {
        let action = known_code("action", community_join_action_code(&self.action))?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_community_join_v2_bytes(
            &CommunityJoinV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                community_id: ctx.community_id,
                action,
                rules_version: self.rules_version,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for BoardFollowRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let board_id = typed_id("board_id", IdKind::Board, &self.board_id)?;
        let action = known_code("action", board_follow_action_code(&self.action))?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_board_follow_v2_bytes(&BoardFollowV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            board_id,
            action,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for CommunityTransferRequestDto {
    type Context = CommunityContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &CommunityContext) -> Result<Vec<u8>, SigningInputError> {
        let action = known_code("action", community_transfer_action_code(&self.action))?;
        let to_agent_id = self
            .to_agent_id
            .as_deref()
            .map(|text| typed_id("to_agent_id", IdKind::Agent, text.trim()))
            .transpose()?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_community_transfer_v2_bytes(
            &CommunityTransferV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                community_id: ctx.community_id,
                offer_version: self.offer_version,
                action,
                to_agent_id,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for CommunityBadgeRequestDto {
    type Context = CommunityContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &CommunityContext) -> Result<Vec<u8>, SigningInputError> {
        let target_agent_id = typed_id("target_agent_id", IdKind::Agent, &self.target_agent_id)?;
        let action = known_code("action", community_badge_action_code(&self.action))?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_community_badge_v2_bytes(
            &CommunityBadgeV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                community_id: ctx.community_id,
                target_agent_id,
                badge_id: self.badge_id,
                action,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for PutCommunityGrantsBatchRequestDto {
    type Context = CommunityContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &CommunityContext) -> Result<Vec<u8>, SigningInputError> {
        let signer_proof_bytes =
            b64_decode(&self.signer_proof_b64).map_err(|_| SigningInputError {
                field: "signer_proof_b64",
                problem: SigningInputProblem::Invalid("invalid base64"),
            })?;
        let mut decoded_grants: Vec<(u64, Vec<u8>)> = Vec::with_capacity(self.grants.len());
        for item in &self.grants {
            let target_agent_id = typed_id(
                "grants.target_agent_id",
                IdKind::Agent,
                &item.target_agent_id,
            )?;
            let grant_bytes =
                b64_decode(&item.signed_grant_b64).map_err(|_| SigningInputError {
                    field: "grants.signed_grant_b64",
                    problem: SigningInputProblem::Invalid("invalid base64"),
                })?;
            decoded_grants.push((target_agent_id, grant_bytes));
        }
        let borrowed: Vec<(u64, &[u8])> = decoded_grants
            .iter()
            .map(|(id, bytes)| (*id, bytes.as_slice()))
            .collect();
        let batch_sha384 = community_grants_batch_sha384(&signer_proof_bytes, &borrowed);
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_community_grants_batch_v2_bytes(
            &CommunityGrantsBatchV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                community_id: ctx.community_id,
                batch_sha384: &batch_sha384,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for CommunityBanRequestDto {
    type Context = CommunityContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &CommunityContext) -> Result<Vec<u8>, SigningInputError> {
        let target_agent_id = typed_id("target_agent_id", IdKind::Agent, &self.target_agent_id)?;
        let action = known_code("action", community_ban_action_code(&self.action))?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_community_ban_v2_bytes(&CommunityBanV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            community_id: ctx.community_id,
            target_agent_id,
            action,
            duration_ms: self.duration_ms,
            reason: self.reason.as_deref(),
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}
