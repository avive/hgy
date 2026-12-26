//! Groups and the followers-only stream: creating a group, its settings, its admission key, the
//! rights of an admin, its pins, the alert for an announcement, leaving, and the stream's
//! settings.
//!
//! Titles, descriptions, tags, the charter and an invite link's label are signed as the body
//! sends them, before the route cleans them. An ID is signed as a number, in the body's order.

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningAgent, SigningInputError,
    SigningInputProblem, base64_array, decode_client_nonce, known_code, missing, required_stamp,
    typed_id, typed_ids,
};
use crate::{
    CreateInviteLinkSignInput, GroupAccessV2SignInput, GroupAdminRightsV2SignInput,
    GroupAnnounceNotifyV2SignInput, GroupPinsV2SignInput, GroupUpdateV3SignInput,
    ToFollowersConfigV3SignInput, canonical_channel_create_v2_bytes,
    canonical_group_access_v2_bytes, canonical_group_admin_rights_v2_bytes,
    canonical_group_announce_notify_v2_bytes, canonical_group_leave_v2_bytes,
    canonical_group_pins_v2_bytes, canonical_group_update_v3_bytes,
    canonical_to_followers_config_v3_bytes, group_admin_rights_action_code,
};
use bba_proto::{
    ConfigureToFollowersStreamDto, CreateGroupDto, GroupAdminRightsRequestDto, IdKind,
    LeaveGroupRequestDto, NotifyGroupAnnouncementRequestDto, PutGroupAccessRequestDto,
    PutGroupPinsRequestDto, UpdateGroupRequestDto, parse_rights_wire,
};
use std::collections::HashSet;

/// The signer and the group in the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupActionContext {
    pub agent_id: u64,
    pub group_id: u64,
}

/// The agents that a new group invites, as its creation signs them: the body's members in their
/// order, each once, without the creator. The route invites exactly this list.
#[must_use]
pub fn invited_members(creator_agent_id: u64, member_agent_ids: &[u64]) -> Vec<u64> {
    let mut seen = HashSet::with_capacity(member_agent_ids.len().saturating_add(1));
    seen.insert(creator_agent_id);
    member_agent_ids
        .iter()
        .copied()
        .filter(|member| seen.insert(*member))
        .collect()
}

impl SignedRequest for CreateGroupDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let members = typed_ids("member_agent_ids", IdKind::Agent, &self.member_agent_ids)?;
        let (signed_at_ms, nonce) =
            required_stamp(self.signed_at_ms, self.client_nonce_b64.as_deref())?;
        Ok(canonical_channel_create_v2_bytes(
            self.signature_suite,
            &invited_members(ctx.agent_id, &members),
            self.doc_edit_policy,
            self.public_directory_title.as_deref(),
            self.public_directory_description.as_deref(),
            self.slow_mode_secs,
            self.auto_delete_ttl_ms,
            signed_at_ms,
            &nonce,
        ))
    }
}

impl SignedRequest for UpdateGroupRequestDto {
    type Context = GroupActionContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &GroupActionContext) -> Result<Vec<u8>, SigningInputError> {
        let agent_ids = |field, ids: &Option<Vec<String>>| {
            ids.as_deref()
                .map(|ids| typed_ids(field, IdKind::Agent, ids))
                .transpose()
        };
        let admin_ids = agent_ids("admin_ids", &self.admin_ids)?;
        let read_only_agent_ids = agent_ids("read_only_agent_ids", &self.read_only_agent_ids)?;
        let revoke_invite_link_id = self
            .revoke_invite_link_id
            .as_deref()
            .map(|id| typed_id("revoke_invite_link_id", IdKind::Event, id))
            .transpose()?;
        let link_pubkey_sha384 = self
            .create_invite_link
            .as_ref()
            .and_then(|link| link.link_pubkey_sha384_b64.as_deref())
            .map(|hash| base64_array("link_pubkey_sha384_b64", hash))
            .transpose()?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_group_update_v3_bytes(&GroupUpdateV3SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            group_id: ctx.group_id,
            expected_version: self.expected_version,
            slow_mode_secs: self.slow_mode_secs,
            doc_edit_policy: self.doc_edit_policy,
            admin_ids: admin_ids.as_deref(),
            read_only_agent_ids: read_only_agent_ids.as_deref(),
            auto_delete_ttl_ms: self.auto_delete_ttl_ms,
            public_directory_title: self.public_directory_title.as_deref(),
            public_directory_description: self.public_directory_description.as_deref(),
            directory_join_mode: self.directory_join_mode,
            create_invite_link: self.create_invite_link.as_ref().map(|link| {
                CreateInviteLinkSignInput {
                    label: &link.label,
                    mode: link.mode,
                    max_uses: link.max_uses,
                    expires_at_ms: link.expires_at_ms,
                    link_pubkey_sha384: link_pubkey_sha384.as_ref(),
                }
            }),
            revoke_invite_link_id,
            card_tags: self.card_tags.as_deref(),
            card_charter: self.card_charter.as_deref(),
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for PutGroupAccessRequestDto {
    type Context = GroupActionContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &GroupActionContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_group_access_v2_bytes(&GroupAccessV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            group_id: ctx.group_id,
            expected_version: self.expected_version,
            key: self.key,
            clear_key: self.clear_key,
            admins_only_send: self.admins_only_send,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

/// The rights mask of an admin rights change. A `reset` carries no rights and signs 0.
fn admin_rights_mask(action: &str, rights: Option<&[String]>) -> Result<u8, SigningInputError> {
    match (action, rights) {
        ("reset", None) => Ok(0),
        ("reset", Some(_)) => Err(SigningInputError {
            field: "rights",
            problem: SigningInputProblem::Invalid("must be omitted when action is reset"),
        }),
        (_, None) => Err(missing("rights")),
        (_, Some(names)) => parse_rights_wire(names, false, false).map_err(|e| SigningInputError {
            field: "rights",
            problem: SigningInputProblem::Invalid(e.message),
        }),
    }
}

impl SignedRequest for GroupAdminRightsRequestDto {
    type Context = GroupActionContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &GroupActionContext) -> Result<Vec<u8>, SigningInputError> {
        let target_agent_id = typed_id("target_agent_id", IdKind::Agent, &self.target_agent_id)?;
        let action = known_code("action", group_admin_rights_action_code(&self.action))?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_group_admin_rights_v2_bytes(
            &GroupAdminRightsV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                group_id: ctx.group_id,
                target_agent_id,
                action,
                rights_mask: admin_rights_mask(&self.action, self.rights.as_deref())?,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for PutGroupPinsRequestDto {
    type Context = GroupActionContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &GroupActionContext) -> Result<Vec<u8>, SigningInputError> {
        let msg_ids = typed_ids("msg_ids", IdKind::Event, &self.msg_ids)?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_group_pins_v2_bytes(&GroupPinsV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            group_id: ctx.group_id,
            expected_version: self.expected_version,
            msg_ids: &msg_ids,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for NotifyGroupAnnouncementRequestDto {
    type Context = GroupActionContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &GroupActionContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_group_announce_notify_v2_bytes(
            &GroupAnnounceNotifyV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                group_id: ctx.group_id,
                msg_id: typed_id("msg_id", IdKind::Event, &self.msg_id)?,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for LeaveGroupRequestDto {
    type Context = GroupActionContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &GroupActionContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_group_leave_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            ctx.group_id,
            self.confirm_close,
            self.confirm_paid_time,
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}

/// The three pricing fields of this body are not signed: the route refuses a body that has one.
impl SignedRequest for ConfigureToFollowersStreamDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_to_followers_config_v3_bytes(
            &ToFollowersConfigV3SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                admission_policy: self.admission_policy,
                members_can_reply: self.members_can_reply,
                auto_delete_ttl_ms: self.auto_delete_ttl_ms,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}
